"""Pack a build's build root as a seed: an OCI image layout that holds the
layers the registry lacks.

Arguments: the store, the build's osbuild manifest, the build root's ID, what
AIB printed for a reference compose with --dump-variables (empty when it
could not compose one), the mirrors the OperatorConfig shares, separated by
spaces, the mount of the seed the build started from ("" for none), the
builder, the AIB image, the publication time and the layout directory. Prints
"Private", a tab and the reason when the build root holds a file of the
build's own, and writes nothing; otherwise prints "packed" and writes the layout, whose
manifest names reused layers by digest. The layout adds to the seed the build
started from, so the caller pushes it only while the tag still names that
seed.

A seed is shared by every build of its tag, so it holds only packages from
the repositories the distro and target define, as the reference compose,
which has none of the build's inputs, names them, and from the mirrors the
OperatorConfig shares: a build cannot tell a mirror from a repository of its
own, so only the cluster's admin can vouch for one. osbuild's build pipeline
names every file that goes into a build root. Each is a package the manifest
says where to download, which must be one of those repositories, without
credentials, or a file of AIB's own, which the manifest holds. Any other
makes the build root private. What the build puts in its image alone does
not reach the build root, so it does not count.

A seed holds build roots, the trees of osbuild's build pipeline, each as a
layer of its own. No other tree is ever published. Its build roots are the
build's own and those of the seed it started from, if the same builder made
them; past MAX_BUILD_ROOTS the least recently published go.

A build root the seed keeps is a layer of the previous seed, so the registry
and the nodes that pulled it keep it. Kept layers come first, in the previous
seed's order, so a node keeps the layers it unpacked.
"""
import hashlib
import json
import os
import posixpath
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

# One tag serves builds with other packages, such as QM's or another
# target's, each with a build root of its own.
MAX_BUILD_ROOTS = 4
# The variables that name the repositories of the distro and target.
STOCK_REPOS = ["distro_repos", "distro_devel_repos", "distro_debug_repos", "target_repos", "target_build_repos"]

store, manifest, build_root, reference, shared, previous, builder, aib_image, published, layout = sys.argv[1:]
blobs = os.path.join(layout, "blobs", "sha256")

with open(manifest) as f:
    described = json.load(f)


def stock_repos():
    """The URLs of the distro's and target's repositories, from the variables AIB printed."""
    with open(reference) as f:
        printed = f.read()
    if not printed:
        return []
    # AIB prints the variables, indented, before the RPMs.
    start = ("\n" + printed).index("\n{\n")
    variables, _ = json.JSONDecoder().raw_decode(printed[start:])
    # A repository the host's subscription provides has no URL to match.
    return [urlsplit(repo["baseurl"]) for name in STOCK_REPOS for repo in variables[name] if "baseurl" in repo]


def under(url, repo):
    path = posixpath.normpath(unquote(url.path))
    # A bare host has no path: it covers the whole host.
    return (url.scheme, url.netloc) == (repo.scheme, repo.netloc) and path.startswith(posixpath.normpath(unquote(repo.path) or "/").rstrip("/") + "/")


def shown(url):
    """The URL without the parts that may hold a password or token: the build's status and log show it."""
    parts = urlsplit(url)
    return parts._replace(netloc=parts.netloc.rpartition("@")[2], query="", fragment="").geturl()


def own_file():
    """The first file in the build root that is neither AIB's nor a package from the distro, the target or a shared mirror, or None."""
    repos = stock_repos() + [urlsplit(url) for url in shared.split()]
    downloads, aibs_own = (described["sources"][kind]["items"] for kind in ("org.osbuild.curl", "org.osbuild.inline"))
    build = next(pipeline for pipeline in described["pipelines"] if pipeline["name"] == "build")
    for name in (name for stage in build["stages"] for files in stage.get("inputs", {}).values() for name in files["references"]):
        if name in aibs_own:
            continue
        if name not in downloads:
            return f"{name}, which is neither a package nor a file of AIB's"
        item = downloads[name]
        url = item if isinstance(item, str) else item["url"]
        # A query may hold a token.
        if urlsplit(url).query or isinstance(item, dict) and "secrets" in item:
            return f"{shown(url)}, which needs credentials"
        if not any(under(urlsplit(url), repo) for repo in repos):
            return shown(url)
    return None


own = own_file()
if own:
    print(f"Private\tthe build root holds {own}, from outside the repositories of the distro and target and the mirrors the OperatorConfig shares")
    sys.exit(0)

before = {"builder": builder, "layers": []}
if previous:
    with open(os.path.join(previous, "seed.json")) as f:
        before = json.load(f)
# Build roots another builder made are of no use to this one.
kept = before["layers"][1 - MAX_BUILD_ROOTS:] if before["builder"] == builder else []


def pack(directory, names):
    """Write names under directory as a gzip layer: owners numeric, file capabilities kept."""
    os.makedirs(blobs, exist_ok=True)
    tar = subprocess.Popen(["tar", "--xattrs", "--xattrs-include=security.capability", "--numeric-owner", "--sort=name",
                            "-C", directory, "-cf", "-", *names], stdout=subprocess.PIPE)
    diff_id, digest = hashlib.sha256(), hashlib.sha256()
    partial = os.path.join(blobs, "partial")
    with open(partial, "wb") as out:
        pigz = subprocess.Popen(["pigz", "-1"], stdin=subprocess.PIPE, stdout=out)
        while chunk := tar.stdout.read(1 << 20):
            diff_id.update(chunk)
            pigz.stdin.write(chunk)
        pigz.stdin.close()
        if tar.wait() or pigz.wait():
            sys.exit(f"failed to pack {directory}")
    with open(partial, "rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    os.rename(partial, os.path.join(blobs, digest.hexdigest()))
    return {"digest": "sha256:" + digest.hexdigest(), "size": os.path.getsize(os.path.join(blobs, digest.hexdigest())),
            "diff_id": "sha256:" + diff_id.hexdigest()}


layers = kept + [{"object": build_root, "published": published} | pack(store, [
    "--no-recursion", "objects", f"objects/{build_root}", "--recursion", f"objects/{build_root}/object.info", f"objects/{build_root}/data"])]
seed = {"builder": builder, "aib_image": aib_image, "published": published, "layers": layers}
with tempfile.TemporaryDirectory() as meta:
    with open(os.path.join(meta, "seed.json"), "w") as f:
        json.dump(seed, f)
    description = pack(meta, ["seed.json"])


def blob(kind, document):
    raw = json.dumps(document).encode()
    digest = hashlib.sha256(raw).hexdigest()
    with open(os.path.join(blobs, digest), "wb") as f:
        f.write(raw)
    return {"mediaType": "application/vnd.oci.image." + kind, "digest": "sha256:" + digest, "size": len(raw)}


image_layers = layers + [description]
machine = os.uname().machine
config = blob("config.v1+json", {
    "architecture": {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine),
    "os": "linux",
    "rootfs": {"type": "layers", "diff_ids": [layer["diff_id"] for layer in image_layers]},
})
image = blob("manifest.v1+json", {
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": config,
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer["digest"], "size": layer["size"]}
               for layer in image_layers],
})
with open(os.path.join(layout, "index.json"), "w") as f:
    json.dump({"schemaVersion": 2, "manifests": [image]}, f)
with open(os.path.join(layout, "oci-layout"), "w") as f:
    json.dump({"imageLayoutVersion": "1.0.0"}, f)
print(f"seed: {len(layers)} build roots, {len(kept)} kept; {layers[-1]['size']} new bytes", file=sys.stderr)
print("packed")
