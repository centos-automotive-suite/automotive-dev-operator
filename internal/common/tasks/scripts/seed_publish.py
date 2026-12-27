"""Report what became of a build's seed, and publish the build root it lacked.

Arguments: the build directory, the mount of the seed the build was given
("" for none), the seed's tag, the mirrors the OperatorConfig shares,
separated by spaces, the build's distro, target and architecture, and when it
started, in seconds since the epoch. Prints a report in the shape of the
ImageBuild's status.seed, as JSON: whether the seed held the build root, for a
build that was given one, and, unless it did, what came of publishing it. The
image is built by now, so a failure is a warning and part of the report.

A seed is an OCI image that lays out an osbuild store of build roots, the
trees of osbuild's build pipeline, each as a layer of its own. No other tree
is ever published. A build adds its build root to those the tag holds when it
pushes; past MAX_BUILD_ROOTS the least recently published go. Those the seed
keeps come first, in their order, and stay the layers they are, so the
registry and the nodes that pulled them keep them. A build that was given no
seed, and finds a tag last published to before it started, found an expired
one: it keeps none of its build roots.

A seed is shared by every build of its tag, so it holds only packages from
the repositories the distro and target define, as a reference compose, which
has none of the build's inputs, names them, and from the mirrors the
OperatorConfig shares: a build cannot tell a mirror from a repository of its
own, so only the cluster's admin can vouch for one. osbuild's build pipeline
names every file that goes into a build root. Each is a package the manifest
says where to download, which must be one of those repositories, without
credentials, or a file of AIB's own, which the manifest holds. Any other
makes the build root private. What the build puts in its image alone does
not reach the build root, so it does not count.
"""
import hashlib
import json
import os
import posixpath
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.parse import unquote, urlsplit

# One tag serves builds with other packages, such as QM's or another
# target's, each with a build root of its own.
MAX_BUILD_ROOTS = 4
# The report is a task result, and a step's results share Tekton's 4 KiB
# termination message.
MAX_MESSAGE = 256
# The variables that name the repositories of the distro and target.
STOCK_REPOS = ["distro_repos", "distro_devel_repos", "distro_debug_repos", "target_repos", "target_build_repos"]
# A seed's annotations: on a layer, the ID of its build root and its digest
# unpacked, which the image's config lists; on the image, when it was published.
BUILD_ROOT = "automotive.sdv.cloud.redhat.com/build-root"
DIFF_ID = "automotive.sdv.cloud.redhat.com/diff-id"
PUBLISHED = "org.opencontainers.image.created"

build_dir, mount, tag, shared, distro, target, arch, started = sys.argv[1:]


def timestamp(seconds=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def skopeo(*args):
    """Run skopeo and return what it prints, or raise its error."""
    ran = subprocess.run(["skopeo", *args], capture_output=True, text=True)
    if ran.returncode:
        raise RuntimeError(f"skopeo {args[0]}: {ran.stderr.strip()}")
    return ran.stdout


def kept_layers(root):
    """The layers of the tag's other build roots, or None if another build published this one since this build started."""
    try:
        seed = json.loads(skopeo("inspect", "--raw", "docker://" + tag))
    except RuntimeError as error:
        # What the registry answers for a tag never pushed, which is how every seed starts.
        if "manifest unknown" in str(error):
            return []
        raise
    layers = {layer["annotations"][BUILD_ROOT]: layer for layer in seed["layers"] if BUILD_ROOT in layer.get("annotations", {})}
    if not layers:
        # An image that is no seed may lack the date, too.
        return []
    if seed["annotations"][PUBLISHED] >= timestamp(int(started)):
        if root in layers:
            return None
    elif not mount:
        # The build was given no seed although the tag had one, so the tag had
        # expired. Its build roots would count as new in the image it gets now.
        return []
    layers.pop(root, None)
    return list(layers.values())[1 - MAX_BUILD_ROOTS:]


def stock_repos():
    """The URLs of the distro's and target's repositories, from the variables AIB prints for a manifest with none of the build's inputs."""
    with tempfile.TemporaryDirectory() as directory:
        reference = os.path.join(directory, "reference.aib.yml")
        with open(reference, "w") as f:
            f.write("name: seed-reference\n")
        composed = subprocess.run(["aib-dev", "list-rpms", "--distro", distro, "--target", target, "--arch", arch,
                                   "--cache", os.path.join(build_dir, "dnf-cache"), "--dump-variables", reference],
                                  stdout=subprocess.PIPE, text=True)
    if composed.returncode:
        # As without a subscription to the distro's repositories.
        print("WARNING: AIB could not name the repositories of the distro and target; only the mirrors the OperatorConfig shares count", file=sys.stderr)
        return []
    # AIB prints the variables, indented, before the RPMs.
    start = ("\n" + composed.stdout).index("\n{\n")
    variables, _ = json.JSONDecoder().raw_decode(composed.stdout[start:])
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


def own_file(stages, sources):
    """The first file that makes the build root private, and why it does, or None: any but AIB's own and packages the distro, the target or a shared mirror gives anyone."""
    repos = stock_repos() + [urlsplit(url) for url in shared.split()]
    downloads, aibs_own = (sources[kind]["items"] for kind in ("org.osbuild.curl", "org.osbuild.inline"))
    for name in (name for stage in stages for files in stage.get("inputs", {}).values() for name in files["references"]):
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
            return f"{shown(url)}, from outside the repositories of the distro and target and the mirrors the OperatorConfig shares"
    return None


def add_blob(layout, path):
    """Move the file into the layout by its digest, and return its descriptor."""
    with open(path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    size = os.path.getsize(path)
    os.rename(path, os.path.join(layout, "blobs", "sha256", digest))
    return {"digest": "sha256:" + digest, "size": size}


def pack(layout, root):
    """Add the build root to the layout as a gzip layer: owners numeric, file capabilities kept."""
    tree, packed, diff_id = f"objects/{root}", os.path.join(layout, "packed"), hashlib.sha256()
    tar = subprocess.Popen(["tar", "--xattrs", "--xattrs-include=security.capability", "--numeric-owner", "--sort=name",
                            "-C", os.path.join(build_dir, "osbuild_store"), "-cf", "-",
                            "--no-recursion", "objects", tree, "--recursion", f"{tree}/object.info", f"{tree}/data"], stdout=subprocess.PIPE)
    with open(packed, "wb") as out:
        pigz = subprocess.Popen(["pigz", "-1"], stdin=subprocess.PIPE, stdout=out)
        while chunk := tar.stdout.read(1 << 20):
            diff_id.update(chunk)
            pigz.stdin.write(chunk)
        pigz.stdin.close()
        if tar.wait() or pigz.wait():
            raise RuntimeError("could not pack the build root")
    return add_blob(layout, packed) | {
        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
        "annotations": {BUILD_ROOT: root, DIFF_ID: "sha256:" + diff_id.hexdigest()},
    }


def write_image(layout, layers):
    """Make the layout an image of the layers, and return its digest."""
    def add(kind, document):
        path = os.path.join(layout, "document")
        with open(path, "w") as f:
            json.dump(document, f)
        return add_blob(layout, path) | {"mediaType": f"application/vnd.oci.image.{kind}.v1+json"}

    config = add("config", {
        "architecture": {"x86_64": "amd64", "aarch64": "arm64"}[arch],
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [layer["annotations"][DIFF_ID] for layer in layers]},
    })
    image = add("manifest", {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": config,
        "layers": layers,
        "annotations": {PUBLISHED: timestamp()},
    })
    with open(os.path.join(layout, "index.json"), "w") as f:
        json.dump({"schemaVersion": 2, "manifests": [image]}, f)
    with open(os.path.join(layout, "oci-layout"), "w") as f:
        json.dump({"imageLayoutVersion": "1.0.0"}, f)
    return image["digest"]


def publish(root, stages, sources):
    """Publish the build root, unless another build did or it is private, and return what the build reports."""
    if kept_layers(root) is None:
        return {"result": "AlreadyPublished"}
    own = own_file(stages, sources)
    if own:
        return {"result": "Private", "message": f"the build root holds {own}"[:MAX_MESSAGE]}
    with tempfile.TemporaryDirectory(dir=build_dir) as layout:
        os.makedirs(os.path.join(layout, "blobs", "sha256"))
        layer = pack(layout, root)
        # Another build may have published while this one packed, and pushing
        # would drop what it added. The registry cannot swap a tag only if it
        # is unchanged, so read the tag again just before the push.
        kept = kept_layers(root)
        if kept is None:
            return {"result": "AlreadyPublished"}
        digest = write_image(layout, kept + [layer])
        print(f"seed: pushing {len(kept) + 1} build roots, {len(kept)} kept; {layer['size']} new bytes", file=sys.stderr)
        # The layout lacks the kept layers: the registry has them.
        skopeo("copy", "--preserve-digests", "oci:" + layout, "docker://" + tag)
    return {"result": "Published", "image": f"{tag.rpartition(':')[0]}@{digest}"}


report = {}
try:
    inspected = subprocess.run(["osbuild", "--inspect", os.path.join(build_dir, "image.json")], stdout=subprocess.PIPE, check=True)
    manifest = json.loads(inspected.stdout)
    build_stages = {pipeline["name"]: pipeline for pipeline in manifest["pipelines"]}["build"]["stages"]
    # osbuild names a tree by its pipeline's last stage.
    build_root = build_stages[-1]["id"]
    if mount:
        report["result"] = "Hit" if os.path.isdir(os.path.join(mount, "objects", build_root)) else "Miss"
    if report.get("result") != "Hit":
        report["publication"] = publish(build_root, build_stages, manifest["sources"])
except Exception as error:
    traceback.print_exc()
    reason = traceback.format_exception_only(error)[-1].strip()
    print(f"WARNING: did not publish the build root: {reason}", file=sys.stderr)
    # An error ends in its cause.
    report["publication"] = {"result": "Failed", "message": reason[-MAX_MESSAGE:]}
print(json.dumps(report))
