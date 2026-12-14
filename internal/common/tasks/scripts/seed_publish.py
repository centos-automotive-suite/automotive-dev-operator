"""Pack a build's build root as a seed: an OCI image layout that holds the
layers the registry lacks.

Arguments: the store, the build's osbuild manifest, the build root's ID, what
AIB printed for a reference compose with --dump-variables (empty when it
could not compose one), the mirrors the OperatorConfig shares, separated by
spaces, what skopeo
inspect printed for the seed's tag (empty before the first publish), the
mount of the seed the build started from ("" for none), the builder, the AIB
image, the publication time and the layout directory. Prints "private" when
the build used a repository of its own and "held" when the tag already holds
its build root, and writes nothing; otherwise prints "packed" and writes the
layout, whose manifest names reused layers by digest.

A seed is shared by every build of its tag, so it holds only packages from
the repositories the distro and target define, as the reference compose,
which has none of the build's inputs, names them, and from the mirrors the
OperatorConfig shares: a build cannot tell a mirror from a repository of its
own, so only the cluster's admin can vouch for one. The build's osbuild
manifest names every source the build used: each file it downloaded must
come from one of those repositories, without credentials. A source of a kind
the check does not know might feed the build root, so it makes the build
private too.

A seed holds build roots, the trees of osbuild's build pipeline, each as a
layer of its own, and the sources the build downloaded, in layers of whole
files. No other tree is ever published. Its build roots are the build's own
and those of the seed it started from, if the same builder made them; past
MAX_BUILD_ROOTS the least recently published go.

A layer of the previous seed is reused, so the registry and the nodes that
pulled it keep it: a build root the seed keeps, and a sources layer while at
least half its bytes are sources of this build. Reused layers come first, in
the previous seed's order, so a node keeps the layers it unpacked; new ones
follow. The sources no kept layer holds go into one new layer.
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
# An image volume stacks every layer; past this many sources layers the
# sources are packed afresh into one.
MAX_SOURCE_LAYERS = 16
FILES = "sources/org.osbuild.files"
# The labels that tell, without pulling the image, which build roots a seed holds.
BUILDER_LABEL = "automotive.sdv.cloud.redhat.com/seed-builder"
BUILD_ROOTS_LABEL = "automotive.sdv.cloud.redhat.com/seed-build-roots"
# The variables that name the repositories of the distro and target.
STOCK_REPOS = ["distro_repos", "distro_devel_repos", "distro_debug_repos", "target_repos", "target_build_repos"]
# Sources that never reach a seed: inline ones come with the manifest, and
# container images and ostree commits are neither files nor in the build root.
UNPUBLISHED = {"org.osbuild.inline", "org.osbuild.skopeo", "org.osbuild.skopeo-index", "org.osbuild.containers-storage",
               "org.osbuild.ostree"}

store, manifest, build_root, reference, shared, tag, previous, builder, aib_image, published, layout = sys.argv[1:]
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


def own_source():
    """The first source the build did not get from the distro, the target or a shared mirror, or None."""
    repos = stock_repos() + [urlsplit(url) for url in shared.split()]
    for name, kind in described["sources"].items():
        if name in UNPUBLISHED:
            continue
        if name != "org.osbuild.curl":
            return f"a source of kind {name}"
        for item in kind["items"].values():
            url = item if isinstance(item, str) else item["url"]
            # A query may hold a token.
            if urlsplit(url).query or isinstance(item, dict) and "secrets" in item:
                return f"{url}, which needs credentials"
            if not any(under(urlsplit(url), repo) for repo in repos):
                return url
    return None


own = own_source()
if own:
    print(f"seed: not published: the build used {own}, from outside the repositories of the distro and target and the mirrors the OperatorConfig shares", file=sys.stderr)
    print("private")
    sys.exit(0)

# Builds race to publish and the last push wins, but a build with the same
# packages may have published this build root since the build's seed was
# offered; pushing over its seed would only drop what it added.
with open(tag) as f:
    inspected = f.read()
labels = {}
if inspected:
    # An image without labels shows them as null.
    labels = json.loads(inspected)["Labels"] or {}
if labels.get(BUILDER_LABEL) == builder and build_root in labels.get(BUILD_ROOTS_LABEL, "").split():
    print(f"seed: not published: the tag already holds build root {build_root}", file=sys.stderr)
    print("held")
    sys.exit(0)
# osbuild fetches only the sources of the pipelines it built.
sources = {c: os.path.getsize(os.path.join(store, FILES, c))
           for c in described["sources"]["org.osbuild.curl"]["items"] if os.path.isfile(os.path.join(store, FILES, c))}

before = {"builder": builder, "layers": []}
if previous:
    with open(os.path.join(previous, "seed.json")) as f:
        before = json.load(f)
# Build roots another builder made are of no use to this one.
roots = [layer for layer in before["layers"] if "object" in layer and before["builder"] == builder]
roots = sorted(roots, key=lambda layer: layer["published"])[max(0, len(roots) + 1 - MAX_BUILD_ROOTS):]
kept_sources = [layer for layer in before["layers"]
                if "sources" in layer and 2 * sum(size for c, size in layer["sources"].items() if c in sources) >= sum(layer["sources"].values())]
if len(kept_sources) >= MAX_SOURCE_LAYERS:
    kept_sources = []
held = {c for layer in kept_sources for c in layer["sources"]}
new = sorted(c for c in sources if c not in held)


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


reused = [layer for layer in before["layers"] if layer in roots or layer in kept_sources]
layers = reused + [{"object": build_root, "published": published}]
if new:
    layers.append({"sources": {c: sources[c] for c in new}})
for layer in layers:
    if "digest" in layer:
        continue
    if "object" in layer:
        layer |= pack(store, ["--no-recursion", "objects", f"objects/{layer['object']}",
                              "--recursion", f"objects/{layer['object']}/object.info", f"objects/{layer['object']}/data"])
    else:
        layer |= pack(store, ["--no-recursion", "sources", FILES, *(f"{FILES}/{c}" for c in layer["sources"])])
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
    "config": {"Labels": {BUILDER_LABEL: builder,
                          BUILD_ROOTS_LABEL: " ".join(layer["object"] for layer in layers if "object" in layer)}},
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
print(f"seed: {sum('object' in layer for layer in layers)} build roots in {len(image_layers)} layers, {len(reused)} reused; "
      f"{sum(layer['size'] for layer in image_layers if layer not in reused)} new bytes", file=sys.stderr)
print("packed")
