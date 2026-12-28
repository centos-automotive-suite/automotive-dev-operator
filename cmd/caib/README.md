# caib — Cloud Automotive Image Builder CLI

`caib` is a CLI that talks to the Automotive Dev Build API to create, monitor, and download automotive OS image builds.

## Installation

Build from source (requires Go):

```bash
make build-caib
```

## Quick Start

Set the API endpoint (or pass `--server` on every command):

```bash
export CAIB_SERVER=https://your-build-api.example
```

Alternatively, use `caib login` to save the server URL and authenticate via OIDC:

```bash
# Explicit server URL
caib login https://build-api.my-cluster.example.com

# Auto-derive from Jumpstarter config (if available)
caib login
```

If you already ran `jmp login`, `caib login` reuses that token when the Build API
accepts it, so no browser flow is needed. See [Authentication](#authentication).

Check server connectivity:

```bash
caib status
```

### Build a Bootc Container Image

Build a bootc container and push it to a registry:

```bash
caib image build manifest.aib.yml \
  --arch arm64 \
  --push quay.io/myorg/automotive-os:latest
```

Systems running bootc can then switch to this image:

```bash
bootc switch quay.io/myorg/automotive-os:latest
```

### Build a Bootc Disk Image

Build a bootc container and also create a disk image from it:

```bash
caib image build manifest.aib.yml \
  --arch arm64 \
  --push quay.io/myorg/automotive-os:latest \
  --disk \
  --push-disk quay.io/myorg/automotive-disk:latest \
  -o ./output/disk.qcow2
```

### Build a Development (Non-Bootc) Image

Build a package-based disk image for development:

```bash
caib image build-dev manifest.aib.yml \
  --arch arm64 \
  --format qcow2 \
  -o ./output/disk.qcow2
```

## Help

`caib image --help` groups commands by task. `caib image build --help` starts
with recipes for downloading a disk, publishing a bootc image, and building
and flashing a board, followed by flags grouped by purpose. The `build-dev`
and `disk` commands use the same flag groups.

## Flag Inference

Many flags are automatically inferred from context:

| Flag | Inferred from |
|------|---------------|
| `--server` | `CAIB_SERVER` env → saved config (`caib login`) → Jumpstarter client config |
| `--token` | `CAIB_TOKEN` env → cached OIDC token (`caib login`) → kubeconfig (`oc login`) → `oc whoami -t` |
| `--arch` | `--target` lookup in OperatorConfig target defaults → host architecture |
| `--format` | `--target` lookup in OperatorConfig target defaults → `-o` filename extension |
| `--disk` | Implied by `-o`, `--push-disk`, or `--flash` |
| `--client` | Auto-detected from `~/.config/jumpstarter/` |
| `--extra-args` | Prepended from OperatorConfig target defaults (user args appended) |
| `--aib-image` | OperatorConfig `images.automotiveImageBuilder` (resolved by the Build API) |
| `--follow` | Defaults to `false` for `image build`, `image build-dev`, `image disk`, and `image flash`; use `--follow` for full logs instead of progress |
| `--wait` | Defaults to `true` for `image build`, `image build-dev`, `image flash`, and workspace create/start; `false` for `image disk` |

For example, `--target ride4_sa8775p_sx_r3` automatically sets `--arch arm64`, `--format simg`, and adds `--separate-partitions` to extra-args. Explicitly setting a flag always overrides the inferred value.

For `image build`, `image build-dev`, and `image disk`, requesting `--follow`,
`--output`, or `--flash` requires waiting, even with `--wait=false`. To submit
without waiting, use `--wait=false` without these options, then reconnect with
`caib image logs <build-name>`.

## Commands

All image workflow commands live under `caib image`.

### image build

Builds a bootc container image with optional disk image creation. This is the recommended approach for production.

```bash
caib image build <manifest.aib.yml> [flags]
```

**Required flags:**
| Flag | Description |
|------|-------------|
| `--push` or `--internal-registry` | Push destination (external registry URL or OpenShift internal registry) |

**Optional flags:**
| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token (auto-detected from kubeconfig) |
| `-n`, `--name` | (auto-generated) | Unique build name |
| `-d`, `--distro` | `autosd` | Distribution to build |
| `-t`, `--target` | `qemu` | Target platform |
| `-a`, `--arch` | (current system) | Architecture (`amd64`, `arm64`) |
| `--git-url` | | HTTPS repository containing the manifest |
| `--git-ref` | remote HEAD | Branch, tag, or full commit ID (requires `--git-url`) |
| `--git-secret` | | Namespace-local basic-auth Secret for a private repository (requires `--git-url`) |
| `--git-lockfile` | adjacent `<manifest>.lock` | Repository-relative path to a committed lockfile (requires `--git-url`) |
| `--disk` | `false` | Also build a disk image from the container |
| `--format` | (inferred from `-o`) | Disk image format (`qcow2`, `raw`, `simg`) |
| `--compress` | `gzip` | Compression algorithm (`gzip`, `xz`) |
| `--artifact-name` | `<distro>-<target>` | Base file name of the disk artifact, without extensions; also names the S3 object, so reusing it under the same `--s3-prefix` overwrites the earlier upload |
| `--push-disk` | | Push disk image as OCI artifact to registry |
| `-o`, `--output` | | Download disk image to local file (implies `--disk`) |
| `--builder-image` | | Custom aib-build container |
| `--builder-cache-policy` | `validate` | Check helper freshness online, or `reuse` a cached helper without depsolving |
| `--rebuild-builder` | `false` | Force a helper rebuild, overriding the cache policy |
| `--aib-image` | OperatorConfig `images.automotiveImageBuilder` | AIB container image |
| `-D`, `--define` | | Custom definition `KEY=VALUE` (repeatable) |
| `--timeout` | `60` | Timeout in minutes |
| `-w`, `--wait` | `true` | Wait for build to complete |
| `-f`, `--follow` | `false` | Follow build logs instead of showing progress |
| `--internal-registry` | `false` | Push to OpenShift internal registry (no credentials needed) |
| `--image-name` | (build name) | Override image name in internal registry |
| `--image-tag` | `bootc` (disk: `disk`), or the build name with `--image-name` | Override tag in internal registry; a disk image gets `<tag>-disk` |
| `--flash` | `false` | Flash image to device after build completes (via Jumpstarter) |
| `--client` | (auto-detected) | Path to Jumpstarter client config file |
| `--exporter` | | Direct exporter selector (alternative to `--target` lookup) |
| `--exporter-name` | | Target a specific exporter/device by name (`jmp create lease -n`; no target mapping needed; checked against `--exporter` or the target's selector) |
| `--flash-cmd` | | Override flash command (default: from OperatorConfig target mapping) |
| `--lease-duration` | `03:00:00` | Device lease duration for flash (HH:MM:SS) |
| `--lease` | | Existing Jumpstarter lease name (mutually exclusive with `--lease-duration`) |
| `--secure` | `false` | Resolve tasks from signed Tekton Bundle (requires OperatorConfig `taskBundleRef`) |
| `--reproducible` | `false` | Save RPMs, manifest, optional lockfile, and task bundle for future reproduction (requires `--secure`) |
| `--task-bundle-ref` | | Digest-pinned Tekton bundle ref for reproducible rebuild (e.g. `quay.io/org/tasks@sha256:abc...`) |
| `--restore-sources` | | OCI image ref from prior build — restores archived sources for exact reproducible rebuild |
| `--ttl` | | Time-to-live for the build (e.g. `24h`, `72h`; empty=server default, `0`=no expiry) |

Automatic bootc helper preparation requires **AIB 1.1.3 or newer** for
`build-builder --if-needed`. Without `--aib-image`, builds use the image set in
OperatorConfig `images.automotiveImageBuilder`, or the operator's built-in
default when it is unset. Custom AIB images must also meet this minimum.

`--builder-cache-policy reuse` skips package freshness checks. Rebuild explicitly
with `--rebuild-builder` to pick up package updates or changes behind a mutable AIB
image tag when using this policy.

**Builder cache retention:** Each ordered set of custom definitions gets a separate
cache tag in the namespace's `aib-build` repository. The controller expires cache
tags after 30 days without a completed build using them. Configure
`OperatorConfig.spec.osBuilds.builderCacheTTL` with a Go duration (for example,
`168h`); `0` disables cache expiry. Registry pruning separately reclaims image data.

Before publishing, builds create a `pin-<sha256>` tag for their managed helper.
Pins keep the digest pullable even after cache tags change or expire. They remain
while a non-expired ImageBuild, CatalogImage, or explicit ImageReseal helper
reference needs them. Expired builds no longer protect helpers, but still supply
last-use times and provenance for older catalog entries.
Unreferenced pins have a 24-hour grace period; active builds and reseals defer
orphan-pin deletion while cache tags can still expire. If an image must remain
usable after its build expires or is deleted, keep its catalog entry. Images
retained only in an external registry are not tracked.

Last-use times are stored in one ImageStream annotation; existing tags receive a
full retention window when first observed. Older catalog entries are recovered
from their source build or registry metadata; unresolved
entries defer cleanup. Existing mutable helper references also retain their
original tag. The controller does not create missing pins: manually recorded
digest references need an existing pin. Unpinned helper references produce
`BuilderImageUnavailable` warning events on their referencing objects without
blocking cleanup. The `BuilderCacheCleanupDeferred` condition on OperatorConfig
reports safety deferrals and clears when they are resolved. Cache pull failures fall
back to rebuilding, including with `--builder-cache-policy reuse`.

**Shared build cache:** Package and bootc builds share osbuild's build root,
unless they have a workspace cache, restore sources (`--restore-sources`), or
are secure or reproducible.
`caib image resolve` makes no image, so it does not use the cache. Each
build mounts the cache image for its distro, architecture, kind of build and AIB
image from the namespace's `aib-seed` repository, and publishes its build root
there when the cache lacks it and every package in it comes from the distro's or
target's repositories. Packages that a build gets from a repository of its own
for the image alone are not in the build root, so they do not matter. A build's
`status.seed` says whether its build root came from the cache and, if it did
not, `status.seed.publication` whether the build published its own
(`Published`) or why not: another build published the same one while it ran
(`AlreadyPublished`), it holds a package from elsewhere or one that needs
credentials (`Private`), or publishing failed (`Failed`), with the reason in
`status.seed.publication.message` for both. Builds that push at the same
moment can all report `Published`, but the tag keeps only the last one's build
root until a later build adds the others. When the controller cannot read or create
the `aib-seed` ImageStream, the build runs without the cache and gets a
`SharedBuildCacheSkipped` warning event; on a cluster without the ImageStream
API, builds run without the cache and get no event. Set
`OperatorConfig.spec.osBuilds.sharedBuildCache.enabled` to `false` to
turn the cache off. A cache tag expires `sharedBuildCache.ttl` (default `720h`;
`0` disables expiry) after the last build published to it. The next build then
makes its build root anew and publishes it without the expired ones, and the
controller removes a tag that no build publishes to again a day later. A build
whose build root holds packages from a mirror publishes it only when the mirror
is listed in `sharedBuildCache.repositories`, for example
`["https://mirror.example.com/autosd/"]`: a build cannot tell a mirror from a
repository of its own, so only the cluster's admin can vouch for one. Taking a
mirror off the list does not remove its packages from the cache: to do that,
delete the `aib-seed` ImageStream while no builds run, and the next build starts
a new one.

**Examples:**

```bash
# Build and push bootc container only
caib image build my-manifest.aib.yml \
  --arch arm64 \
  --push quay.io/myorg/automotive:v1.0

# Build bootc container + qcow2 disk image, download locally
caib image build my-manifest.aib.yml \
  --arch arm64 \
  --push quay.io/myorg/automotive:v1.0 \
  --disk \
  --format qcow2 \
  --push-disk quay.io/myorg/automotive-disk:v1.0 \
  -o ./my-image.qcow2

# Push to OpenShift internal registry (no credentials required)
caib image build my-manifest.aib.yml \
  --arch arm64 \
  --internal-registry

# Internal registry with custom image name and tag
caib image build my-manifest.aib.yml \
  --arch arm64 \
  --internal-registry \
  --image-name my-automotive-os \
  --image-tag v1.0

# Internal registry with disk image
caib image build my-manifest.aib.yml \
  --arch arm64 \
  --internal-registry \
  --disk

# Use custom builder image
caib image build my-manifest.aib.yml \
  --arch amd64 \
  --builder-image quay.io/myorg/my-aib-build:latest \
  --push quay.io/myorg/result:latest
```

### image disk

Creates a disk image from an existing bootc container in a registry.

```bash
caib image disk <container-ref> [flags]
```

**Optional flags:**
| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `-n`, `--name` | (auto-generated) | Build job name |
| `-o`, `--output` | | Download disk image to local file |
| `--format` | (inferred from `-o`) | Disk image format (`qcow2`, `raw`, `simg`) |
| `--compress` | `gzip` | Compression algorithm (`gzip`, `xz`) |
| `--artifact-name` | `<distro>-<target>` | Base file name of the disk artifact, without extensions; also names the S3 object, so reusing it under the same `--s3-prefix` overwrites the earlier upload |
| `--push` | | Push disk image as OCI artifact to registry |
| `-d`, `--distro` | `autosd` | Distribution |
| `-t`, `--target` | `qemu` | Target platform |
| `-a`, `--arch` | (current system) | Architecture (`amd64`, `arm64`) |
| `--aib-image` | OperatorConfig `images.automotiveImageBuilder` | AIB container image |
| `--extra-args` | | Extra arguments to pass to AIB (repeatable) |
| `--timeout` | `60` | Timeout in minutes |
| `-w`, `--wait` | `false` | Wait for build to complete |
| `-f`, `--follow` | `false` | Follow build logs instead of showing progress |
| `--flash` | `false` | Flash image to device after build completes (via Jumpstarter) |
| `--client` | (auto-detected) | Path to Jumpstarter client config file |
| `--exporter` | | Direct exporter selector (alternative to `--target` lookup) |
| `--exporter-name` | | Target a specific exporter/device by name (`jmp create lease -n`; no target mapping needed; checked against `--exporter` or the target's selector) |
| `--flash-cmd` | | Override flash command (default: from OperatorConfig target mapping) |
| `--lease-duration` | `03:00:00` | Device lease duration for flash (HH:MM:SS) |
| `--lease` | | Existing Jumpstarter lease name (mutually exclusive with `--lease-duration`) |
| `--secure` | `false` | Resolve tasks from signed Tekton Bundle (requires OperatorConfig `taskBundleRef`) |
| `--task-bundle-ref` | | Digest-pinned Tekton bundle ref for reproducible rebuild (e.g. `quay.io/org/tasks@sha256:abc...`) |
| `--ttl` | | Time-to-live for the build (e.g. `24h`, `72h`) |
| `--internal-registry` | `false` | Push to OpenShift internal registry |
| `--image-name` | (build name) | Override image name in internal registry |
| `--image-tag` | `disk`, or the build name with `--image-name` | Override tag in internal registry |

> **Note:** `--reproducible` and `--restore-sources` are not supported by `image disk`. This command creates a disk image from an existing container rather than performing a full build, so source archival and reproducibility tracking do not apply. Use `image build` or `image build-dev` for reproducible builds.

**Examples:**

```bash
# Create disk image from container, download locally
caib image disk quay.io/myorg/my-os:v1 \
  -o ./disk.qcow2 \
  --format qcow2

# Push disk as OCI artifact instead of downloading
caib image disk quay.io/myorg/my-os:v1 \
  --push quay.io/myorg/my-disk:v1
```

### image build-dev

Builds a package-based disk image for development workflows. Creates standalone disk images without bootc container integration.

```bash
caib image build-dev <manifest.aib.yml> [flags]
```

`build-dev` accepts the same `--git-url`, `--git-ref`, `--git-secret`, and `--git-lockfile` options as `build`.

**Required flags:**
| Flag | Description |
|------|-------------|
| `--format` | Export format: `qcow2`, `raw`, `simg`, etc. |

**Optional flags:**
| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token (auto-detected from kubeconfig) |
| `-n`, `--name` | | Unique build name |
| `-d`, `--distro` | `autosd` | Distribution to build |
| `-t`, `--target` | `qemu` | Target platform |
| `-a`, `--arch` | (current system) | Architecture (`amd64`, `arm64`) |
| `--compress` | `gzip` | Compression algorithm (`gzip`, `xz`) |
| `--artifact-name` | `<distro>-<target>` | Base file name of the disk artifact, without extensions; also names the S3 object, so reusing it under the same `--s3-prefix` overwrites the earlier upload |
| `--push` | | Push disk image as OCI artifact to registry |
| `-o`, `--output` | | Download artifact to local file |
| `--aib-image` | OperatorConfig `images.automotiveImageBuilder` | AIB container image |
| `-D`, `--define` | | Custom definition `KEY=VALUE` (repeatable) |
| `--define-file` | | Load defines from YAML dictionary file (repeatable) |
| `--extra-args` | | Extra arguments to pass to AIB (repeatable) |
| `--extra-repo` | | Supplementary RPM repo at DNF's default priority, so distro packages win (`<workspace>:/workspace/export/<dir>` or `oci:<ref>`, repeatable) |
| `--local-repo` | | Primary RPM repo at DNF priority 1, so its packages win over the distro's (`<workspace>:/workspace/export/<dir>` or an OCI image ref) |
| `--workspace` | | Workspace name for build caching; with `--flash` and no `--lease`, reuses the workspace's lease while it is active and for the build's target |
| `--timeout` | `60` | Timeout in minutes |
| `-w`, `--wait` | `true` | Wait for build to complete |
| `-f`, `--follow` | `false` | Follow build logs instead of showing progress |
| `--flash` | `false` | Flash image to device after build completes (via Jumpstarter) |
| `--client` | (auto-detected) | Path to Jumpstarter client config file |
| `--exporter` | | Direct exporter selector (alternative to `--target` lookup) |
| `--exporter-name` | | Target a specific exporter/device by name (`jmp create lease -n`; no target mapping needed; checked against `--exporter` or the target's selector) |
| `--flash-cmd` | | Override flash command (default: from OperatorConfig target mapping) |
| `--lease-duration` | `03:00:00` | Device lease duration for flash (HH:MM:SS) |
| `--lease` | | Existing Jumpstarter lease name (mutually exclusive with `--lease-duration`) |
| `--secure` | `false` | Resolve tasks from signed Tekton Bundle (requires OperatorConfig `taskBundleRef`) |
| `--reproducible` | `false` | Save RPMs, manifest, optional lockfile, and task bundle for future reproduction (requires `--secure`) |
| `--task-bundle-ref` | | Digest-pinned Tekton bundle ref for reproducible rebuild (e.g. `quay.io/org/tasks@sha256:abc...`) |
| `--restore-sources` | | OCI image ref from prior build — restores archived sources for exact reproducible rebuild |
| `--ttl` | | Time-to-live for the build (e.g. `24h`, `72h`) |
| `--internal-registry` | `false` | Push to OpenShift internal registry |
| `--image-name` | (build name) | Override image name in internal registry |
| `--image-tag` | `disk`, or the build name with `--image-name` | Override tag in internal registry |

**Examples:**

```bash
# Build and download
caib image build-dev my-manifest.aib.yml \
  --arch arm64 \
  --format qcow2 \
  -o ./disk.qcow2

# Build and push to OCI registry (requires REGISTRY_USERNAME/REGISTRY_PASSWORD env vars)
caib image build-dev my-manifest.aib.yml \
  --arch arm64 \
  --format qcow2 \
  --push quay.io/myorg/disk-image:v1.0
```

### image reseal / prepare-reseal / extract-for-signing / inject-signed

Sealed operations manage TPM-based image sealing for secure boot workflows. All sealed commands share a common set of flags.

**Shared flags:**
| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `--input` | | Input/source container ref (alternative to positional) |
| `--output` | | Output container ref (alternative to positional) |
| `--aib-image` | OperatorConfig `images.automotiveImageBuilder` | AIB container image |
| `--builder-image` | | Builder container image (overrides `--arch` default) |
| `--arch` | (auto-detected) | Target architecture (`amd64`, `arm64`) |
| `--key` | | Path to local PEM key file |
| `--passwd` | | Password for encrypted key file |
| `--key-secret` | | Name of cluster secret containing sealing key (must be annotated with your requester ID, see below) |
| `--key-password-secret` | | Name of cluster secret containing key password (same annotation) |
| `--registry-auth-file` | | Path to Docker/Podman auth file for registry authentication |
| `--extra-args` | | Extra arguments to pass to AIB (repeatable) |
| `--timeout` | `120` | Timeout in minutes |
| `-w`, `--wait` | `false` | Wait for completion |
| `-f`, `--follow` | `true` | Stream task logs |

A Secret passed with `--key-secret` or `--key-password-secret` must have the annotation `automotive.sdv.cloud.redhat.com/requested-by` set to your requester ID as reported by the API, or the request is rejected. This stops one user from using another user's key, or any other Secret in the build namespace. A key shared by a team needs one copy per user.

#### reseal

Reseal a bootc container image with a new TPM key. If no key is provided, an ephemeral key is generated.

```bash
caib image reseal <source-container> <output-container> [flags]
```

**Examples:**

```bash
# Reseal with ephemeral key
caib image reseal quay.io/myorg/my-os:v1 quay.io/myorg/my-os:resealed

# Reseal with explicit key
caib image reseal quay.io/myorg/my-os:v1 quay.io/myorg/my-os:resealed \
  --key ./seal-key.pem

# Using --input/--output flags instead of positionals
caib image reseal --input quay.io/myorg/my-os:v1 --output quay.io/myorg/my-os:resealed
```

#### prepare-reseal

Prepare a bootc container image for resealing (first step in a two-step seal workflow).

```bash
caib image prepare-reseal <source-container> <output-container> [flags]
```

#### extract-for-signing

Extract components from a container image for external signing (e.g. secure boot).

```bash
caib image extract-for-signing <source-container> <output-artifact> [flags]
```

#### inject-signed

Inject externally signed components back into a container image.

```bash
caib image inject-signed <source-container> <signed-artifact> <output-container> [flags]
```

Additional flag:
| Flag | Description |
|------|-------------|
| `--signed` | Signed artifact ref (alternative to positional) |

### image download

Downloads artifacts from a completed build.

```bash
caib image download <build-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `-o`, `--output` | (required) | Destination file or directory for downloaded artifact |

### image list

Lists the builds you created. Pass `--all` to list builds from all users. Builds that no user requested, such as those a ScheduledImageBuild creates, are listed only with `--all`.

```bash
caib image list [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `--all` | `false` | List builds from all users, not only your own |

### image show

Shows detailed information for a single build, including current status and resolved build parameters.

```bash
caib image show <build-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `-o`, `--output` | `table` | Output format: `table`, `json`, `yaml` |

**Examples:**

```bash
# Human-friendly detail view
caib image show my-build

# Machine-readable output
caib image show my-build -o json
caib image show my-build -o yaml
```

### image flash

Flash a disk image from an OCI registry to a hardware device using Jumpstarter.

```bash
caib image flash <oci-registry-reference> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `-n`, `--name` | (auto-generated) | Name for the flash job |
| `-t`, `--target` | | Target platform for exporter lookup |
| `--client` | (auto-detected) | Path to Jumpstarter client config file |
| `--exporter` | | Direct exporter selector (alternative to `--target`) |
| `--exporter-name` | | Target a specific exporter/device by name (`jmp create lease -n`; no target needed; checked against `--exporter` or the target's selector) |
| `--flash-cmd` | | Override flash command (default: from OperatorConfig target mapping) |
| `--lease-duration` | `03:00:00` | Device lease duration (HH:MM:SS) |
| `--lease` | | Existing Jumpstarter lease name (mutually exclusive with `--lease-duration`) |
| `--registry-auth-file` | | Path to Docker/Podman auth file for OCI image pull |
| `-f`, `--follow` | `false` | Follow flash logs |
| `-w`, `--wait` | `true` | Wait for flash to complete |

**Examples:**

```bash
# Flash using auto-detected client config
caib image flash quay.io/org/disk:v1 --target j784s4evm

# Flash with explicit client config
caib image flash quay.io/org/disk:v1 --client ~/.jumpstarter/client.yaml --target j784s4evm

# Flash with explicit exporter selector
caib image flash quay.io/org/disk:v1 --exporter "board-type=j784s4evm"

# Flash to one named exporter/device (jmp create lease -n)
caib image flash quay.io/org/disk:v1 --exporter-name rpi-5
```

**Named exporters.** `--exporter-name` leases one specific exporter with `jmp create lease -n`, on `image flash` and on `image build`, `build-dev` and `disk` with `--flash`. It needs no target mapping.

- On `image flash` the target is auto-detected from the image annotations only when none of `--target`, `--exporter` or `--exporter-name` is given. On the build commands the target comes from the build.
- When there is a target, its mapping supplies the flash command (unless you pass `--flash-cmd`) and its selector. That selector, or `--exporter`, is sent next to the name, and Jumpstarter rejects the lease when the exporter does not match it. Without a target or `--exporter`, the name alone picks the device and the default flash command is used.
- An empty value, such as `--exporter-name "$BOARD"` with `BOARD` unset, is an error rather than "no name".
- A name must be a lowercase DNS-1123 name; the Build API rejects anything else when the request is submitted.
- `--lease` and `--exporter-name` cannot be used together: the existing lease is used as it is, so the name would be ignored.
- A name that does not exist, or does not match the selector, only fails at the flash step. On `image build` that is after the build, so check the name with `jmp get exporters` first.

### image logs

Follow the log output of an active or completed build. Useful when reconnecting after restarting your terminal.

```bash
caib image logs <build-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |

### image inspect

Show build provenance and reproducibility info for an OCI artifact. Reads manifest annotations and OCI referrers to display the exact build parameters and a command to reproduce the build.

```bash
caib image inspect <oci-registry-reference> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--registry-auth-file` | | Path to Docker/Podman auth file for registry authentication |
| `-o`, `--output-dir` | | Download referrer artifacts (manifest, lockfile, RPMs, osbuild manifest) to this directory |

Discovered referrer types:

| Artifact Type | Description |
|---------------|-------------|
| `application/vnd.automotive.manifest.v1+yaml` | Original AIB manifest used for the build |
| `application/vnd.automotive.lockfile.v1+json` | AIB lockfile supplied to the build |
| `application/vnd.automotive.sources.v1+tar+gzip` | Archived RPMs and build inputs |
| `application/vnd.osbuild.manifest.v1+json` | Resolved osbuild manifest |

**Examples:**

```bash
# Show build provenance
caib image inspect quay.io/org/my-os:v1

# Show provenance and download artifacts for reproduction
caib image inspect quay.io/org/my-os:v1 -o ./rebuild/

# Inspect with explicit auth file
caib image inspect quay.io/org/my-os:v1 --registry-auth-file ~/.config/containers/auth.json
```

### image token

Request a fresh, short-lived, pull-only registry token (valid ~4 hours) for a completed build that used `--internal-registry`. Can be used with podman, skopeo, or any OCI-compatible tool.

```bash
caib image token <build-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |

### image delete

Delete an ImageBuild and all its associated resources (PipelineRuns, TaskRuns, PVCs, Secrets). If the build used `--internal-registry`, ImageStream tags are removed. You can only delete builds that you created.

```bash
caib image delete <build-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |

### image cancel

Cancel an in-progress build. Only builds in Pending, Uploading, or Building phase can be cancelled. You can only cancel builds that you created.

```bash
caib image cancel <build-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |

## Bootc vs Dev Builds

| Aspect | `build` (bootc) | `build-dev` |
|--------|-----------------|-------------|
| Output | Container image (+ optional disk) | Disk image only |
| Update mechanism | `bootc switch/upgrade` | Requires re-imaging |
| Use case | OTA-updatable systems | Development/standalone disk images |
| Mode | Always `bootc` | Always `package` |

## Building from Git

Pass a repository-relative manifest path to `build` or `build-dev` with `--git-url`. When the architecture is unknown, a PVC-free discovery TaskRun reads the manifest target before the source TaskRun checks out and validates the repository onto the build PVC. If the lockfile produced by `caib image resolve` is committed beside the manifest (for example, `simple.aib.lock` for `simple.aib.yml`), the build uses it. Use `--git-lockfile locks/release.json` to select a different committed file; an explicit selection must exist in the same commit. Local `--lockfile` overrides are not supported with Git sources. Use `--git-ref` to choose a branch, tag, or full commit ID. `caib image show` reports the resolved commit.

A lockfile covers one architecture; when building the same manifest for both arm64 and amd64, commit separate locks and select the right one with `--git-lockfile`.

Use `refs/tags/<name>` or `refs/heads/<name>` for a hex-only tag or branch name; an unqualified hex value shorter than a full commit ID is rejected as an abbreviated SHA. With Git sources, explicit `--extra-args` replace the target-default extra args. Omit the flag to use those defaults. The source TaskRun timeout follows `osBuilds.buildTimeoutMinutes` when configured.

An explicit `--arch` skips discovery. An explicit `--target` also skips it. The controller chooses the architecture from `--arch`, the target defaults, then the CLI host architecture; direct API and CR builds without a fallback use `arm64`. `caib image show` reports where the chosen architecture came from. On topology-bound or node-local storage, the checkout and build pods are then scheduled with the same architecture constraint. If the Git revision changes between discovery and checkout, the build fails rather than using a different commit; retry the build to discover the new target.

```bash
caib image build images/demo.aib.yml \
  --git-url https://git.example.com/team/os.git \
  --git-ref main \
  --push quay.io/team/os:latest

caib image build-dev images/dev.aib.yml \
  --git-url https://git.example.com/team/os.git \
  --git-ref main -o dev.raw
```

For a private repository, a cluster administrator must create a `kubernetes.io/basic-auth` Secret in the build namespace. The Secret must have `tekton.dev/git-0` set to the repository's HTTPS origin and `automotive.sdv.cloud.redhat.com/requested-by` set to the requesting identity as reported by the API. The API checks both annotations; the controller enforces the host binding for ImageBuild resources created directly. The CLI does not create this Secret.

Do not link this Secret to the build ServiceAccount: Tekton may then inject it into unrelated builds. Restrict direct ImageBuild creation with RBAC, because a caller who can create ImageBuild resources can reference another user's Secret for a repository on the same allowed host.

```bash
oc -n automotive-dev-operator create secret generic team-git-auth \
  --type=kubernetes.io/basic-auth \
  --from-literal=username=YOUR_USERNAME \
  --from-literal=password=YOUR_TOKEN
oc -n automotive-dev-operator annotate secret team-git-auth \
  tekton.dev/git-0=https://git.example.com \
  automotive.sdv.cloud.redhat.com/requested-by=YOUR_REQUESTER_ID
caib image build images/demo.aib.yml \
  --git-url https://git.example.com/team/os.git \
  --git-secret team-git-auth --push quay.io/team/os:latest
```

Git builds with `--secure` require a newly published task bundle containing `prepare-git-source` and `discover-git-source`. Older bundles cannot resolve these tasks.

## Secure & Reproducible Builds

The `--secure` and `--reproducible` flags enable supply-chain security and build reproducibility.

### Secure builds (`--secure`)

When `--secure` is set, the build resolves Tekton tasks from a digest-pinned bundle instead of using the operator's default tasks. The bundle is also cosign-verified when `taskBundleVerify` is enabled. The build resolves an AIB lockfile if none was supplied, uses Hermeto to fetch the locked RPMs, and runs the final AIB build without network access. Secure OCI outputs require a registry that supports OCI referrers; neither `--internal-registry` nor the cluster registry's external route is supported because the lockfile and other required metadata cannot be attached there.

For lockfiles with containers, URL-based embedded files, or OSTree commits, AIB first runs `build --dry-run` with the same lockfile and build directory. This downloads the pinned sources into osbuild's store without assembling an image. Package builds use `aib-dev build --dry-run`; bootc builds use `aib build --dry-run`. Cached files, container configurations, and OSTree objects are checked before the final build reuses that store with network access disabled. Unknown lockfile sections fail before assembly. Disk-only builds cannot use `--secure` or `--reproducible`.

This network-enabled dry-run is a stopgap for mixed-source builds, not a Konflux-compatible prefetch/build split. A Konflux build task has no network, so non-RPM sources must eventually be fetched in its separate prefetch task. Bootc builds may also run `aib build-builder` online to create a helper container before the final AIB assembly; that helper build does not consume the application lockfile. The network-isolation guarantee here applies to the final AIB assembly, not to every preparatory step in the Tekton task.

For a plain locked build, enabling `osBuilds.hermetoPrefetch` fetches the RPMs through Hermeto even when the lockfile has other input types. AIB keeps network access for those inputs and verifies their recorded checksums or digests. RPM-only locks run without network access.

**Requirements:**
- OperatorConfig must have `osBuilds.taskBundleRef` set to a digest-pinned bundle (e.g. `quay.io/org/tasks@sha256:...`)
- If `osBuilds.taskBundleVerify` is `true`, a cosign public key must be configured via `osBuilds.taskBundleCosignKeyRef` (a ConfigMap key reference)

**OperatorConfig setup:**

```yaml
apiVersion: automotive.sdv.cloud.redhat.com/v1alpha1
kind: OperatorConfig
metadata:
  name: config
spec:
  osBuilds:
    taskBundleRef: "quay.io/centos-automotive-suite/automotive-dev-operator-bundle@sha256:..."
    taskBundleVerify: true
    taskBundleCosignKeyRef:
      name: cosign-public-key    # ConfigMap name
      key: cosign.pub            # Key within the ConfigMap
```

Create the ConfigMap with your cosign public key:

```bash
kubectl create configmap cosign-public-key \
  --from-file=cosign.pub=hack/cosign.pub
```

### Reproducible builds (`--reproducible`)

When `--reproducible` is set (requires `--secure`), the build archives its inputs as OCI referrer artifacts alongside the output image:

- **AIB manifest** — the exact manifest used
- **AIB lockfile** — the supplied or generated dependency lockfile
- **Build sources** — prefetched RPMs, metadata, and other locked sources (tar.gz)
- **osbuild manifest** — the resolved osbuild pipeline definition
- **Hermeto RPM BOM** — a CycloneDX 1.6 inventory of locked RPM inputs, when the lockfile contains RPMs; it is not an SBOM of the final image contents

These artifacts enable rebuilding from the archived inputs. Use `caib image inspect` to view them and get a rebuild command.

### Rebuilding from a previous build

```bash
# 1. Download the manifest, lockfile, and metadata for local inspection
caib image inspect quay.io/org/my-os:v1 -o ./rebuild/

# 2. Rebuild using the downloaded manifest; --restore-sources tells the build
#    to fetch archived RPMs/inputs from the OCI registry at build time
caib image build ./rebuild/manifest.aib.yml \
  --lockfile ./rebuild/aib.lock \
  --secure \
  --reproducible \
  --task-bundle-ref quay.io/org/tasks@sha256:abc... \
  --restore-sources quay.io/org/my-os:v1@sha256:def... \
  --push quay.io/org/my-os:v2
```

Key flags for reproduction:
- `--lockfile` reuses the dependency versions resolved by the original build; secure restores require the recorded lockfile referrer
- `--task-bundle-ref` pins the exact Tekton bundle used in the original build
- `--restore-sources` tells the build to fetch archived locked sources from the original build's OCI referrers at build time (the build pod pulls from the registry, not from your local download)

## Authentication

The CLI automatically detects authentication in this order:

1. `--token` flag
2. `CAIB_TOKEN` environment variable
3. OIDC token cached by `caib login` (silently refreshed when it expires, if the provider issued a refresh token)
4. Bearer token from kubeconfig (OpenShift `oc login`, exec plugins)
5. `oc whoami -t` command (if `oc` is available)

### Plaintext HTTP servers

Tokens from sources 3–5 are found automatically and usually carry your full
cluster identity. caib sends them only to an `https://` server, a `wss://`
WebSocket endpoint, or a loopback server (`localhost`, `127.0.0.0/8`, `::1`).
For any other `http://` or `ws://` server, a command that would send one of these
tokens stops with an error before making the request, including when it would fall
back to one of these tokens after the server rejects an explicit token. The check
also runs on every redirect hop.

`caib login` is the exception: it saves the server URL and performs OIDC
authentication, but does not send a token to the Build API, so it can complete
against a non-loopback `http://` server. The refusal applies when a later command
tries to use the cached session.

To use an automatic token over plaintext anyway, pass `--allow-insecure-http` or
set `CAIB_ALLOW_INSECURE_HTTP=true`. **The token then travels unencrypted.** Anyone
who can see the traffic between you and the server can copy it and use it against
the server and the cluster until it expires. Use this only on a network you trust,
such as a private lab, and prefer an HTTPS route.

Tokens you pass explicitly with `--token` or `CAIB_TOKEN` are not checked for the
server URL you named: caib sends them there even over plaintext HTTP, and redirects
from that server keep their normal behavior. A secure server is different, because
a redirect target is not a server you named: caib will not follow its redirect to
a non-loopback `http://` or `ws://` URL unless `--allow-insecure-http` is set.

This flag is separate from `--insecure`, which skips TLS certificate verification
on HTTPS and does not allow plaintext HTTP.

### Reusing a `jmp login` session

When the Build API has OIDC enabled, `caib login` first looks at the token stored in
your current Jumpstarter client config (`~/.config/jumpstarter/clients/<alias>.yaml`,
written by `jmp login`). It is reused — and cached for later commands — only when the
Build API would accept it, meaning it is an unexpired JWT whose `iss` matches the
server's configured issuer and whose `aud` is one the server accepts. Otherwise
`caib login` falls back to its own browser-based OIDC flow.

A cached token from a previous `caib login` that still holds a refresh token takes
precedence over an adopted Jumpstarter token, since only the former can renew itself
without a browser. If that refresh later fails — the session was revoked, or the
provider rejects it — `caib login` falls back to the Jumpstarter token rather than
opening a browser, and caches it in place of the dead session.

For registry authentication (`--push`, `--push-disk`, sealed operations):

1. `--registry-auth-file` flag — explicit path to a Docker/Podman auth file (highest priority)
2. `REGISTRY_USERNAME` / `REGISTRY_PASSWORD` environment variables
3. Auto-discovery of auth files from standard locations:
   - `$REGISTRY_AUTH_FILE` environment variable
   - `$XDG_RUNTIME_DIR/containers/auth.json`
   - `/run/containers/<uid>/auth.json`
   - `~/.config/containers/auth.json`
   - `$DOCKER_CONFIG/config.json`, or `~/.docker/config.json` when `DOCKER_CONFIG` is unset (where `docker login` writes)

caib uses the first file with credentials for the registry and sends only its `auths` entries. When it finds none for a push by `caib image build`, `disk` or `build-dev`, it stops before submitting and lists where it looked. Builds that use the internal registry are exempt, as on the server: that includes a hybrid `--push`, and an `--output` without a disk push destination, which turns `--internal-registry` on. The build cannot use credentials kept by a credential helper (`credsStore` or `credHelpers`, which Docker Desktop and `gcloud auth configure-docker` set up); log in with `podman login`, which writes them into its auth file, or set `REGISTRY_USERNAME`/`REGISTRY_PASSWORD`.

For the OpenShift internal registry (`--internal-registry`):

No credentials are needed. The system automatically creates a short-lived service account token for the `ado-registry` SA and uses it to authenticate to the internal registry. The `ado-registry` SA can only pull and push images (`system:image-pusher`, applied automatically by the operator's RBAC) and never runs a pod. Tokens returned to you, such as from `caib image token`, are for the `ado-registry-pull` SA and can only pull (`system:image-puller`).

## Manifest File References

The CLI automatically handles local file references in manifests. Relative paths in `source_path` are uploaded to the build workspace.

```yaml
content:
  add_files:
    - path: /etc/myapp/config.yaml
      source_path: files/config.yaml  # Local file, uploaded automatically
```

Supported locations:
- `content.add_files[].source_path`
- `qm.content.add_files[].source_path`

## Configuration File

`caib` reads defaults from `~/.config/caib/cli.json`. The file is created automatically by `caib login`; you can also edit it by hand.

```json
{
  "server_url": "https://build-api.example.com",
  "s3": {
    "bucket": "my-builds",
    "prefix": "artifacts/",
    "endpoint": "https://minio.example.com",
    "region": "us-east-1",
    "insecure_skip_tls_verify": false,
    "credentials_secret": "my-k8s-secret"
  }
}
```

All `s3` fields are optional. Setting `s3.bucket` causes **disk-artifact builds** (`build`, `disk`, `build-dev`) to upload artifacts to S3 (equivalent to always passing `--s3-bucket`). Pass `--s3-bucket ""` to disable S3 for a single build when a default bucket is configured.

CLI flags override config values. Explicitly passing an empty flag (e.g. `--s3-region ""`) clears the config default for that field.

**Credential sources** — use exactly one:

| Source | How to configure |
|--------|------------------|
| Kubernetes secret | `credentials_secret` in config file or `--s3-credentials-secret` flag. The Secret must have the annotation `automotive.sdv.cloud.redhat.com/requested-by` set to your requester ID as reported by the API |
| Inline keys | `--s3-access-key-id` + `--s3-secret-access-key` flags |
| Environment variables | `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` |
| IAM / instance profile | Omit all credential fields |

Inline access keys (`access_key_id`/`secret_access_key`) are not supported in the config file to avoid storing long-lived secrets in plaintext on disk. Use `credentials_secret` (a Kubernetes secret reference), CLI flags, or environment variables instead.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `CAIB_SERVER` | Build API base URL (equivalent to `--server`) |
| `CAIB_TOKEN` | Bearer token (equivalent to `--token`) |
| `CAIB_ALLOW_INSECURE_HTTP` | Allow automatically found tokens over plaintext HTTP (equivalent to `--allow-insecure-http`; see [Plaintext HTTP servers](#plaintext-http-servers)) |
| `REGISTRY_USERNAME` | Registry username for push operations |
| `REGISTRY_PASSWORD` | Registry password for push operations |
| `REGISTRY_AUTH_FILE` | Path to Docker/Podman auth file (auto-discovery candidate) |
| `DOCKER_CONFIG` | Docker config directory; caib reads its `config.json` instead of `~/.docker/config.json` |
| `CAIB_SKIP_MANIFEST_VALIDATION` | Skip local manifest schema validation when set to any value |

## Timeouts and Retries

- **Upload readiness**: Waits up to 10 minutes for the upload pod
- **Log following**: Retries on 503/504 while build pod starts
- **Build wait**: Controlled by `--timeout` (default 60 minutes)
- **Artifact download**: Waits up to 30 minutes for artifact availability

## Exit Codes

- `0`: Success
- Non-zero: Validation errors, upload failures, or build failure

## Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| "upload pod not ready" | Upload pod starting | CLI retries automatically |
| HTTP 503/504 during log follow | Build pod starting | CLI retries automatically |
| Build fails after upload | PVC transition timing | Increase `--timeout`, check operator logs |
| "no bearer token found" | Not logged in | Run `oc login` or set `CAIB_TOKEN` |
| Registry auth failure | Missing credentials | Run `podman login`, set `REGISTRY_USERNAME/REGISTRY_PASSWORD` env vars, or use `--registry-auth-file` |

## Version

```bash
caib --version
```

Use the caib release that matches the operator. The Build API rejects options it does not know, so a caib newer than the operator fails on the option instead of building without it. When a request fails, caib names both versions if they differ. Build APIs before 0.3.0 silently ignore options they don't know; they don't report their version, and caib warns once per command when it talks to one. `caib status` shows the server's version, which the Build API sends in the `X-Build-API-Version` response header.

## Auth Commands

### auth status

Display token status and expiry information.

```bash
caib auth status [--verbose]
```

With `--verbose`, shows additional details (issued-at, auth-time, refresh token presence).

### auth refresh

Refresh the access token using a stored refresh token.

```bash
caib auth refresh
```

## Workspace Commands

Create and manage persistent developer workspaces with cross-compilation toolchains for building C/C++/Rust applications targeting automotive boards.

Workspaces require OpenShift 4.21+ and always run in pod user namespaces (`hostUsers: false`). The backing filesystem of the workspace PVC must support ID-mapped mounts; NFS-backed volumes are not supported. The operator does not fall back to privileged workspace pods.

### workspace create

```bash
caib workspace create <name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--from-build` | | ImageBuild name to extract Jumpstarter lease from |
| `--lease` | | Direct Jumpstarter lease ID |
| `-a`, `--arch` | (from OperatorConfig) | Target architecture |
| `--image` | (from OperatorConfig) | Toolchain container image |
| `--client` | | Path to Jumpstarter client config file |
| `--cpu` | | CPU request/limit (e.g. `1`, `500m`) |
| `--memory` | | Memory request/limit (e.g. `2Gi`, `512Mi`) |
| `--tmpfs` | `false` | Mount tmpfs at /tmp/build for faster compilation (uses RAM) |
| `--auto-pause-timeout` | `-1` | Auto-pause timeout in minutes (`0`=disable, `-1`=global default) |
| `-w`, `--wait` | `true` | Wait for workspace to be running |

**Examples:**

```bash
# Basic workspace
caib workspace create my-app

# Workspace linked to a flashed board
caib workspace create my-app --from-build my-os-build

# Workspace with explicit lease
caib workspace create my-app --lease lease-abc123 --arch arm64
```

### workspace list

```bash
caib workspace list
```

### workspace show

```bash
caib workspace show <name>
```

### workspace delete

```bash
caib workspace delete <name>
```

### workspace start

Start a previously stopped workspace (persistent storage is preserved).

```bash
caib workspace start <name> [-w]
```

### workspace stop

Stop a workspace without deleting its storage. Frees cluster resources.

```bash
caib workspace stop <name>
```

### workspace sync

Upload a local directory to the workspace's `/workspace/src/` path. Only git-tracked files are synced, with delta support (only changed files are uploaded).
The workspace agent compares each file's SHA-256 with the workspace's copy. If it
cannot, for example because a workspace file is unreadable, the CLI says why and
uploads every file; with `--delete` it stops instead.

```bash
caib workspace sync <name> [directory]
```

If no directory is specified, the current directory is used.

### workspace exec

Execute a durable command in `/workspace/src`. Everything after `--` is passed
as literal arguments. Output streams to stdout, and the CLI returns the command's
exit code. Temporary network failures automatically reconnect at the last
received byte. Requests use exponential backoff (1–8 seconds) and give up after
six consecutive failures, printing the run ID and a resume command.

```bash
caib workspace exec <name> -- <command...>
caib workspace exec <name> --script <local-file>
```

**Examples:**

```bash
caib workspace exec my-app -- make -j4
caib workspace exec my-app -- cargo build --release
caib workspace exec my-app --timeout 4h -- make -j4

# Use an explicit shell for expansion inside the workspace. Single quotes keep
# the local shell from running nproc (including on macOS).
caib workspace exec my-app -- sh -c 'make -j$(nproc --ignore=2)'

# Upload a local script and run it with Bash and set -euo pipefail.
caib workspace exec my-app --script build.sh

# Start without following; prints the run ID
caib workspace exec my-app --detach -- make -j4

# Reattach after closing the terminal (replays the retained output)
caib workspace exec my-app --run <run-id>

# Resume from a known byte offset
caib workspace exec my-app --run <run-id> --offset 4096
```

For multiple build steps, put them in `build.sh`. Script mode stops on a failed
command, an unset variable, or a failed pipeline. Shell operators such as `&&`,
pipes, and substitutions require an explicit `sh -c '...'` or a script; a single
quoted command string is not split into arguments.

The encoded command, including shell quoting and script contents, is limited to
64 KiB. For larger scripts, sync the file to the workspace and execute it there:
`caib workspace exec my-app -- bash -euo pipefail ./build.sh`.

Ctrl-C detaches and prints resume and cancel commands. It leaves the remote
command running until completion, cancellation or timeout. To recover a lost ID,
inspect the result, stop a command, or remove a completed run:

```bash
caib workspace run list my-app
caib workspace run show my-app <run-id>
caib workspace run cancel my-app <run-id>
caib workspace run delete my-app <run-id>
```

List and show return JSON containing status, absolute log offsets, timestamps,
and exit code when available. `show --command` prints only the command, one
line per line of the script, as it ran. List supports `--offset` and `--limit` (1–100),
ordered newest first. Delete accepts terminal runs and directories with unreadable
or missing records, so corrupt records can be removed through the API. Readable
live runs must be cancelled first. Cancellation first sends SIGTERM, then SIGKILL
after five seconds if needed. Runs own their process group; background children
are stopped when the command finishes. Processes that create their own session
are outside that group.

Live runs count as activity and prevent auto-pause even with no attached client.
Commands default to a **2-hour timeout**, with a **24-hour maximum**. Use
`--timeout` to request a different duration within the operator's cap. Expiry
terminates the process group and records `TimedOut`, exit code **124**, and a
message that the CLI prints to stderr.

Output segments and results are stored in `/workspace/.ado/runs/<id>/logs/` and
`state.json` on the workspace PVC. Each log retains the **last 100 MiB** by
default; reaching the cap never stops the command. `logStartOffset` identifies
the first retained byte, `logBytes` is the absolute end offset (including
discarded bytes), and `logTruncated` reports whether earlier bytes were dropped.
The CLI reports skipped bytes on stderr when resuming behind the retained tail.
Live log storage has at most 1 MiB of segment overhead per run; completion trims
that overhead. The per-log cap is also limited to the completed-log budget.

Terminal runs expire after **7 days**, with at most the **newest 1,000 terminal
records** retained. Operators can lower the record cap and configure retention
up to **30 days**. Completed logs share a budget of
**min(1 GiB, 10% of the PVC capacity)**. Creation and completion prune expired
and excess records, oldest first, then remove the oldest completed logs until
the budget is met. Log
eviction sets `logsEvicted: true` and advances `logStartOffset` to `logBytes`;
the result and exit code remain available until the age or record count limit
is reached. Live runs are never evicted or counted against the record cap.
Explicit deletion and retention leave a small ID tombstone
for 24 hours to protect create retries, after which creation/completion can
remove it. Use a fresh, single-use ID for each new command.

Operators configure these defaults under `OperatorConfig.spec.workspaces`;
only the timeout is configurable per run. Changes apply to newly created runs:

```yaml
spec:
  workspaces:
    runDefaultTimeoutMinutes: 120
    runMaxTimeoutMinutes: 1440  # Cannot exceed 24 hours
    runRetentionDays: 7  # Maximum 30 days
    runMaxRecords: 1000  # Maximum 1,000 terminal records
    runMaxLogSizeMiB: 100
    runCompletedLogBudgetMiB: 1024  # Also capped at 10% of each PVC
```

A workspace agent in each workspace pod owns every run. The operator copies it
into the pod, so runs need only `/bin/sh` and Linux `/proc`: no Python, and no
init process to reap the background children that runs leave behind, since the
agent collects them. Custom images start the agent from a postStart hook. The
toolchain image's `workspace-entrypoint.sh` starts it once the workspace
overlays are mounted, so a replacement `toolchainImage` must keep that
entrypoint. A NetworkPolicy admits traffic into workspace pods only on the
agent's ports, so a Service or Route pointed at a workspace gets no traffic.
Following a log streams output as it is written until the run finishes.

Stopping, replacing or restarting the workspace container interrupts live
commands; afterwards they report `Interrupted` with no exit code. Start a stopped
workspace before reading retained runs or logs. Unreadable run records return an
explicit error when inspected, and can be deleted.

API clients can use these owner-scoped endpoints:

| Request | Result |
| --- | --- |
| `POST /v1/workspaces/{name}/runs` | Accepts `{"command":"make -j4","id":"optional-client-id","timeoutSeconds":7200}` and returns the run with HTTP 202. |
| `GET /v1/workspaces/{name}/runs?offset=0&limit=100` | Lists retained runs, newest first. |
| `GET /v1/workspaces/{name}/runs/{id}` | Returns status and the recorded exit code. |
| `GET /v1/workspaces/{name}/runs/{id}/logs?follow&offset=0` | Streams raw combined stdout/stderr from an absolute byte offset. |
| `POST /v1/workspaces/{name}/runs/{id}/cancel` | Requests cancellation; repeated requests are safe. |
| `DELETE /v1/workspaces/{name}/runs/{id}` | Deletes a terminal or unreadable run and its log; repeated requests are safe. |

Reuse a client-supplied ID, command and requested timeout to retry creation after
losing the response. A different payload with that ID returns HTTP 409; a
deleted or expired ID returns 410 during its 24-hour tombstone window. Budget
eviction only removes logs and does not change the run's status. Resume logs by adding the number of received
bytes to the **`X-Log-Offset` response header**, which advances requests below
`logStartOffset` to the retained tail. Omitting `follow`
returns a snapshot; following ends on completion or at the cap announced in
`X-Log-Stream-Seconds`, the build API's `maxLogStreamDurationMinutes` limit
(two hours by default), and can be reopened. The CLI allows five seconds beyond
that cap before reconnecting, with a 40-second cap as its fallback when the
header is absent. Offsets beyond available output return HTTP 416.
The build API relays each stream from the workspace agent over HTTPS. If
rotation overtakes a reader, the response
ends with an `X-Log-Error` trailer; reconnect to receive the new starting offset.
Final `X-Run-Status` and `X-Run-Exit-Code` trailers supplement GET on the run.

### workspace shell

Open an interactive `/bin/sh` in the workspace, started in `/workspace/src` like `caib workspace exec`, with a terminal that follows your terminal's size. The CLI exits with the shell's exit code. The shell ends when the connection drops; background jobs started with `nohup` keep running. For commands that must outlive the connection, use `caib workspace exec`.

```bash
caib workspace shell <name>
```

### workspace deploy

Deploy artifacts from the workspace to a board via the workspace's Jumpstarter lease. Uses rsync for delta transfer.

The deploy is a workspace run: it opens a Jumpstarter tunnel, rsyncs each artifact, printing each rsync command as it runs, and stops at the first rsync that fails, exiting with its exit code. It exits with 1 if the tunnel stops or SSH is not ready after about a minute, before any rsync runs. A workspace runs one deploy at a time; a second deploy is refused while one is running. Interrupting the CLI detaches from it; reattach with `caib workspace exec <name> --run <id>` or stop it with `caib workspace run cancel <name> <id>`.

```bash
caib workspace deploy <name> --artifact <src:dest> [--artifact ...]
```

**Examples:**

```bash
# Single file
caib workspace deploy my-app --artifact /workspace/src/build/app:/usr/local/bin/app

# Multiple files
caib workspace deploy my-app \
  --artifact /workspace/src/engine-service:/usr/local/bin/engine-service \
  --artifact /workspace/src/radio-service:/usr/local/bin/radio-service
```

## Container Commands

Build container images on-cluster using Shipwright (OpenShift Builds).

### container build

```bash
caib container build [context-dir] [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `$CAIB_SERVER` | Build API server URL |
| `--token` | `$CAIB_TOKEN` | Bearer token |
| `-n`, `--name` | (auto-generated) | Build name |
| `-f`, `--containerfile` | (required) | Path to Containerfile or Dockerfile |
| `--push` | | Push destination registry URL (required unless `--internal-registry`) |
| `--strategy` | `buildah` | Shipwright build strategy name |
| `--build-arg` | | Build argument `KEY=VALUE` (repeatable) |
| `-a`, `--arch` | (current system) | Target architecture (`amd64`, `arm64`) |
| `--timeout` | `30` | Build timeout in minutes |
| `--registry-auth-file` | | Path to Docker/Podman auth file |
| `--internal-registry` | `false` | Push to OpenShift internal registry |

**Examples:**

```bash
# Build from current directory
caib container build -f Containerfile --push quay.io/myorg/myimage:latest

# Build with build args
caib container build -f Containerfile --push quay.io/myorg/myimage:latest \
  --build-arg VERSION=1.0 --build-arg ENV=prod

# Push to internal registry
caib container build -f Containerfile --internal-registry
```

### container logs

Follow logs of a container build.

```bash
caib container logs <build-name>
```
