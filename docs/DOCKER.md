# Docker

The multi-stage `Dockerfile` runs the full test suite on Linux, builds the release binary with the `fuse` feature, and creates a non-root Debian runtime image. Local databases, recovery bundles, `.env` files, build artifacts, and object stores are excluded from the build context.

## Build

```sh
docker build -t glacierfs:local .
```

No Docker/Podman runtime is installed on the development host used for this implementation, so this image definition is not claimed to have been built here. The normal Rust tests and release build are run directly on the host.

## Initialize and plan

Use a persistent vault directory and mount source data read-only:

```sh
mkdir -p .glacierfs reports data
export GLACIERFS_RECOVERY_PASSPHRASE='your-long-recovery-passphrase'

docker run --rm \
  -e GLACIERFS_RECOVERY_PASSPHRASE \
  -v "$PWD/.glacierfs:/var/lib/glacierfs" \
  -v "$PWD/data:/data:ro" \
  glacierfs:local init \
    --home /var/lib/glacierfs \
    --archive-bucket my-archive \
    --cache-bucket my-cache \
    --catalog-bucket my-metadata

docker run --rm \
  -v "$PWD/.glacierfs:/var/lib/glacierfs:ro" \
  -v "$PWD/data:/data:ro" \
  -v "$PWD/reports:/reports" \
  glacierfs:local packet-plan /data --exact \
    --output /reports/packet-plan.json
```

The packet planner needs no AWS access and uploads nothing. Exact mode writes temporary encrypted packs only inside the container's scratch directory and deletes them after measurement.

## Backup with AWS credentials

Use the standard AWS provider chain. Do not build credentials into the image or commit them in Compose files. Prefer an IAM role, a credential process, or a read-only mounting of an AWS profile with carefully scoped temporary credentials. Source data should normally remain read-only; the vault directory must be writable for backup, recovery, and cache operations.

`docker-compose.yml` is a convenience wrapper only. Set `BACKUP_SOURCE`, `GLACIERFS_HOME`, and `GLACIERFS_REPORTS` for local paths. Do not leave an empty recovery passphrase on an actual backup command.

## FUSE

A FUSE mount additionally needs the host FUSE device and appropriate privilege. A typical development invocation is:

```sh
docker run --rm -it \
  --device /dev/fuse \
  --cap-add SYS_ADMIN \
  --security-opt apparmor:unconfined \
  -e GLACIERFS_RECOVERY_PASSPHRASE \
  -v "$PWD/.glacierfs:/var/lib/glacierfs" \
  -v "$PWD/mount:/mnt/glacier" \
  glacierfs:local mount DATASET /mnt/glacier
```

Container mount propagation and user-namespace policy are host-specific. Do not weaken host security merely to avoid configuring them correctly. The current adapter is read-only; writable COW is not claimed.

The image contains `fuse3`. `glacierfs unmount` tries `fusermount3` before `fusermount` for compatibility. CPU, temporary-disk, and network parallelism are configured through `[performance]` in the vault's TOML file; container resource limits should be coordinated with those worker settings.
