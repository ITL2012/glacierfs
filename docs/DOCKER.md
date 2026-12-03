# Docker

The multi-stage `Dockerfile` runs the full test suite on Linux, builds the release binary with the `fuse` feature, and creates a non-root Debian runtime image. Local databases, recovery bundles, `.env` files, build artifacts, and object stores are excluded from the build context.

## Build

```sh
docker build -t glacierfs:local .
```

The development host has no local Docker/Podman runtime. The image was subsequently built through GitHub Actions and the isolated smoke stack was deployed and verified on an x86_64 TrueNAS host through Portainer. This was disposable-fixture evidence, not a production-source or live-AWS deployment.

## Initialize and plan

Use a persistent vault directory and mount source data read-only:

```sh
mkdir -p .glacierfs/scratch .glacierfs-scratch reports data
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
  -v "$PWD/.glacierfs-scratch:/var/lib/glacierfs/scratch:rw" \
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

## Isolated observation smoke stack

`docker-compose.observe.yml` runs a one-shot, disposable-fixture validation with no real source mount. The source fixture is read-only image content, the container root filesystem is read-only, all capabilities are dropped, and networking is disabled. Writes are confined to the `observe_reports` and `observe_scratch` named volumes. Each run profiles and exactly plans the fixture, then runs every built-in local backup/restore benchmark profile with a unique report directory.

```sh
docker compose -f docker-compose.observe.yml up \
  --abort-on-container-exit --exit-code-from smoke
```

A successful container prints `OBSERVATION_SMOKE_OK`. The stack intentionally exits rather than starting an incomplete month-long scheduler. Do not use `down -v`; the report volume is the smoke-run evidence. The default image is the public `ghcr.io/itl2012/glacierfs:latest`; set `GLACIERFS_IMAGE` to a commit-specific `ghcr.io/itl2012/glacierfs:sha-…` tag in Portainer. No AWS environment variables are needed. The real observation scheduler and production source mount must remain separate from this smoke stack.

The verified smoke run indexed 3 fixture files with 2 unique contents, produced 1 pack with `uploaded_bytes: 0`, completed every built-in benchmark, and was independently inspected through a read-only, network-disabled report container. Both containers exited 0 with a read-only root filesystem.

## Real-source dry-run stack

`docker-compose.dryrun.yml` initializes or reuses observation-only configuration, then runs estimated `packet-plan` against an exact-path Decider manifest. It hashes selected files and computes duplicate/layout measurements without constructing or encrypting pack bodies. Source and selection files are read-only, networking is disabled, capabilities are dropped, the root filesystem is read-only, and writes are confined to the observation vault, reports, and scratch directories. No simulation-storage mount, AWS credentials, or `--exact` flag is present. Each run writes a private packet-plan report and logs only sanitized status markers to Portainer.

Set these Portainer environment values locally; do not commit their actual paths or secrets:

- `GLACIERFS_IMAGE`: a commit-pinned image such as `ghcr.io/itl2012/glacierfs:sha-…`.
- `GLACIERFS_UID` and `GLACIERFS_GID`: numeric IDs owning only the agent-created observation files. If restricted source files must be read, an explicitly approved root read-only profile uses `0:0` with only `DAC_READ_SEARCH`; never substitute `DAC_OVERRIDE` or make the source writable.
- `GLACIERFS_SOURCE`: the real source directory, mounted at `/data:ro`.
- `GLACIERFS_SELECTION`: the directory containing `selection-manifest.json` and the provenance files `critical.txt`, `high.txt`, `red.txt`, and `yellow.txt`, mounted at `/selection:ro`. Each text file documents why its paths were selected; the manifest uses exact path prefixes rather than glob expansion.
- `GLACIERFS_OBSERVE_HOME`: the separate observation configuration directory, mounted read-write.
- `GLACIERFS_REPORTS` and `GLACIERFS_SCRATCH`: agent-owned writable directories for reports and temporary measurements. No pack simulation directory is mounted.
- `GLACIERFS_PASSPHRASE_FILE`: a mode-`0600` observation-only passphrase file, mounted read-only. Use a unique secret for this vault, not a production passphrase.
- Optional `GLACIERFS_RUN_ID`: a stable identifier for a resumable job. If omitted, the container generates a UTC timestamp and starts a new job. Use the same ID to resume and a different ID for a different source or policy.

Each run also writes `progress.json` and `progress.packs.jsonl` in its report directory. These provide stage counts/percentages and completed-pack replay without exposing absolute source paths. Reusing a completed run verifies the source again instead of blindly replaying old requests. Scan-evidence reuse is enabled with device/inode/size/mtime/ctime checks and a seven-day full-hash window. Every completed 32-file hash batch commits its evidence atomically, so interruption does not rehash the entire dataset; only the active batch and changed or expired evidence need fresh hashing. A file interrupted mid-hash still restarts from its beginning.

Deploy `docker-compose.dryrun.yml` only after selection counts and free capacity have been checked. The `init` service is idempotent and the `dryrun` service runs once. Rerunning with a new run ID resumes the observation vault without overwriting an earlier journal. A dedicated `.glacierfs-observe` agent directory may be used for permanent state; that name is always excluded from backup selection. This stack does not yet provide the full off-peak scheduler or production promotion workflow.
