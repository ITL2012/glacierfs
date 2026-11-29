# Decider / importance-scanner integration

GlacierFS reads the `backup-manifest.json` produced by the sibling `importance-scanner` project (Decider). Decider remains responsible for metadata-only inventory and conservative importance classification; GlacierFS remains responsible for content hashing, encryption, compression, immutable packs, snapshots, and recovery.

## Workflow

```sh
cd "/Users/isaac/Documents/VSCode Projects/importance-scanner"
./decider classify /path/to/data --offline

cd "/Users/isaac/Documents/VSCode Projects/glacierfs"
glacierfs packet-plan /path/to/data \
  --decider-manifest /path/to/decider-reports/RUN/backup-manifest.json \
  --exact --dictionary
glacierfs backup /path/to/data \
  --decider-manifest /path/to/decider-reports/RUN/backup-manifest.json \
  --dataset documents --dictionary
```

Use the actual timestamped report directory produced by Decider. The manifest's `scan_root` must resolve to the same directory supplied to GlacierFS. A different source is rejected rather than silently applying the wrong include-list.

## SQLite inventories

Decider's `inventory.db` is a metadata inventory, not a classification database. Use it in either of two ways:

```sh
# No decisions exist: preserve the entire root.
glacierfs backup /path/to/data --decider-db /path/to/inventory.db

# Join inventory metadata with Decider's classification decisions.
glacierfs packet-plan /path/to/data \
  --decider-db /path/to/inventory.db \
  --decider-classifications /path/to/classifications.json \
  --exact
```

DB-only mode intentionally includes everything because inventing an importance decision would risk data loss. When classifications are supplied, confident non-review exclusions are skipped; pending-review material stays included. The database is opened read-only, and DB-only mode does not enumerate all directory records.

## Selection semantics

- `CRITICAL`, `MEDIUM`, and `LOW` entries are included by default.
- `REPLACEABLE` entries are excluded from offsite backup by default, never deleted.
- Entries beyond the manifest's capacity (`within_capacity = false`) are skipped.
- Pending-review entries remain included: uncertain data is preserved.
- Manifest paths must be relative and may not contain `..`, absolute roots, or invalid logical components.
- Confidence must be finite and in `[0,1]`. The importer accepts Decider's string `analysis_version` and records no model secrets.

The manifest is an include-list, not a deletion list. Files outside selected prefixes are skipped before content hashing and compression, reducing I/O. `skipped_files` and `skipped_bytes` appear in both `backup` and `packet-plan` reports so selection never happens silently.

Dry-run and execution use the same filtered scanner and shared pack grouping code. Decider does not provide content similarity measurements; type/size or sampled SimHash ordering and same-pack dictionary compression are performed by GlacierFS after selection.
