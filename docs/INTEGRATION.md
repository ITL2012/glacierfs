# Decider / importance-scanner integration

GlacierPack reads the `backup-manifest.json` produced by the sibling `importance-scanner` project (Decider). Decider remains responsible for metadata-only inventory and conservative importance classification; GlacierPack remains responsible for content hashing, encryption, compression, immutable packs, snapshots, and recovery.

## Workflow

```sh
cd "/Users/isaac/Documents/VSCode Projects/importance-scanner"
./decider classify /path/to/data --offline

cd "/Users/isaac/Documents/VSCode Projects/glacierfs"
glacierpack packet-plan /path/to/data \
  --decider-manifest /path/to/decider-reports/RUN/backup-manifest.json \
  --exact --dictionary
glacierpack backup /path/to/data \
  --decider-manifest /path/to/decider-reports/RUN/backup-manifest.json \
  --dataset documents --dictionary
```

Use the actual timestamped report directory produced by Decider. The manifest's `scan_root` must resolve to the same directory supplied to GlacierPack. A different source is rejected rather than silently applying the wrong include-list.

## Selection semantics

- `CRITICAL`, `MEDIUM`, and `LOW` entries are included by default.
- `REPLACEABLE` entries are excluded from offsite backup by default, never deleted.
- Entries beyond the manifest's capacity (`within_capacity = false`) are skipped.
- Pending-review entries remain included: uncertain data is preserved.
- Manifest paths must be relative and may not contain `..`, absolute roots, or invalid logical components.
- Confidence must be finite and in `[0,1]`. The importer accepts Decider's string `analysis_version` and records no model secrets.

The manifest is an include-list, not a deletion list. Files outside selected prefixes are skipped before content hashing and compression, reducing I/O. `skipped_files` and `skipped_bytes` appear in both `backup` and `packet-plan` reports so selection never happens silently.

Dry-run and execution use the same filtered scanner and shared pack grouping code. Decider does not provide content similarity measurements; type/size or sampled SimHash ordering and same-pack dictionary compression are performed by GlacierPack after selection.
