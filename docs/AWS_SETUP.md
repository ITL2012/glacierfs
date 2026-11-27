# AWS setup

## Bucket layout

Use general-purpose S3 buckets in one Region for each deployment:

- Archive: `packs/<opaque-pack-uuid>.gpk` and optional `replicas/`.
- Hot cache: `cache/content/<opaque-content-uuid>.gph`.
- Recovery metadata: `metadata/capsules/`, `catalog/`, `snapshots/`, `commits/`, and `pointers/`.

The prefixes contain no source paths or filenames. Configure separate mirror buckets, accounts, or Regions when mirror protection is required. Keep backup/restore compute and the hot cache in the archive Region to avoid unintended transfer charges.

Enable Block Public Access, default server-side encryption, and bucket versioning deliberately. Do not let lifecycle rules transition or expire catalog generations, snapshot manifests, capsules, or archive packs. A hot-cache expiration rule applies only to replaceable hot content and must never be the only copy of unarchived data.

Object Lock is optional and can make deletion impossible until retention expires. Enable it through a separate administrative process only after choosing governance/compliance mode and retention deliberately.

## Roles

Use separate IAM identities for writer, restorer, metadata manager, garbage collector, and administrative key/bucket management. The normal writer must not have `DeleteObject`, `DeleteObjectVersion`, bucket-configuration, or Object Lock administration permissions.

The following is an example starting policy, not a complete account template. Replace all bucket placeholders and split the statements into role-specific policies.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OpaqueObjectInventory",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
      "Resource": [
        "arn:aws:s3:::ARCHIVE_BUCKET",
        "arn:aws:s3:::CACHE_BUCKET",
        "arn:aws:s3:::CATALOG_BUCKET"
      ]
    },
    {
      "Sid": "BackupWriterWithoutDelete",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts"
      ],
      "Resource": [
        "arn:aws:s3:::ARCHIVE_BUCKET/packs/*",
        "arn:aws:s3:::CACHE_BUCKET/cache/*",
        "arn:aws:s3:::CATALOG_BUCKET/metadata/*"
      ]
    },
    {
      "Sid": "RestorerOnly",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:RestoreObject"],
      "Resource": "arn:aws:s3:::ARCHIVE_BUCKET/packs/*"
    }
  ]
}
```

The writer still needs metadata write access for capsules, snapshots, generations, commits, and the conditional root pointer. The reader/restorer role should receive only the reads and optional hot-cache writes it actually uses. A garbage collector requires a separately approved policy with `s3:DeleteObject`, `s3:DeleteObjectVersion`, and `s3:ListBucketVersions`; those permissions are intentionally absent above.

Live Price List retrieval additionally requires:

```json
{
  "Effect": "Allow",
  "Action": "pricing:GetProducts",
  "Resource": "*"
}
```

The Price List API endpoint Region is not the product Region. GlacierPack queries `AmazonS3` with a `regionCode` filter and uses the standard AWS credential provider chain.

## Versioning and deletion

A versioned-bucket DELETE without a version ID creates a delete marker; it does not reclaim older physical versions. Never infer reclaimed storage from a missing current key. Physical GC requires version enumeration, early-deletion analysis, retention checks, and separate approval.

Archive packs use conditional immutable writes. Catalog-root updates use `If-Match` against the previous pointer, or `If-None-Match` for first publication. S3 does not provide a cross-object transaction, so the commit order is packs → capsules → immutable snapshot/catalog objects → conditional root pointer → local SQL commit.

## Optional S3 Annotations

Current AWS documentation describes `PutObjectAnnotation`, `GetObjectAnnotation`, `ListObjectAnnotations`, and `DeleteObjectAnnotation`. Annotation payloads are UTF-8 text from 1 byte to 1 MiB; binary capsules would require Base64 encoding. Annotation calls work on Glacier and Deep Archive objects without restoring them.

Annotations are broadly available in commercial, GovCloud, and China Regions, but AWS documents exceptions including Middle East (UAE) and Middle East (Bahrain). Check the current account, SDK, and Region before enabling them. Annotation storage and requests, and S3 Metadata table storage/updates/queries, can add charges.

Annotations can be overwritten or deleted independently of object versions. Deletion is permanent and annotation history is not independently versioned. Therefore annotations and annotation tables are optional discovery/audit aids only. Encrypted sidecar capsules and embedded pack indexes remain mandatory recovery paths.

The selected AWS SDK module currently exposes no annotation implementation in GlacierPack, and the storage trait returns an honest unsupported error rather than emulating success.

## Official references

- [Object annotations overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html)
- [Managing object annotations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-managing.html)
- [S3 Metadata tables](https://docs.aws.amazon.com/AmazonS3/latest/userguide/metadata-tables-overview.html)
- [Working with archived objects](https://docs.aws.amazon.com/AmazonS3/latest/userguide/archived-objects.html)
- [Price List Query API](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/using-price-list-query-api.html)
- [Amazon S3 pricing](https://aws.amazon.com/s3/pricing/)
