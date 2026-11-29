use crate::catalog::Catalog;
use crate::packing::ScannedFile;
use crate::{Error, Result};
use rusqlite::params;
use std::collections::BTreeMap;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSignature {
    pub device: String,
    pub inode: String,
    pub size: u64,
    pub modified_unix: i64,
    pub modified_nanos: u32,
    pub changed_unix: i64,
    pub changed_nanos: u32,
}

impl SourceSignature {
    #[cfg(unix)]
    pub fn from_metadata(metadata: &Metadata) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            device: metadata.dev().to_string(),
            inode: metadata.ino().to_string(),
            size: metadata.len(),
            modified_unix: metadata.mtime(),
            modified_nanos: u32::try_from(metadata.mtime_nsec().max(0))
                .map_err(|_| Error::Integrity("mtime nanoseconds exceed u32".into()))?,
            changed_unix: metadata.ctime(),
            changed_nanos: u32::try_from(metadata.ctime_nsec().max(0))
                .map_err(|_| Error::Integrity("ctime nanoseconds exceed u32".into()))?,
        })
    }

    #[cfg(not(unix))]
    pub fn from_metadata(_metadata: &Metadata) -> Result<Self> {
        Err(Error::Unsupported(
            "scan-evidence reuse currently requires Unix device/inode/ctime evidence".into(),
        ))
    }
}

#[derive(Debug, Clone)]
pub struct StoredEvidence {
    pub signature: SourceSignature,
    pub file: ScannedFile,
    pub last_full_hash_unix: i64,
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}

#[cfg(unix)]
fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

#[cfg(not(unix))]
fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn load_evidence(
    catalog: &Catalog,
    source_root: &Path,
) -> Result<BTreeMap<PathBuf, StoredEvidence>> {
    let mut statement = catalog.connection().prepare(
        "SELECT source_path, device, inode, size, mtime_unix, mtime_nanos, ctime_unix, ctime_nanos, \
         file_json, last_full_hash_unix FROM scan_evidence WHERE source_root = ?1",
    )?;
    let rows = statement.query_map(params![path_bytes(source_root)], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, i64>(9)?,
        ))
    })?;
    let mut evidence = BTreeMap::new();
    for row in rows {
        let (
            path,
            device,
            inode,
            size,
            modified_unix,
            modified_nanos,
            changed_unix,
            changed_nanos,
            file_json,
            last_full_hash_unix,
        ) = row?;
        let file: ScannedFile = serde_json::from_str(&file_json)?;
        let signature = SourceSignature {
            device,
            inode,
            size: u64::try_from(size).map_err(|_| Error::Integrity("negative scan size".into()))?,
            modified_unix,
            modified_nanos: u32::try_from(modified_nanos)
                .map_err(|_| Error::Integrity("invalid scan mtime nanos".into()))?,
            changed_unix,
            changed_nanos: u32::try_from(changed_nanos)
                .map_err(|_| Error::Integrity("invalid scan ctime nanos".into()))?,
        };
        evidence.insert(
            path_from_bytes(path),
            StoredEvidence {
                signature,
                file,
                last_full_hash_unix,
            },
        );
    }
    Ok(evidence)
}

pub fn store_evidence(
    catalog: &Catalog,
    source_root: &Path,
    source_path: &Path,
    signature: &SourceSignature,
    file: &ScannedFile,
    last_full_hash_unix: i64,
) -> Result<()> {
    catalog.connection().execute(
        "INSERT INTO scan_evidence (source_root, source_path, device, inode, size, mtime_unix, \
         mtime_nanos, ctime_unix, ctime_nanos, file_json, last_full_hash_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(source_root, source_path) DO UPDATE SET \
         device = excluded.device, inode = excluded.inode, size = excluded.size, \
         mtime_unix = excluded.mtime_unix, mtime_nanos = excluded.mtime_nanos, \
         ctime_unix = excluded.ctime_unix, ctime_nanos = excluded.ctime_nanos, \
         file_json = excluded.file_json, last_full_hash_unix = excluded.last_full_hash_unix",
        params![
            path_bytes(source_root),
            path_bytes(source_path),
            signature.device,
            signature.inode,
            i64::try_from(signature.size)
                .map_err(|_| Error::Integrity("scan size exceeds i64".into()))?,
            signature.modified_unix,
            i64::from(signature.modified_nanos),
            signature.changed_unix,
            i64::from(signature.changed_nanos),
            serde_json::to_string(file)?,
            last_full_hash_unix,
        ],
    )?;
    Ok(())
}
