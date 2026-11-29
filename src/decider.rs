//! Conservative import of Decider / importance-scanner backup manifests.

use crate::{Error, Result};
use rusqlite::OptionalExtension;
use serde::de::{DeserializeSeed, Deserializer as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeciderManifest {
    pub tool: String,
    pub tool_version: String,
    pub analysis_version: String,
    pub scan_root: PathBuf,
    pub capacity_bytes: Option<u64>,
    pub critical_overage: Option<bool>,
    pub entries: Vec<DeciderEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeciderEntry {
    pub path: PathBuf,
    pub classification: String,
    pub confidence: f64,
    pub size_bytes: u64,
    pub file_count: u64,
    pub pending_human_review: bool,
    pub within_capacity: bool,
    pub cumulative_bytes: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DeciderSelection {
    pub source_root: PathBuf,
    pub include: Vec<DeciderEntry>,
    pub skipped_entries: u64,
    pub skipped_files: u64,
    pub skipped_bytes: u64,
    pub allowed_classes: BTreeSet<String>,
    prefixes: BTreeSet<String>,
}

impl DeciderSelection {
    #[must_use]
    pub fn includes(&self, logical_path: &str) -> bool {
        crate::selection::prefix_set_contains(&self.prefixes, logical_path)
    }
}

pub fn load_selection(
    path: &Path,
    allowed_classes: Option<&BTreeSet<String>>,
) -> Result<DeciderSelection> {
    let bytes = fs::read(path).map_err(|e| Error::io(path, e))?;
    if bytes.len() > 128 * 1024 * 1024 {
        return Err(Error::UnsafeOperation(
            "Decider manifest exceeds the 128 MiB import limit".into(),
        ));
    }
    let manifest: DeciderManifest = serde_json::from_slice(&bytes)?;
    if manifest.tool != "decider" {
        return Err(Error::Configuration(format!(
            "manifest {} is not a Decider backup manifest",
            path.display()
        )));
    }
    if !manifest.scan_root.is_absolute() {
        return Err(Error::InvalidPath(manifest.scan_root));
    }
    let default_classes = BTreeSet::from([
        "CRITICAL".to_string(),
        "MEDIUM".to_string(),
        "LOW".to_string(),
    ]);
    let allowed_classes = allowed_classes.cloned().unwrap_or(default_classes);
    let mut include = Vec::new();
    let mut skipped_entries = 0_u64;
    let mut skipped_files = 0_u64;
    let mut skipped_bytes = 0_u64;
    for entry in manifest.entries {
        validate_relative(&entry.path)?;
        if !entry.confidence.is_finite() || !(0.0..=1.0).contains(&entry.confidence) {
            return Err(Error::Integrity(format!(
                "invalid Decider confidence for {}",
                entry.path.display()
            )));
        }
        let allowed = allowed_classes.contains(&entry.classification.to_ascii_uppercase());
        if entry.within_capacity && allowed {
            include.push(entry);
        } else {
            skipped_entries += 1;
            skipped_files = skipped_files.saturating_add(entry.file_count);
            skipped_bytes = skipped_bytes.saturating_add(entry.size_bytes);
        }
    }
    include.sort_by(|left, right| left.path.cmp(&right.path));
    let prefixes = include
        .iter()
        .map(|entry| entry.path.to_string_lossy().replace('\\', "/"))
        .collect();
    Ok(DeciderSelection {
        source_root: manifest.scan_root,
        include,
        skipped_entries,
        skipped_files,
        skipped_bytes,
        allowed_classes,
        prefixes,
    })
}

#[derive(Debug, Deserialize)]
struct DeciderClassification {
    path: PathBuf,
    classification: String,
    confidence: f64,
    recommended_action: String,
    #[serde(default)]
    requires_human_review: bool,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    file_count: Option<u64>,
}

fn stream_classifications(
    path: &Path,
    on_result: &mut dyn FnMut(DeciderClassification) -> Result<()>,
) -> Result<PathBuf> {
    struct ResultsSeed<'a, 'b> {
        callback: &'a mut dyn FnMut(DeciderClassification) -> Result<()>,
        error: &'b mut Option<Error>,
    }

    impl<'de> DeserializeSeed<'de> for ResultsSeed<'_, '_> {
        type Value = ();

        fn deserialize<D>(self, deserializer: D) -> std::result::Result<(), D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct ResultsVisitor<'a, 'b> {
                callback: &'a mut dyn FnMut(DeciderClassification) -> Result<()>,
                error: &'b mut Option<Error>,
            }

            impl<'de> Visitor<'de> for ResultsVisitor<'_, '_> {
                type Value = ();

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a Decider classification results array")
                }

                fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<(), A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    while let Some(result) = sequence.next_element::<DeciderClassification>()? {
                        if let Err(error) = (self.callback)(result) {
                            *self.error = Some(error);
                            return Err(serde::de::Error::custom("classification callback failed"));
                        }
                    }
                    Ok(())
                }
            }

            deserializer.deserialize_seq(ResultsVisitor {
                callback: self.callback,
                error: self.error,
            })
        }
    }

    struct DocumentVisitor<'a> {
        root: &'a mut Option<PathBuf>,
        callback: &'a mut dyn FnMut(DeciderClassification) -> Result<()>,
        error: &'a mut Option<Error>,
    }

    impl<'de> Visitor<'de> for DocumentVisitor<'_> {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a Decider classification document")
        }

        fn visit_map<A>(self, mut map: A) -> std::result::Result<(), A::Error>
        where
            A: MapAccess<'de>,
        {
            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "scan_root" => *self.root = Some(map.next_value()?),
                    "results" => map.next_value_seed(ResultsSeed {
                        callback: self.callback,
                        error: self.error,
                    })?,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(())
        }
    }

    let file = fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let mut deserializer = serde_json::Deserializer::from_reader(std::io::BufReader::new(file));
    let mut root = None;
    let mut callback_error = None;
    deserializer
        .deserialize_map(DocumentVisitor {
            root: &mut root,
            callback: on_result,
            error: &mut callback_error,
        })
        .map_err(|error| {
            if let Some(error) = callback_error {
                error
            } else {
                Error::Integrity(format!("failed to stream classifications: {error}"))
            }
        })?;
    deserializer
        .end()
        .map_err(|error| Error::Integrity(format!("trailing classification data: {error}")))?;
    root.ok_or_else(|| Error::Integrity("classifications have no scan_root".into()))
}

pub fn load_db_selection(
    database: &Path,
    classifications: Option<&Path>,
) -> Result<DeciderSelection> {
    let connection = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let root_text: String = connection.query_row(
        "SELECT value FROM meta WHERE key = 'scan_root'",
        [],
        |row| row.get(0),
    )?;
    let scan_root: PathBuf = serde_json::from_str(&root_text)?;
    if !scan_root.is_absolute() {
        return Err(Error::InvalidPath(scan_root));
    }
    let Some(classifications) = classifications else {
        let (bytes, files) = connection.query_row(
            "SELECT total_bytes, total_files FROM dirs WHERE path = '.'",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        let entry = DeciderEntry {
            path: PathBuf::from("."),
            classification: "UNCLASSIFIED".into(),
            confidence: 0.0,
            size_bytes: u64::try_from(bytes)
                .map_err(|_| Error::Integrity("negative Decider DB bytes".into()))?,
            file_count: u64::try_from(files)
                .map_err(|_| Error::Integrity("negative Decider DB file count".into()))?,
            pending_human_review: true,
            within_capacity: true,
            cumulative_bytes: None,
            reason: Some("inventory.db has no classifications; preserve everything".into()),
        };
        let prefixes = BTreeSet::from([".".to_string()]);
        return Ok(DeciderSelection {
            source_root: scan_root,
            include: vec![entry],
            skipped_entries: 0,
            skipped_files: 0,
            skipped_bytes: 0,
            allowed_classes: BTreeSet::new(),
            prefixes,
        });
    };
    let allowed_classes = BTreeSet::from([
        "CRITICAL".to_string(),
        "MEDIUM".to_string(),
        "LOW".to_string(),
    ]);
    let mut include = Vec::new();
    let mut skipped_entries = 0_u64;
    let mut skipped_files = 0_u64;
    let mut skipped_bytes = 0_u64;
    let mut statement =
        connection.prepare("SELECT total_bytes, total_files FROM dirs WHERE path = ?1")?;
    let classification_root = stream_classifications(classifications, &mut |result| {
        validate_relative(&result.path)?;
        if !result.confidence.is_finite() || !(0.0..=1.0).contains(&result.confidence) {
            return Err(Error::Integrity(
                "invalid Decider classification confidence".into(),
            ));
        }
        let db_values = statement
            .query_row(rusqlite::params![result.path.to_string_lossy()], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .optional()?;
        let size_bytes = match (db_values, result.size_bytes) {
            (Some((bytes, _)), _) if bytes >= 0 => bytes as u64,
            (_, Some(bytes)) => bytes,
            _ => 0,
        };
        let file_count = match (db_values, result.file_count) {
            (Some((_, files)), _) if files >= 0 => files as u64,
            (_, Some(files)) => files,
            _ => 0,
        };
        let allowed = allowed_classes.contains(&result.classification.to_ascii_uppercase());
        let exclude = result.recommended_action.eq_ignore_ascii_case("EXCLUDE")
            && !result.requires_human_review;
        if allowed && !exclude {
            include.push(DeciderEntry {
                path: result.path,
                classification: result.classification,
                confidence: result.confidence,
                size_bytes,
                file_count,
                pending_human_review: result.requires_human_review,
                within_capacity: true,
                cumulative_bytes: None,
                reason: result.reason,
            });
        } else {
            skipped_entries += 1;
            skipped_files = skipped_files.saturating_add(file_count);
            skipped_bytes = skipped_bytes.saturating_add(size_bytes);
        }
        Ok(())
    })?;
    if classification_root != scan_root {
        return Err(Error::UnsafeOperation(
            "Decider inventory and classifications have different roots".into(),
        ));
    }
    include.sort_by(|left, right| left.path.cmp(&right.path));
    let prefixes = include
        .iter()
        .map(|entry| entry.path.to_string_lossy().replace('\\', "/"))
        .collect();
    Ok(DeciderSelection {
        source_root: scan_root,
        include,
        skipped_entries,
        skipped_files,
        skipped_bytes,
        allowed_classes,
        prefixes,
    })
}

pub fn validate_selection_root(selection: &DeciderSelection, source: &Path) -> Result<()> {
    let expected = source.canonicalize().map_err(|e| Error::io(source, e))?;
    let actual = selection
        .source_root
        .canonicalize()
        .map_err(|e| Error::io(&selection.source_root, e))?;
    if expected != actual {
        return Err(Error::UnsafeOperation(format!(
            "Decider manifest belongs to {}, not the requested source {}",
            selection.source_root.display(),
            source.display()
        )));
    }
    Ok(())
}

fn validate_relative(path: &Path) -> Result<()> {
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(Error::InvalidPath(path.to_path_buf()));
    }
    if path.as_os_str() != "." {
        crate::catalog::validate_logical_path(&path.to_string_lossy().replace('\\', "/"))?;
    }
    Ok(())
}
