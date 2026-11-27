//! Conservative import of Decider / importance-scanner backup manifests.

use crate::{Error, Result};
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
}

impl DeciderSelection {
    #[must_use]
    pub fn includes(&self, logical_path: &str) -> bool {
        self.include.iter().any(|entry| {
            let prefix = entry.path.to_string_lossy().replace('\\', "/");
            prefix == "."
                || logical_path == prefix
                || logical_path
                    .strip_prefix(&prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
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
    Ok(DeciderSelection {
        source_root: manifest.scan_root,
        include,
        skipped_entries,
        skipped_files,
        skipped_bytes,
        allowed_classes,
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
