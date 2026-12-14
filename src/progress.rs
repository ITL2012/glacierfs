use crate::planner::PlannedPack;
use crate::storage::now_unix;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProgressState {
    Running,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressSnapshot {
    pub schema_version: u16,
    pub operation: String,
    pub stage: String,
    pub state: ProgressState,
    pub run_id: Uuid,
    pub started_unix: i64,
    pub updated_unix: i64,
    pub processed_items: u64,
    pub processed_bytes: u64,
    pub total_items: Option<u64>,
    pub total_bytes: Option<u64>,
    pub percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug)]
pub struct ProgressResume {
    pub snapshot: ProgressSnapshot,
    pub completed_packs: Vec<PlannedPack>,
}

struct Inner {
    snapshot: ProgressSnapshot,
    last_write: Instant,
    packs_file: Option<fs::File>,
}

#[derive(Clone)]
pub struct ProgressReporter {
    path: PathBuf,
    packs_path: PathBuf,
    inner: Arc<Mutex<Inner>>,
}

impl ProgressReporter {
    pub fn open(path: &Path, operation: &str) -> Result<Self> {
        let packs_path = path.with_extension("packs.jsonl");
        let snapshot = if path.exists() {
            let snapshot: ProgressSnapshot = serde_json::from_slice(&fs::read(path)?)?;
            if snapshot.operation != operation {
                return Err(Error::UnsafeOperation(format!(
                    "progress file operation {} does not match {operation}",
                    snapshot.operation
                )));
            }
            snapshot
        } else {
            ProgressSnapshot {
                schema_version: 1,
                operation: operation.into(),
                stage: "starting".into(),
                state: ProgressState::Running,
                run_id: Uuid::new_v4(),
                started_unix: now_unix(),
                updated_unix: now_unix(),
                processed_items: 0,
                processed_bytes: 0,
                total_items: None,
                total_bytes: None,
                percent: None,
                scan_fingerprint: None,
                error_code: None,
            }
        };
        let packs_file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&packs_path)
            .map_err(|e| Error::io(&packs_path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            packs_file
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::io(&packs_path, e))?;
        }
        let reporter = Self {
            path: path.to_path_buf(),
            packs_path,
            inner: Arc::new(Mutex::new(Inner {
                snapshot,
                last_write: Instant::now(),
                packs_file: Some(packs_file),
            })),
        };
        reporter.write()?;
        Ok(reporter)
    }

    pub fn snapshot(&self) -> Result<ProgressSnapshot> {
        self.inner
            .lock()
            .map(|inner| inner.snapshot.clone())
            .map_err(|_| Error::Storage("progress lock poisoned".into()))
    }

    pub fn resume(&self) -> Result<ProgressResume> {
        let snapshot = self.snapshot()?;
        let mut completed_packs = Vec::new();
        if self.packs_path.exists() {
            for line in fs::read_to_string(&self.packs_path)?.lines() {
                if !line.trim().is_empty() {
                    completed_packs.push(serde_json::from_str(line)?);
                }
            }
        }
        Ok(ProgressResume {
            snapshot,
            completed_packs,
        })
    }

    fn write(&self) -> Result<()> {
        let snapshot = self.snapshot()?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| Error::Configuration("progress file has no parent directory".into()))?;
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(Error::IoDirect)?;
        temporary
            .write_all(&serde_json::to_vec_pretty(&snapshot)?)
            .map_err(Error::IoDirect)?;
        temporary.as_file().sync_all().map_err(Error::IoDirect)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temporary
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(Error::IoDirect)?;
        }
        temporary
            .persist(&self.path)
            .map_err(|error| Error::Other(error.into()))?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
        inner.last_write = Instant::now();
        Ok(())
    }

    pub fn start_stage(&self, stage: &str) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.stage = stage.into();
            inner.snapshot.state = ProgressState::Running;
            inner.snapshot.error_code = None;
            inner.snapshot.updated_unix = now_unix();
            inner.snapshot.processed_items = 0;
            inner.snapshot.processed_bytes = 0;
            inner.snapshot.percent = None;
        }
        self.write()
    }

    pub fn set_totals(&self, items: Option<u64>, bytes: Option<u64>) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.total_items = items;
            inner.snapshot.total_bytes = bytes;
            inner.snapshot.updated_unix = now_unix();
            inner.snapshot.percent = percent(&inner.snapshot);
        }
        self.write()
    }

    pub fn set_stage(&self, stage: &str) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.stage = stage.into();
            inner.snapshot.state = ProgressState::Running;
            inner.snapshot.error_code = None;
            inner.snapshot.updated_unix = now_unix();
        }
        self.write()
    }

    pub fn set_processed(&self, items: u64, bytes: u64) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.processed_items = items;
            inner.snapshot.processed_bytes = bytes;
            inner.snapshot.updated_unix = now_unix();
            inner.snapshot.percent = percent(&inner.snapshot);
        }
        self.write()
    }

    pub fn advance(&self, items: u64, bytes: u64) -> Result<()> {
        let should_write = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.processed_items = inner.snapshot.processed_items.saturating_add(items);
            inner.snapshot.processed_bytes = inner.snapshot.processed_bytes.saturating_add(bytes);
            inner.snapshot.updated_unix = now_unix();
            inner.snapshot.percent = percent(&inner.snapshot);
            inner.last_write.elapsed().as_secs() >= 5
        };
        if should_write {
            self.write()?;
        }
        Ok(())
    }

    pub fn scan_completed(&self, fingerprint: String, items: u64, bytes: u64) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.scan_fingerprint = Some(fingerprint);
            inner.snapshot.total_items = Some(items);
            inner.snapshot.total_bytes = Some(bytes);
            inner.snapshot.updated_unix = now_unix();
        }
        self.write()
    }

    pub fn pack_completed(&self, pack: &PlannedPack) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            if let Some(file) = &mut inner.packs_file {
                let mut encoded = serde_json::to_vec(pack)?;
                encoded.push(b'\n');
                file.write_all(&encoded).and_then(|()| file.flush())?;
            }
        }
        self.advance(1, pack.original_bytes)
    }

    pub fn complete(&self) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.state = ProgressState::Completed;
            inner.snapshot.stage = "complete".into();
            inner.snapshot.updated_unix = now_unix();
            inner.snapshot.percent = Some(100.0);
        }
        self.write()
    }

    pub fn fail(&self, error_code: &str) -> Result<()> {
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Storage("progress lock poisoned".into()))?;
            inner.snapshot.state = ProgressState::Failed;
            inner.snapshot.stage = "failed".into();
            inner.snapshot.error_code = Some(error_code.into());
            inner.snapshot.updated_unix = now_unix();
        }
        self.write()
    }
}

fn percent(snapshot: &ProgressSnapshot) -> Option<f64> {
    if let Some(total) = snapshot.total_bytes
        && total > 0
    {
        return Some((snapshot.processed_bytes as f64 / total as f64 * 100.0).min(100.0));
    }
    if let Some(total) = snapshot.total_items {
        if total > 0 {
            return Some((snapshot.processed_items as f64 / total as f64 * 100.0).min(100.0));
        }
        return Some(100.0);
    }
    None
}
