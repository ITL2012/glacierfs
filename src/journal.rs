use crate::model::StorageClass;
use crate::storage::{
    BackendKind, DeleteOutcome, ListPage, ListRequest, ObjectInfo, ObjectRef, ObjectStorage,
    ObjectVersion, PutOptions, RestoreStatus, RestoreTier,
};
use crate::{Error, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalOutcome {
    Started,
    Planned,
    Succeeded,
    Failed,
    Suppressed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEvent {
    pub schema_version: u16,
    pub run_id: Uuid,
    pub sequence: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_sequence: Option<u64>,
    pub timestamp_unix_ms: i64,
    pub elapsed_ms: u64,
    pub operation: String,
    pub outcome: JournalOutcome,
    pub billable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_number: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<StorageClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

struct JournalInner {
    run_id: Uuid,
    next_sequence: u64,
    writer: BufWriter<fs::File>,
}

#[derive(Clone)]
pub struct ActionJournal {
    inner: Arc<Mutex<JournalInner>>,
    started: Instant,
}

impl ActionJournal {
    pub fn create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        }
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| Error::io(path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::io(path, e))?;
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(JournalInner {
                run_id: Uuid::new_v4(),
                next_sequence: 1,
                writer: BufWriter::new(file),
            })),
            started: Instant::now(),
        })
    }

    fn write(&self, mut event: JournalEvent) -> Result<u64> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::Storage("action journal lock poisoned".into()))?;
        let sequence = inner.next_sequence;
        inner.next_sequence = inner.next_sequence.saturating_add(1);
        event.schema_version = 1;
        event.run_id = inner.run_id;
        event.sequence = sequence;
        event.timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| {
                i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
            });
        event.elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut encoded = serde_json::to_vec(&event)?;
        encoded.push(b'\n');
        inner
            .writer
            .write_all(&encoded)
            .and_then(|()| inner.writer.flush())
            .map_err(Error::IoDirect)?;
        Ok(sequence)
    }
}

pub struct JournalStorage<T> {
    inner: T,
    journal: ActionJournal,
}

impl<T> JournalStorage<T> {
    pub fn new(inner: T, journal: ActionJournal) -> Self {
        Self { inner, journal }
    }

    pub const fn inner(&self) -> &T {
        &self.inner
    }

    fn event(
        operation: &str,
        reference: &ObjectRef,
        outcome: JournalOutcome,
        billable: bool,
    ) -> JournalEvent {
        JournalEvent {
            schema_version: 1,
            run_id: Uuid::nil(),
            sequence: 0,
            parent_sequence: None,
            timestamp_unix_ms: 0,
            elapsed_ms: 0,
            operation: operation.into(),
            outcome,
            billable,
            bucket: Some(reference.bucket.clone()),
            key: Some(reference.key.clone()),
            bytes: None,
            offset: None,
            part_number: None,
            storage_class: None,
            error_code: None,
        }
    }

    fn start(
        &self,
        operation: &str,
        reference: &ObjectRef,
        bytes: Option<u64>,
        billable: bool,
    ) -> Result<u64> {
        let mut event = Self::event(operation, reference, JournalOutcome::Started, billable);
        event.bytes = bytes;
        self.journal.write(event)
    }

    fn planned(
        &self,
        operation: &str,
        reference: &ObjectRef,
        parent: u64,
        bytes: Option<u64>,
        part_number: Option<i32>,
        storage_class: Option<StorageClass>,
    ) -> Result<u64> {
        let mut event = Self::event(operation, reference, JournalOutcome::Planned, true);
        event.parent_sequence = Some(parent);
        event.bytes = bytes;
        event.part_number = part_number;
        event.storage_class = storage_class;
        self.journal.write(event)
    }

    fn finish<U>(
        &self,
        operation: &str,
        reference: &ObjectRef,
        parent: u64,
        bytes: Option<u64>,
        billable: bool,
        result: &Result<U>,
    ) -> Result<()> {
        let (outcome, error_code) = match result {
            Ok(_) => (JournalOutcome::Succeeded, None),
            Err(error) => (JournalOutcome::Failed, Some(error.code().to_string())),
        };
        let mut event = Self::event(operation, reference, outcome, billable);
        event.parent_sequence = Some(parent);
        event.bytes = bytes;
        event.error_code = error_code;
        self.journal.write(event)?;
        Ok(())
    }

    fn planned_verification(
        &self,
        reference: &ObjectRef,
        parent: u64,
        options: &PutOptions,
    ) -> Result<()> {
        self.planned("head", reference, parent, None, None, options.storage_class)?;
        Ok(())
    }
}

#[async_trait]
impl<T: ObjectStorage> ObjectStorage for JournalStorage<T> {
    fn kind(&self) -> BackendKind {
        self.inner.kind()
    }

    async fn put_bytes(
        &self,
        r: &ObjectRef,
        data: &[u8],
        options: &PutOptions,
    ) -> Result<crate::storage::ObjectIdentity> {
        let size = data.len() as u64;
        let parent = self.start("put-object", r, Some(size), true)?;
        self.planned_verification(r, parent, options)?;
        let result = self.inner.put_bytes(r, data, options).await;
        self.finish("put-object", r, parent, Some(size), true, &result)?;
        result
    }

    async fn put_file(
        &self,
        r: &ObjectRef,
        path: &Path,
        options: &PutOptions,
    ) -> Result<crate::storage::ObjectIdentity> {
        let size = fs::metadata(path).map_err(|e| Error::io(path, e))?.len();
        let parent = self.start("put-file", r, Some(size), false)?;
        let plan_result = crate::storage::plan_upload(
            size,
            options.multipart_threshold,
            options.multipart_part_size,
        );
        if plan_result.is_err() {
            self.finish("put-file", r, parent, Some(size), false, &plan_result)?;
        }
        let plan = plan_result?;
        if plan.multipart {
            self.planned(
                "create-multipart-upload",
                r,
                parent,
                None,
                None,
                options.storage_class,
            )?;
            let part_size = plan.part_size as u64;
            for part in 1..=plan.part_count {
                let offset = u64::from(part - 1).saturating_mul(part_size);
                let length = size.saturating_sub(offset).min(part_size);
                let mut event = Self::event("upload-part", r, JournalOutcome::Planned, true);
                event.parent_sequence = Some(parent);
                event.bytes = Some(length);
                event.offset = Some(offset);
                event.part_number = Some(i32::try_from(part).unwrap_or(i32::MAX));
                event.storage_class = options.storage_class;
                self.journal.write(event)?;
            }
            self.planned(
                "complete-multipart-upload",
                r,
                parent,
                Some(size),
                None,
                options.storage_class,
            )?;
        } else {
            self.planned(
                "put-object",
                r,
                parent,
                Some(size),
                None,
                options.storage_class,
            )?;
        }
        self.planned_verification(r, parent, options)?;
        let result = self.inner.put_file(r, path, options).await;
        self.finish("put-file", r, parent, Some(size), false, &result)?;
        result
    }

    async fn get_bytes(&self, r: &ObjectRef, max_bytes: u64) -> Result<Vec<u8>> {
        let parent = self.start("get-bytes", r, Some(max_bytes), true)?;
        let result = self.inner.get_bytes(r, max_bytes).await;
        let bytes = result.as_ref().ok().map(|data| data.len() as u64);
        self.finish("get-bytes", r, parent, bytes, true, &result)?;
        result
    }

    async fn get_range(
        &self,
        r: &ObjectRef,
        offset: u64,
        length: u64,
        dest: &Path,
    ) -> Result<crate::storage::ObjectIdentity> {
        let parent = self.start("get-range", r, Some(length), true)?;
        let mut event = Self::event("range", r, JournalOutcome::Planned, false);
        event.parent_sequence = Some(parent);
        event.offset = Some(offset);
        event.bytes = Some(length);
        self.journal.write(event)?;
        let result = self.inner.get_range(r, offset, length, dest).await;
        self.finish("get-range", r, parent, Some(length), true, &result)?;
        result
    }

    async fn head(&self, r: &ObjectRef) -> Result<ObjectInfo> {
        let parent = self.start("head", r, None, true)?;
        let result = self.inner.head(r).await;
        self.finish("head", r, parent, None, true, &result)?;
        result
    }

    async fn list(&self, request: &ListRequest) -> Result<ListPage> {
        let reference = ObjectRef::new(&request.bucket, &request.prefix);
        let parent = self.start("list", &reference, None, true)?;
        let result = self.inner.list(request).await;
        self.finish("list", &reference, parent, None, true, &result)?;
        result
    }

    async fn restore(&self, r: &ObjectRef, tier: RestoreTier, days: u32) -> Result<()> {
        let parent = self.start("restore", r, None, true)?;
        let result = self.inner.restore(r, tier, days).await;
        self.finish("restore", r, parent, None, true, &result)?;
        result
    }

    async fn restore_status(&self, r: &ObjectRef) -> Result<RestoreStatus> {
        let parent = self.start("restore-status", r, None, true)?;
        let result = self.inner.restore_status(r).await;
        self.finish("restore-status", r, parent, None, true, &result)?;
        result
    }

    async fn delete(&self, r: &ObjectRef, version_id: Option<&str>) -> Result<DeleteOutcome> {
        let parent = self.start("delete", r, None, false)?;
        let mut event = Self::event("delete", r, JournalOutcome::Suppressed, false);
        event.parent_sequence = Some(parent);
        self.journal.write(event)?;
        Ok(DeleteOutcome {
            bucket: r.bucket.clone(),
            key: r.key.clone(),
            version_id: version_id.map(str::to_string),
            delete_marker: false,
        })
    }

    async fn list_versions(&self, r: &ObjectRef) -> Result<Vec<ObjectVersion>> {
        let parent = self.start("list-versions", r, None, true)?;
        let result = self.inner.list_versions(r).await;
        self.finish("list-versions", r, parent, None, true, &result)?;
        result
    }

    async fn annotations_supported(&self) -> bool {
        self.inner.annotations_supported().await
    }

    async fn read_annotation(&self, r: &ObjectRef) -> Result<Option<String>> {
        let parent = self.start("read-annotation", r, None, true)?;
        let result = self.inner.read_annotation(r).await;
        self.finish("read-annotation", r, parent, None, true, &result)?;
        result
    }

    async fn put_annotation(&self, r: &ObjectRef, _payload: &str) -> Result<()> {
        let parent = self.start("put-annotation", r, None, false)?;
        let mut event = Self::event("put-annotation", r, JournalOutcome::Suppressed, false);
        event.parent_sequence = Some(parent);
        self.journal.write(event)?;
        Ok(())
    }
}
