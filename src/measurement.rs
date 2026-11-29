use crate::Result;
use crate::io_control::{IoController, IoKind};
use crate::storage::{
    BackendKind, DeleteOutcome, ListPage, ListRequest, ObjectInfo, ObjectRef, ObjectStorage,
    ObjectVersion, PutOptions, RestoreStatus, RestoreTier,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageMetrics {
    pub total_requests: u64,
    pub failed_requests: u64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub operations: BTreeMap<String, u64>,
}

#[derive(Clone, Default)]
struct MetricsHandle(Arc<Mutex<StorageMetrics>>);

impl MetricsHandle {
    fn request(&self, operation: &str) {
        if let Ok(mut metrics) = self.0.lock() {
            metrics.total_requests = metrics.total_requests.saturating_add(1);
            *metrics.operations.entry(operation.to_string()).or_default() += 1;
        }
    }

    fn finish<T>(&self, result: &Result<T>) {
        if result.is_err()
            && let Ok(mut metrics) = self.0.lock()
        {
            metrics.failed_requests = metrics.failed_requests.saturating_add(1);
        }
    }

    fn uploaded(&self, bytes: u64) {
        if let Ok(mut metrics) = self.0.lock() {
            metrics.uploaded_bytes = metrics.uploaded_bytes.saturating_add(bytes);
        }
    }

    fn downloaded(&self, bytes: u64) {
        if let Ok(mut metrics) = self.0.lock() {
            metrics.downloaded_bytes = metrics.downloaded_bytes.saturating_add(bytes);
        }
    }

    fn reset(&self) {
        if let Ok(mut metrics) = self.0.lock() {
            *metrics = StorageMetrics::default();
        }
    }
}

pub struct MeasuredStorage<T> {
    inner: T,
    metrics: MetricsHandle,
    controller: Option<Arc<IoController>>,
}

impl<T> MeasuredStorage<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            metrics: MetricsHandle::default(),
            controller: None,
        }
    }

    pub fn with_io_controller(inner: T, controller: Arc<IoController>) -> Self {
        Self {
            inner,
            metrics: MetricsHandle::default(),
            controller: Some(controller),
        }
    }

    pub const fn inner(&self) -> &T {
        &self.inner
    }

    pub fn metrics(&self) -> StorageMetrics {
        self.metrics
            .0
            .lock()
            .map(|metrics| metrics.clone())
            .unwrap_or_default()
    }

    pub fn reset_metrics(&self) {
        self.metrics.reset();
    }

    fn request(&self, operation: &str) {
        self.metrics.request(operation);
    }

    async fn timed<U>(
        &self,
        bytes: u64,
        future: impl std::future::Future<Output = Result<U>>,
    ) -> Result<U> {
        if let Some(controller) = &self.controller {
            controller.reserve_async(IoKind::Network, bytes).await;
        }
        let started = Instant::now();
        let result = future.await;
        if let Some(controller) = &self.controller {
            controller.record(IoKind::Network, bytes, started.elapsed(), 4);
        }
        crate::telemetry::record_request("network", started.elapsed(), bytes, result.is_ok());
        result
    }
}

#[async_trait]
impl<T: ObjectStorage> ObjectStorage for MeasuredStorage<T> {
    fn kind(&self) -> BackendKind {
        self.inner.kind()
    }

    async fn put_bytes(
        &self,
        r: &ObjectRef,
        data: &[u8],
        options: &PutOptions,
    ) -> Result<crate::storage::ObjectIdentity> {
        self.request("put_bytes");
        let result = self
            .timed(data.len() as u64, self.inner.put_bytes(r, data, options))
            .await;
        self.metrics.finish(&result);
        if let Ok(identity) = &result {
            self.metrics.uploaded(identity.size);
        }
        result
    }

    async fn put_file(
        &self,
        r: &ObjectRef,
        path: &Path,
        options: &PutOptions,
    ) -> Result<crate::storage::ObjectIdentity> {
        self.request("put_file");
        let result = self.timed(0, self.inner.put_file(r, path, options)).await;
        self.metrics.finish(&result);
        if let Ok(identity) = &result {
            self.metrics.uploaded(identity.size);
        }
        result
    }

    async fn get_bytes(&self, r: &ObjectRef, max_bytes: u64) -> Result<Vec<u8>> {
        self.request("get_bytes");
        let result = self.timed(0, self.inner.get_bytes(r, max_bytes)).await;
        self.metrics.finish(&result);
        if let Ok(bytes) = &result {
            self.metrics.downloaded(bytes.len() as u64);
        }
        result
    }

    async fn get_range(
        &self,
        r: &ObjectRef,
        offset: u64,
        length: u64,
        dest: &Path,
    ) -> Result<crate::storage::ObjectIdentity> {
        self.request("get_range");
        let result = self
            .timed(length, self.inner.get_range(r, offset, length, dest))
            .await;
        self.metrics.finish(&result);
        if let Ok(identity) = &result {
            self.metrics.downloaded(identity.size);
        }
        result
    }

    async fn head(&self, r: &ObjectRef) -> Result<ObjectInfo> {
        self.request("head");
        let result = self.timed(0, self.inner.head(r)).await;
        self.metrics.finish(&result);
        result
    }

    async fn list(&self, request: &ListRequest) -> Result<ListPage> {
        self.request("list");
        let result = self.timed(0, self.inner.list(request)).await;
        self.metrics.finish(&result);
        result
    }

    async fn restore(&self, r: &ObjectRef, tier: RestoreTier, days: u32) -> Result<()> {
        self.request("restore");
        let result = self.timed(0, self.inner.restore(r, tier, days)).await;
        self.metrics.finish(&result);
        result
    }

    async fn restore_status(&self, r: &ObjectRef) -> Result<RestoreStatus> {
        self.request("restore_status");
        let result = self.timed(0, self.inner.restore_status(r)).await;
        self.metrics.finish(&result);
        result
    }

    async fn delete(&self, r: &ObjectRef, version_id: Option<&str>) -> Result<DeleteOutcome> {
        self.request("delete");
        let result = self.timed(0, self.inner.delete(r, version_id)).await;
        self.metrics.finish(&result);
        result
    }

    async fn list_versions(&self, r: &ObjectRef) -> Result<Vec<ObjectVersion>> {
        self.request("list_versions");
        let result = self.timed(0, self.inner.list_versions(r)).await;
        self.metrics.finish(&result);
        result
    }

    async fn annotations_supported(&self) -> bool {
        self.request("annotations_supported");
        self.inner.annotations_supported().await
    }

    async fn read_annotation(&self, r: &ObjectRef) -> Result<Option<String>> {
        self.request("read_annotation");
        let result = self.timed(0, self.inner.read_annotation(r)).await;
        self.metrics.finish(&result);
        result
    }

    async fn put_annotation(&self, r: &ObjectRef, payload: &str) -> Result<()> {
        self.request("put_annotation");
        let result = self.timed(0, self.inner.put_annotation(r, payload)).await;
        self.metrics.finish(&result);
        result
    }
}
