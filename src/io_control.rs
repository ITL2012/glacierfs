use crate::config::PerformanceConfig;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IoKind {
    Source,
    Scratch,
    Network,
}

#[derive(Debug)]
struct IoState {
    samples: u64,
    latency_ms: f64,
    throughput_bps: f64,
    recommended_workers: usize,
    next_slot: Option<Instant>,
}

impl IoState {
    fn new(workers: usize) -> Self {
        Self {
            samples: 0,
            latency_ms: 0.0,
            throughput_bps: 0.0,
            recommended_workers: workers,
            next_slot: None,
        }
    }
}

#[derive(Debug)]
pub struct IoController {
    adaptive: bool,
    source_profile: String,
    source_limit: Option<u64>,
    scratch_limit: Option<u64>,
    network_limit: Option<u64>,
    source_latency_target_ms: u64,
    network_latency_target_ms: u64,
    minimum_workers: usize,
    states: Mutex<BTreeMap<IoKind, IoState>>,
}

impl IoController {
    pub fn from_performance(
        config: &PerformanceConfig,
        network_limit: Option<u64>,
    ) -> Result<Option<Arc<Self>>> {
        if !config.adaptive_io
            && config.source_read_limit_bytes_per_second.is_none()
            && config.scratch_write_limit_bytes_per_second.is_none()
            && network_limit.is_none()
            && matches!(config.source_io_profile.as_str(), "auto" | "local")
        {
            return Ok(None);
        }
        if config.minimum_io_workers == 0 {
            return Err(Error::Configuration(
                "minimum_io_workers must be at least one".into(),
            ));
        }
        if !matches!(
            config.source_io_profile.as_str(),
            "auto" | "local" | "rotational" | "remote"
        ) {
            return Err(Error::Configuration(
                "source_io_profile must be auto, local, rotational, or remote".into(),
            ));
        }
        Ok(Some(Arc::new(Self {
            adaptive: config.adaptive_io,
            source_profile: config.source_io_profile.clone(),
            source_limit: config.source_read_limit_bytes_per_second,
            scratch_limit: config.scratch_write_limit_bytes_per_second,
            network_limit,
            source_latency_target_ms: config.source_latency_target_ms,
            network_latency_target_ms: config.network_latency_target_ms,
            minimum_workers: config.minimum_io_workers,
            states: Mutex::new(BTreeMap::new()),
        })))
    }

    fn limit(&self, kind: IoKind) -> Option<u64> {
        match kind {
            IoKind::Source => self.source_limit,
            IoKind::Scratch => self.scratch_limit,
            IoKind::Network => self.network_limit,
        }
    }

    fn target_latency(self_: &Self, kind: IoKind) -> u64 {
        match kind {
            IoKind::Network => self_.network_latency_target_ms,
            IoKind::Source | IoKind::Scratch => self_.source_latency_target_ms,
        }
    }

    fn reserve_delay(&self, kind: IoKind, bytes: u64) -> Duration {
        let Some(limit) = self.limit(kind).filter(|limit| *limit > 0) else {
            return Duration::ZERO;
        };
        let delay = Duration::from_secs_f64(bytes as f64 / limit as f64);
        let Ok(mut states) = self.states.lock() else {
            return Duration::ZERO;
        };
        let state = states.entry(kind).or_insert_with(|| IoState::new(1));
        let now = Instant::now();
        let slot = state.next_slot.map_or(now, |next| next.max(now));
        state.next_slot = Some(slot + delay);
        slot.saturating_duration_since(now)
    }

    pub fn reserve_sync(&self, kind: IoKind, bytes: u64) {
        std::thread::sleep(self.reserve_delay(kind, bytes));
    }

    pub async fn reserve_async(&self, kind: IoKind, bytes: u64) {
        tokio::time::sleep(self.reserve_delay(kind, bytes)).await;
    }

    pub fn record(&self, kind: IoKind, bytes: u64, elapsed: Duration, configured_workers: usize) {
        let Ok(mut states) = self.states.lock() else {
            return;
        };
        let state = states
            .entry(kind)
            .or_insert_with(|| IoState::new(configured_workers.max(1)));
        state.samples = state.samples.saturating_add(1);
        let latency = elapsed.as_secs_f64() * 1000.0;
        let throughput = bytes as f64 / elapsed.as_secs_f64().max(0.000_001);
        if state.samples == 1 {
            state.latency_ms = latency;
            state.throughput_bps = throughput;
        } else {
            state.latency_ms = state.latency_ms * 0.75 + latency * 0.25;
            state.throughput_bps = state.throughput_bps * 0.75 + throughput * 0.25;
        }
        let profile_cap = if kind == IoKind::Source {
            match self.source_profile.as_str() {
                "rotational" => 2,
                "remote" => 4,
                _ => configured_workers.max(1),
            }
        } else {
            configured_workers.max(1)
        };
        let maximum = configured_workers.max(1).min(profile_cap);
        state.recommended_workers = state.recommended_workers.min(maximum);
        if !self.adaptive || state.samples < 8 || state.samples % 8 != 0 {
            return;
        }
        let target = Self::target_latency(self, kind).max(1) as f64;
        if state.latency_ms > target {
            state.recommended_workers = (state.recommended_workers * 3 / 4)
                .max(self.minimum_workers)
                .min(maximum);
        } else if state.latency_ms < target / 4.0 && state.samples % 32 == 0 {
            state.recommended_workers = (state.recommended_workers + 1).min(maximum);
        }
    }

    pub fn recommended_workers(&self, kind: IoKind, configured_workers: usize) -> usize {
        let configured = configured_workers.max(1);
        let profile_cap = if kind == IoKind::Source {
            match self.source_profile.as_str() {
                "rotational" => 2,
                "remote" => 4,
                _ => configured,
            }
        } else {
            configured
        };
        let maximum = configured.min(profile_cap);
        if !self.adaptive {
            return maximum;
        }
        self.states
            .lock()
            .ok()
            .and_then(|states| states.get(&kind).map(|state| state.recommended_workers))
            .unwrap_or(maximum)
            .clamp(self.minimum_workers, maximum)
    }

    pub fn measured_latency_ms(&self, kind: IoKind) -> Option<f64> {
        self.states
            .lock()
            .ok()
            .and_then(|states| states.get(&kind).map(|state| state.latency_ms))
    }

    pub fn measured_throughput_bps(&self, kind: IoKind) -> Option<f64> {
        self.states
            .lock()
            .ok()
            .and_then(|states| states.get(&kind).map(|state| state.throughput_bps))
    }
}

pub struct ControlledReader<R> {
    inner: R,
    controller: Arc<IoController>,
    kind: IoKind,
    workers: usize,
}

impl<R: Read> ControlledReader<R> {
    pub fn new(inner: R, controller: Arc<IoController>, kind: IoKind, workers: usize) -> Self {
        Self {
            inner,
            controller,
            kind,
            workers,
        }
    }
}

impl<R: Read> Read for ControlledReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.controller.reserve_sync(self.kind, buffer.len() as u64);
        let started = Instant::now();
        let read = self.inner.read(buffer)?;
        self.controller
            .record(self.kind, read as u64, started.elapsed(), self.workers);
        Ok(read)
    }
}

pub struct ControlledWriter<W> {
    inner: W,
    controller: Arc<IoController>,
    workers: usize,
}

impl<W: Write> ControlledWriter<W> {
    pub fn new(inner: W, controller: Arc<IoController>, workers: usize) -> Self {
        Self {
            inner,
            controller,
            workers,
        }
    }
}

impl<W: Write> Write for ControlledWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.controller
            .reserve_sync(IoKind::Scratch, buffer.len() as u64);
        let started = Instant::now();
        let written = self.inner.write(buffer)?;
        self.controller.record(
            IoKind::Scratch,
            written as u64,
            started.elapsed(),
            self.workers,
        );
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
