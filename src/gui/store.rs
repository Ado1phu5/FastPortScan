//! Disk persistence for scan records: one directory per run under `<data>/runs/<id>/`
//! holding `meta.json` (small summary, written frequently) and `result.json`
//! (hosts + events, written at phase milestones and on terminal state).
//!
//! All file writes are atomic (`*.json.tmp` then rename). Callers must build the
//! serializable structs before calling these methods so no scan lock is held
//! during disk I/O.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde_derive::{Deserialize, Serialize};

use super::{HostResult, Scan, ScanEvent, ScanPhase, ScanRequest, ScanStatus};

const SCHEMA_VERSION: u32 = 1;
const MAX_RECORD_ID_LEN: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaFile {
    pub schema_version: u32,
    pub id: String,
    pub title: String,
    pub starred: bool,
    pub status: String,
    pub phase: String,
    pub hosts_total: usize,
    pub hosts_done: usize,
    pub open_ports_total: usize,
    pub ports_scanned: usize,
    pub ports_total: usize,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub command: String,
    pub params: ScanRequest,
}

impl MetaFile {
    pub fn from_scan(scan: &Scan) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            id: scan.id.clone(),
            title: scan.title.clone(),
            starred: scan.starred,
            status: scan.status.as_str().to_owned(),
            phase: scan.phase.as_str().to_owned(),
            hosts_total: scan.hosts_total,
            hosts_done: scan.hosts_done,
            open_ports_total: scan.open_ports_total,
            ports_scanned: scan.ports_scanned.load(Ordering::Relaxed),
            ports_total: scan.ports_total,
            created_at: scan.created_at,
            started_at: scan.started_at,
            finished_at: scan.finished_at,
            duration_ms: scan.duration_ms(),
            error: scan.error.clone(),
            warnings: scan.warnings.clone(),
            command: scan.command.clone(),
            params: scan.params.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviousResult {
    pub finished_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub hosts: Vec<HostResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultFile {
    pub hosts: Vec<HostResult>,
    pub events: Vec<ScanEvent>,
}

impl ResultFile {
    pub fn from_scan(scan: &Scan) -> Self {
        Self {
            hosts: scan.hosts.clone(),
            events: scan.events.iter().cloned().collect(),
        }
    }
}

/// File-backed store with a single global write lock to serialize tmp-file
/// replacement and avoid `.tmp` clobbering between concurrent writers.
pub struct Store {
    root: PathBuf,
    write_lock: Mutex<()>,
    sizes: Mutex<HashMap<String, (u64, u64, u64)>>, // id -> (meta_bytes, result_bytes)
    disk_bytes: AtomicU64,
    pub max_unstarred: usize,
    pub max_disk_bytes: u64,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RECORD_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().map_or("data", |n| n.to_str().unwrap_or("data"))
    ));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
    }
    fs::rename(&tmp, path)
}

impl Store {
    pub fn new(root: PathBuf, max_unstarred: usize, max_disk_mb: u64) -> io::Result<Self> {
        fs::create_dir_all(root.join("runs"))?;
        let store = Self {
            root,
            write_lock: Mutex::new(()),
            sizes: Mutex::new(HashMap::new()),
            disk_bytes: AtomicU64::new(0),
            max_unstarred: max_unstarred.max(1),
            max_disk_bytes: max_disk_mb.saturating_mul(1024 * 1024),
        };
        // Recover exact sizes and remove stale .tmp files from hard kills.
        {
        let mut sizes = store.sizes.lock().unwrap_or_else(|p| p.into_inner());
        if let Ok(entries) = fs::read_dir(store.runs_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(id) = path.file_name().and_then(|s| s.to_str()).map(str::to_owned) else {
                    continue;
                };
                if !valid_id(&id) {
                    continue;
                }
                let mut m_size = 0u64;
                let mut r_size = 0u64;
                let mut p_size = 0u64;
                if let Ok(files) = fs::read_dir(&path) {
                    for f in files.flatten() {
                        let name = f.file_name().to_string_lossy().into_owned();
                        let fsize = f.metadata().map(|m| m.len()).unwrap_or(0);
                        if name.ends_with(".tmp") {
                            let _ = fs::remove_file(f.path());
                        } else if name == "meta.json" {
                            m_size = fsize;
                        } else if name == "result.json" {
                            r_size = fsize;
                        } else if name == "prev_result.json" {
                            p_size = fsize;
                        }
                    }
                }
                sizes.insert(id, (m_size, r_size, p_size));
            }
        }
        store.recompute_disk_bytes(&sizes);
        }
        Ok(store)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    fn run_dir(&self, id: &str) -> io::Result<PathBuf> {
        if !valid_id(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid run id {id:?}"),
            ));
        }
        Ok(self.runs_dir().join(id))
    }

    fn recompute_disk_bytes(&self, sizes: &HashMap<String, (u64, u64, u64)>) {
        let total: u64 = sizes.values().map(|(a, b, c)| a.saturating_add(*b).saturating_add(*c)).sum();
        self.disk_bytes.store(total, Ordering::Relaxed);
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes.load(Ordering::Relaxed)
    }

    pub fn run_size(&self, id: &str) -> u64 {
        self.sizes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .map_or(0, |(a, b, c)| a.saturating_add(*b).saturating_add(*c))
    }

    pub fn save_meta_file(&self, meta: &MetaFile) -> io::Result<()> {
        if !valid_id(&meta.id) {
            return Ok(());
        }
        let bytes = serde_json::to_vec(meta).map_err(io::Error::other)?;
        let len = bytes.len() as u64;
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let dir = self.run_dir(&meta.id)?;
        fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("meta.json"), &bytes)?;
        let mut sizes = self.sizes.lock().unwrap_or_else(|p| p.into_inner());
        let entry = sizes.entry(meta.id.clone()).or_insert((0, 0, 0));
        entry.0 = len;
        self.recompute_disk_bytes(&sizes);
        Ok(())
    }

    pub fn save_result_file(&self, id: &str, result: &ResultFile) -> io::Result<()> {
        if !valid_id(id) {
            return Ok(());
        }
        let bytes = serde_json::to_vec(result).map_err(io::Error::other)?;
        let len = bytes.len() as u64;
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let dir = self.run_dir(id)?;
        fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("result.json"), &bytes)?;
        let mut sizes = self.sizes.lock().unwrap_or_else(|p| p.into_inner());
        let entry = sizes.entry(id.to_owned()).or_insert((0, 0, 0));
        entry.1 = len;
        self.recompute_disk_bytes(&sizes);
        Ok(())
    }

    fn prev_path(&self, id: &str) -> io::Result<PathBuf> {
        Ok(self.run_dir(id)?.join("prev_result.json"))
    }

    pub fn save_previous(&self, id: &str, prev: &PreviousResult) -> io::Result<()> {
        let bytes = serde_json::to_vec(prev).map_err(io::Error::other)?;
        let len = bytes.len() as u64;
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let dir = self.run_dir(id)?;
        fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("prev_result.json"), &bytes)?;
        let mut sizes = self.sizes.lock().unwrap_or_else(|p| p.into_inner());
        let entry = sizes.entry(id.to_owned()).or_insert((0, 0, 0));
        entry.2 = len;
        self.recompute_disk_bytes(&sizes);
        Ok(())
    }

    pub fn load_previous(&self, id: &str) -> io::Result<PreviousResult> {
        let bytes = fs::read(self.prev_path(id)?)?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    pub fn has_previous(&self, id: &str) -> bool {
        self.prev_path(id).map(|p| p.is_file()).unwrap_or(false)
    }

    /// Ensures at least an empty result.json exists (e.g. after restart).
    pub fn ensure_result_file(&self, scan: &Scan) -> io::Result<()> {
        let dir = self.run_dir(&scan.id)?;
        if dir.join("result.json").is_file() {
            return Ok(());
        }
        self.save_result_file(&scan.id, &ResultFile::from_scan(scan))
    }

    pub fn delete_run(&self, id: &str) {
        if let Ok(dir) = self.run_dir(id) {
            let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
            let _ = fs::remove_dir_all(&dir);
            let mut sizes = self.sizes.lock().unwrap_or_else(|p| p.into_inner());
            sizes.remove(id);
            self.recompute_disk_bytes(&sizes);
        }
    }

    /// Loads all valid meta.json files found on disk.
    pub fn load_metas(&self) -> Vec<MetaFile> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir(self.runs_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let meta_path = path.join("meta.json");
                if let Ok(bytes) = fs::read(&meta_path) {
                    if let Ok(meta) = serde_json::from_slice::<MetaFile>(&bytes) {
                        if valid_id(&meta.id) {
                            out.push(meta);
                        }
                    }
                }
            }
        }
        out.sort_by_key(|m| m.created_at);
        out
    }

    pub fn load_result(&self, id: &str) -> io::Result<ResultFile> {
        let dir = self.run_dir(id)?;
        let bytes = fs::read(dir.join("result.json"))?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    /// Eagerly loads results up to `max_bytes` on startup so normal details and
    /// port lookups need no extra disk read.
    pub fn load_result_if_small(&self, id: &str, max_bytes: u64) -> Option<ResultFile> {
        let dir = self.run_dir(id).ok()?;
        let path = dir.join("result.json");
        let len = fs::metadata(&path).ok()?.len();
        if len > max_bytes {
            return None;
        }
        self.load_result(id).ok()
    }

    /// Rebuilds a `Scan` from persisted files. Active statuses from a previous
    /// process lifetime become `failed` with a restart explanation.
    pub fn into_scan(&self, meta: MetaFile) -> Scan {
        let mut scan = Scan::new(meta.id.clone(), meta.command);
        scan.title = meta.title;
        scan.starred = meta.starred;
        scan.created_at = meta.created_at;
        scan.params = meta.params;
        scan.status = ScanStatus::from_label(&meta.status).unwrap_or(ScanStatus::Failed);
        scan.phase = ScanPhase::from_label(&meta.phase).unwrap_or(ScanPhase::Done);
        scan.hosts_total = meta.hosts_total;
        scan.hosts_done = meta.hosts_done;
        scan.open_ports_total = meta.open_ports_total;
        scan.ports_scanned = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(
            meta.ports_scanned,
        ));
        scan.ports_total = meta.ports_total;
        scan.started_at = meta.started_at;
        scan.finished_at = meta.finished_at;
        scan.error = meta.error;
        scan.warnings = meta.warnings;

        if matches!(scan.status, ScanStatus::Queued | ScanStatus::Running) {
            scan.status = ScanStatus::Failed;
            scan.phase = ScanPhase::Done;
            scan.error = Some("服务重启导致任务中断".to_owned());
            scan.finished_at = Some(super::now_ms());
            scan.add_event("error", "服务重启导致任务中断，本次任务已标记失败。");
        }

        scan.has_previous = self.has_previous(&scan.id);
        scan.result_loaded = false;
        if let Some(result) = self.load_result_if_small(&scan.id, 16 * 1024 * 1024) {
            for (index, host) in result.hosts.into_iter().enumerate() {
                scan.host_index.insert(host.ip.clone(), index);
                scan.hosts.push(host);
            }
            scan.events = result.events.into();
            scan.result_loaded = true;
        } else {
            // Ensure a result file exists so later lazy loads always succeed.
            let _ = self.ensure_result_file(&scan);
            scan.result_loaded = true;
        }
        scan.version = scan.version.max(1);
        for host in &mut scan.hosts {
            if host.version == 0 {
                host.version = 1;
            }
        }
        scan
    }
}
