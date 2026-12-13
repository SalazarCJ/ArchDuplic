//! Servicio permanente: escaneos completos periódicos, vigilancia en tiempo
//! real (inotify en Linux, ReadDirectoryChangesW en Windows) y difusión de
//! eventos al dashboard.

use crate::config::{Config, data_dir};
use crate::model::*;
use crate::scanner::{self, SizeIndex};
use crate::suspicious::{self, Context};
use anyhow::Result;
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, broadcast};

const RECENT_EVENTS: usize = 200;

pub struct AppState {
    pub cfg: Config,
    pub report: RwLock<Report>,
    pub tx: broadcast::Sender<String>,
    pub recent: Mutex<VecDeque<String>>,
    pub progress: Mutex<Option<LiveEvent>>,
    pub scanning: AtomicBool,
    pub scan_now: Notify,
    pub ignored: Mutex<HashSet<PathBuf>>,
    size_index: Mutex<SizeIndex>,
    ctx: Context,
}

pub fn report_path() -> PathBuf {
    data_dir().join("report.json")
}
fn ignored_path() -> PathBuf {
    data_dir().join("ignored.json")
}

pub fn load_report() -> Option<Report> {
    serde_json::from_slice(&std::fs::read(report_path()).ok()?).ok()
}

pub fn save_report(r: &Report) {
    let _ = std::fs::create_dir_all(data_dir());
    if let Ok(b) = serde_json::to_vec(r) {
        let tmp = report_path().with_extension("tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(tmp, report_path());
        }
    }
}

pub fn load_ignored() -> HashSet<PathBuf> {
    std::fs::read(ignored_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn desktop_notify(title: &str, body: &str, critical: bool) {
    crate::platform::desktop_notify(title, body, critical);
}

impl AppState {
    pub fn emit(&self, ev: LiveEvent) {
        if matches!(ev, LiveEvent::ScanProgress { .. }) {
            *self.progress.lock().unwrap() = Some(ev.clone());
        }
        let Ok(json) = serde_json::to_string(&ev) else {
            return;
        };
        if !matches!(ev, LiveEvent::ScanProgress { .. }) {
            let mut r = self.recent.lock().unwrap();
            r.push_back(json.clone());
            while r.len() > RECENT_EVENTS {
                r.pop_front();
            }
        }
        let _ = self.tx.send(json);
    }

    pub fn ignore(&self, path: PathBuf) {
        let mut ig = self.ignored.lock().unwrap();
        ig.insert(path.clone());
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(ignored_path(), serde_json::to_vec(&*ig).unwrap_or_default());
        drop(ig);
        let mut r = self.report.write().unwrap();
        r.suspicious.retain(|s| s.path != path);
        r.unused.retain(|u| u.path != path);
        for g in r.duplicate_files.iter_mut() {
            g.paths.retain(|p| *p != path);
        }
        r.duplicate_files.retain(|g| g.paths.len() >= 2);
        for g in r.duplicate_folders.iter_mut() {
            g.paths.retain(|p| *p != path);
        }
        r.duplicate_folders.retain(|g| g.paths.len() >= 2);
        save_report(&r);
    }

    /// Analiza en vivo un archivo que acaba de aparecer o cambiar.
    fn inspect_live(&self, path: &Path) {
        if self.ignored.lock().unwrap().contains(path) || self.cfg.is_excluded(path) {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            // Borrado: quitarlo de las listas.
            let mut r = self.report.write().unwrap();
            let before = r.suspicious.len();
            r.suspicious.retain(|s| s.path != path);
            if before != r.suspicious.len() {
                r.totals.suspicious = r.totals.suspicious.saturating_sub(1);
            }
            drop(r);
            self.emit(LiveEvent::FileActivity {
                at: chrono::Local::now(),
                path: path.into(),
                kind: "eliminado".into(),
            });
            return;
        };
        if !meta.is_file() {
            return;
        }
        self.emit(LiveEvent::FileActivity {
            at: chrono::Local::now(),
            path: path.into(),
            kind: "creado/modificado".into(),
        });

        if let Some(finding) =
            suspicious::analyze(path, &meta, &self.ctx, self.cfg.suspicious_min_score)
        {
            {
                let mut r = self.report.write().unwrap();
                let existed = r.suspicious.iter().any(|s| s.path == path);
                r.suspicious.retain(|s| s.path != path);
                r.suspicious.insert(0, finding.clone());
                if !existed {
                    r.totals.suspicious += 1;
                    if finding.severity == Severity::Alta {
                        r.totals.suspicious_high += 1;
                    }
                }
            }
            if finding.severity >= Severity::Media {
                let first = finding
                    .reasons
                    .first()
                    .map(|r| r.title.clone())
                    .unwrap_or_default();
                desktop_notify(
                    &format!(
                        "Archivo sospechoso ({:?}, {}/100)",
                        finding.severity, finding.score
                    ),
                    &format!("{}\n{}", path.display(), first),
                    finding.severity == Severity::Alta,
                );
            }
            self.emit(LiveEvent::NewSuspicious {
                at: chrono::Local::now(),
                finding,
            });
        }

        let size = meta.len();
        if size < self.cfg.min_duplicate_size.max(1) {
            return;
        }
        let candidates: Vec<PathBuf> = {
            let mut idx = self.size_index.lock().unwrap();
            let list = idx.entry(size).or_default();
            let c = list
                .iter()
                .filter(|p| p.as_path() != path)
                .take(8)
                .cloned()
                .collect();
            if !list.iter().any(|p| p == path) {
                list.push(path.to_path_buf());
            }
            c
        };
        if candidates.is_empty() {
            return;
        }
        let Some(h) = crate::hashing::hash_file(path) else {
            return;
        };
        for c in candidates {
            if crate::hashing::hash_file(&c) == Some(h) {
                let hex = hex::encode(h);
                {
                    let mut r = self.report.write().unwrap();
                    if let Some(g) = r.duplicate_files.iter_mut().find(|g| g.hash == hex) {
                        if !g.paths.iter().any(|p| p == path) {
                            g.paths.push(path.into());
                            g.wasted += size;
                        }
                    } else {
                        r.duplicate_files.insert(0, DuplicateGroup {
                            hash: hex.clone(),
                            size,
                            paths: vec![c.clone(), path.into()],
                            keep: c.clone(),
                            wasted: size,
                            system_managed: false,
                            explanation: format!(
                                "Detectado en tiempo real: «{}» acaba de aparecer y es idéntico byte a byte a «{}» (mismo hash BLAKE3). Probablemente lo descargaste o copiaste dos veces; una de las copias sobra y ocupa {}.",
                                path.display(), c.display(), human_bytes(size)
                            ),
                        });
                        r.totals.duplicate_groups += 1;
                    }
                    r.totals.duplicate_wasted += size;
                }
                self.emit(LiveEvent::NewDuplicate {
                    at: chrono::Local::now(),
                    path: path.into(),
                    duplicate_of: c,
                    size,
                });
                break;
            }
        }
    }
}

fn start_watcher(state: Arc<AppState>) {
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = match notify::recommended_watcher(tx) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("[watch] no se pudo iniciar la vigilancia en tiempo real: {e}");
                return;
            }
        };
        // Registro carpeta por carpeta (no recursivo): así una subcarpeta sin
        // permiso (p. ej. /tmp/systemd-private-*) no invalida toda la vigilancia.
        const MAX_DIRS_PER_ROOT: usize = 20_000;
        for root in &state.cfg.watch {
            if !root.exists() {
                continue;
            }
            // Windows vigila un árbol entero con un solo identificador, sin el
            // límite de inotify: se registra la raíz de forma recursiva.
            if cfg!(windows) {
                match watcher.watch(root, RecursiveMode::Recursive) {
                    Ok(()) => eprintln!("[watch] vigilando {}", root.display()),
                    Err(e) => eprintln!("[watch] no se pudo vigilar {}: {e}", root.display()),
                }
                continue;
            }
            let mut n = 0;
            for e in walkdir::WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if e.file_type().is_dir()
                    && watcher.watch(e.path(), RecursiveMode::NonRecursive).is_ok()
                {
                    n += 1;
                    if n >= MAX_DIRS_PER_ROOT {
                        break;
                    }
                }
            }
            eprintln!("[watch] vigilando {} ({n} carpetas)", root.display());
        }
        // Debounce: se analiza un archivo cuando lleva 3 s sin cambios
        // (por ejemplo, cuando termina una descarga).
        let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Ok(ev)) => {
                    if matches!(
                        ev.kind,
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                    ) {
                        for p in ev.paths {
                            // Carpeta nueva: también se vigila.
                            if matches!(ev.kind, EventKind::Create(_)) && p.is_dir() {
                                if !cfg!(windows) {
                                    let _ = watcher.watch(&p, RecursiveMode::NonRecursive);
                                }
                                continue;
                            }
                            pending.insert(p, Instant::now());
                        }
                    }
                }
                Ok(Err(e)) => eprintln!("[watch] error: {e}"),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return,
            }
            let ready: Vec<PathBuf> = pending
                .iter()
                .filter(|(_, t)| t.elapsed() >= Duration::from_secs(3))
                .map(|(p, _)| p.clone())
                .collect();
            for p in ready {
                pending.remove(&p);
                state.inspect_live(&p);
            }
        }
    });
}

async fn scan_loop(state: Arc<AppState>) {
    loop {
        state.scanning.store(true, Ordering::SeqCst);
        let st = state.clone();
        let out = tokio::task::spawn_blocking(move || {
            let ignored = st.ignored.lock().unwrap().clone();
            let emit = |ev: LiveEvent| st.emit(ev);
            scanner::run_scan(&st.cfg, &ignored, &emit)
        })
        .await;
        state.scanning.store(false, Ordering::SeqCst);
        *state.progress.lock().unwrap() = None;
        if let Ok(out) = out {
            save_report(&out.report);
            let t = &out.report.totals;
            if t.suspicious_high > 0 {
                desktop_notify(
                    "Escaneo completo: hay archivos de riesgo alto",
                    &format!(
                        "{} sospechosos ({} de riesgo alto). Abre el dashboard: http://127.0.0.1:{}",
                        t.suspicious, t.suspicious_high, state.cfg.port
                    ),
                    true,
                );
            }
            *state.report.write().unwrap() = out.report;
            *state.size_index.lock().unwrap() = out.size_index;
        }
        let wait = Duration::from_secs(state.cfg.rescan_hours.max(1) * 3600);
        tokio::select! {
            _ = tokio::time::sleep(wait) => {},
            _ = state.scan_now.notified() => {},
        }
    }
}

pub async fn run(cfg: Config) -> Result<()> {
    let (tx, _) = broadcast::channel(1024);
    let ctx = Context::new(cfg.malware_hashes_file.as_deref());
    let state = Arc::new(AppState {
        report: RwLock::new(load_report().unwrap_or_default()),
        tx,
        recent: Mutex::new(VecDeque::new()),
        progress: Mutex::new(None),
        scanning: AtomicBool::new(false),
        scan_now: Notify::new(),
        ignored: Mutex::new(load_ignored()),
        size_index: Mutex::new(HashMap::new()),
        ctx,
        cfg,
    });
    #[cfg(windows)]
    {
        let st = state.clone();
        crate::tray::start(state.cfg.port, move || st.scan_now.notify_one());
    }
    start_watcher(state.clone());
    tokio::spawn(scan_loop(state.clone()));
    crate::web::serve(state).await
}
