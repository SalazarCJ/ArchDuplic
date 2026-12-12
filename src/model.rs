//! Tipos del reporte. Se serializan a JSON para el dashboard y para
//! ~/.local/share/detec-duplicado/report.json (lo que se muestra al iniciar sesión).

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub generated_at: Option<DateTime<Local>>,
    pub scan_seconds: f64,
    pub stats: Stats,
    pub duplicate_files: Vec<DuplicateGroup>,
    pub duplicate_folders: Vec<DuplicateFolderGroup>,
    pub suspicious: Vec<SuspiciousFile>,
    pub unused: Vec<UnusedFile>,
    pub reclaimable: Vec<ReclaimableLocation>,
    /// Totales reales (las listas pueden estar recortadas a `max_items`).
    pub totals: Totals,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub unreadable: u64,
    pub hashed_files: u64,
    pub hashed_bytes: u64,
    pub running_as_root: bool,
    /// "linux" o "windows": el dashboard adapta algunos textos.
    #[serde(default)]
    pub platform: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Totals {
    pub duplicate_groups: usize,
    pub duplicate_wasted: u64,
    pub folder_groups: usize,
    pub folder_wasted: u64,
    pub suspicious: usize,
    pub suspicious_high: usize,
    pub unused: usize,
    pub unused_bytes: u64,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash: String,
    pub size: u64,
    pub paths: Vec<PathBuf>,
    /// Ruta sugerida para conservar.
    pub keep: PathBuf,
    pub wasted: u64,
    pub system_managed: bool,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFolderGroup {
    pub hash: String,
    pub paths: Vec<PathBuf>,
    pub total_size: u64,
    pub file_count: u64,
    pub wasted: u64,
    pub system_managed: bool,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Baja,
    Media,
    Alta,
}

impl Severity {
    pub fn from_score(score: u32) -> Severity {
        match score {
            70.. => Severity::Alta,
            40..=69 => Severity::Media,
            _ => Severity::Baja,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    pub title: String,
    pub explanation: String,
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousFile {
    pub path: PathBuf,
    pub score: u32,
    pub severity: Severity,
    pub size: u64,
    pub modified: Option<DateTime<Local>>,
    pub reasons: Vec<Reason>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnusedFile {
    pub path: PathBuf,
    pub size: u64,
    pub last_used: Option<DateTime<Local>>,
    pub days_idle: u64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReclaimableLocation {
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
    pub files: u64,
    pub explanation: String,
    pub suggestion: String,
}

/// Evento en tiempo real enviado al dashboard por SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    ScanProgress {
        phase: String,
        files: u64,
        bytes: u64,
        detail: String,
    },
    ScanFinished {
        seconds: f64,
    },
    NewSuspicious {
        at: DateTime<Local>,
        finding: SuspiciousFile,
    },
    NewDuplicate {
        at: DateTime<Local>,
        path: PathBuf,
        duplicate_of: PathBuf,
        size: u64,
    },
    FileActivity {
        at: DateTime<Local>,
        path: PathBuf,
        kind: String,
    },
}

pub fn human_bytes(b: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

pub fn to_local(t: std::time::SystemTime) -> DateTime<Local> {
    DateTime::<Local>::from(t)
}
