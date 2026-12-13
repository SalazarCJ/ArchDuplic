//! Configuración persistente en ~/.config/detec-duplicado/config.toml (Linux) o en
//! la carpeta "detec-duplicado-datos" junto al .exe (Windows, modo portable).
//! Si el archivo no existe se crea con los valores por defecto la primera vez.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Raíces que se recorren en el escaneo completo.
    pub roots: Vec<PathBuf>,
    /// Rutas que nunca se recorren (sistemas de archivos virtuales, contenedores...).
    pub exclude: Vec<PathBuf>,
    /// Rutas vigiladas en tiempo real con inotify (zonas donde aparece malware o descargas).
    pub watch: Vec<PathBuf>,
    /// Tamaño mínimo (bytes) para reportar un grupo de archivos duplicados.
    pub min_duplicate_size: u64,
    /// Tamaño total mínimo (bytes) para reportar carpetas duplicadas.
    pub min_folder_size: u64,
    /// Días sin acceso ni modificación para considerar un archivo "poco usado".
    pub unused_days: u64,
    /// Tamaño mínimo (bytes) para reportar un archivo poco usado.
    pub unused_min_size: u64,
    /// Puntuación mínima (0-100) para reportar un archivo como sospechoso.
    pub suspicious_min_score: u32,
    /// Horas entre escaneos completos automáticos.
    pub rescan_hours: u64,
    /// Puerto del dashboard (solo escucha en 127.0.0.1).
    pub port: u16,
    /// Abrir el dashboard en el navegador al iniciar sesión.
    pub open_dashboard_on_login: bool,
    /// Máximo de elementos por sección guardados en el reporte.
    pub max_items: usize,
    /// Archivo opcional con hashes SHA-256 de malware conocido (uno por línea).
    pub malware_hashes_file: Option<PathBuf>,
}

impl Default for Config {
    #[cfg(windows)]
    fn default() -> Self {
        let d = crate::platform::win_dirs();
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"));
        let mut watch: Vec<PathBuf> = vec![
            d.temp.clone(),
            d.appdata
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            d.program_data
                .join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
        ];
        for dir in [dirs::download_dir(), dirs::desktop_dir()]
            .into_iter()
            .flatten()
        {
            if !watch.contains(&dir) {
                watch.push(dir);
            }
        }
        let mut exclude = Vec::new();
        for drive in crate::platform::fixed_drives() {
            exclude.push(drive.join("System Volume Information"));
            exclude.push(drive.join("$WinREAgent"));
            for f in [
                "pagefile.sys",
                "hiberfil.sys",
                "swapfile.sys",
                "DumpStack.log.tmp",
            ] {
                exclude.push(drive.join(f));
            }
        }
        // WinSxS está lleno de enlaces duros a archivos de System32: solo produciría ruido.
        exclude.push(d.windows.join("WinSxS"));
        exclude.push(d.windows.join("Installer"));
        exclude.push(home.join(r"AppData\Local\Packages"));
        Config {
            roots: crate::platform::fixed_drives(),
            exclude,
            watch,
            ..Config::common()
        }
    }

    #[cfg(not(windows))]
    fn default() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"));
        let mut watch: Vec<PathBuf> = vec![
            "/tmp".into(),
            "/var/tmp".into(),
            "/dev/shm".into(),
            "/usr/local/bin".into(),
            "/etc/systemd/system".into(),
            "/etc/cron.d".into(),
        ];
        for sub in [
            "Downloads",
            "Descargas",
            "Desktop",
            "Escritorio",
            ".config/autostart",
            ".config/systemd/user",
            ".local/bin",
        ] {
            watch.push(home.join(sub));
        }
        Config {
            roots: vec!["/".into()],
            exclude: vec![
                "/proc".into(),
                "/sys".into(),
                "/dev".into(),
                "/run".into(),
                "/mnt".into(),
                "/media".into(),
                "/lost+found".into(),
                "/.snapshots".into(),
                "/var/lib/docker".into(),
                "/var/lib/containers".into(),
                "/var/lib/flatpak/repo".into(),
                home.join(".local/share/containers"),
            ],
            watch,
            ..Config::common()
        }
    }
}

impl Config {
    /// Umbrales comunes a todos los sistemas.
    fn common() -> Config {
        Config {
            roots: Vec::new(),
            exclude: Vec::new(),
            watch: Vec::new(),
            min_duplicate_size: 1024 * 1024,
            min_folder_size: 1024 * 1024,
            unused_days: 365,
            unused_min_size: 100 * 1024 * 1024,
            suspicious_min_score: 30,
            rescan_hours: 12,
            port: 7878,
            open_dashboard_on_login: true,
            max_items: 1000,
            malware_hashes_file: None,
        }
    }
}

/// Windows (portable): todo se guarda en "detec-duplicado-datos" junto al .exe,
/// así la herramienta funciona desde un USB sin instalar nada. Si esa carpeta
/// no se puede crear (p. ej. el .exe está en Archivos de programa), usa %APPDATA%.
#[cfg(windows)]
fn portable_dir() -> PathBuf {
    static D: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        if let Some(dir) = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|p| p.join("detec-duplicado-datos")))
        {
            if std::fs::create_dir_all(&dir).is_ok() {
                let probe = dir.join(".escritura");
                if std::fs::write(&probe, b"").is_ok() {
                    let _ = std::fs::remove_file(probe);
                    return dir;
                }
            }
        }
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("detec-duplicado")
    })
    .clone()
}

pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        portable_dir()
    }
    #[cfg(not(windows))]
    {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("/etc"))
            .join("detec-duplicado")
    }
}

pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        portable_dir()
    }
    #[cfg(not(windows))]
    {
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("/var/lib"))
            .join("detec-duplicado")
    }
}

impl Config {
    pub fn path() -> PathBuf {
        config_dir().join("config.toml")
    }

    /// Carga la configuración; si no existe la escribe con valores por defecto.
    pub fn load() -> Result<Config> {
        let path = Self::path();
        if path.exists() {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("leyendo {}", path.display()))?;
            let cfg: Config = toml::from_str(&text)
                .with_context(|| format!("TOML inválido en {}", path.display()))?;
            Ok(cfg)
        } else {
            let cfg = Config::default();
            std::fs::create_dir_all(config_dir())?;
            std::fs::write(&path, toml::to_string_pretty(&cfg)?)?;
            Ok(cfg)
        }
    }

    pub fn is_excluded(&self, p: &Path) -> bool {
        crate::platform::under_any(p, &self.exclude) || crate::platform::under(p, &data_dir())
    }
}
