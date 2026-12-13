//! Todo lo que cambia entre Linux y Windows: metadatos de archivos, rutas del
//! sistema, privilegios, notificaciones de escritorio y la consola.

use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(windows)]
pub const OS: &str = "windows";
#[cfg(not(windows))]
pub const OS: &str = "linux";

/// Segundos Unix de la última modificación.
pub fn mtime(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime()
    }
    #[cfg(not(unix))]
    {
        secs(meta.modified().ok())
    }
}

/// Segundos Unix del último acceso (si el sistema no lo registra, la modificación).
pub fn atime(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.atime()
    }
    #[cfg(not(unix))]
    {
        secs(meta.accessed().ok()).max(mtime(meta))
    }
}

#[cfg(not(unix))]
fn secs(t: Option<std::time::SystemTime>) -> i64 {
    t.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Identidad física del archivo (dispositivo, inodo), para no contar dos veces
/// los enlaces duros. `None` si el sistema no la expone sin abrir el archivo.
pub fn file_id(meta: &Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Atributos de un archivo que usa la heurística de sospechosos.
pub struct Perms {
    /// Se puede ejecutar (bit x en Linux; extensión ejecutable en Windows).
    pub exec: bool,
    pub setuid: bool,
    pub setgid: bool,
    pub world_writable: bool,
    /// Oculto por atributo (Windows). En Linux lo decide el nombre.
    pub hidden_attr: bool,
    pub uid: u32,
}

/// Extensiones que Windows ejecuta directamente al hacer doble clic.
#[cfg(windows)]
pub const WIN_EXEC_EXT: [&str; 14] = [
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "ps1", "msi",
];

pub fn perms(path: &Path, meta: &Metadata) -> Perms {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _ = path;
        let mode = meta.permissions().mode();
        Perms {
            exec: mode & 0o111 != 0,
            setuid: mode & 0o4000 != 0,
            setgid: mode & 0o2000 != 0,
            world_writable: mode & 0o002 != 0,
            hidden_attr: false,
            uid: meta.uid(),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        Perms {
            exec: WIN_EXEC_EXT.contains(&ext.as_str()),
            setuid: false,
            setgid: false,
            world_writable: false,
            hidden_attr: meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0,
            uid: 0,
        }
    }
}

/// Texto de la ruta con '/' como separador, para buscar fragmentos como
/// "/node_modules/" igual en Linux y en Windows.
pub fn norm(p: &Path) -> String {
    let s = p.to_string_lossy();
    if cfg!(windows) {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    }
}

/// Ruta absoluta y sin enlaces. En Windows quita el prefijo `\\?\` que añade
/// canonicalize, para que las rutas se vean normales y coincidan con la configuración.
pub fn canonical(p: &Path) -> PathBuf {
    let c = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    if cfg!(windows) {
        let s = c.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    c
}

/// El ejecutable de esta herramienta: contiene todos los patrones que busca,
/// así que nunca se analiza a sí mismo.
pub fn self_exe() -> Option<&'static Path> {
    static E: OnceLock<Option<PathBuf>> = OnceLock::new();
    E.get_or_init(|| std::env::current_exe().ok().map(|e| canonical(&e)))
        .as_deref()
}

/// `p` está dentro de `base`. En Windows sin distinguir mayúsculas.
pub fn under(p: &Path, base: &Path) -> bool {
    under_any(p, std::slice::from_ref(&base.to_path_buf()))
}

pub fn under_any(p: &Path, bases: &[PathBuf]) -> bool {
    if cfg!(windows) {
        let p = norm(p).to_lowercase();
        bases.iter().any(|b| {
            let b = norm(b).to_lowercase();
            let b = b.trim_end_matches('/');
            p == b || (p.len() > b.len() && p.starts_with(b) && p.as_bytes()[b.len()] == b'/')
        })
    } else {
        bases.iter().any(|b| p.starts_with(b))
    }
}

#[cfg(windows)]
fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Carpetas de Windows conocidas (`%SystemRoot%`, `%ProgramFiles%`…).
#[cfg(windows)]
pub struct WinDirs {
    pub windows: PathBuf,
    pub program_files: Vec<PathBuf>,
    pub program_data: PathBuf,
    pub temp: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
}

#[cfg(windows)]
pub fn win_dirs() -> &'static WinDirs {
    static D: OnceLock<WinDirs> = OnceLock::new();
    D.get_or_init(|| {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"));
        let windows = env_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let mut program_files =
            vec![env_path("ProgramFiles").unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))];
        if let Some(p) = env_path("ProgramFiles(x86)") {
            program_files.push(p);
        }
        let local_appdata = env_path("LOCALAPPDATA").unwrap_or_else(|| home.join(r"AppData\Local"));
        WinDirs {
            program_data: env_path("ProgramData")
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")),
            temp: env_path("TEMP").unwrap_or_else(|| local_appdata.join("Temp")),
            appdata: env_path("APPDATA").unwrap_or_else(|| home.join(r"AppData\Roaming")),
            local_appdata,
            windows,
            program_files,
        }
    })
}

/// Rutas instaladas y gestionadas por el sistema o por paquetes: los duplicados
/// ahí no se deben tocar a mano y no cuentan como "poco usados".
pub fn system_prefixes() -> &'static [PathBuf] {
    static P: OnceLock<Vec<PathBuf>> = OnceLock::new();
    P.get_or_init(|| {
        #[cfg(windows)]
        {
            let d = win_dirs();
            let mut v = vec![d.windows.clone(), d.program_data.clone()];
            v.extend(d.program_files.iter().cloned());
            v
        }
        #[cfg(not(windows))]
        {
            [
                "/usr",
                "/opt",
                "/etc",
                "/boot",
                "/var/lib/pacman",
                "/var/lib/flatpak",
                "/lib",
            ]
            .iter()
            .map(PathBuf::from)
            .collect()
        }
    })
}

pub fn is_system(p: &Path) -> bool {
    under_any(p, system_prefixes())
}

/// El proceso corre como root (Linux) o como administrador (Windows).
pub fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .map(|m| m.uid() == 0)
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn IsUserAnAdmin() -> i32;
        }
        unsafe { IsUserAnAdmin() != 0 }
    }
}

/// Unidades de disco fijas (C:\, D:\…); excluye USB, red y lectores ópticos.
#[cfg(windows)]
pub fn fixed_drives() -> Vec<PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        if unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED {
            out.push(PathBuf::from(root));
        }
    }
    if out.is_empty() {
        out.push(PathBuf::from("C:\\"));
    }
    out
}

/// Windows: el .exe no abre ventana de consola (subsistema "windows"). Cuando se
/// usa con un comando desde una terminal (scan, report…), se engancha a la
/// consola de esa terminal para imprimir ahí, con colores ANSI y UTF-8.
pub fn init_console(has_command: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{
            ATTACH_PARENT_PROCESS, AttachConsole, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
            SetConsoleOutputCP,
        };
        if !has_command {
            return;
        }
        unsafe {
            if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
                return;
            }
            SetConsoleOutputCP(65001); // UTF-8: tildes, eñes y símbolos del reporte.
            for n in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                let h = GetStdHandle(n);
                let mut mode = 0u32;
                if !h.is_null() && GetConsoleMode(h, &mut mode) != 0 {
                    SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
        // La terminal ya mostró su prompt al lanzar una aplicación de ventana:
        // un salto de línea separa la salida del prompt.
        println!();
    }
    #[cfg(not(windows))]
    let _ = has_command;
}

/// Notificación de escritorio: notify-send en Linux, globo del icono de la
/// bandeja en Windows.
pub fn desktop_notify(title: &str, body: &str, critical: bool) {
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("notify-send")
            .args([
                "-a",
                "Detec-Duplicado",
                "-i",
                "security-medium",
                "-u",
                if critical { "critical" } else { "normal" },
                title,
                body,
            ])
            .spawn();
    }
    #[cfg(windows)]
    crate::tray::notify(title, body, critical);
}

/// Windows: arranque automático al iniciar sesión (valor en la clave Run del
/// usuario; no necesita permisos de administrador).
#[cfg(windows)]
mod autostart {
    use anyhow::{Result, bail};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegSetValueExW,
    };

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "Detec-Duplicado";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open() -> Result<HKEY> {
        let mut key: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY).as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut key,
            )
        };
        if rc != 0 {
            bail!("no se pudo abrir la clave de inicio del registro (código {rc})");
        }
        Ok(key)
    }

    pub fn set(command: &str) -> Result<()> {
        let key = open()?;
        let data = wide(command);
        let rc = unsafe {
            RegSetValueExW(
                key,
                wide(VALUE).as_ptr(),
                0,
                REG_SZ,
                data.as_ptr() as *const u8,
                (data.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc != 0 {
            bail!("no se pudo registrar el arranque automático (código {rc})");
        }
        Ok(())
    }

    pub fn remove() {
        if let Ok(key) = open() {
            unsafe {
                RegDeleteValueW(key, wide(VALUE).as_ptr());
                RegCloseKey(key);
            }
        }
    }
}

/// Comando que arranca la herramienta en segundo plano desde este mismo .exe.
#[cfg(windows)]
pub fn autostart_command() -> anyhow::Result<String> {
    let me = self_exe().ok_or_else(|| anyhow::anyhow!("no se encontró la ruta del ejecutable"))?;
    Ok(format!("\"{}\" daemon --segundo-plano", me.display()))
}

#[cfg(windows)]
pub fn enable_autostart() -> anyhow::Result<()> {
    autostart::set(&autostart_command()?)
}

#[cfg(windows)]
pub fn disable_autostart() {
    autostart::remove()
}
