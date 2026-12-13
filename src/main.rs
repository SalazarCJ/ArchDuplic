// En Windows es una aplicación de ventana: no abre una terminal al hacer doble
// clic. Los comandos de consola se enganchan a la terminal que los lanzó.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod config;
mod daemon;
mod hashing;
mod model;
mod opener;
#[cfg(not(windows))]
mod pacman;
mod platform;
mod scanner;
mod suspicious;
mod textreport;
#[cfg(windows)]
mod tray;
mod web;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use config::Config;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "detec-duplicado",
    version,
    about = "Detecta archivos y carpetas duplicados, sospechosos y poco usados en todo el sistema"
)]
struct Cli {
    /// Sin comando (p. ej. doble clic en el .exe): abre el dashboard, arrancando el servicio si no está activo.
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Servicio permanente: escaneo periódico + vigilancia en tiempo real + dashboard web.
    Daemon {
        /// Arranque automático: sin ventana de consola, con el resumen al iniciar sesión (Windows).
        #[arg(long)]
        segundo_plano: bool,
    },
    /// Escaneo único; guarda el reporte y lo imprime en la terminal.
    Scan {
        /// Raíces a escanear (por defecto las de la configuración, normalmente "/").
        paths: Vec<PathBuf>,
        /// Elementos mostrados por sección.
        #[arg(short, long, default_value_t = 10)]
        top: usize,
    },
    /// Imprime el último reporte guardado.
    Report {
        #[arg(short, long, default_value_t = 10)]
        top: usize,
    },
    /// Muestra el resumen del último reporte (se ejecuta al iniciar sesión).
    Notify,
    /// Activa el arranque automático con tu sesión (Linux: servicios de systemd del usuario; Windows: inicio de sesión).
    Install,
    /// Desactiva el arranque automático.
    Uninstall,
}

#[tokio::main]
async fn main() -> Result<()> {
    platform::init_console(std::env::args_os().len() > 1);
    let cli = Cli::parse();
    let Some(cmd) = cli.cmd else {
        return open_or_start(Config::load()?).await;
    };
    match cmd {
        Cmd::Daemon { segundo_plano } => {
            let cfg = Config::load()?;
            if segundo_plano && cfg!(windows) {
                tokio::spawn(notify_login(cfg.clone()));
            }
            daemon::run(cfg).await
        }
        Cmd::Scan { paths, top } => {
            let mut cfg = Config::load()?;
            if !paths.is_empty() {
                cfg.roots = paths.iter().map(|p| platform::canonical(p)).collect();
            }
            let ignored = daemon::load_ignored();
            let out = tokio::task::spawn_blocking(move || {
                let emit = |ev: model::LiveEvent| {
                    if let model::LiveEvent::ScanProgress { phase, files, .. } = ev {
                        eprint!("\r\x1b[2K{phase}… {files}");
                    }
                };
                scanner::run_scan(&cfg, &ignored, &emit)
            })
            .await?;
            eprintln!();
            daemon::save_report(&out.report);
            textreport::print(&out.report, top);
            Ok(())
        }
        Cmd::Report { top } => {
            let r = daemon::load_report().context(
                "Todavía no hay reporte. Ejecuta 'detec-duplicado scan' o inicia el servicio.",
            )?;
            textreport::print(&r, top);
            Ok(())
        }
        Cmd::Notify => notify_login(Config::load()?).await,
        Cmd::Install => install(),
        Cmd::Uninstall => uninstall(),
    }
}

async fn dashboard_up(port: u16) -> bool {
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_ok()
}

/// Doble clic en el ejecutable: si el servicio ya corre, abre el dashboard; si
/// no, lo arranca en esta ventana y abre el dashboard cuando esté listo.
async fn open_or_start(cfg: Config) -> Result<()> {
    let url = format!("http://127.0.0.1:{}", cfg.port);
    if dashboard_up(cfg.port).await {
        println!("Detec-Duplicado ya está en marcha. Abriendo el dashboard: {url}");
        opener::open_url(&url);
        return Ok(());
    }
    // Windows: queda funcionando en segundo plano (icono junto al reloj) y se
    // registra para arrancar solo al iniciar sesión, como un servicio.
    #[cfg(windows)]
    {
        let autostart = platform::enable_autostart();
        let port = cfg.port;
        tokio::spawn(async move {
            for _ in 0..60 {
                if dashboard_up(port).await {
                    opener::open_url(&format!("http://127.0.0.1:{port}"));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        platform::desktop_notify(
            "Detec-Duplicado está funcionando",
            &match autostart {
                Ok(()) => "Sigue vigilando en segundo plano: lo encontrarás en el icono junto al reloj y arrancará solo cada vez que inicies Windows.".to_string(),
                Err(e) => format!("Sigue vigilando en segundo plano (icono junto al reloj), pero no se pudo activar el arranque automático: {e}"),
            },
            false,
        );
        return daemon::run(cfg).await;
    }
    #[allow(unreachable_code)]
    {
        println!("Detec-Duplicado");
        println!("  Dashboard:      {url}");
        println!("  Configuración:  {}", Config::path().display());
        println!("  Datos:          {}", config::data_dir().display());
        println!();
        println!(
            "El primer escaneo del disco puede tardar varios minutos; el progreso se ve en el dashboard."
        );
        println!(
            "Cierra esta ventana para detener la herramienta. Para que arranque sola al iniciar sesión,"
        );
        println!("ejecuta: detec-duplicado install");
        println!();
        let port = cfg.port;
        tokio::spawn(async move {
            for _ in 0..60 {
                if dashboard_up(port).await {
                    opener::open_url(&format!("http://127.0.0.1:{port}"));
                    return;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        daemon::run(cfg).await
    }
}

async fn notify_login(cfg: Config) -> Result<()> {
    let (title, body, critical) = match daemon::load_report() {
        Some(r) => {
            let t = &r.totals;
            let when = r
                .generated_at
                .map(|d| d.format("%d/%m/%Y %H:%M").to_string())
                .unwrap_or_default();
            (
                if t.suspicious_high > 0 {
                    "⚠ Reporte del sistema: revisa archivos de riesgo alto"
                } else {
                    "Reporte del sistema"
                }
                .to_string(),
                format!(
                    "Último escaneo: {when}\n• {} archivos sospechosos ({} de riesgo alto)\n• {} grupos de archivos duplicados ({})\n• {} carpetas duplicadas ({})\n• {} archivos poco usados ({})\n• Espacio recuperable en cachés: {}\nDashboard: http://127.0.0.1:{}",
                    t.suspicious,
                    t.suspicious_high,
                    t.duplicate_groups,
                    model::human_bytes(t.duplicate_wasted),
                    t.folder_groups,
                    model::human_bytes(t.folder_wasted),
                    t.unused,
                    model::human_bytes(t.unused_bytes),
                    model::human_bytes(t.reclaimable_bytes),
                    cfg.port
                ),
                t.suspicious_high > 0,
            )
        }
        None => (
            "Detec-Duplicado".into(),
            format!(
                "Se está realizando el primer escaneo del sistema. Sigue el progreso en http://127.0.0.1:{}",
                cfg.port
            ),
            false,
        ),
    };
    daemon::desktop_notify(&title, &body, critical);
    if cfg.open_dashboard_on_login {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            if tokio::net::TcpStream::connect(("127.0.0.1", cfg.port))
                .await
                .is_ok()
            {
                opener::open_url(&format!("http://127.0.0.1:{}", cfg.port));
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Ok(())
}

/// Windows (portable): no copia nada. Registra el .exe, desde donde esté, en el
/// inicio de sesión del usuario y lo arranca ya en segundo plano.
#[cfg(windows)]
fn install() -> Result<()> {
    platform::enable_autostart()?;
    let cfg = Config::load()?; // crea config.toml si no existe
    if std::net::TcpStream::connect(("127.0.0.1", cfg.port)).is_err() {
        // Aplicación de ventana: el proceso nuevo no abre ninguna terminal.
        std::process::Command::new(std::env::current_exe()?)
            .args(["daemon", "--segundo-plano"])
            .spawn()?;
    }
    println!("Arranque automático activado:");
    println!(
        "  ejecutable:     {}",
        platform::self_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    );
    println!("  configuración:  {}", Config::path().display());
    println!(
        "  funciona en segundo plano con un icono junto al reloj (clic: dashboard; clic derecho: menú)"
    );
    println!("  dashboard:      http://127.0.0.1:{}", cfg.port);
    println!();
    println!(
        "Si mueves el .exe a otra carpeta, ábrelo de nuevo desde allí para actualizar el arranque automático."
    );
    Ok(())
}

#[cfg(windows)]
fn uninstall() -> Result<()> {
    platform::disable_autostart();
    let cfg = Config::load()?;
    let stopped = web::request_quit(cfg.port);
    println!(
        "Arranque automático desactivado{}.",
        if stopped { " y servicio detenido" } else { "" }
    );
    println!("El ejecutable, la configuración y los reportes se conservan en:");
    println!("  {}", config::data_dir().display());
    Ok(())
}

#[cfg(not(windows))]
const DAEMON_UNIT: &str = "[Unit]
Description=Detec-Duplicado: monitor de duplicados, sospechosos y archivos poco usados
After=default.target

[Service]
ExecStart=%h/.local/bin/detec-duplicado daemon
Nice=19
IOSchedulingClass=idle
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
";

#[cfg(not(windows))]
const LOGIN_UNIT: &str = "[Unit]
Description=Detec-Duplicado: muestra el reporte al iniciar sesión
PartOf=graphical-session.target
After=graphical-session.target detec-duplicado.service
Wants=detec-duplicado.service

[Service]
Type=oneshot
ExecStart=%h/.local/bin/detec-duplicado notify

[Install]
WantedBy=graphical-session.target
";

#[cfg(not(windows))]
fn systemctl(args: &[&str]) -> Result<()> {
    let st = std::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .status()?;
    if !st.success() {
        anyhow::bail!("systemctl --user {} falló", args.join(" "));
    }
    Ok(())
}

#[cfg(not(windows))]
fn install() -> Result<()> {
    let home = dirs::home_dir().context("sin HOME")?;
    let bin_dir = home.join(".local/bin");
    std::fs::create_dir_all(&bin_dir)?;
    let target = bin_dir.join("detec-duplicado");
    let me = std::env::current_exe()?;
    if me != target {
        let tmp = target.with_extension("new");
        std::fs::copy(&me, &tmp)?;
        std::fs::rename(&tmp, &target)?;
    }
    let unit_dir = home.join(".config/systemd/user");
    std::fs::create_dir_all(&unit_dir)?;
    std::fs::write(unit_dir.join("detec-duplicado.service"), DAEMON_UNIT)?;
    std::fs::write(unit_dir.join("detec-duplicado-login.service"), LOGIN_UNIT)?;
    Config::load()?; // crea config.toml si no existe
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", "detec-duplicado.service"])?;
    systemctl(&["enable", "detec-duplicado-login.service"])?;
    println!("Instalado:");
    println!("  binario:       {}", target.display());
    println!("  configuración: {}", Config::path().display());
    println!("  servicio:      detec-duplicado.service (activo, arranca con tu sesión)");
    println!(
        "  al iniciar:    detec-duplicado-login.service muestra el reporte y abre el dashboard"
    );
    println!("  dashboard:     http://127.0.0.1:{}", Config::load()?.port);
    Ok(())
}

#[cfg(not(windows))]
fn uninstall() -> Result<()> {
    let home = dirs::home_dir().context("sin HOME")?;
    let _ = systemctl(&[
        "disable",
        "--now",
        "detec-duplicado.service",
        "detec-duplicado-login.service",
    ]);
    for u in ["detec-duplicado.service", "detec-duplicado-login.service"] {
        let _ = std::fs::remove_file(home.join(".config/systemd/user").join(u));
    }
    let _ = systemctl(&["daemon-reload"]);
    println!(
        "Servicios eliminados. El binario (~/.local/bin/detec-duplicado), la configuración y los reportes se conservan."
    );
    Ok(())
}
