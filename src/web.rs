//! Dashboard web en http://127.0.0.1:<puerto> con eventos en tiempo real (SSE).

use crate::daemon::AppState;
use anyhow::Result;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::Deserialize;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio_stream::wrappers::BroadcastStream;

const INDEX: &str = include_str!("dashboard.html");

/// Protección básica: solo acepta peticiones dirigidas a localhost (evita DNS
/// rebinding) y las acciones POST deben llevar la cabecera X-Detec (una web
/// externa no puede añadirla sin una preflight CORS que nunca aprobamos).
fn guard(headers: &HeaderMap, is_post: bool) -> Result<(), StatusCode> {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let host_name = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    if !matches!(host_name, "127.0.0.1" | "localhost" | "[::1]") {
        return Err(StatusCode::FORBIDDEN);
    }
    if is_post && headers.get("x-detec").is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn index(headers: HeaderMap) -> Response {
    if let Err(c) = guard(&headers, false) {
        return c.into_response();
    }
    Html(INDEX).into_response()
}

async fn report(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(c) = guard(&headers, false) {
        return c.into_response();
    }
    let r = st.report.read().unwrap().clone();
    let progress = st.progress.lock().unwrap().clone();
    Json(serde_json::json!({
        "report": r,
        "scanning": st.scanning.load(Ordering::SeqCst),
        "progress": progress,
        "port": st.cfg.port,
        "config": {
            "unused_days": st.cfg.unused_days,
            "watch": st.cfg.watch,
            "rescan_hours": st.cfg.rescan_hours,
        }
    }))
    .into_response()
}

async fn events(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(c) = guard(&headers, false) {
        return c.into_response();
    }
    let recent: Vec<String> = st.recent.lock().unwrap().iter().cloned().collect();
    let live = BroadcastStream::new(st.tx.subscribe()).filter_map(|r| async move { r.ok() });
    let stream = futures_util::stream::iter(recent)
        .chain(live)
        .map(|s| Ok::<_, Infallible>(Event::default().data(s)));
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn scan(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(c) = guard(&headers, true) {
        return c.into_response();
    }
    if st.scanning.load(Ordering::SeqCst) {
        return (StatusCode::CONFLICT, "Ya hay un escaneo en curso").into_response();
    }
    st.scan_now.notify_one();
    StatusCode::ACCEPTED.into_response()
}

#[derive(Deserialize)]
struct PathBody {
    path: PathBuf,
}

async fn ignore(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(b): Json<PathBody>,
) -> Response {
    if let Err(c) = guard(&headers, true) {
        return c.into_response();
    }
    let st2 = st.clone();
    let _ = tokio::task::spawn_blocking(move || st2.ignore(b.path)).await;
    StatusCode::NO_CONTENT.into_response()
}

async fn open(headers: HeaderMap, Json(b): Json<PathBody>) -> Response {
    if let Err(c) = guard(&headers, true) {
        return c.into_response();
    }
    // Muestra el elemento en el gestor de archivos (nunca ejecuta el archivo en sí).
    if !b.path.exists() {
        return (StatusCode::NOT_FOUND, "La ruta ya no existe.").into_response();
    }
    match tokio::task::spawn_blocking(move || crate::opener::reveal(&b.path)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => {
            eprintln!("[web] no se pudo abrir el gestor de archivos: {e:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("No se pudo abrir el gestor de archivos: {e}"),
            )
                .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Detiene el servicio (lo usa `uninstall` en Windows). Responde antes de salir.
async fn quit(headers: HeaderMap) -> Response {
    if let Err(c) = guard(&headers, true) {
        return c.into_response();
    }
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        std::process::exit(0);
    });
    StatusCode::NO_CONTENT.into_response()
}

/// Pide a la copia en marcha que se detenga. Devuelve true si respondió.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn request_quit(port: u16) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let req = format!(
        "POST /api/quit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Detec: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    matches!(s.read(&mut buf), Ok(n) if n > 0 && buf[..n].starts_with(b"HTTP/1.1 204"))
}

pub async fn serve(state: Arc<AppState>) -> Result<()> {
    let port = state.cfg.port;
    let app = Router::new()
        .route("/", get(index))
        .route("/api/report", get(report))
        .route("/api/events", get(events))
        .route("/api/scan", post(scan))
        .route("/api/ignore", post(ignore))
        .route("/api/open", post(open))
        .route("/api/quit", post(quit))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    eprintln!("[web] dashboard en http://127.0.0.1:{port}");
    axum::serve(listener, app).await?;
    Ok(())
}
