//! Windows: icono en la bandeja del sistema (junto al reloj) mientras la
//! herramienta corre en segundo plano. Clic: abre el dashboard. Clic derecho:
//! menú con "Abrir dashboard", "Escanear ahora" y "Salir". También muestra las
//! notificaciones de escritorio con la API nativa, sin lanzar PowerShell.

use std::collections::VecDeque;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicPtr, AtomicU16, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 1;
const WM_PENDING: u32 = WM_APP + 2;
/// El usuario hizo clic en el globo de notificación.
const NIN_BALLOONUSERCLICK: u32 = WM_USER + 5;
const ID_OPEN: usize = 1;
const ID_SCAN: usize = 2;
const ID_QUIT: usize = 3;

static HWND_PTR: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static PORT: AtomicU16 = AtomicU16::new(7878);
static PENDING: Mutex<VecDeque<(String, String, bool)>> = Mutex::new(VecDeque::new());
static TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();
/// Acción del menú "Escanear ahora" (la pone el demonio).
static ON_SCAN: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copia `s` en un búfer UTF-16 de tamaño fijo, recortando si hace falta.
fn fill(buf: &mut [u16], s: &str) {
    let max = buf.len() - 1;
    let mut n = 0;
    for u in s.encode_utf16().take(max) {
        buf[n] = u;
        n += 1;
    }
    buf[n] = 0;
}

fn dashboard() {
    crate::opener::open_url(&format!(
        "http://127.0.0.1:{}",
        PORT.load(Ordering::Relaxed)
    ));
}

/// Arranca el icono de la bandeja en su propio hilo (con su bucle de mensajes).
pub fn start(port: u16, on_scan: impl Fn() + Send + Sync + 'static) {
    PORT.store(port, Ordering::Relaxed);
    let _ = ON_SCAN.set(Box::new(on_scan));
    std::thread::spawn(|| unsafe { run() });
}

/// Muestra una notificación en el globo del icono. Si el icono no está activo
/// (por ejemplo, en un comando de consola) no hace nada.
pub fn notify(title: &str, body: &str, critical: bool) {
    PENDING
        .lock()
        .unwrap()
        .push_back((title.to_string(), body.to_string(), critical));
    let hwnd = HWND_PTR.load(Ordering::Acquire);
    if !hwnd.is_null() {
        unsafe {
            PostMessageW(hwnd, WM_PENDING, 0, 0);
        }
    }
}

unsafe fn base_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid
}

unsafe fn add_icon(hwnd: HWND) {
    unsafe {
        let mut nid = base_data(hwnd);
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        let hinst = GetModuleHandleW(null());
        // Icono 1 de los recursos del .exe (build.rs); si falta, el genérico.
        nid.hIcon = LoadIconW(hinst, 1 as *const u16);
        if nid.hIcon.is_null() {
            nid.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
        }
        fill(&mut nid.szTip, "Detec-Duplicado: vigilando tu equipo");
        Shell_NotifyIconW(NIM_ADD, &nid);
    }
}

unsafe fn show_pending(hwnd: HWND) {
    loop {
        let Some((title, body, critical)) = PENDING.lock().unwrap().pop_front() else {
            break;
        };
        unsafe {
            let mut nid = base_data(hwnd);
            nid.uFlags = NIF_INFO;
            fill(&mut nid.szInfoTitle, &title);
            fill(&mut nid.szInfo, &body);
            nid.dwInfoFlags = if critical { NIIF_WARNING } else { NIIF_INFO };
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
}

unsafe fn show_menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        let open = wide("Abrir dashboard");
        let scan = wide("Escanear ahora");
        let quit = wide("Salir");
        AppendMenuW(menu, MF_STRING, ID_OPEN, open.as_ptr());
        AppendMenuW(menu, MF_STRING, ID_SCAN, scan.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, ID_QUIT, quit.as_ptr());
        SetMenuDefaultItem(menu, ID_OPEN as u32, 0);
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Necesario para que el menú se cierre al hacer clic fuera.
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(menu);
        match cmd as usize {
            ID_OPEN => dashboard(),
            ID_SCAN => {
                if let Some(f) = ON_SCAN.get() {
                    f();
                }
            }
            ID_QUIT => {
                Shell_NotifyIconW(NIM_DELETE, &base_data(hwnd));
                std::process::exit(0);
            }
            _ => {}
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_TRAY => {
                match (lparam as u32) & 0xFFFF {
                    WM_LBUTTONUP => dashboard(),
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                    NIN_BALLOONUSERCLICK => dashboard(),
                    _ => {}
                }
                0
            }
            WM_PENDING => {
                show_pending(hwnd);
                0
            }
            _ if Some(&msg) == TASKBAR_CREATED.get() => {
                // El Explorador se reinició: hay que volver a poner el icono.
                add_icon(hwnd);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe fn run() {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let class = wide("DetecDuplicadoBandeja");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
        };
        RegisterClassW(&wc);
        let _ = TASKBAR_CREATED.set(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()));
        // Ventana invisible que solo recibe los mensajes del icono.
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        add_icon(hwnd);
        HWND_PTR.store(hwnd, Ordering::Release);
        show_pending(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
