# Detec-Duplicado

[![CI](https://github.com/SalazarCJ/ArchDuplic/actions/workflows/ci.yml/badge.svg)](https://github.com/SalazarCJ/ArchDuplic/actions/workflows/ci.yml)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-blue.svg)](LICENSE)

Monitor del sistema escrito en Rust que detecta, en todo el disco:

- **Archivos duplicados**: contenido idéntico byte a byte (BLAKE3). Ignora los hardlinks.
- **Carpetas duplicadas**: árboles completos con el mismo contenido. Solo se reporta la carpeta más alta.
- **Archivos sospechosos o maliciosos**: heurística con puntuación de 0 a 100 y una explicación de cada motivo.
- **Archivos poco usados**: grandes y sin abrir ni modificar en N días.
- **Espacio innecesario**: caché de pacman, ~/.cache, papelera, journal, core dumps, cachés de cargo, npm, pip y go, y archivos de respaldo antiguos.

Cada hallazgo explica **por qué** se reporta y qué se recomienda hacer. La herramienta **nunca borra nada**: solo informa.

## Uso

```bash
cargo build --release
./target/release/detec-duplicado install    # copia a ~/.local/bin y activa los servicios de systemd del usuario
```

Después de instalarla:
- `detec-duplicado.service` corre siempre: un escaneo completo al arrancar y cada `rescan_hours`, vigilancia en tiempo real con inotify y el dashboard en <http://127.0.0.1:7878>.
- `detec-duplicado-login.service` se ejecuta en cada inicio de sesión gráfica: muestra una notificación con el resumen del último reporte y abre el dashboard.

Otros comandos:

```bash
detec-duplicado scan [RUTAS...] [--top N]   # escaneo único, imprime el reporte en la terminal
detec-duplicado report [--top N]            # imprime el último reporte guardado
detec-duplicado notify                      # lo que se ejecuta al iniciar sesión
detec-duplicado daemon                      # el servicio, en primer plano
detec-duplicado uninstall
journalctl --user -u detec-duplicado -f     # logs del servicio
```

## Windows (ejecutable portable)

Descarga `detec-duplicado.exe` y `SHA256SUMS.txt` desde la pestaña
[Releases](https://github.com/SalazarCJ/ArchDuplic/releases) y comprueba el hash
antes de ejecutarlo ([cómo](docs/RELEASE.md#verificar-la-descarga)). También
puedes compilarlo tú:

```bash
cargo build --release --target x86_64-pc-windows-gnu   # requiere el paquete mingw-w64-gcc
# resultado: target/x86_64-pc-windows-gnu/release/detec-duplicado.exe
```

El `.exe` no necesita instalación y funciona desde cualquier carpeta o desde un USB:

- **Doble clic**: queda funcionando en segundo plano, sin ventana, con un icono junto al reloj (clic: dashboard; clic derecho: Escanear ahora o Salir), abre el dashboard y se registra para arrancar solo al iniciar sesión. Si ya estaba en marcha, solo abre el dashboard.
- La configuración, el reporte y la caché se guardan en la carpeta `detec-duplicado-datos`, junto al `.exe`. Si esa carpeta no se puede escribir, se usa `%APPDATA%\detec-duplicado`.
- `detec-duplicado.exe uninstall` (desde una terminal) desactiva el arranque automático y lo detiene. Los comandos `scan` y `report` también funcionan desde una terminal.
- **SmartScreen**: al ser un ejecutable sin firma digital, Windows puede mostrar "Windows protegió su PC" la primera vez. Pulsa "Más información" → "Ejecutar de todas formas", o quita el bloqueo en Propiedades del archivo → "Desbloquear". El ejecutable todavía **no tiene firma Authenticode**; el hash SHA-256 comprueba que la descarga no se alteró, pero no identifica al editor ([detalles](docs/CODE-SIGNING.md)).
- Escanea todas las unidades fijas (C:, D:…) y vigila en tiempo real `%TEMP%`, Descargas, Escritorio y las carpetas de Inicio.
- Para leer las carpetas de otros usuarios y del sistema, ejecútalo como administrador.

## Archivos

| Ruta | Contenido |
|---|---|
| `~/.config/detec-duplicado/config.toml` | Configuración: raíces, exclusiones, rutas vigiladas, umbrales, puerto. Se crea con los valores por defecto. |
| `~/.local/share/detec-duplicado/report.json` | Último reporte |
| `~/.local/share/detec-duplicado/hash-cache.json` | Caché de hashes (tamaño y mtime) para que los escaneos siguientes sean rápidos |
| `~/.local/share/detec-duplicado/ignored.json` | Rutas marcadas como "Ignorar" desde el dashboard |

## Limitaciones

En Linux:

- Corre como tu usuario, así que no lee las rutas de root (por ejemplo `/root` o `/etc/shadow`); se cuentan como "sin permiso de lectura".
- La detección de malware es heurística (ubicación, permisos, nombre y patrones de contenido), no por firmas. Para usar firmas, pon una lista de SHA-256 en `malware_hashes_file`, o combínala con ClamAV.
- "Poco usado" depende de `atime`. Con `relatime`, la opción por defecto, se actualiza como mucho una vez al día, lo cual basta para este fin. Con `noatime`, solo se usa la fecha de modificación.

## Documentación

- [docs/BUILD.md](docs/BUILD.md): compilar en Arch Linux y generar el `.exe` de Windows.
- [docs/RELEASE.md](docs/RELEASE.md): GitHub Actions, cómo publicar una versión, descargar y verificar el SHA-256.
- [docs/CODE-SIGNING.md](docs/CODE-SIGNING.md): firma Authenticode, estado actual y cómo se incorporará.
- [docs/SECURITY.md](docs/SECURITY.md): cómo reportar vulnerabilidades.

## License

Distribuido bajo la licencia MIT. Consulta el archivo [LICENSE](LICENSE).

Las dependencias de Rust (en `Cargo.lock`) tienen sus propias licencias,
todas compatibles con la distribución bajo MIT: MIT, Apache-2.0, ISC, BSD-3-Clause,
BSL-1.0, Unicode-3.0, Unlicense, CC0-1.0, MIT-0 y MPL-2.0 (`option-ext`, usada
sin modificar por `dirs`).
