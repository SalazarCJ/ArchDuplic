# Compilar ArchDuplic

ArchDuplic es el nombre del repositorio. El paquete de Cargo, el binario y el
producto se llaman `detec-duplicado`, así que los ejecutables son:

| Plataforma | Ruta del ejecutable |
|---|---|
| Linux | `target/release/detec-duplicado` |
| Windows x64 | `target/x86_64-pc-windows-gnu/release/detec-duplicado.exe` |

## Requisitos en Arch Linux

```bash
sudo pacman -S --needed rustup mingw-w64-gcc git
rustup default stable
rustup component add rustfmt
rustup target add x86_64-pc-windows-gnu
```

- `rustup`: el proyecto usa `edition = "2024"`, así que hace falta Rust 1.85 o posterior.
- `mingw-w64-gcc`: aporta `x86_64-w64-mingw32-gcc` (el enlazador del target
  `x86_64-pc-windows-gnu`) y `x86_64-w64-mingw32-windres` (que `build.rs` usa
  para incrustar el icono, la versión y el manifiesto de `res/` en el `.exe`).
- Opcional, para probar el `.exe` en Linux: `sudo pacman -S wine`.

## Compilar para Linux

```bash
cargo build --release --locked
./target/release/detec-duplicado --help
```

## Generar el ejecutable Windows

```bash
cargo build --release --locked --target x86_64-pc-windows-gnu
file target/x86_64-pc-windows-gnu/release/detec-duplicado.exe
# PE32+ executable ... (GUI), x86-64 ...
```

`build.rs` busca `x86_64-w64-mingw32-windres`. Si tu `windres` tiene otro
nombre, indícalo con la variable `WINDRES`:

```bash
WINDRES=/ruta/a/windres cargo build --release --target x86_64-pc-windows-gnu
```

Si falta MinGW, la compilación se detiene con el mensaje
`no se pudo ejecutar x86_64-w64-mingw32-windres (instala mingw-w64-gcc)`.

### Probar el .exe con Wine

```bash
mkdir -p /tmp/prueba && head -c 2M /dev/urandom > /tmp/prueba/a.bin && cp /tmp/prueba/a.bin /tmp/prueba/b.bin
wine target/x86_64-pc-windows-gnu/release/detec-duplicado.exe scan 'Z:\tmp\prueba' --top 5
```

El `.exe` guarda su configuración en `detec-duplicado-datos`, junto a sí mismo,
y no toca el reporte de Linux. Antes de lanzar su `daemon` en la misma máquina,
cambia `port` en esa configuración: el servicio de Linux ya usa el 7878.

## Las mismas comprobaciones que hace CI

```bash
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo check --locked --target x86_64-pc-windows-gnu
cargo test --locked
cargo build --locked --release
cargo build --locked --release --target x86_64-pc-windows-gnu
```

`--locked` obliga a usar exactamente las versiones de `Cargo.lock` y falla si
el archivo no está al día con `Cargo.toml`. Si cambias dependencias, ejecuta
`cargo build` sin `--locked` una vez y sube el `Cargo.lock` actualizado.

## Reproducibilidad

Las compilaciones no son reproducibles bit a bit: el binario incluye rutas
absolutas del directorio de compilación (por ejemplo en los mensajes de pánico),
así que el mismo código compilado en dos carpetas da hashes distintos. Por eso
el SHA-256 publicado identifica el archivo concreto de la Release, generado por
GitHub Actions, y no lo que obtendrás al compilar tú.
