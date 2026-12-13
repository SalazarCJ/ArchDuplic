# Integración continua y publicación de versiones

## Cómo funciona GitHub Actions en este repositorio

Hay dos workflows en `.github/workflows/`:

### `ci.yml`: integración continua

Se ejecuta en cada push a `main`, en cada pull request hacia `main` y a mano
(pestaña **Actions → CI → Run workflow**). En una máquina Ubuntu 24.04:

1. Instala MinGW-w64 (`gcc-mingw-w64-x86-64`) y Rust estable con `rustup`.
2. `cargo fmt --check`, `cargo check` (Linux y Windows) y `cargo test`.
3. Compila en modo release para Linux y para Windows x64.
4. Comprueba que el `.exe` es un PE32+ x86-64 de interfaz gráfica.
5. Sube `detec-duplicado.exe` como artefacto **`detec-duplicado-windows-x64`**
   (se conserva 14 días).

Los pull requests usan el evento `pull_request`: el código de un fork se ejecuta
sin acceso a secretos y con un token de solo lectura.

### `release.yml`: publicación

Se ejecuta solo al subir una etiqueta con la forma `vMAYOR.MENOR.PARCHE`
(`v0.1.0`, `v0.2.0`, `v1.0.0`). Tiene dos jobs:

1. **`build`** (permiso de solo lectura):
   - comprueba que la etiqueta coincide con `version` de `Cargo.toml`;
   - repite todas las comprobaciones de CI y compila Linux y Windows;
   - crea `dist/` con `detec-duplicado.exe` y `SHA256SUMS.txt`;
   - redacta las notas de la publicación, que dicen si el `.exe` tiene firma
     Authenticode o no (hoy no la tiene).
2. **`publish`** (permiso `contents: write`, nada más): solo se ejecuta si
   `build` terminó bien. Vuelve a verificar el hash y crea la Release con los
   dos archivos y las notas, más las notas generadas por GitHub (cambios desde
   la versión anterior).

Si falla cualquier paso de `build`, **no se publica nada**. No se usa ningún
secreto: el `GITHUB_TOKEN` automático basta.

## Crear una versión

Desde Arch Linux, en la carpeta del repositorio:

```bash
# 1. Sube la versión en Cargo.toml (por ejemplo a 0.2.0) y actualiza Cargo.lock
sed -i '0,/^version = ".*"/s//version = "0.2.0"/' Cargo.toml
cargo build --release
# 2. Comprueba en local lo mismo que comprobará GitHub
cargo fmt --all -- --check && cargo test --locked && \
  cargo build --locked --release --target x86_64-pc-windows-gnu
# 3. Commit en main y push
git add Cargo.toml Cargo.lock
git commit -m "Versión 0.2.0"
git push origin main
# 4. Espera a que CI pase en GitHub. Después crea la etiqueta y súbela
git tag -a v0.2.0 -m "Versión 0.2.0"
git push origin v0.2.0
```

El push de la etiqueta dispara `release.yml`. En unos minutos la versión
aparece en **Releases**.

Si te equivocas de etiqueta y la Release no llegó a crearse, puedes borrarla
y volver a crearla:

```bash
git tag -d v0.2.0 && git push origin :refs/tags/v0.2.0
```

Si la Release ya se publicó, no reutilices el número: publica una versión nueva.
Cambiar el archivo de una versión ya publicada invalida los hashes que otros
hayan comprobado.

## Descargar los artefactos

- **Versiones publicadas**: pestaña **Releases** del repositorio. Descarga
  `detec-duplicado.exe` y `SHA256SUMS.txt`.
- **Compilaciones de CI** (de cualquier push o PR): pestaña **Actions → CI →**
  la ejecución que quieras **→ Artifacts → detec-duplicado-windows-x64**.
  GitHub lo entrega dentro de un `.zip`. Estos ejecutables son para pruebas: no
  llevan `SHA256SUMS.txt` publicado (el hash aparece en el registro del paso
  "Comprobar los ejecutables generados").

## Verificar la descarga

Pon `detec-duplicado.exe` y `SHA256SUMS.txt` en la misma carpeta.

**Linux:**

```bash
sha256sum -c SHA256SUMS.txt
# detec-duplicado.exe: La suma coincide   (o "OK" en inglés)
```

**Windows (PowerShell):**

```powershell
$esperado = ((Get-Content .\SHA256SUMS.txt) -split '\s+')[0].ToLower()
$real     = (Get-FileHash .\detec-duplicado.exe -Algorithm SHA256).Hash.ToLower()
if ($real -eq $esperado) { "OK: el hash coincide" } else { "ERROR: el hash NO coincide" }
```

El hash también aparece en las notas de cada Release.

### Qué demuestra cada comprobación

| Comprobación | Qué demuestra | Qué **no** demuestra |
|---|---|---|
| **SHA-256** | Que el archivo es idéntico, byte a byte, al que se publicó junto a ese `SHA256SUMS.txt`. Detecta descargas corruptas o archivos cambiados en otro sitio. | Quién lo creó. Si alguien controla el lugar de descarga puede cambiar el `.exe` y el `SHA256SUMS.txt` a la vez. Solo protege si el hash viene de una fuente de confianza (la página de la Release del repositorio oficial). |
| **Firma Authenticode** (futura) | Que el archivo no cambió desde que se firmó **y** que lo firmó el titular de un certificado emitido por una autoridad en la que Windows confía. | Que el programa sea seguro: solo identifica al editor. |
| **Reputación de SmartScreen** | Que Microsoft ha visto suficientes descargas de ese archivo o de ese editor sin problemas. Es lo que decide si aparece "Windows protegió su PC". | Nada sobre la integridad. Se acumula con el tiempo; ni el hash ni una firma nueva la dan de inmediato. |

Un hash SHA-256 **no sustituye** a una firma digital. Ver
[CODE-SIGNING.md](CODE-SIGNING.md).
