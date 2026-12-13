# Firma de código Authenticode: estado y plan

## Estado actual

**`detec-duplicado.exe` NO está firmado.** No hay certificado, ni paso de
firma activo, ni ningún archivo de clave o certificado en el repositorio. Lo
que sí está preparado:

- `release.yml` marca el punto exacto donde iría la firma (después de compilar,
  antes de calcular los hashes) y separa el job que compila (solo lectura) del
  que publica (escritura).
- `scripts/authenticode-status.py` informa si el `.exe` contiene un bloque de
  firma. Las notas de cada Release lo usan para no afirmar nunca que el archivo
  está firmado cuando no lo está. El script **no valida** la firma (ver
  "Verificar una firma" más abajo).
- El `.exe` ya lleva información de versión, icono y manifiesto (`build.rs`),
  que los proveedores de firma suelen pedir.

## Conceptos

### Authenticode

Es el formato de firma de Microsoft para ejecutables PE (`.exe`, `.dll`), `.msi`,
drivers y scripts. Al firmar un `.exe`:

1. Se calcula un hash del archivo, excluyendo los campos que la propia firma
   modifica (el checksum de la cabecera PE y la tabla de certificados).
2. Ese hash se firma con la clave privada del editor y se guarda, junto al
   certificado del editor y su cadena hasta una autoridad raíz, en una
   estructura PKCS#7 dentro de la "Certificate Table" del PE.
3. Windows comprueba al ejecutarlo que el hash coincide (el archivo no cambió)
   y que el certificado lleva a una autoridad raíz en la que confía (identidad
   del editor). Si todo va bien, el aviso de UAC o SmartScreen muestra el
   nombre del editor en vez de "Editor desconocido".

Firmar **modifica el archivo**. Por eso el SHA-256 de `SHA256SUMS.txt` debe
calcularse sobre el `.exe` ya firmado.

### SHA-256

Es el algoritmo de resumen que se usa hoy tanto para el hash de Authenticode
(`/fd sha256` en SignTool) como para el sello de tiempo (`/td sha256`). SHA-1
está obsoleto para firmas de código. Es el mismo algoritmo de
`SHA256SUMS.txt`, pero con otro uso: allí solo resume el archivo, sin firmar
nada.

### Sello de tiempo RFC 3161

Un certificado de firma caduca (suele durar de uno a tres años). Sin sello de
tiempo, la firma deja de considerarse válida cuando el certificado caduca. Con
un sello RFC 3161, una autoridad de sellado (TSA) firma "este hash existía en
esta fecha". Windows acepta entonces la firma después de que el certificado
caduque, siempre que estuviera vigente cuando se firmó y no se haya revocado.
Toda firma de una Release debe llevar sello de tiempo.

### SignTool

`signtool.exe` es la herramienta de Microsoft (incluida en el Windows SDK)
para firmar y verificar:

```powershell
# Firmar (ejemplo genérico; el proveedor decide cómo se accede a la clave)
signtool sign /fd sha256 /tr <URL-de-la-TSA> /td sha256 /f certificado.pfx detec-duplicado.exe
# Verificar con la política de Authenticode
signtool verify /pa /v detec-duplicado.exe
```

En Linux, el equivalente libre es `osslsigncode` (paquete `osslsigncode` en
Arch y en Ubuntu), que también firma y verifica Authenticode.

### Dónde vive la clave privada

Desde junio de 2023, las normas del CA/Browser Forum exigen que las claves
de los certificados de firma de código públicos se generen y guarden en
hardware certificado (token o HSM). Una autoridad ya no entrega un `.pfx` que
se pueda copiar a un servidor de CI. En la práctica, firmar desde GitHub
Actions significa usar un **servicio de firma remoto** (un HSM en la nube o un
proveedor como SignPath, OSSign o Azure Artifact Signing): el workflow envía el
archivo o su hash y recibe la firma, sin tocar nunca la clave.

Esto refuerza las reglas del proyecto: **nunca** subas un `.pfx`, una clave o
una contraseña al repositorio. Tampoco generes un certificado autofirmado para
distribuir: Windows no confía en él y no aporta identidad.

## Verificar una firma (cuando exista)

**Windows (PowerShell):**

```powershell
Get-AuthenticodeSignature .\detec-duplicado.exe | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
```

`Status` debe ser `Valid`, `SignerCertificate` debe mostrar el editor esperado
y `TimeStamperCertificate` no debe estar vacío. Con el Windows SDK:
`signtool verify /pa /v .\detec-duplicado.exe`. También puedes verlo en el
Explorador: clic derecho → Propiedades → pestaña "Firmas digitales" (si no
existe esa pestaña, el archivo no está firmado).

**Linux:**

```bash
osslsigncode verify -in detec-duplicado.exe
python3 scripts/authenticode-status.py detec-duplicado.exe   # solo dice si hay bloque de firma
```

Para que `osslsigncode` valide la cadena puede necesitar el almacén de
certificados raíz del sistema (`-CAfile /etc/ssl/certs/ca-certificates.crt`).

## Arquitectura prevista

```
Código fuente Rust
  → GitHub Actions (job build, solo lectura)
  → compilación Windows (x86_64-pc-windows-gnu)
  → detec-duplicado.exe sin firmar
  → job "sign" (entorno protegido de GitHub "firma")
      · envía el .exe al proveedor de firma (Authenticode SHA-256 + sello RFC 3161)
      · recibe el .exe firmado
  → verificación (osslsigncode verify; el job falla si no es Valid)
  → SHA-256 del .exe FIRMADO → SHA256SUMS.txt
  → job publish (contents: write) → GitHub Releases
```

Reglas para ese job de firma:

1. **Un job aparte** que reciba el `.exe` como artefacto, en vez de un paso
   dentro de `build`. Así el código que compila nunca convive con las
   credenciales de firma.
2. **Entorno de GitHub protegido** (`environment: firma`), con la regla
   "Required reviewers" (tú) y limitado a etiquetas `v*`. Los secretos del
   proveedor, si los necesita, se guardan como *secretos del entorno*, no del
   repositorio: un workflow de un pull request no puede usarlos.
3. **Preferir OIDC** (`permissions: id-token: write`) si el proveedor lo
   admite: el proveedor confía en la identidad del workflow y no hace falta
   guardar ninguna credencial de larga duración.
4. **Fijar la acción del proveedor por SHA**, como las demás.
5. **Verificar después de firmar**, y solo entonces calcular hashes y publicar.
6. **Proteger las etiquetas** `v*` con un *ruleset* para que solo tú puedas
   crearlas, porque crear una etiqueta equivale a publicar.

## Proveedores de firma gratuita para código abierto

### OSSign

Comprobado en su repositorio oficial (<https://github.com/OSSign/OSSign>) el
12/12/2026:

- Se presenta como "Open Source Codesigning Initiative": firma binarios de
  proyectos de código abierto con un certificado de confianza. La mantiene un
  grupo en Suecia (contacto en el README: `contact@ossign.org`).
- Su herramienta de línea de órdenes se basa en Relic y tiene licencia AGPL-3.0.
  Se usaría solo como herramienta externa en CI, sin enlazarla ni
  distribuirla, así que no afecta a la licencia MIT de este proyecto.
- Su README documenta una acción `ossign/ossign-action@v1` (con entradas como
  `inputFile` y `signatureType: pecoff`) y un modo "OSSign Server" basado en
  OIDC, marcado allí como pendiente ("TBA") en el ejemplo.
- **No he podido verificar** los requisitos para solicitarlo, su coste, el
  nombre del editor que aparecería en la firma ni si el repositorio de la
  acción es el definitivo: la página <https://ossign.org> no devolvió contenido
  legible al consultarla. **No hay ninguna integración de OSSign en este
  repositorio**.

Cómo se incorporaría, una vez aprobado:

1. Lee los requisitos y el proceso en <https://ossign.org> y solicita el alta.
2. Confirma en su documentación el nombre y el SHA de la acción, sus entradas y
   si usa OIDC o un secreto.
3. Añade a `release.yml` el job `sign` descrito arriba, usando su acción sobre
   `detec-duplicado.exe` con `signatureType: pecoff`.
4. Añade la verificación con `osslsigncode verify` y mueve la generación de
   `SHA256SUMS.txt` después de ella.

### SignPath Foundation

Otra opción conocida (<https://signpath.org>): emite el certificado a nombre de
"SignPath Foundation" y lo pone a disposición de proyectos de código abierto
aprobados. Según su web y su documentación
(<https://docs.signpath.io/trusted-build-systems/github>), pide, entre otras
cosas: licencia aprobada por la OSI, repositorio público, compilación
automatizada en GitHub Actions desde ese repositorio, autenticación en dos
pasos para todo el equipo y una página pública de política de firma de código.
Tiene integración documentada con GitHub Actions. Comprueba sus condiciones
vigentes antes de solicitarlo.

### Qué le falta a ArchDuplic para solicitar firma gratuita

| Requisito habitual | Estado |
|---|---|
| Licencia OSI | Hecho: MIT (`LICENSE`). |
| Repositorio público | Por confirmar en GitHub. |
| Compilación automatizada en CI desde el repositorio | Hecho: `release.yml`. |
| Releases publicadas con historial | Pendiente: aún no hay ninguna versión publicada. |
| 2FA en GitHub para todos los que tienen acceso | Pendiente de activar en tu cuenta. |
| Página de política de firma de código | Pendiente: crearla cuando se elija proveedor (quién aprueba cada firma, qué se firma). |
| Política de privacidad o declaración de datos | Recomendable: la herramienta no envía datos fuera del equipo (el dashboard solo escucha en 127.0.0.1); conviene decirlo por escrito. |
| Nombre de producto coherente | Pendiente: el repositorio se llama ArchDuplic, pero el `.exe` dice "Detec-Duplicado" en su información de versión. Elige uno antes de firmar, porque los revisores comparan ambos. |
| Pruebas automatizadas | Débil: `cargo test` se ejecuta, pero hoy hay 0 pruebas. |
| Procedencia de los recursos (icono) | Confirma que el icono de `res/` es tuyo o tiene licencia compatible. |
