# Política de seguridad

## Versiones con soporte

Solo la última versión publicada en **Releases** recibe correcciones de
seguridad.

## Cómo reportar una vulnerabilidad

**No abras un issue público** para un fallo de seguridad.

Usa el reporte privado de GitHub: pestaña **Security** del repositorio →
**Report a vulnerability**. El reporte solo lo ven los mantenedores.

Incluye, si puedes:

- versión (o commit) y sistema operativo (Linux o Windows);
- descripción del problema y su impacto;
- pasos para reproducirlo o una prueba de concepto;
- si ya es público o se está explotando.

Intentaré confirmar la recepción en un plazo de 7 días y acordar contigo la
fecha de publicación del aviso cuando haya una corrección.

## Qué se considera vulnerabilidad

Algunos ejemplos relevantes para esta herramienta:

- acceso al dashboard (`127.0.0.1:7878`) desde otra web o desde otra máquina
  (saltarse la comprobación del `Host` o la cabecera `X-Detec`);
- cualquier forma de conseguir que la herramienta borre, mueva o modifique
  archivos (por diseño solo informa);
- ejecución de código al analizar un archivo manipulado;
- un `.exe` publicado en Releases cuyo SHA-256 no coincide con `SHA256SUMS.txt`.

No son vulnerabilidades los falsos positivos o falsos negativos de la
heurística de archivos sospechosos: repórtalos como issue normal.

## Integridad de las descargas

Cada Release incluye `SHA256SUMS.txt`. Verifica el ejecutable como se explica en
[RELEASE.md](RELEASE.md#verificar-la-descarga). El ejecutable **aún no tiene
firma Authenticode**; ver [CODE-SIGNING.md](CODE-SIGNING.md).

## Seguridad del proceso de publicación

- Los workflows usan permisos mínimos y acciones fijadas por SHA de commit.
- Los pull requests no tienen acceso a secretos (evento `pull_request`).
- El repositorio no contiene certificados, claves privadas ni contraseñas.
