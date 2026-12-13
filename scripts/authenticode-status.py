#!/usr/bin/env python3
"""Informa si un ejecutable PE (Windows) contiene un bloque de firma Authenticode.

Uso:  python3 scripts/authenticode-status.py RUTA.exe [--require-signed]

IMPORTANTE: este script NO valida la firma. Solo mira si la cabecera PE tiene
una entrada en el "Certificate Table" (directorio de datos IMAGE_DIRECTORY_ENTRY_SECURITY),
que es donde SignTool/osslsigncode guardan la firma. Comprobar que la firma es
válida (cadena de confianza, hash del archivo, sello de tiempo) requiere
`signtool verify /pa /v` en Windows o `osslsigncode verify` en Linux.

Se usa en el workflow de release para que las notas de publicación digan la
verdad sobre si el .exe está firmado o no, sin depender de herramientas externas.

Códigos de salida:
  0  análisis correcto (firmado o no firmado; con --require-signed, solo si hay bloque)
  1  el archivo no es un PE válido
  2  --require-signed y el archivo no tiene bloque de firma
"""

import struct
import sys

SECURITY_DIR_INDEX = 4  # IMAGE_DIRECTORY_ENTRY_SECURITY


def security_directory(data: bytes):
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("no empieza por 'MZ'")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe_off : pe_off + 4] != b"PE\0\0":
        raise ValueError("falta la firma 'PE\\0\\0'")
    opt = pe_off + 4 + 20  # firma PE + cabecera COFF
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:  # PE32+ (64 bits)
        dirs, kind = opt + 112, "PE32+"
    elif magic == 0x10B:  # PE32 (32 bits)
        dirs, kind = opt + 96, "PE32"
    else:
        raise ValueError(f"cabecera opcional desconocida: 0x{magic:x}")
    (count,) = struct.unpack_from("<I", data, dirs - 4)  # NumberOfRvaAndSizes
    if count <= SECURITY_DIR_INDEX:
        return kind, 0, 0
    offset, size = struct.unpack_from("<II", data, dirs + SECURITY_DIR_INDEX * 8)
    return kind, offset, size


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    require = "--require-signed" in sys.argv
    if len(args) != 1:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 1
    path = args[0]
    with open(path, "rb") as f:
        data = f.read()
    try:
        kind, offset, size = security_directory(data)
    except (ValueError, struct.error) as e:
        print(f"{path}: no es un ejecutable PE válido ({e})", file=sys.stderr)
        return 1
    if offset and size and offset + size <= len(data):
        print(f"{path}: {kind}, contiene un bloque de firma Authenticode "
              f"({size} bytes). Esto NO prueba que la firma sea válida: "
              f"verifícala con signtool u osslsigncode.")
        return 0
    print(f"{path}: {kind}, SIN firma Authenticode.")
    return 2 if require else 0


if __name__ == "__main__":
    sys.exit(main())
