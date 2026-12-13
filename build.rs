//! En Windows incrusta en el .exe el icono, la información de versión y el
//! manifiesto. Un ejecutable sin metadatos parece más sospechoso a los antivirus
//! y el icono se usa también en la bandeja del sistema.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=res");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let res = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("res");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let mut nums: Vec<u32> = version
        .split(['.', '-'])
        .filter_map(|p| p.parse().ok())
        .collect();
    nums.resize(4, 0);
    let commas = nums
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let path = |f: &str| res.join(f).display().to_string().replace('\\', "/");
    let rc = format!(
        r#"#include <winver.h>
1 ICON "{icon}"
1 24 "{manifest}"
VS_VERSION_INFO VERSIONINFO
FILEVERSION {commas}
PRODUCTVERSION {commas}
FILEOS VOS_NT_WINDOWS32
FILETYPE VFT_APP
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "0c0a04b0"
    BEGIN
      VALUE "CompanyName", "Detec-Duplicado"
      VALUE "FileDescription", "Detec-Duplicado - monitor de archivos duplicados, sospechosos y poco usados"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "detec-duplicado"
      VALUE "OriginalFilename", "detec-duplicado.exe"
      VALUE "ProductName", "Detec-Duplicado"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0c0a, 1200
  END
END
"#,
        icon = path("detec-duplicado.ico"),
        manifest = path("detec-duplicado.manifest"),
    );
    let rc_path = out.join("recursos.rc");
    std::fs::write(&rc_path, rc).unwrap();
    let obj = out.join("recursos.o");
    let host_is_windows = std::env::var("HOST")
        .map(|h| h.contains("windows"))
        .unwrap_or(false);
    let windres = std::env::var("WINDRES").unwrap_or_else(|_| {
        if host_is_windows {
            "windres".into()
        } else {
            "x86_64-w64-mingw32-windres".into()
        }
    });
    let status = Command::new(&windres)
        .arg("--input")
        .arg(&rc_path)
        .arg("--output")
        .arg(&obj)
        .arg("--output-format=coff")
        .status()
        .unwrap_or_else(|e| panic!("no se pudo ejecutar {windres} (instala mingw-w64-gcc): {e}"));
    assert!(status.success(), "{windres} falló al compilar los recursos");
    println!("cargo:rustc-link-arg-bins={}", obj.display());
}
