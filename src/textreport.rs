//! Reporte en texto para la terminal.

use crate::model::*;

const B: &str = "\x1b[1m";
const R: &str = "\x1b[0m";
const RED: &str = "\x1b[31m";
const YEL: &str = "\x1b[33m";
const CY: &str = "\x1b[36m";
const DIM: &str = "\x1b[2m";

pub fn print(r: &Report, top: usize) {
    let t = &r.totals;
    let s = &r.stats;
    println!("{B}══ Reporte Detec-Duplicado ══{R}");
    if let Some(d) = r.generated_at {
        println!(
            "Generado: {}  ({:.0} s)",
            d.format("%d/%m/%Y %H:%M:%S"),
            r.scan_seconds
        );
    }
    println!(
        "Analizados {} archivos y {} carpetas ({}). Sin permiso de lectura: {}.{}",
        s.files,
        s.dirs,
        human_bytes(s.bytes),
        s.unreadable,
        if s.running_as_root {
            ""
        } else if s.platform == "windows" {
            " (ejecutado sin permisos de administrador: algunas carpetas del sistema no se pudieron leer)"
        } else {
            " (ejecutado sin root: algunas rutas del sistema no se pudieron leer)"
        }
    );

    println!(
        "\n{B}{RED}■ Archivos sospechosos: {} ({} de riesgo alto){R}",
        t.suspicious, t.suspicious_high
    );
    for f in r.suspicious.iter().take(top) {
        let c = match f.severity {
            Severity::Alta => RED,
            Severity::Media => YEL,
            Severity::Baja => DIM,
        };
        println!(
            "  {c}[{:?} {}/100]{R} {}",
            f.severity,
            f.score,
            f.path.display()
        );
        for reason in &f.reasons {
            println!("     {B}· {}{R} — {}", reason.title, reason.explanation);
        }
        println!("     {CY}→ {}{R}", f.recommendation);
    }

    println!(
        "\n{B}■ Carpetas duplicadas: {} grupos, {} desperdiciados{R}",
        t.folder_groups,
        human_bytes(t.folder_wasted)
    );
    for g in r.duplicate_folders.iter().take(top) {
        println!(
            "  {} en {} carpetas ({} archivos)",
            human_bytes(g.total_size),
            g.paths.len(),
            g.file_count
        );
        for p in &g.paths {
            println!("     {}", p.display());
        }
        println!("     {DIM}{}{R}", g.explanation);
    }

    println!(
        "\n{B}■ Archivos duplicados: {} grupos, {} desperdiciados{R}",
        t.duplicate_groups,
        human_bytes(t.duplicate_wasted)
    );
    for g in r.duplicate_files.iter().take(top) {
        println!("  {} × {} copias", human_bytes(g.size), g.paths.len());
        for p in &g.paths {
            let mark = if *p == g.keep { " (conservar)" } else { "" };
            println!("     {}{mark}", p.display());
        }
        println!("     {DIM}{}{R}", g.explanation);
    }

    println!(
        "\n{B}■ Archivos poco usados: {} ({}){R}",
        t.unused,
        human_bytes(t.unused_bytes)
    );
    for u in r.unused.iter().take(top) {
        println!(
            "  {}  {} días sin uso  {}",
            human_bytes(u.size),
            u.days_idle,
            u.path.display()
        );
    }
    if let Some(u) = r.unused.first() {
        println!("     {DIM}{}{R}", u.explanation);
    }

    println!(
        "\n{B}■ Espacio recuperable (innecesario para el sistema): {}{R}",
        human_bytes(t.reclaimable_bytes)
    );
    for l in r.reclaimable.iter().take(top) {
        println!(
            "  {} — {} ({})",
            human_bytes(l.size),
            l.name,
            l.path.display()
        );
        println!("     {DIM}{}{R}", l.explanation);
        println!("     {CY}→ {}{R}", l.suggestion);
    }
}
