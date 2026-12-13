# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Rust tool (single binary, for Linux/Arch and Windows) that scans the whole filesystem for duplicate files and folders, suspicious or malicious files, rarely used files and reclaimable cache space. On Linux it runs as a systemd **user** service; on Windows it is a portable `.exe` built for the GUI subsystem (no console window). Double-clicking it starts it in the background with a tray icon and registers it in the HKCU `Run` key. Its data lives in `detec-duplicado-datos` next to the exe. Both serve a localhost web dashboard. Everything the user sees (UI, report text, explanations) is in **Spanish**: keep it that way. The tool only reports. It never deletes or moves files, and that is a design constraint.

## Commands

```bash
cargo build --release                                   # binary: target/release/detec-duplicado
cargo build --release --target x86_64-pc-windows-gnu    # Windows .exe (needs the mingw-w64-gcc package)
./target/release/detec-duplicado scan <dir> --top 5     # quick test on a small tree (writes report.json!)
./target/release/detec-duplicado daemon                 # dashboard at http://127.0.0.1:7878
./target/release/detec-duplicado install                # copy to ~/.local/bin and enable the user units
journalctl --user -u detec-duplicado -f
```

CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, `cargo check`/`test` and both release builds with `--locked`, so run `cargo fmt` before committing. `release.yml` publishes `detec-duplicado.exe` + `SHA256SUMS.txt` when a `vX.Y.Z` tag matching the `Cargo.toml` version is pushed. The exe is not Authenticode-signed; see `docs/CODE-SIGNING.md` before adding signing.

There is no test suite. To verify a change, build fixture trees in the scratchpad (duplicates, `cp -r` folder copies, scripts with `/dev/tcp/`, hidden ELF copies, `truncate -s 200M` plus `touch -d` old files) and run `scan` on them. Note that `scan` overwrites the real `~/.local/share/detec-duplicado/report.json` that the daemon and the login notification use.

To check the Windows build, run the `.exe` under Wine on a fixture tree (`wine detec-duplicado.exe scan 'Z:\path'`). It keeps its own config and report next to the exe, so it does not touch the Linux report. Set `port` in that config to something other than 7878 before starting its `daemon`, because the Linux service already uses 7878.

## Architecture

- `platform.rs`: everything that differs between Linux and Windows (file times and ids, permissions and hidden attribute, system and Windows folders, path comparison, privileges, fixed drives, desktop notifications, console). Use `platform::under`/`under_any` for path prefixes, not `Path::starts_with`: on Windows they compare case-insensitively. Use `platform::norm` before searching path text for fragments like `/node_modules/`. Windows-only code is behind `#[cfg(windows)]` and must still build with the command above.
- `tray.rs` (Windows only): the tray icon and its menu (open dashboard, scan now, quit), plus desktop notifications as tray balloons. Do not reintroduce PowerShell, `rundll32`, `reg.exe` or `taskkill` calls. Antivirus behavior monitors flag them, so use the native APIs through `windows-sys`.
- `build.rs` + `res/`: on Windows targets, embeds the icon, version info and manifest with `x86_64-w64-mingw32-windres`.
- `opener.rs`: reveals a file in the file manager (D-Bus `FileManager1` with an `xdg-open` fallback on Linux, `explorer /select` on Windows) and opens the dashboard URL. The service often starts before the graphical session, so on Linux it reads the graphical env vars from `systemctl --user show-environment`.
- `scanner.rs`: `run_scan` is the full pipeline, in one pass:
  1. A walkdir DFS builds flat `Vec<FileRec>` and `Vec<DirRec>`. Parents come from a depth stack, so children always have a higher index than their parent.
  2. Parallel suspicious analysis (rayon).
  3. Duplicates: group by size, keep one representative per (dev, ino) so hardlinks are not counted, then a partial hash of the first and last 16 KiB, then a full BLAKE3 hash through `HashCache`.
  4. Folder duplicates: a Merkle hash computed by iterating the dirs in reverse index order (leaves first). A dir qualifies only if every file in it got a full hash. A file with a unique size can never be duplicated, so this needs no extra hashing. Only the topmost group is reported, and file groups that lie entirely inside a reported folder are suppressed.
  5. Unused files and reclaimable locations (a hardcoded list in `locations()`).
- `suspicious.rs`: additive weighted heuristics. Each `Reason` carries a Spanish explanation. The content patterns and known malware names are wrapped in `o!("…")`, which XOR-encodes them at compile time (with `black_box` so the optimizer cannot fold them back). Without it the binary contains strings like `vssadmin delete shadows` and antivirus engines flag the tool itself as malware. Wrap every new pattern the same way. The file content is read only for "interesting" files (exec bit, temp dirs, Downloads, persistence paths, script or Windows extensions), so the whole-disk scan stays fast. The per-OS path lists (temp, persistence, download dirs) live in `Context`, built in `Context::new`. Package-managed trees (`no_content_scan`) are not scanned for text patterns, to avoid noise. `pacman.rs` provides the set of `/usr/bin` and `/usr/sbin` paths owned by packages, for the "binary without a package" signal (Linux only). The tool's own executable is never analyzed, because it contains every pattern it searches for.
- `daemon.rs`: `AppState`, shared through `Arc` and using std locks. It is touched by the async web handlers, the blocking scan task and the file watcher thread. `scan_loop` rescans every `rescan_hours` or when `scan_now` is notified. The watcher only covers `cfg.watch`, which is not recursive over the whole home, to stay within the inotify limits (on Windows each root is watched recursively with one handle). It debounces for 3 s, then `inspect_live` re-runs the heuristics and checks the new file for duplicates against the `SizeIndex` from the last scan. Every finding goes out as a `LiveEvent` on a broadcast channel.
- `web.rs`: an axum server bound to 127.0.0.1, with the dashboard HTML embedded through `include_str!("dashboard.html")` (vanilla JS, SSE at `/api/events`). `guard()` checks the Host header (against DNS rebinding) and requires an `X-Detec` header on POSTs (against CSRF). Keep both on any new endpoint.
- `main.rs`: the CLI, plus the systemd unit text used by `install` (on Windows `install` writes the `Run` key instead). With no subcommand it opens the dashboard, starting the daemon in the foreground if it is not running: that is the double-click path on Windows. The login unit is tied to `graphical-session.target` (the user runs Hyprland under a systemd-managed session).
- `config.rs`: `Config` uses `#[serde(default)]`, so adding a field with a default stays compatible with existing `config.toml` files.

Dependency versions are pinned to older majors (notify 6, walkdir 2, dirs 5, sha2 0.10, toml 0.8) on purpose: the code targets those APIs.
