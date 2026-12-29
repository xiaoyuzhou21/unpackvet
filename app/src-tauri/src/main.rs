//! unpackvet desktop app — a thin, honest shell around the unpackvet CLI.
//!
//! The GUI does exactly two things:
//!   1. let the user drop (or pick) a file, and
//!   2. run the bundled `unpackvet` CLI sidecar as `unpackvet check <file> --json`
//!      and hand its stdout + exit code to the frontend for display.
//!
//! All checking logic lives in the CLI. This process never opens the
//! user's document itself, never writes to it, and never talks to the
//! network. The CLI is read-only and never echoes sensitive values;
//! the GUI adds no new exposure on top of that.

// Don't pop a console window next to the GUI on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use tauri::{DragDropEvent, Emitter, WindowEvent};
use tauri_plugin_dialog::DialogExt;

/// What one check run produced. `report` is the CLI's JSON already
/// parsed (when it printed any); `stdout`/`stderr` are kept verbatim
/// so the UI can show the raw output and the exit-code-2 reason.
#[derive(Serialize)]
struct CheckResult {
    path: String,
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    report: Option<serde_json::Value>,
}

fn sidecar_file_name() -> &'static str {
    if cfg!(windows) {
        "unpackvet.exe"
    } else {
        "unpackvet"
    }
}

/// Places the CLI binary might legitimately be, best first.
///
/// 1. `UNPACKVET_BIN` env var (developer override, handy in `tauri dev`).
/// 2. Next to this executable — where Tauri's `externalBin` sidecar
///    lands in every bundle format (macOS .app/Contents/MacOS/,
///    Windows install dir, Linux /usr/bin or AppImage usr/bin).
///    The GUI binary is named `unpackvet-app` precisely so this file
///    can keep the CLI's own name without colliding.
/// 3. `binaries/` next to the executable (some dev layouts).
/// 4. Development fallback: a CLI built at the repository root,
///    `<repo>/target/release/unpackvet`. From a dev binary under
///    `app/src-tauri/target/<profile>/` that is found by walking up
///    the ancestors; the literal `../../target/release/` covers
///    being launched with `app/src-tauri/` as the working directory.
fn sidecar_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();

    if let Ok(p) = std::env::var("UNPACKVET_BIN") {
        let p = p.trim();
        if !p.is_empty() {
            out.push(PathBuf::from(p));
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join(sidecar_file_name()));
            out.push(dir.join("binaries").join(sidecar_file_name()));
        }
        for ancestor in exe.ancestors() {
            out.push(
                ancestor
                    .join("target")
                    .join("release")
                    .join(sidecar_file_name()),
            );
        }
    }

    out.push(
        Path::new("../../target/release").join(sidecar_file_name()),
    );
    out.push(Path::new("../target/release").join(sidecar_file_name()));

    out
}

fn resolve_sidecar() -> Result<PathBuf, String> {
    let me = std::env::current_exe().ok();
    let candidates = sidecar_candidates();
    for cand in &candidates {
        if !cand.is_file() {
            continue;
        }
        // Never "find" ourselves if someone renamed the GUI binary.
        if let (Some(me), Ok(canon)) = (&me, cand.canonicalize()) {
            if let Ok(me_canon) = me.canonicalize() {
                if canon == me_canon {
                    continue;
                }
            }
        }
        return Ok(cand.clone());
    }
    let tried = candidates
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n  ");
    Err(format!(
        "找不到打包的 unpackvet 检查程序（sidecar），没法体检。\n\
         如果你是自己从源码构建的，先在仓库根目录 cargo build --release，\
         再按 app/README.md 把 CLI 复制成 src-tauri/binaries/unpackvet-<target-triple>。\n\
         找过这些位置：\n  {tried}"
    ))
}

fn check_file_blocking(path: String) -> Result<CheckResult, String> {
    // Existence check up front for a plain-language error; anything
    // subtler is the CLI's call (exit 2 with its own message).
    let meta = std::fs::metadata(&path).map_err(|e| {
        format!("读不到这个文件，可能它已经被移动或删除了：{path}\n（{e}）")
    })?;
    if !meta.is_file() {
        return Err(format!("这不是一个文件，没法体检：{path}"));
    }

    let bin = resolve_sidecar()?;

    // argv array, no shell anywhere near this: a file name full of
    // spaces, quotes or $(...) is just one argument.
    let output = Command::new(&bin).args(check_args(&path, &meta)).output()
        .map_err(|e| {
            format!(
                "启动 unpackvet 检查程序失败：{}（{e}）",
                bin.display()
            )
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_str::<serde_json::Value>(stdout.trim()).ok();

    Ok(CheckResult {
        path,
        stdout,
        stderr,
        exit_code: output.status.code(),
        report,
    })
}

/// Async + spawn_blocking so a big file never freezes the window.
#[tauri::command]
async fn check_file(path: String) -> Result<CheckResult, String> {
    tauri::async_runtime::spawn_blocking(move || check_file_blocking(path))
        .await
        .map_err(|e| format!("体检任务意外中断：{e}"))?
}


fn check_args(path: &str, meta: &std::fs::Metadata) -> Vec<String> {
    let _ = meta;
    vec!["check".into(), path.into(), "--json".into()]
}

/// Run the sidecar with explicit argv (used by extra commands).
fn run_cli(args: Vec<String>, display_path: String) -> Result<CheckResult, String> {
    let bin = resolve_sidecar()?;
    let output = Command::new(&bin).args(&args).output().map_err(|e| {
        format!("启动 unpackvet 检查程序失败：{}（{e}）", bin.display())
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_str::<serde_json::Value>(stdout.trim()).ok();
    Ok(CheckResult { path: display_path, stdout, stderr, exit_code: output.status.code(), report })
}

#[tauri::command]
async fn pick_dir(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("选一个文件夹").blocking_pick_folder()
    }).await.map_err(|e| format!("打开选文件夹窗口失败：{e}"))?;
    match picked {
        Some(tauri_plugin_dialog::FilePath::Path(p)) => Ok(Some(p.to_string_lossy().into_owned())),
        Some(tauri_plugin_dialog::FilePath::Url(u)) => Err(format!("选到的是一个链接而不是本地文件夹：{u}")),
        None => Ok(None),
    }
}

/// Native open-file dialog (tauri-plugin-dialog), filtered to the
/// formats unpackvet understands. The filter is a convenience,
/// not a security boundary — dropped files bypass it and the CLI
/// still validates the actual package. Returns None if cancelled.
#[tauri::command]
async fn pick_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    // blocking_pick_file pins the calling thread until the user
    // chooses, so keep it off the async runtime's workers too.
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("选一个要体检的压缩包")
            .add_filter("压缩包", &["zip", "tar", "gz", "tgz"])
            .blocking_pick_file()
    })
    .await
    .map_err(|e| format!("打开选文件窗口失败：{e}"))?;

    match picked {
        Some(tauri_plugin_dialog::FilePath::Path(p)) => {
            Ok(Some(p.to_string_lossy().into_owned()))
        }
        Some(tauri_plugin_dialog::FilePath::Url(u)) => Err(format!(
            "选到的是一个链接而不是本地文件，unpackvet 只检查本地文件：{u}"
        )),
        None => Ok(None),
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![check_file, pick_file, pick_dir])
        .on_window_event(|window, event| {
            // Forward OS drag-and-drop to the frontend as plain
            // events with real file paths. (With dragDropEnabled,
            // the webview's own HTML5 drop events don't fire, so
            // this is the reliable path on all three platforms.)
            if let WindowEvent::DragDrop(drag) = event {
                match drag {
                    DragDropEvent::Enter { .. } | DragDropEvent::Over { .. } => {
                        let _ = window.emit("unpackvet://drag-state", true);
                    }
                    DragDropEvent::Leave => {
                        let _ = window.emit("unpackvet://drag-state", false);
                    }
                    DragDropEvent::Drop { paths, .. } => {
                        let _ = window.emit("unpackvet://drag-state", false);
                        let paths: Vec<String> = paths
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        if !paths.is_empty() {
                            let _ = window.emit("unpackvet://file-dropped", paths);
                        }
                    }
                    _ => {}
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running unpackvet app");
}
