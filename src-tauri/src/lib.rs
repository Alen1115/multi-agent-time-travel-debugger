// MATD desktop shell, written by Muse.
//
// The frontend is the same React + React Flow timeline served by
// `matd ui` in a browser. In the desktop app it calls this command
// to load a capsule from disk instead of /api/session.
//
// NOTE: this shell has not been compiled yet — the build machine
// lacks the platform webview dev libraries (webkit2gtk on Linux).
// First desktop build happens on Windows/macOS with the Tauri
// prerequisites installed. The core `matd` crate it depends on is
// fully tested.

use std::path::Path;

/// Load a .matd capsule and return the timeline JSON the frontend
/// renders (events, recordings, coverage, confidence).
#[tauri::command]
fn load_capsule(path: String) -> Result<serde_json::Value, String> {
    let session = matd::storage::load_capsule(Path::new(&path))
        .map_err(|e| format!("failed to load capsule: {e}"))?;
    Ok(matd::storage::session_to_json(
        &session,
        &format!("capsule: {path}"),
    ))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![load_capsule])
        .run(tauri::generate_context!())
        .expect("error while running MATD desktop");
}
