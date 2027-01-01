//! Remembers the user's last progress across runs: last capsule,
//! last command, last step viewed. Stored in ~/.matd/progress.json
//! (never inside the capsule, never uploaded).

use std::path::PathBuf;

#[derive(Default, Clone)]
pub struct Progress {
    pub last_capsule: Option<String>,
    pub last_command: Option<String>,
    pub last_step: Option<usize>,
    pub updated_unix: u64,
}

fn progress_path() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".matd").join("progress.json"))
}

pub fn load() -> Progress {
    let Some(path) = progress_path() else { return Progress::default() };
    let Ok(text) = std::fs::read_to_string(&path) else { return Progress::default() };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return Progress::default() };
    Progress {
        last_capsule: v["last_capsule"].as_str().map(str::to_string),
        last_command: v["last_command"].as_str().map(str::to_string),
        last_step: v["last_step"].as_u64().map(|n| n as usize),
        updated_unix: v["updated_unix"].as_u64().unwrap_or(0),
    }
}

pub fn save(p: &Progress) {
    let Some(path) = progress_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let v = serde_json::json!({
        "last_capsule": p.last_capsule,
        "last_command": p.last_command,
        "last_step": p.last_step,
        "updated_unix": p.updated_unix,
    });
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, v.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn remember(capsule: Option<&str>, command: Option<&str>, step: Option<usize>) {
    let mut p = load();
    if let Some(c) = capsule {
        // Store absolute so resume works from any folder.
        let abs = std::fs::canonicalize(c)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| c.to_string());
        p.last_capsule = Some(abs);
    }
    if let Some(c) = command {
        p.last_command = Some(c.to_string());
    }
    if step.is_some() {
        p.last_step = step;
    }
    p.updated_unix = now_unix();
    save(&p);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_round_trip_shape() {
        let p = Progress {
            last_capsule: Some("C:\\x\\session.matd".into()),
            last_command: Some("python my_ai_agent.py".into()),
            last_step: Some(3),
            updated_unix: 42,
        };
        let v = serde_json::json!({
            "last_capsule": p.last_capsule,
            "last_command": p.last_command,
            "last_step": p.last_step,
            "updated_unix": p.updated_unix,
        });
        assert_eq!(v["last_step"], 3);
        assert_eq!(v["last_command"], "python my_ai_agent.py");
    }
}
