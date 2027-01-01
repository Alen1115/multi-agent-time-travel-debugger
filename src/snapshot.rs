use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub type SnapshotId = u64;

#[derive(Clone, Debug, Default)]
pub struct CaptureStats {
    pub files: usize,
    pub logical_bytes: u64,
    /// Bytes actually stored for this snapshot. Unchanged files are
    /// shared with earlier snapshots, so this stays near zero when
    /// only a few files changed — the portable fallback for systems
    /// without copy-on-write filesystems. Where CoW exists
    /// (OverlayFS/Btrfs, APFS clonefile, ReFS block cloning) it
    /// becomes an acceleration layer over this same model.
    pub new_bytes_stored: u64,
}

/// Content-addressed workspace snapshots.
///
/// A snapshot is a map from relative path to content hash. File
/// contents live once in a blob store keyed by hash, so capturing a
/// 5GB workspace after a one-line edit stores one small blob, not
/// another 5GB.
#[derive(Clone, Debug, Default)]
pub struct SnapshotStore {
    blobs: BTreeMap<String, Vec<u8>>,
    /// When set, blobs live as files in this directory instead of
    /// memory, so capturing a multi-GB workspace does not load it
    /// into RAM. Hashing is streamed either way.
    blob_dir: Option<PathBuf>,
    snapshots: Vec<SnapshotManifest>,
}

#[derive(Clone, Debug, Default)]
struct SnapshotManifest {
    files: BTreeMap<String, String>,
    /// Unix permission bits per file (executable bit matters).
    modes: BTreeMap<String, u32>,
    /// Empty directories matter to builds and tools; a restore
    /// that drops them does not match the captured moment.
    dirs: Vec<String>,
}

fn hash_file_streaming(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    // BLAKE3: fast enough to hash a whole workspace before every
    // mutating tool call (~GB/s), which SHA-256 is not.
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn unique_temp(dir: &Path, tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    dir.join(format!(
        ".tmp-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Stream a file into a zstd object while re-hashing it, so a
/// multi-GB file never sits in RAM and a file that changed
/// after the first hash pass is caught before publishing.
fn stream_compress_verified(source: &Path, temp: &Path, expected_hash: &str) -> io::Result<u64> {
    let mut input = fs::File::open(source)?;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)?;
    let mut encoder = zstd::stream::write::Encoder::new(output, 3)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        encoder.write_all(&buffer[..read])?;
    }
    if hasher.finalize().to_hex().to_string() != expected_hash {
        drop(encoder);
        let _ = fs::remove_file(temp);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed during snapshot capture; retry",
        ));
    }
    let output = encoder
        .finish()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    output.sync_all()?;
    Ok(output.metadata()?.len())
}

/// Stream-decompress an object to a temp file while verifying
/// its hash; the destination is only replaced after the whole
/// object checks out, and RAM use stays at one buffer.
fn stream_decompress_verified(object: &Path, temp: &Path, expected_hash: &str) -> io::Result<()> {
    let input = fs::File::open(object)?;
    let mut decoder = zstd::stream::read::Decoder::new(input)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = decoder.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    output.sync_all()?;
    if hasher.finalize().to_hex().to_string() != expected_hash {
        drop(output);
        let _ = fs::remove_file(temp);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("object {expected_hash} failed integrity check"),
        ));
    }
    Ok(())
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    collect_files_and_dirs(dir, out, &mut Vec::new())
}

/// Directories never worth snapshotting: huge, regenerable,
/// and the reason naive capture stalls on real projects.
const DEFAULT_IGNORE: &[&str] = &[
    ".matd",
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".next",
    ".cache",
];

/// Files that must never enter a snapshot/bundle: a snapshot is
/// meant to be shareable as a bug scene, and CAS objects are
/// only compressed, not encrypted. Restoring without them is
/// the safe default; .matdignore cannot un-ignore these.
pub fn is_secret_file(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("credentials")
        || lower == ".npmrc"
        || lower == ".pypirc"
        || lower == "matd-ca-key.pem"
}

fn ignore_patterns(workspace: &Path) -> Vec<String> {
    let mut patterns: Vec<String> = DEFAULT_IGNORE.iter().map(|s| s.to_string()).collect();
    if let Ok(text) = fs::read_to_string(workspace.join(".matdignore")) {
        for line in text.lines() {
            let line = line.trim().trim_end_matches('/');
            if !line.is_empty() && !line.starts_with('#') {
                patterns.push(line.to_string());
            }
        }
    }
    patterns
}

fn collect_files_and_dirs(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> io::Result<()> {
    collect_inner(dir, dir, &ignore_patterns(dir), out, dirs)
}

fn collect_inner(
    root: &Path,
    dir: &Path,
    ignore: &[String],
    out: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        let name = entry.file_name().to_string_lossy().to_string();
        let relative = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if ignore
            .iter()
            .any(|pattern| pattern == &name || pattern == &relative)
        {
            continue;
        }
        if file_type.is_dir() {
            dirs.push(path.clone());
            collect_inner(root, &path, ignore, out, dirs)?;
        } else if file_type.is_file() && !is_secret_file(&name) {
            out.push(path);
        }
        // Symlinks are not followed: following them could escape the
        // workspace and snapshot files the agent never owned.
    }
    Ok(())
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Disk-backed blob store for large workspaces.
    pub fn with_blob_dir(blob_dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&blob_dir)?;
        Ok(Self {
            blob_dir: Some(blob_dir),
            ..Self::default()
        })
    }

    fn blob_exists(&self, hash: &str) -> bool {
        self.blobs.contains_key(hash)
            || self
                .blob_dir
                .as_ref()
                .is_some_and(|dir| dir.join(hash).exists())
    }

    pub fn capture(&mut self, workspace: &Path) -> io::Result<(SnapshotId, CaptureStats)> {
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        collect_files_and_dirs(workspace, &mut files, &mut dirs)?;
        files.sort();
        let mut manifest = SnapshotManifest {
            files: BTreeMap::new(),
            modes: BTreeMap::new(),
            dirs: dirs
                .iter()
                .map(|dir| {
                    dir.strip_prefix(workspace)
                        .expect("collected under workspace")
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect(),
        };
        let mut stats = CaptureStats::default();
        for path in files {
            let relative = path
                .strip_prefix(workspace)
                .expect("collected under workspace")
                .to_string_lossy()
                .replace('\\', "/");
            let size = fs::metadata(&path)?.len();
            stats.files += 1;
            stats.logical_bytes += size;
            let hash = hash_file_streaming(&path)?;
            if !self.blob_exists(&hash) {
                stats.new_bytes_stored += size;
                match &self.blob_dir {
                    Some(dir) => {
                        let blob_path = dir.join(&hash);
                        fs::copy(&path, &blob_path)?;
                        // The file may have changed while hashing;
                        // a blob whose contents do not match its
                        // name would poison every future restore.
                        if hash_file_streaming(&blob_path)? != hash {
                            let _ = fs::remove_file(&blob_path);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "file changed during snapshot capture; retry",
                            ));
                        }
                    }
                    None => {
                        self.blobs.insert(hash.clone(), fs::read(&path)?);
                    }
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
                manifest.modes.insert(relative.clone(), mode);
            }
            manifest.files.insert(relative, hash);
        }
        let id = self.snapshots.len() as SnapshotId;
        self.snapshots.push(manifest);
        Ok((id, stats))
    }

    /// Restore a snapshot into a directory: write every file in the
    /// manifest and remove files that are not in it, so the result
    /// matches the captured moment exactly.
    pub fn restore(&self, id: SnapshotId, workspace: &Path) -> io::Result<()> {
        let manifest = self
            .snapshots
            .get(id as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "snapshot not found"))?;
        // Validate the whole manifest BEFORE deleting anything:
        // a bad manifest must not destroy the workspace first
        // and fail second.
        for relative in manifest.files.keys() {
            if relative
                .split('/')
                .any(|part| part == ".." || part.is_empty())
                || Path::new(relative).is_absolute()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot path escapes workspace",
                ));
            }
        }
        fs::create_dir_all(workspace)?;
        let mut existing = Vec::new();
        collect_files(workspace, &mut existing)?;
        for path in existing {
            let relative = path
                .strip_prefix(workspace)
                .expect("collected under workspace")
                .to_string_lossy()
                .replace('\\', "/");
            if !manifest.files.contains_key(&relative) {
                fs::remove_file(&path)?;
            }
        }
        for dir in &manifest.dirs {
            if !dir.split('/').any(|part| part == ".." || part.is_empty()) {
                fs::create_dir_all(workspace.join(dir))?;
            }
        }
        for (relative, hash) in &manifest.files {
            if relative
                .split('/')
                .any(|part| part == ".." || part.is_empty())
                || Path::new(relative).is_absolute()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot path escapes workspace",
                ));
            }
            let destination = workspace.join(relative);
            // Never write through a symlink: a planted link inside
            // the workspace must not redirect a restore outside it.
            let mut cursor = workspace.to_path_buf();
            for part in relative.split('/') {
                cursor.push(part);
                if let Ok(meta) = fs::symlink_metadata(&cursor) {
                    if meta.file_type().is_symlink() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "snapshot restore would write through a symlink",
                        ));
                    }
                }
            }
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            match self.blobs.get(hash) {
                Some(bytes) => fs::write(&destination, bytes)?,
                None => {
                    let blob_path = self
                        .blob_dir
                        .as_ref()
                        .map(|dir| dir.join(hash))
                        .filter(|path| path.exists())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "blob missing"))?;
                    fs::copy(&blob_path, &destination)?;
                }
            }
            #[cfg(unix)]
            if let Some(mode) = manifest.modes.get(relative) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&destination, fs::Permissions::from_mode(*mode));
            }
        }
        Ok(())
    }

    pub fn stored_bytes(&self) -> u64 {
        self.blobs.values().map(|blob| blob.len() as u64).sum()
    }

    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }
}

/// On-disk CAS layout inside the workspace, per the design:
/// `.matd/objects/<blake3>` for file contents (zstd-compressed),
/// `.matd/snapshots/<id>.json` for the node manifest
/// `{ "path": "hash", ... }`. Independent of the user's .git.
pub struct CasStore {
    workspace: PathBuf,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CasManifest {
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub dirs: Vec<String>,
    #[serde(default)]
    pub modes: BTreeMap<String, u32>,
    #[serde(default)]
    pub label: String,
}

impl CasStore {
    pub fn open(workspace: &Path) -> io::Result<Self> {
        fs::create_dir_all(workspace.join(".matd/objects"))?;
        fs::create_dir_all(workspace.join(".matd/snapshots"))?;
        Ok(Self {
            workspace: workspace.to_path_buf(),
        })
    }

    fn objects_dir(&self) -> PathBuf {
        self.workspace.join(".matd/objects")
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.workspace.join(".matd/snapshots")
    }

    pub fn list(&self) -> io::Result<Vec<u64>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(self.snapshots_dir())? {
            let entry = entry?;
            if let Some(stem) = entry
                .path()
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.parse::<u64>().ok())
            {
                ids.push(stem);
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Capture the workspace now. Only changed files are stored,
    /// compressed, under their BLAKE3 hash.
    pub fn capture(&self, label: &str) -> io::Result<(u64, CaptureStats)> {
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        collect_files_and_dirs(&self.workspace, &mut files, &mut dirs)?;
        files.sort();
        let mut manifest = CasManifest {
            label: label.to_string(),
            dirs: dirs
                .iter()
                .map(|dir| {
                    dir.strip_prefix(&self.workspace)
                        .expect("collected under workspace")
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect(),
            ..Default::default()
        };
        let mut stats = CaptureStats::default();
        for path in files {
            let relative = path
                .strip_prefix(&self.workspace)
                .expect("collected under workspace")
                .to_string_lossy()
                .replace('\\', "/");
            // WAL/SHM sidecars are folded into the database file by
            // the Online Backup API below; storing them separately
            // would capture an inconsistent moment.
            if relative.ends_with("-wal") || relative.ends_with("-shm") {
                continue;
            }
            let size = fs::metadata(&path)?.len();
            stats.files += 1;
            stats.logical_bytes += size;
            // Single-file databases are captured through the
            // SQLite Online Backup API: a consistent copy even
            // while an agent holds the database open in WAL mode.
            // SQLite backup lands in a temp file, never RAM.
            let backup_path = if is_sqlite_file(&path) {
                sqlite_online_backup(&path)?
            } else {
                None
            };
            let source = backup_path.as_deref().unwrap_or(&path);
            let hash = hash_file_streaming(source)?;
            let object = self.objects_dir().join(&hash);
            if !object.exists() {
                let temp = unique_temp(&self.objects_dir(), &hash);
                let stored = stream_compress_verified(source, &temp, &hash);
                match stored {
                    Ok(len) => {
                        stats.new_bytes_stored += len;
                        if let Err(e) = fs::rename(&temp, &object) {
                            let _ = fs::remove_file(&temp);
                            // Another capture may have published
                            // the same object first; that is fine.
                            if !object.exists() {
                                if let Some(bp) = &backup_path {
                                    let _ = fs::remove_file(bp);
                                }
                                return Err(e);
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(bp) = &backup_path {
                            let _ = fs::remove_file(bp);
                        }
                        return Err(e);
                    }
                }
            }
            if let Some(bp) = &backup_path {
                let _ = fs::remove_file(bp);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
                manifest.modes.insert(relative.clone(), mode);
            }
            manifest.files.insert(relative, hash);
        }
        let id = self.list()?.last().map_or(0, |last| last + 1);
        let manifest_path = self.snapshots_dir().join(format!("{id}.json"));
        let temp = self.snapshots_dir().join(format!(".tmp-{id}.json"));
        fs::write(
            &temp,
            serde_json::to_vec_pretty(&manifest)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        )?;
        fs::rename(&temp, &manifest_path)?;
        Ok((id, stats))
    }

    pub fn workspace_bytes(&self) -> io::Result<u64> {
        let mut files = Vec::new();
        collect_files(&self.workspace, &mut files)?;
        let mut total = 0;
        for path in files {
            total += fs::metadata(&path)?.len();
        }
        Ok(total)
    }

    /// Scheme B: OS-native copy-on-write clone of the whole
    /// workspace into `.matd/cow/<id>`. On APFS (clonefile),
    /// Btrfs/XFS (FICLONE) and ReFS Dev Drive (block cloning)
    /// this is near-zero space and milliseconds; elsewhere it
    /// falls back to copying and reports that honestly.
    pub fn capture_cow(&self, label: &str) -> io::Result<(u64, crate::cow::TreeCloneStats)> {
        let id = self.list()?.last().map_or(0, |last| last + 1);
        let destination = self.workspace.join(format!(".matd/cow/{id}"));
        fs::create_dir_all(destination.parent().expect("cow parent"))?;
        let stats = crate::cow::clone_tree(&self.workspace, &destination)?;
        let manifest = CasManifest {
            label: format!("cow: {label}"),
            ..Default::default()
        };
        fs::write(
            self.snapshots_dir().join(format!("{id}.json")),
            serde_json::to_vec_pretty(&manifest)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        )?;
        Ok((id, stats))
    }

    pub fn is_cow(&self, id: u64) -> bool {
        self.workspace.join(format!(".matd/cow/{id}")).is_dir()
    }

    fn restore_cow(&self, id: u64) -> io::Result<()> {
        let source = self.workspace.join(format!(".matd/cow/{id}"));
        // Delete current files, then clone the snapshot back.
        let mut existing = Vec::new();
        collect_files(&self.workspace, &mut existing)?;
        for path in existing {
            fs::remove_file(&path)?;
        }
        crate::cow::clone_tree(&source, &self.workspace)?;
        Ok(())
    }

    pub fn manifest(&self, id: u64) -> io::Result<CasManifest> {
        let bytes = fs::read(self.snapshots_dir().join(format!("{id}.json")))?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Rewind the workspace to a snapshot: restore every file in
    /// the manifest and delete files added after it. `.matd`
    /// itself is never touched.
    pub fn restore(&self, id: u64) -> io::Result<()> {
        if self.is_cow(id) {
            return self.restore_cow(id);
        }
        let manifest = self.manifest(id)?;
        // Validate everything before deleting anything.
        for dir in &manifest.dirs {
            if Path::new(dir).is_absolute()
                || Path::new(dir)
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe dir in snapshot manifest: {dir}"),
                ));
            }
        }
        for (relative, hash) in &manifest.files {
            if Path::new(relative).is_absolute()
                || Path::new(relative)
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe path in snapshot manifest: {relative}"),
                ));
            }
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid object hash in manifest: {hash}"),
                ));
            }
            if !self.objects_dir().join(hash).exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("object {hash} missing; workspace left untouched"),
                ));
            }
        }
        // Remove files not in the manifest.
        let mut existing = Vec::new();
        collect_files(&self.workspace, &mut existing)?;
        for path in existing {
            let relative = path
                .strip_prefix(&self.workspace)
                .expect("collected under workspace")
                .to_string_lossy()
                .replace('\\', "/");
            if !manifest.files.contains_key(&relative) {
                fs::remove_file(&path)?;
            }
        }
        for dir in &manifest.dirs {
            if Path::new(dir).is_absolute()
                || Path::new(dir)
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe dir in snapshot manifest: {dir}"),
                ));
            }
            fs::create_dir_all(self.workspace.join(dir))?;
        }
        for (relative, hash) in &manifest.files {
            if Path::new(relative).is_absolute()
                || Path::new(relative)
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe path in snapshot manifest: {relative}"),
                ));
            }
            // Hash must be a plain BLAKE3 hex digest: a crafted
            // manifest must not turn it into a path traversal.
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid object hash in manifest: {hash}"),
                ));
            }
            let destination = self.workspace.join(relative);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            // Never write through a planted symlink, including a
            // symlinked parent directory (a -> /etc, a/passwd).
            {
                let mut cursor = self.workspace.clone();
                for part in relative.split('/') {
                    cursor.push(part);
                    if let Ok(meta) = fs::symlink_metadata(&cursor) {
                        if meta.file_type().is_symlink() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "snapshot restore would write through a symlink",
                            ));
                        }
                    }
                }
            }
            // Stream to a sibling temp, verify, then swap in:
            // a corrupt object never truncates the live file.
            let parent = destination.parent().unwrap_or(&self.workspace);
            let temp = unique_temp(parent, hash);
            stream_decompress_verified(&self.objects_dir().join(hash), &temp, hash)?;
            if destination.exists() {
                fs::remove_file(&destination)?;
            }
            if let Err(e) = fs::rename(&temp, &destination) {
                let _ = fs::remove_file(&temp);
                return Err(e);
            }
            if is_sqlite_file(&destination) {
                // Stale WAL/SHM from the rewound-away future would
                // corrupt the restored database; remove them.
                for suffix in ["-wal", "-shm"] {
                    let sidecar = destination.with_file_name(format!(
                        "{}{suffix}",
                        destination
                            .file_name()
                            .map(|name| name.to_string_lossy().to_string())
                            .unwrap_or_default()
                    ));
                    let _ = fs::remove_file(sidecar);
                }
            }
            #[cfg(unix)]
            if let Some(mode) = manifest.modes.get(relative) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&destination, fs::Permissions::from_mode(*mode));
            }
        }
        Ok(())
    }
}

fn is_sqlite_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("db" | "sqlite" | "sqlite3" | "duckdb")
    )
}

/// Consistent single-file database copy via the SQLite Online
/// Backup API. DuckDB files share the same single-file shape and
/// are copied as plain files when SQLite cannot open them.
fn sqlite_online_backup(path: &Path) -> io::Result<Option<PathBuf>> {
    let temp = std::env::temp_dir().join(format!(
        "matd-backup-{}-{}.db",
        std::process::id(),
        &blake3::hash(path.to_string_lossy().as_bytes())
            .to_hex()
            .as_str()[..12]
    ));
    let _ = fs::remove_file(&temp);
    let result = (|| -> io::Result<()> {
        let source =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        source
            .backup(rusqlite::DatabaseName::Main, &temp, None)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(())
    })();
    match result {
        Ok(()) => Ok(Some(temp)),
        // Not actually SQLite (e.g. DuckDB): capture the file
        // itself, still streamed and content-addressed.
        Err(_) => {
            let _ = fs::remove_file(&temp);
            Ok(None)
        }
    }
}
