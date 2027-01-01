use std::fs;
use std::io;
use std::path::Path;

/// Copy-on-write file cloning: the acceleration layer over
/// content-addressed snapshots.
///
/// Where the filesystem supports it, cloning a 5 GB workspace is
/// near-instant and stores only metadata — blocks are shared until
/// written. Where it does not, we fall back to a plain copy and
/// say so in the outcome, so callers never mistake a slow copy for
/// a cheap clone.
///
/// Platform support:
/// - Linux: `FICLONE` ioctl (Btrfs, XFS, OverlayFS metacopy, …)
/// - macOS: `clonefile(2)` (APFS)
/// - Windows: ReFS block cloning via `FSCTL_DUPLICATE_EXTENTS_TO_FILE`
///   (Dev Drive volumes). Implemented; needs verification on a real
///   ReFS volume, falls back to copy anywhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneOutcome {
    /// Blocks shared copy-on-write; near-zero extra space.
    Reflinked,
    /// Filesystem refused or does not support CoW; bytes copied.
    Copied,
}

#[derive(Clone, Debug, Default)]
pub struct TreeCloneStats {
    pub files: usize,
    pub reflinked_files: usize,
    pub copied_files: usize,
    pub logical_bytes: u64,
    /// Bytes that had to be physically copied (0 when all reflinked).
    pub copied_bytes: u64,
}

pub fn clone_file(source: &Path, destination: &Path) -> io::Result<CloneOutcome> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    // Cloning a file onto itself must never reach the copy
    // fallback, which removes the destination first — that
    // would delete the source and then fail to copy it.
    if let (Ok(src), Ok(dst)) = (fs::canonicalize(source), fs::canonicalize(destination)) {
        if src == dst {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "clone source and destination are the same file",
            ));
        }
    }
    match try_cow_clone(source, destination) {
        Ok(()) => {
            // A reflink is a brand-new inode with default
            // permissions; without this the executable bit (and
            // any restrictive mode) is silently lost, unlike
            // the copy fallback which preserves it.
            if let Ok(meta) = fs::metadata(source) {
                let _ = fs::set_permissions(destination, meta.permissions());
            }
            Ok(CloneOutcome::Reflinked)
        }
        Err(_) => {
            // Remove any partial destination the failed clone left.
            let _ = fs::remove_file(destination);
            fs::copy(source, destination)?;
            Ok(CloneOutcome::Copied)
        }
    }
}

#[cfg(target_os = "linux")]
fn try_cow_clone(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let src = fs::File::open(source)?;
    let dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let result = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn try_cow_clone(source: &Path, destination: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let src = CString::new(source.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let dst = CString::new(destination.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // clonefile(2) is in libSystem; declared directly to avoid
    // depending on a binding crate's feature flags.
    extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> i32;
    }
    let result = unsafe { clonefile(src.as_ptr(), dst.as_ptr(), 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "windows")]
fn try_cow_clone(source: &Path, destination: &Path) -> io::Result<()> {
    // ReFS block cloning: FSCTL_DUPLICATE_EXTENTS_TO_FILE.
    // Declared directly against kernel32 to avoid a binding crate.
    // The destination must exist with its final size set before
    // extents can be duplicated into it. Alignment: offsets and
    // length must be cluster-aligned except the final extent may
    // end at EOF, which is exactly our whole-file case.
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;

    const FSCTL_DUPLICATE_EXTENTS_TO_FILE: u32 = 0x0009_8344;
    const FILE_END_OF_FILE_INFO: i32 = 20;

    #[repr(C)]
    struct DuplicateExtentsData {
        file_handle: isize,
        source_file_offset: i64,
        target_file_offset: i64,
        byte_count: i64,
    }

    extern "system" {
        fn DeviceIoControl(
            device: isize,
            control_code: u32,
            in_buffer: *const std::ffi::c_void,
            in_buffer_size: u32,
            out_buffer: *mut std::ffi::c_void,
            out_buffer_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn SetFileInformationByHandle(
            file: isize,
            info_class: i32,
            info: *const std::ffi::c_void,
            info_size: u32,
        ) -> i32;
    }

    let _ = source.as_os_str().encode_wide();
    let src = fs::File::open(source)?;
    let size = src.metadata()?.len() as i64;
    let dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let dst_handle = dst.as_raw_handle() as isize;
    let end_of_file = size;
    let ok = unsafe {
        SetFileInformationByHandle(
            dst_handle,
            FILE_END_OF_FILE_INFO,
            &end_of_file as *const i64 as *const std::ffi::c_void,
            std::mem::size_of::<i64>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if size == 0 {
        return Ok(());
    }
    let data = DuplicateExtentsData {
        file_handle: src.as_raw_handle() as isize,
        source_file_offset: 0,
        target_file_offset: 0,
        byte_count: size,
    };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            dst_handle,
            FSCTL_DUPLICATE_EXTENTS_TO_FILE,
            &data as *const DuplicateExtentsData as *const std::ffi::c_void,
            std::mem::size_of::<DuplicateExtentsData>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn try_cow_clone(_source: &Path, _destination: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "copy-on-write cloning not implemented on this platform yet",
    ))
}

/// Clone a whole workspace tree, reflinking every file the
/// filesystem allows and copying the rest. Symlinks are not
/// followed, matching snapshot capture.
pub fn clone_tree(source: &Path, destination: &Path) -> io::Result<TreeCloneStats> {
    fs::create_dir_all(destination)?;
    let source_canonical = fs::canonicalize(source)?;
    let destination_canonical = fs::canonicalize(destination)?;
    if source_canonical == destination_canonical {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "clone source and destination are the same directory",
        ));
    }
    // A destination inside the source tree (snapshot into a
    // subdir) must be excluded from the walk, or the clone
    // recurses into itself until paths overflow. The reverse
    // (source inside destination, e.g. restoring a snapshot
    // stored under the workspace) is legitimate and not
    // excluded.
    let exclude = if destination_canonical.starts_with(&source_canonical) {
        Some(destination_canonical)
    } else {
        None
    };
    let mut stats = TreeCloneStats::default();
    clone_tree_inner(source, source, destination, exclude.as_deref(), &mut stats)?;
    Ok(stats)
}

fn clone_tree_inner(
    root: &Path,
    dir: &Path,
    destination: &Path,
    exclude: Option<&Path>,
    stats: &mut TreeCloneStats,
) -> io::Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if let Some(exclude) = exclude {
            if fs::canonicalize(&path).is_ok_and(|canonical| canonical == exclude) {
                continue;
            }
        }
        let relative = path
            .strip_prefix(root)
            .expect("walked under root")
            .to_path_buf();
        let target = destination.join(&relative);
        if file_type.is_dir() {
            let relative = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if crate::snapshot::is_secret_path(&relative) {
                continue;
            }
            // Never clone our own object store, VCS internals or
            // regenerable dependency trees into a snapshot.
            if matches!(
                entry.file_name().to_string_lossy().as_ref(),
                ".matd"
                    | ".git"
                    | "node_modules"
                    | "target"
                    | ".venv"
                    | "venv"
                    | "dist"
                    | "build"
                    | "__pycache__"
                    | ".next"
                    | ".cache"
            ) {
                continue;
            }
            clone_tree_inner(root, &path, destination, exclude, stats)?;
        } else if file_type.is_file() {
            let relative = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if crate::snapshot::is_secret_path(&relative) {
                continue;
            }
            let bytes = fs::metadata(&path)?.len();
            stats.files += 1;
            stats.logical_bytes += bytes;
            match clone_file(&path, &target)? {
                CloneOutcome::Reflinked => stats.reflinked_files += 1,
                CloneOutcome::Copied => {
                    stats.copied_files += 1;
                    stats.copied_bytes += bytes;
                }
            }
        }
    }
    Ok(())
}
