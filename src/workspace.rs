//! Confined ephemeral probe workspace (`.lockgauge-<runid>/`), slot resolver,
//! pre-flight checks (writable, free space, read-only FS), AV sharing-violation retry,
//! and guaranteed RAII + signal-handler cleanup.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::crypto;
use crate::sys::{
    self, LockErrKind, NativeFile, OpenFlags, SysError, check_free_space_bytes,
    register_cleanup_dir, unregister_cleanup_dir,
};

pub const MIN_FREE_SPACE_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const MAX_SLOTS: u8 = 32;

pub struct ProbeWorkspace {
    root: PathBuf,
    run_id: String,
    owned: bool,
    av_interferer_hits: AtomicU64,
}

impl ProbeWorkspace {
    /// Creates a brand-new confined ephemeral directory `<target_dir>/.lockgauge-<runid>`
    /// after running non-destructive pre-flight checks.
    pub fn create(target_dir: &Path) -> Result<Self, String> {
        if !target_dir.exists() {
            return Err(format!(
                "target directory does not exist: {}",
                target_dir.display()
            ));
        }
        if !target_dir.is_dir() {
            return Err(format!(
                "target path is not a directory: {}",
                target_dir.display()
            ));
        }

        match check_free_space_bytes(target_dir) {
            Ok(avail) if avail < MIN_FREE_SPACE_BYTES => {
                return Err(format!(
                    "insufficient free space ({avail} bytes available; need at least {MIN_FREE_SPACE_BYTES} bytes)"
                ));
            }
            Ok(_) => {}
            Err(_) => {
                // Some virtual/FUSE mounts don't report statvfs/GetDiskFreeSpaceEx; allow write check below.
            }
        }

        let run_id = crypto::random_hex(8).map_err(|e| format!("CSPRNG failed: {e}"))?;
        let dir_name = format!(".lockgauge-{run_id}");
        let root = target_dir.join(&dir_name);
        fs::create_dir(&root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem {
                "target mount is read-only (EROFS)".to_string()
            } else {
                format!("cannot create probe workspace {}: {e}", root.display())
            }
        })?;

        register_cleanup_dir(root.clone());

        Ok(Self {
            root,
            run_id,
            owned: true,
            av_interferer_hits: AtomicU64::new(0),
        })
    }

    /// Binds to an existing workspace directory (used by remote workers).
    pub fn attach_existing(workspace_dir: &Path) -> Result<Self, String> {
        if !workspace_dir.is_dir() {
            return Err(format!(
                "workspace directory does not exist: {}",
                workspace_dir.display()
            ));
        }
        let name = workspace_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attached")
            .to_string();
        Ok(Self {
            root: workspace_dir.to_path_buf(),
            run_id: name,
            owned: false,
            av_interferer_hits: AtomicU64::new(0),
        })
    }

    /// Creates or opens `.lockgauge-<run_id>` inside a peer's mount path for cross-boundary mode.
    pub fn open_or_create_named(target_dir: &Path, run_id: &str) -> Result<Self, String> {
        // Validate run_id strictly alphanumeric/hex to prevent any path traversal.
        if run_id.is_empty()
            || run_id.len() > 48
            || !run_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid run_id format".to_string());
        }
        let root = target_dir.join(format!(".lockgauge-{run_id}"));
        if !root.exists() {
            fs::create_dir(&root)
                .map_err(|e| format!("failed creating workspace {}: {e}", root.display()))?;
        }
        Ok(Self {
            root,
            run_id: run_id.to_string(),
            owned: false,
            av_interferer_hits: AtomicU64::new(0),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn av_interferer_hits(&self) -> u64 {
        self.av_interferer_hits.load(Ordering::Relaxed)
    }

    /// Maps an opaque numeric slot (`0..MAX_SLOTS`) to a confined filename inside `.lockgauge-<runid>/`.
    /// Arbitrary paths are never accepted over any worker/peer transport.
    pub fn slot_path(&self, slot: u8) -> Result<PathBuf, SysError> {
        if slot >= MAX_SLOTS {
            return Err(SysError::new(
                LockErrKind::Other,
                0,
                format!("slot {slot} out of bounds (max {})", MAX_SLOTS - 1),
            ));
        }
        Ok(self.root.join(format!("slot_{slot:02}.dat")))
    }

    pub fn canary_path(&self) -> PathBuf {
        self.root.join("canary.dat")
    }

    /// Opens a slot with automatic retry for transient Windows Defender / AV `ERROR_SHARING_VIOLATION`
    /// when `flags.share` permits sharing (distinguishing AV interference from intentional share-mode tests).
    pub fn open_slot(&self, slot: u8, flags: OpenFlags) -> Result<NativeFile, SysError> {
        let path = self.slot_path(slot)?;
        let retry_av = flags.share.read && flags.share.write;
        for attempt in 0..4u32 {
            match NativeFile::open(&path, flags) {
                Ok(f) => return Ok(f),
                Err(e) if retry_av && e.kind == LockErrKind::SharingViolation && attempt < 3 => {
                    self.av_interferer_hits.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(15 * (attempt as u64 + 1)));
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Pre-populates a slot with initial bytes so read/lock tests start from deterministic state.
    pub fn init_slot(&self, slot: u8, initial_data: &[u8]) -> Result<PathBuf, SysError> {
        let path = self.slot_path(slot)?;
        let f = self.open_slot(slot, OpenFlags::read_write_create())?;
        f.set_len(initial_data.len() as u64)?;
        if !initial_data.is_empty() {
            f.write_at(0, initial_data, true)?;
        }
        Ok(path)
    }

    pub fn unlink_slot(&self, slot: u8) -> Result<(), SysError> {
        let path = self.slot_path(slot)?;
        sys::unlink_path(&path)
    }

    pub fn rename_slot(&self, src: u8, dst: u8) -> Result<(), SysError> {
        let s = self.slot_path(src)?;
        let d = self.slot_path(dst)?;
        sys::atomic_rename(&s, &d)
    }
}

impl Drop for ProbeWorkspace {
    fn drop(&mut self) {
        if self.owned {
            // Brief retry on Windows in case a just-killed crash holder handle is finalizing.
            for attempt in 0..4u64 {
                if fs::remove_dir_all(&self.root).is_ok() || !self.root.exists() {
                    break;
                }
                thread::sleep(Duration::from_millis(15 * (attempt + 1)));
            }
            unregister_cleanup_dir(&self.root);
        }
    }
}
