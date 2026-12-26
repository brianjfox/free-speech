//! What differs between operating systems: where state is kept, and how
//! the machine is kept awake while it serves.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Where the daemon keeps its state when not told otherwise.
pub fn default_state_dir() -> Option<PathBuf> {
    fsp_control::default_dir("peddlerd")
}

/// Keeps a state directory out of backups. The keys in it identify this
/// seller. A copy restored onto another machine would be a second seller
/// with the same identity.
///
/// On macOS this sets the attribute that Time Machine and other backup
/// tools honor, on the directory itself, so that the exclusion travels
/// with it. It reports whether the attribute was set.
pub fn exclude_from_backup(dir: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    Command::new("/usr/bin/xattr")
        .args([
            "-w",
            "com.apple.metadata:com_apple_backup_excludeItem",
            "com.apple.backupd",
        ])
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Holds the machine out of idle sleep for as long as it lives.
///
/// A sleeping Mac serves nobody and drops every customer without notice.
/// This does not prevent the sleep a person asks for by closing the lid
/// or choosing Sleep.
pub struct Awake(Option<Child>);

impl Awake {
    /// Begins holding the machine awake, if this system offers a way.
    /// The hold ends when this process does, however it ends.
    pub fn hold() -> Self {
        if !cfg!(target_os = "macos") {
            return Self(None);
        }
        // The system's own tool takes the assertion and releases it when
        // the process it watches exits, so a crash here cannot leave the
        // machine awake for good.
        let child = Command::new("/usr/bin/caffeinate")
            .args(["-i", "-w", &std::process::id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok();
        Self(child)
    }

    /// Whether the machine is in fact being held awake.
    pub fn is_held(&self) -> bool {
        self.0.is_some()
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
