use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn uid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn home() -> Result<PathBuf> {
    // Match the native core's login identity, including under sudo and launchd.
    unsafe {
        let entry = libc::getpwuid(uid());
        if entry.is_null() {
            bail!("user_home_unavailable");
        }
        Ok(PathBuf::from(
            std::ffi::CStr::from_ptr((*entry).pw_dir).to_str()?,
        ))
    }
}

pub fn support() -> Result<PathBuf> {
    Ok(home()?.join("Library/Application Support/KDBX AI"))
}

pub fn private_dir(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o022 != 0 {
        bail!("unsafe_private_directory");
    }
    Ok(())
}

pub fn trusted_tree(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.file_type().is_symlink() {
            bail!("trusted_installation_required");
        }
    }
    Ok(())
}

pub fn read_private(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid() || meta.mode() & 0o077 != 0 || meta.len() > limit {
        bail!("unsafe_private_file");
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        bail!("file_too_large");
    }
    Ok(data)
}

pub fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let mut staged = tempfile::NamedTempFile::new_in(path.parent().context("missing_parent")?)?;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    staged.write_all(contents)?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|e| e.error)?;
    File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}

pub fn current_release() -> Result<PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(exe.parent().context("missing_runtime")?.to_path_buf())
}

pub fn child() -> Result<PathBuf> {
    Ok(current_release()?.join("libexec/kdbx-ai-vault"))
}

pub fn checked_status(command: &mut Command) -> Result<()> {
    if !command.status()?.success() {
        bail!("command_failed");
    }
    Ok(())
}

pub fn native(command: &mut Command) -> Result<Value> {
    let result = command.stdout(Stdio::piped()).spawn()?.wait_with_output()?;
    let reply: Value = serde_json::from_slice(&result.stdout).context("invalid_native_reply")?;
    if reply.get("ok") != Some(&Value::Bool(true)) || !result.status.success() {
        let code = reply
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("native_command_failed");
        if code.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            bail!("{code}");
        }
        bail!("native_command_failed");
    }
    Ok(reply)
}
