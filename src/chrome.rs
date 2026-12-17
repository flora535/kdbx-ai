//! Chrome extension preparation and native-messaging registration.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::util;

const HOST: &str = "com.kdbx_ai.handoff";
const EXTENSION_JS: &str = include_str!("../kdbx_ai/extension.js");
const CHROME_GUARD: &str = include_str!("../kdbx_ai/chrome-guard.mjs");
const CHROME_LOGIN: &str = include_str!("../kdbx_ai/chrome-login.mjs");
const KEEPASSXC_FORM: &str = include_str!("../kdbx_ai/keepassxc-form.mjs");
const KEEPASSXC_LICENSE: &str = include_str!("../kdbx_ai/keepassxc-browser.LICENSE");

pub fn extension_dir() -> PathBuf {
    PathBuf::from("/Library/Application Support/KDBX AI/extension")
}

/// Chrome maps each nibble of the SHA-256 digest directly to `a` through `p`.
pub fn extension_id(path: &Path) -> Result<String> {
    let digest = Sha256::digest(resolve_path(path)?.as_os_str().as_bytes());
    let mut id = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    Ok(id)
}

fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_owned();
    }
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "_@%+=:,./-".contains(character))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    while !existing.exists() {
        missing.push(
            existing
                .file_name()
                .ok_or_else(|| anyhow!("invalid_path"))?
                .to_owned(),
        );
        existing = existing.parent().ok_or_else(|| anyhow!("invalid_path"))?;
    }
    let mut resolved = existing.canonicalize()?;
    for part in missing.iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn root_guards(output: &Path) -> Result<()> {
    if util::uid() != 0 {
        return Ok(());
    }
    anyhow::ensure!(output.is_absolute(), "unsafe_extension_directory");
    let mut ancestor = output.parent().context("unsafe_extension_directory")?;
    while !ancestor.try_exists()? {
        ancestor = ancestor.parent().context("unsafe_extension_directory")?;
    }
    util::trusted_tree(ancestor)?;
    match fs::symlink_metadata(output) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
            {
                bail!("unsafe_extension_directory");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn versioned_module(source: &str, assets: &[String; 4]) -> String {
    let replacements = [
        ("./chrome-guard.mjs", assets[0].as_str()),
        ("./chrome-login.mjs", assets[1].as_str()),
        ("./keepassxc-form.mjs", assets[2].as_str()),
    ];
    let mut output = source.to_owned();
    for (original, versioned) in replacements {
        output = output.replace(&format!("\"{original}\""), &format!("\"./{versioned}\""));
    }
    output
}

pub fn prepare(output: &Path) -> Result<()> {
    root_guards(output)?;
    let mut hash = Sha256::new();
    for module in [CHROME_GUARD, CHROME_LOGIN, KEEPASSXC_FORM, EXTENSION_JS] {
        hash.update(module.as_bytes());
    }
    let digest = hex::encode(hash.finalize());
    let revision = format!("{}-{}", util::VERSION, &digest[..16]);
    let assets = [
        format!("chrome-guard-{revision}.mjs"),
        format!("chrome-login-{revision}.mjs"),
        format!("keepassxc-form-{revision}.mjs"),
        format!("worker-{revision}.js"),
    ];
    let manifest = serde_json::to_string_pretty(&json!({
        "manifest_version": 3,
        "name": "KDBX AI Private Login",
        "version": util::VERSION,
        "incognito": "not_allowed",
        "background": {"service_worker": assets[3], "type": "module"},
        "permissions": ["nativeMessaging", "management", "storage", "scripting", "alarms", "debugger", "webRequest", "contextMenus"],
        "host_permissions": ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"],
        "action": {"default_title": "Connect KDBX AI"},
    }))? + "\n";
    let files = vec![
        (assets[0].clone(), versioned_module(CHROME_GUARD, &assets)),
        (assets[1].clone(), versioned_module(CHROME_LOGIN, &assets)),
        (assets[2].clone(), versioned_module(KEEPASSXC_FORM, &assets)),
        (
            "keepassxc-browser.LICENSE".to_owned(),
            KEEPASSXC_LICENSE.to_owned(),
        ),
        (assets[3].clone(), versioned_module(EXTENSION_JS, &assets)),
        ("manifest.json".to_owned(), manifest),
    ];

    fs::create_dir_all(output)?;
    fs::set_permissions(output, fs::Permissions::from_mode(0o755))?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = tempfile::Builder::new()
        .prefix(".kdbx-ai-extension-")
        .tempdir_in(parent)?;
    for (name, contents) in &files {
        let path = staging.path().join(name);
        fs::write(&path, contents)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    }
    // Publish the manifest last so an interrupted update never points Chrome at
    // a partial asset set.
    for (name, _) in &files {
        fs::rename(staging.path().join(name), output.join(name))?;
    }
    Ok(())
}

fn validate_key(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("unsafe_native_host_key")?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != util::uid()
        || metadata.mode() & 0o077 != 0
        || metadata.len() != 32
    {
        bail!("unsafe_native_host_key");
    }
    Ok(())
}

fn create_key(path: &Path) -> Result<()> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(mut file) => {
            let mut key = [0u8; 32];
            File::open("/dev/urandom")?.read_exact(&mut key)?;
            file.write_all(&key)?;
            file.sync_all()?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => validate_key(path),
        Err(error) => Err(error.into()),
    }
}

pub fn register(
    extension_id: &str,
    launcher: Option<&Path>,
    chrome_data: Option<&Path>,
    child: &Path,
    extension_dir: &Path,
) -> Result<()> {
    if extension_id.len() != 32
        || !extension_id
            .bytes()
            .all(|byte| (b'a'..=b'p').contains(&byte))
    {
        bail!("invalid_extension_id");
    }
    let default_launcher = util::support()?.join("native-host");
    let launcher = resolve_path(launcher.unwrap_or(&default_launcher))?;
    fs::create_dir_all(launcher.parent().context("missing_launcher_parent")?)?;
    let key_path = launcher.with_extension("key");
    create_key(&key_path)?;

    let mut executable = child.canonicalize().context("native_child_unavailable")?;
    if let Some(release) = executable.parent().and_then(Path::parent)
        && release
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "releases")
    {
        executable = release
            .parent()
            .and_then(Path::parent)
            .context("missing_runtime")?
            .join("current/libexec/kdbx-ai-vault");
    }
    let script = format!(
        "#!/bin/sh\nexec {} --chrome-host {} {extension_id} \"$@\" 2>/dev/null\n",
        shell_quote(&executable.to_string_lossy()),
        shell_quote(&key_path.to_string_lossy()),
    );
    util::atomic_write(&launcher, script.as_bytes(), 0o700)?;
    let identity = json!({
        "extension_id": extension_id,
        "extension_dir": resolve_path(extension_dir)?.to_string_lossy(),
    });
    util::atomic_write(
        &launcher.with_extension("identity.json"),
        serde_json::to_string(&identity)?.as_bytes(),
        0o600,
    )?;

    let chrome_data = chrome_data
        .map(Path::to_path_buf)
        .unwrap_or(util::home()?.join("Library/Application Support/Google/Chrome"));
    let folder = chrome_data.join("NativeMessagingHosts");
    fs::create_dir_all(&folder)?;
    let manifest = serde_json::to_string_pretty(&json!({
        "name": HOST,
        "description": "KDBX AI private login transport",
        "path": launcher.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    }))? + "\n";
    util::atomic_write(
        &folder.join(format!("{HOST}.json")),
        manifest.as_bytes(),
        0o644,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_extension_without_site_files() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("extension");
        prepare(&output).unwrap();

        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["manifest_version"], 3);
        assert_eq!(
            manifest["host_permissions"],
            json!(["https://*/*", "http://localhost/*", "http://127.0.0.1/*"])
        );
        assert_eq!(manifest["background"]["type"], "module");
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(output.join("manifest.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(
            !fs::read_dir(&output)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("sites-"))
        );
        let worker = fs::read_to_string(
            output.join(manifest["background"]["service_worker"].as_str().unwrap()),
        )
        .unwrap();
        assert!(!worker.contains("sites.js"));
        assert!(worker.contains("./keepassxc-form-"));
    }
}
