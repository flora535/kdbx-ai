//! Install and update kdbx-ai release artifacts.
//!
//! An artifact holds the signed `kda` front end, `libexec/kdbx-ai-vault`,
//! `release.json` and, for Linux, an optional wheel with hashed requirements
//! and deploy units. Nothing is mutated until the manifest allowlist, every
//! digest and the platform identity have been verified. Releases are immutable
//! and `current`/`previous` are switched atomically and rolled back on error.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Supported release platforms.
pub const MACOS: &str = "macos-arm64";
pub const LINUX: &str = "linux-x86_64-ubuntu24.04";
const PLATFORMS: [&str; 2] = [MACOS, LINUX];

/// Release layout.
const ENTRYPOINT: &str = "kda";
const NATIVE: &str = "libexec/kdbx-ai-vault";
const MANIFEST: &str = "release.json";
const REQUIREMENTS: &str = "requirements-linux.txt";

/// Official release repository.
pub const REPOSITORY: &str = "flora535/kdbx-ai";

/// Update limits.
const ARCHIVE_LIMIT: u64 = 1 << 30;
const ENTRY_LIMIT: usize = 10_000;
const MANIFEST_LIMIT: u64 = 1 << 20;

/// A verified `release.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    pub native_version: String,
    pub platform: String,
    pub commit: String,
    pub files: BTreeMap<String, String>,
}

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

/// Reject absolute, empty, dot and backslash path components.
fn safe_relative(relative: &str) -> Result<()> {
    if relative.is_empty() || relative.starts_with('/') || relative.contains('\\') {
        bail!("unsafe_path");
    }
    if relative
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("unsafe_path");
    }
    if relative.chars().any(|character| (character as u32) < 32) {
        bail!("unsafe_path");
    }
    Ok(())
}

fn number(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|byte| byte.is_ascii_digit())
        && (part.len() == 1 || !part.starts_with('0'))
}

fn valid_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| number(part))
}

fn valid_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn os_release_values(contents: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for line in contents.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(
                key.trim().to_string(),
                value.trim().trim_matches('"').to_string(),
            );
        }
    }
    values
}

/// Map an OS identity onto the two supported release platforms.
fn platform_from(system: &str, machine: &str, os_release: &str) -> Result<&'static str> {
    let system = system.to_ascii_lowercase();
    let machine = machine.to_ascii_lowercase();
    if (system == "macos" || system == "darwin") && (machine == "arm64" || machine == "aarch64") {
        return Ok(MACOS);
    }
    if system == "linux" && (machine == "x86_64" || machine == "amd64") {
        let values = os_release_values(os_release);
        if values.get("ID").map(String::as_str) == Some("ubuntu")
            && values.get("VERSION_ID").map(String::as_str) == Some("24.04")
        {
            return Ok(LINUX);
        }
    }
    bail!("unsupported_platform")
}

/// The platform of the running host, or `unsupported_platform`.
pub fn platform() -> Result<String> {
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let machine = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        std::env::consts::ARCH
    };
    Ok(platform_from(std::env::consts::OS, machine, &os_release)?.to_string())
}

fn defaults(platform_name: &str) -> Result<(PathBuf, PathBuf)> {
    match platform_name {
        MACOS => Ok((
            PathBuf::from("/Library/Application Support/KDBX AI/runtime"),
            PathBuf::from("/usr/local/bin"),
        )),
        LINUX => Ok((
            PathBuf::from("/opt/kdbx-ai"),
            PathBuf::from("/usr/local/bin"),
        )),
        _ => bail!("unsupported_platform"),
    }
}

/// Default release root for this host.
pub fn default_prefix() -> PathBuf {
    platform()
        .ok()
        .and_then(|name| defaults(&name).ok())
        .map(|(prefix, _)| prefix)
        .unwrap_or_else(|| PathBuf::from("/opt/kdbx-ai"))
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    if !valid_version(&manifest.version)
        || !valid_version(&manifest.native_version)
        || !PLATFORMS.contains(&manifest.platform.as_str())
        || !valid_commit(&manifest.commit)
        || manifest.files.is_empty()
    {
        bail!("invalid_manifest");
    }
    let mut wheels = 0;
    for (relative, digest) in &manifest.files {
        safe_relative(relative)?;
        if !valid_digest(digest) || relative == MANIFEST {
            bail!("invalid_manifest");
        }
        let wheel = relative.ends_with(".whl");
        if wheel {
            wheels += 1;
        }
        if manifest.platform != LINUX
            && (wheel || relative == REQUIREMENTS || relative.starts_with("deploy/"))
        {
            bail!("invalid_manifest");
        }
    }
    if wheels > 1
        || !manifest.files.contains_key(ENTRYPOINT)
        || !manifest.files.contains_key(NATIVE)
    {
        bail!("invalid_manifest");
    }
    Ok(())
}

fn parse_manifest(data: &[u8]) -> Result<Manifest> {
    let manifest: Manifest =
        serde_json::from_slice(data).map_err(|_| anyhow!("invalid_manifest"))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Read and validate `release.json` from an artifact or installed release.
fn load_manifest(directory: &Path) -> Result<Manifest> {
    let path = directory.join(MANIFEST);
    let info = fs::symlink_metadata(&path).map_err(|_| anyhow!("missing_manifest"))?;
    if info.file_type().is_symlink() || !info.is_file() {
        bail!("unsafe_manifest");
    }
    if info.mode() & 0o022 != 0 {
        bail!("writable_release_asset");
    }
    if info.len() > MANIFEST_LIMIT {
        bail!("invalid_manifest");
    }
    let data = fs::read(&path).map_err(|_| anyhow!("invalid_manifest"))?;
    parse_manifest(&data)
}

/// Verify the exact manifest allowlist of an artifact directory.
fn verify_artifact(artifact: &Path, manifest: &Manifest) -> Result<()> {
    let info = fs::symlink_metadata(artifact).map_err(|_| anyhow!("missing_artifact"))?;
    if info.file_type().is_symlink() || !info.is_dir() {
        bail!("unsafe_artifact");
    }
    if info.mode() & 0o022 != 0 {
        bail!("writable_release_asset");
    }
    let mut seen = BTreeSet::new();
    walk_artifact(artifact, artifact, manifest, &mut seen)?;
    if seen.len() != manifest.files.len() {
        bail!("missing_file");
    }
    Ok(())
}

fn walk_artifact(
    root: &Path,
    directory: &Path,
    manifest: &Manifest,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    let entries = fs::read_dir(directory).map_err(|_| anyhow!("filesystem_error"))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(entry.map_err(|_| anyhow!("filesystem_error"))?.path());
    }
    paths.sort();
    for path in paths {
        let relative = path
            .strip_prefix(root)
            .ok()
            .and_then(|relative| relative.to_str())
            .ok_or_else(|| anyhow!("unsafe_path"))?
            .to_string();
        safe_relative(&relative)?;
        let info = fs::symlink_metadata(&path).map_err(|_| anyhow!("filesystem_error"))?;
        let file_type = info.file_type();
        if file_type.is_symlink() {
            bail!("unsafe_symlink");
        }
        if info.mode() & 0o7000 != 0 {
            bail!("unsafe_release_asset");
        }
        if file_type.is_dir() {
            if info.mode() & 0o022 != 0 {
                bail!("writable_release_asset");
            }
            walk_artifact(root, &path, manifest, seen)?;
            continue;
        }
        if !file_type.is_file() {
            bail!("unsafe_release_asset");
        }
        if info.mode() & 0o022 != 0 {
            bail!("writable_release_asset");
        }
        if relative == MANIFEST {
            continue;
        }
        let expected = manifest
            .files
            .get(&relative)
            .ok_or_else(|| anyhow!("unexpected_file"))?;
        let digest = sha256(&path).map_err(|_| anyhow!("digest_mismatch"))?;
        if &digest != expected {
            bail!("digest_mismatch");
        }
        seen.insert(relative);
    }
    Ok(())
}

/// Verify an extracted artifact directory and return its manifest.
pub fn verify(directory: &Path) -> Result<Manifest> {
    let manifest = load_manifest(directory)?;
    verify_artifact(directory, &manifest)?;
    Ok(manifest)
}

fn verify_release_files(release: &Path, manifest: &Manifest) -> Result<()> {
    for (relative, expected) in &manifest.files {
        let path = release.join(relative);
        let info = fs::symlink_metadata(&path).map_err(|_| anyhow!("release_corrupt"))?;
        if info.file_type().is_symlink() || !info.is_file() {
            bail!("release_corrupt");
        }
        if info.mode() & 0o6000 != 0 || info.mode() & 0o022 != 0 {
            bail!("release_corrupt");
        }
        if euid() == 0 {
            crate::util::trusted_tree(&path).map_err(|_| anyhow!("release_corrupt"))?;
        }
        if &sha256(&path).map_err(|_| anyhow!("release_corrupt"))? != expected {
            bail!("release_corrupt");
        }
    }
    Ok(())
}

fn validate_ancestors(path: &Path) -> Result<()> {
    for parent in path.ancestors().skip(1) {
        let info = fs::symlink_metadata(parent).map_err(|_| anyhow!("unsafe_parent_directory"))?;
        if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
            bail!("unsafe_parent_directory");
        }
    }
    Ok(())
}

fn validate_prefix(prefix: &Path) -> Result<()> {
    if euid() != 0 {
        bail!("install_requires_root");
    }
    let info = match fs::symlink_metadata(prefix) {
        Ok(info) => info,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(prefix).map_err(|_| anyhow!("unsafe_prefix"))?;
            fs::set_permissions(prefix, fs::Permissions::from_mode(0o755))
                .map_err(|_| anyhow!("unsafe_prefix"))?;
            fs::symlink_metadata(prefix).map_err(|_| anyhow!("unsafe_prefix"))?
        }
        Err(_) => bail!("unsafe_prefix"),
    };
    if info.file_type().is_symlink() || !info.is_dir() {
        bail!("unsafe_prefix");
    }
    if info.uid() != 0 {
        bail!("prefix_not_root_owned");
    }
    if info.mode() & 0o022 != 0 {
        bail!("unsafe_prefix_permissions");
    }
    validate_ancestors(prefix)
}

fn validate_bin_dir(bin_dir: &Path) -> Result<()> {
    let info = match fs::symlink_metadata(bin_dir) {
        Ok(info) => info,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(bin_dir).map_err(|_| anyhow!("unsafe_bin_directory"))?;
            fs::set_permissions(bin_dir, fs::Permissions::from_mode(0o755))
                .map_err(|_| anyhow!("unsafe_bin_directory"))?;
            fs::symlink_metadata(bin_dir).map_err(|_| anyhow!("unsafe_bin_directory"))?
        }
        Err(_) => bail!("unsafe_bin_directory"),
    };
    if info.file_type().is_symlink()
        || !info.is_dir()
        || info.uid() != 0
        || info.mode() & 0o022 != 0
    {
        bail!("unsafe_bin_directory");
    }
    validate_ancestors(bin_dir)
}

/// Create root-owned release trees the agent account can still read.
struct ReadableUmask(libc::mode_t);

impl ReadableUmask {
    fn new() -> Self {
        ReadableUmask(unsafe { libc::umask(0o022) })
    }
}

impl Drop for ReadableUmask {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.0);
        }
    }
}

/// Exclusive installation lock held for the whole mutation.
struct Lock {
    _file: File,
}

impl Lock {
    fn acquire(prefix: &Path) -> Result<Self> {
        let path = prefix.join(".install.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| anyhow!("unsafe_lock"))?;
        let info = file.metadata().map_err(|_| anyhow!("unsafe_lock"))?;
        if !info.is_file() || info.uid() != euid() {
            bail!("unsafe_lock");
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| anyhow!("unsafe_lock"))?;
        if file.try_lock_exclusive().is_err() {
            bail!("install_locked");
        }
        Ok(Lock { _file: file })
    }
}

fn command_failed() -> anyhow::Error {
    anyhow!("command_failed")
}

fn version_output(program: &Path) -> Result<Output> {
    let output = Command::new(program)
        .arg("--version")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| command_failed())?;
    if !output.status.success() {
        bail!("command_failed");
    }
    Ok(output)
}

fn matches_version(output: &Output, name: &str, version: &str) -> bool {
    std::str::from_utf8(&output.stdout)
        .map(|stdout| stdout.trim() == format!("{name} {version}"))
        .unwrap_or(false)
}

fn verify_signature(program: &Path) -> Result<()> {
    let status = Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg("--strict")
        .arg(program)
        .stdin(Stdio::null())
        .status()
        .map_err(|_| command_failed())?;
    if !status.success() {
        bail!("command_failed");
    }
    Ok(())
}

/// Verify the macOS signature before the front end is ever executed, then
/// require exactly the manifest version.
fn verify_entrypoint(release: &Path, version: &str, platform_name: &str) -> Result<()> {
    let command = release.join(ENTRYPOINT);
    if !command.is_file() {
        bail!("missing_entrypoint");
    }
    if platform_name == MACOS {
        verify_signature(&command)?;
    }
    let output = version_output(&command)?;
    if !matches_version(&output, ENTRYPOINT, version) {
        bail!("version_mismatch");
    }
    Ok(())
}

/// The macOS backend must be signed and report exactly the manifest version.
fn verify_mac_runtime(release: &Path, version: &str) -> Result<()> {
    let child = release.join(NATIVE);
    verify_signature(&child)?;
    let output = version_output(&child)?;
    if !matches_version(&output, "kdbx-ai-vault", version) {
        bail!("native_version_mismatch");
    }
    Ok(())
}

fn create_venv(path: &Path) -> Result<()> {
    let version = Command::new("python3.12")
        .args([
            "-c",
            "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| anyhow!("python_too_old"))?;
    if !version.status.success() {
        bail!("python_too_old");
    }
    let status = Command::new("python3.12")
        .arg("-m")
        .arg("venv")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|_| command_failed())?;
    if !status.success() {
        bail!("command_failed");
    }
    Ok(())
}

fn pip_install(python: &Path, arguments: &[&std::ffi::OsStr]) -> Result<()> {
    let status = Command::new(python)
        .arg("-m")
        .arg("pip")
        .arg("install")
        .arg("--no-deps")
        .arg("--no-input")
        .arg("--disable-pip-version-check")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|_| command_failed())?;
    if !status.success() {
        bail!("command_failed");
    }
    Ok(())
}

/// The systemd backend runs with a read-only package tree, so preload the
/// camoucore fingerprint model into site-packages and relax its modes.
const BROWSER_MODEL: &str = "import os\nos.environ.pop('FPGEN_MODEL_URL', None)\nfrom camoucore.fpgen_model import ensure_fpgen_model, fpgen_data_dir, PIN, STAMP\nensure_fpgen_model()\ndata = fpgen_data_dir()\ndata.chmod(0o755)\nfor name in (*PIN['file_sha256'], STAMP):\n    (data / name).chmod(0o644)\n";

fn prepare_browser_model(python: &Path) -> Result<()> {
    let status = Command::new(python)
        .arg("-I")
        .arg("-c")
        .arg(BROWSER_MODEL)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|_| command_failed())?;
    if !status.success() {
        bail!("command_failed");
    }
    Ok(())
}

/// Build the Linux backend virtualenv: hashed requirements, model, then wheel.
fn prepare_backend(release: &Path, manifest: &Manifest) -> Result<()> {
    let venv = release.join("venv");
    create_venv(&venv)?;
    let python = venv.join("bin/python");
    if !python.is_file() {
        bail!("missing_venv");
    }
    if manifest.files.contains_key(REQUIREMENTS) {
        let requirements = release.join(REQUIREMENTS);
        pip_install(
            &python,
            &[
                std::ffi::OsStr::new("--require-hashes"),
                std::ffi::OsStr::new("-r"),
                requirements.as_os_str(),
            ],
        )?;
        prepare_browser_model(&python)?;
    }
    let wheel = manifest
        .files
        .keys()
        .find(|relative| relative.ends_with(".whl"))
        .context("invalid_manifest")?;
    pip_install(&python, &[release.join(wheel).as_os_str()])
}

fn ensure_releases(prefix: &Path) -> Result<PathBuf> {
    let releases = prefix.join("releases");
    let info = match fs::symlink_metadata(&releases) {
        Ok(info) => info,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&releases).map_err(|_| anyhow!("unsafe_releases"))?;
            fs::set_permissions(&releases, fs::Permissions::from_mode(0o755))
                .map_err(|_| anyhow!("unsafe_releases"))?;
            fs::symlink_metadata(&releases).map_err(|_| anyhow!("unsafe_releases"))?
        }
        Err(_) => bail!("unsafe_releases"),
    };
    if info.file_type().is_symlink() || !info.is_dir() {
        bail!("unsafe_releases");
    }
    if info.mode() & 0o022 != 0 || (euid() == 0 && info.uid() != 0) {
        bail!("unsafe_releases");
    }
    Ok(releases)
}

fn copy_release_files(artifact: &Path, release: &Path, manifest: &Manifest) -> Result<()> {
    for relative in manifest.files.keys() {
        let source = artifact.join(relative);
        let destination = release.join(relative);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|_| anyhow!("filesystem_error"))?;
        }
        let mode = fs::symlink_metadata(&source)
            .map_err(|_| anyhow!("filesystem_error"))?
            .mode()
            & 0o777;
        copy_asset(&source, &destination, mode)?;
    }
    let source = artifact.join(MANIFEST);
    let destination = release.join(MANIFEST);
    copy_asset(&source, &destination, 0o644)?;
    Ok(())
}

fn copy_asset(source: &Path, destination: &Path, mode: u32) -> Result<()> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source)?;
    anyhow::ensure!(input.metadata()?.is_file(), "unsafe_release_asset");
    // macOS fs::copy can clone the source owner and ACL; install contents only.
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(destination)?;
    io::copy(&mut input, &mut output)?;
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    output.sync_all()?;
    anyhow::ensure!(output.metadata()?.uid() == euid(), "unsafe_release_asset");
    Ok(())
}

fn replace_symlink(path: &Path, target: &Path) -> Result<()> {
    let name = path
        .file_name()
        .context("unsafe_release")?
        .to_string_lossy()
        .to_string();
    let temporary = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    symlink(target, &temporary).map_err(|_| anyhow!("filesystem_error"))?;
    if fs::rename(&temporary, path).is_err() {
        let _ = fs::remove_file(&temporary);
        bail!("filesystem_error");
    }
    Ok(())
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|info| info.file_type().is_symlink())
        .unwrap_or(false)
}

/// Everything `switch_current` changed, so it can be undone exactly.
#[derive(Debug, Default)]
struct Switch {
    changed: bool,
    previous: Option<PathBuf>,
    previous_link: Option<PathBuf>,
    had_previous_link: bool,
}

/// Point `current` at `release`, keeping the target it replaced in `previous`.
fn switch_current(prefix: &Path, release: &Path) -> Result<Switch> {
    let current = prefix.join("current");
    let target = release
        .strip_prefix(prefix)
        .context("unsafe_release")?
        .to_path_buf();
    let mut state = Switch::default();
    match fs::symlink_metadata(&current) {
        Ok(info) => {
            if !info.file_type().is_symlink() {
                bail!("unsafe_current");
            }
            let previous = fs::read_link(&current).map_err(|_| anyhow!("unsafe_current"))?;
            if previous == target {
                return Ok(state);
            }
            let link = prefix.join("previous");
            match fs::symlink_metadata(&link) {
                Ok(info) => {
                    if !info.file_type().is_symlink() {
                        bail!("unsafe_previous");
                    }
                    state.had_previous_link = true;
                    state.previous_link =
                        Some(fs::read_link(&link).map_err(|_| anyhow!("unsafe_previous"))?);
                    replace_symlink(&link, &previous)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    replace_symlink(&link, &previous)?;
                }
                Err(_) => bail!("unsafe_previous"),
            }
            state.previous = Some(previous);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => bail!("unsafe_current"),
    }
    if replace_symlink(&current, &target).is_err() {
        let _ = restore_previous_link(prefix, &state);
        bail!("filesystem_error");
    }
    state.changed = true;
    Ok(state)
}

fn restore_previous_link(prefix: &Path, state: &Switch) -> Result<()> {
    let link = prefix.join("previous");
    if state.had_previous_link {
        let previous = state.previous_link.as_deref().context("filesystem_error")?;
        replace_symlink(&link, previous)?;
    } else if is_symlink(&link) {
        fs::remove_file(&link).map_err(|_| anyhow!("filesystem_error"))?;
    }
    Ok(())
}

/// Undo `switch_current`: both `current` and `previous` return to their old state.
fn restore_current(prefix: &Path, state: &Switch) -> Result<()> {
    if !state.changed {
        return Ok(());
    }
    restore_previous_link(prefix, state)?;
    let current = prefix.join("current");
    match &state.previous {
        Some(previous) => replace_symlink(&current, previous)?,
        None => {
            if is_symlink(&current) {
                fs::remove_file(&current).map_err(|_| anyhow!("filesystem_error"))?;
            }
        }
    }
    Ok(())
}

/// Command links this installation created or migrated, for exact rollback.
#[derive(Default)]
struct BinChanges {
    created: Vec<PathBuf>,
    replaced: Vec<(PathBuf, PathBuf)>,
}

fn rollback_bin(changes: &BinChanges) {
    for path in changes.created.iter().rev() {
        let _ = fs::remove_file(path);
    }
    for (path, target) in changes.replaced.iter().rev() {
        let _ = replace_symlink(path, target);
    }
}

/// Preflight both names, then register them against `current/kda`.
fn register_bin(bin_dir: &Path, prefix: &Path) -> Result<()> {
    let source = prefix.join("current").join(ENTRYPOINT);
    if !fs::metadata(&source)
        .map(|info| info.is_file())
        .unwrap_or(false)
    {
        bail!("missing_entrypoint");
    }
    // 0.3.8 and earlier pointed both names at the virtualenv entrypoint of this
    // same prefix; only that exact owned link may be migrated.
    let legacy = prefix.join("current/venv/bin/kdbx-ai");
    let mut plan: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for name in ["kdbx-ai", ENTRYPOINT] {
        let link = bin_dir.join(name);
        match fs::symlink_metadata(&link) {
            Ok(info) => {
                if !info.file_type().is_symlink() {
                    bail!("bin_conflict");
                }
                let target = fs::read_link(&link).map_err(|_| anyhow!("bin_conflict"))?;
                if target == source {
                    continue;
                }
                if target != legacy {
                    bail!("bin_conflict");
                }
                plan.push((link, Some(target)));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => plan.push((link, None)),
            Err(_) => bail!("bin_conflict"),
        }
    }
    let mut changes = BinChanges::default();
    for (link, previous) in plan {
        let result = match previous {
            Some(_) => replace_symlink(&link, &source),
            None => symlink(&source, &link).map_err(|_| anyhow!("filesystem_error")),
        };
        if result.is_err() {
            rollback_bin(&changes);
            bail!("filesystem_error");
        }
        match previous {
            Some(previous) => changes.replaced.push((link, previous)),
            None => changes.created.push(link),
        }
    }
    let update = bin_dir.join("kdbx-ai-update");
    if is_symlink(&update) {
        let target = fs::read_link(&update).ok();
        if target == Some(source.with_file_name("kdbx-ai-update"))
            || target == Some(legacy.with_file_name("kdbx-ai-update"))
        {
            let _ = fs::remove_file(&update);
        }
    }
    Ok(())
}

fn install_release(
    artifact: &Path,
    prefix: &Path,
    bin_dir: &Path,
    manifest: &Manifest,
    platform_name: &str,
) -> Result<PathBuf> {
    let version = manifest.version.as_str();
    let releases = ensure_releases(prefix)?;
    let release = releases.join(version);
    let existing = match fs::symlink_metadata(&release) {
        Ok(info) => Some(info),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => bail!("unsafe_release"),
    };

    if let Some(info) = existing {
        if info.file_type().is_symlink() || !info.is_dir() || (euid() == 0 && info.uid() != 0) {
            bail!("unsafe_release");
        }
        if load_manifest(&release)? != *manifest {
            bail!("release_conflict");
        }
        verify_release_files(&release, manifest)?;
        verify_entrypoint(&release, version, platform_name)?;
        if platform_name == MACOS {
            verify_mac_runtime(&release, &manifest.native_version)?;
        }
        let state = switch_current(prefix, &release)?;
        if let Err(error) = register_bin(bin_dir, prefix) {
            restore_current(prefix, &state)?;
            return Err(error);
        }
        return Ok(release);
    }

    // Publish only complete versions so an interrupted install can be retried.
    let staging = tempfile::Builder::new()
        .prefix(".install-")
        .tempdir_in(&releases)?;
    let staged = staging.path();
    {
        copy_release_files(artifact, staged, manifest)?;
        verify_release_files(staged, manifest)?;
        if platform_name == LINUX && manifest.files.keys().any(|name| name.ends_with(".whl")) {
            prepare_backend(staged, manifest)?;
        }
        verify_entrypoint(staged, version, platform_name)?;
        if platform_name == MACOS {
            verify_mac_runtime(staged, &manifest.native_version)?;
        }
    }
    fs::set_permissions(staged, fs::Permissions::from_mode(0o755))?;
    fs::rename(staged, &release)?;
    File::open(&releases)?.sync_all()?;
    let state = switch_current(prefix, &release)?;
    if let Err(error) = register_bin(bin_dir, prefix) {
        restore_current(prefix, &state)?;
        return Err(error);
    }
    Ok(release)
}

/// Install a verified artifact and return the immutable release directory.
pub fn install(directory: &Path, prefix: &Path, bin_dir: &Path) -> Result<PathBuf> {
    let manifest = verify(directory)?;
    let platform_name = platform()?;
    if manifest.platform != platform_name {
        bail!("platform_mismatch");
    }
    let prefix = std::path::absolute(prefix).map_err(|_| anyhow!("unsafe_prefix"))?;
    let bin_dir = std::path::absolute(bin_dir).map_err(|_| anyhow!("unsafe_bin_directory"))?;
    let _umask = ReadableUmask::new();
    validate_prefix(&prefix)?;
    let _lock = Lock::acquire(&prefix)?;
    validate_bin_dir(&bin_dir)?;
    let manager = crate::homebrew::ReceiptChange::prepare(directory, &prefix)?;
    let result = install_release(directory, &prefix, &bin_dir, &manifest, &platform_name)?;
    manager.commit();
    Ok(result)
}

// ---------------------------------------------------------------------------
// Update: public GitHub release download and hardened archive extraction.
// ---------------------------------------------------------------------------

fn checked_checksum(archive: &Path) -> Result<PathBuf> {
    let archive = archive
        .canonicalize()
        .map_err(|_| anyhow!("missing_archive"))?;
    let name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid_archive")?
        .to_string();
    let checksum_path = archive.with_file_name(format!("{name}.sha256"));
    let contents = fs::read_to_string(&checksum_path).map_err(|_| anyhow!("invalid_checksum"))?;
    let parts: Vec<&str> = contents.split_whitespace().collect();
    if parts.len() != 2 || parts[1].trim_start_matches('*') != name || !valid_digest(parts[0]) {
        bail!("invalid_checksum");
    }
    let digest = sha256(&archive).map_err(|_| anyhow!("checksum_mismatch"))?;
    if digest != parts[0] {
        bail!("checksum_mismatch");
    }
    Ok(archive)
}

/// A validated archive member; only regular files and directories are allowed.
struct Member {
    name: String,
    directory: bool,
    mode: u32,
    size: u64,
}

fn safe_archive_name(name: &str) -> Result<String> {
    if name.starts_with('/') || name.contains('\\') {
        bail!("unsafe_archive");
    }
    let trimmed = name.trim_end_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        bail!("unsafe_archive");
    }
    if parts.join("/") != trimmed {
        bail!("unsafe_archive");
    }
    if trimmed.chars().any(|character| (character as u32) < 32) {
        bail!("unsafe_archive");
    }
    Ok(trimmed.to_string())
}

fn inspect_archive(archive: &Path) -> Result<(Vec<Member>, String)> {
    let file = File::open(archive).map_err(|_| anyhow!("missing_archive"))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut bundle = tar::Archive::new(decoder);
    let entries = bundle.entries().map_err(|_| anyhow!("invalid_archive"))?;
    let mut members = Vec::new();
    let mut names = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut total: u64 = 0;
    for entry in entries {
        let entry = entry.map_err(|_| anyhow!("invalid_archive"))?;
        let raw = entry.path_bytes();
        let raw = std::str::from_utf8(&raw).map_err(|_| anyhow!("unsafe_archive"))?;
        let name = safe_archive_name(raw)?;
        if !names.insert(raw.to_string()) {
            bail!("unsafe_archive");
        }
        let kind = entry.header().entry_type();
        if !kind.is_file() && !kind.is_dir() {
            bail!("unsafe_archive");
        }
        let mode = entry
            .header()
            .mode()
            .map_err(|_| anyhow!("invalid_archive"))?;
        if mode & 0o7022 != 0 {
            bail!("unsafe_archive");
        }
        let size = if kind.is_file() { entry.size() } else { 0 };
        total = total.saturating_add(size);
        if total > ARCHIVE_LIMIT || members.len() >= ENTRY_LIMIT {
            bail!("archive_too_large");
        }
        if let Some(root) = name.split('/').next() {
            roots.insert(root.to_string());
        }
        members.push(Member {
            name,
            directory: kind.is_dir(),
            mode,
            size,
        });
    }
    if roots.len() != 1 {
        bail!("invalid_archive");
    }
    Ok((members, roots.into_iter().next().unwrap_or_default()))
}

fn extract_archive(archive: &Path, destination: &Path, members: &[Member]) -> Result<()> {
    let file = File::open(archive).map_err(|_| anyhow!("missing_archive"))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut bundle = tar::Archive::new(decoder);
    let entries = bundle.entries().map_err(|_| anyhow!("invalid_archive"))?;
    let mut index = 0;
    for entry in entries {
        let mut entry = entry.map_err(|_| anyhow!("invalid_archive"))?;
        let member = members.get(index).context("invalid_archive")?;
        index += 1;
        let target = destination.join(&member.name);
        if member.directory {
            fs::create_dir_all(&target).map_err(|_| anyhow!("invalid_archive"))?;
            fs::set_permissions(&target, fs::Permissions::from_mode(member.mode & 0o777))
                .map_err(|_| anyhow!("invalid_archive"))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|_| anyhow!("invalid_archive"))?;
        }
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&target)
            .map_err(|_| anyhow!("invalid_archive"))?;
        let copied = io::copy(&mut (&mut entry).take(member.size), &mut staged)
            .map_err(|_| anyhow!("invalid_archive"))?;
        if copied != member.size {
            bail!("invalid_archive");
        }
        staged.flush().map_err(|_| anyhow!("invalid_archive"))?;
        fs::set_permissions(&target, fs::Permissions::from_mode(member.mode & 0o777))
            .map_err(|_| anyhow!("invalid_archive"))?;
    }
    if index != members.len() {
        bail!("invalid_archive");
    }
    Ok(())
}

/// Verify an archive's checksum and extract it into `destination`.
fn checked_archive(
    archive: &Path,
    destination: &Path,
    expected_platform: Option<&str>,
) -> Result<PathBuf> {
    let archive = checked_checksum(archive)?;
    let (members, root) = inspect_archive(&archive)?;
    fs::create_dir_all(destination).map_err(|_| anyhow!("invalid_archive"))?;
    extract_archive(&archive, destination, &members)?;

    let release = destination.join(&root);
    let data = fs::read(release.join(MANIFEST)).map_err(|_| anyhow!("invalid_manifest"))?;
    let manifest = parse_manifest(&data)?;
    let platform_name = expected_platform.unwrap_or(&manifest.platform);
    if manifest.platform != platform_name {
        bail!("platform_mismatch");
    }
    let expected = format!("kdbx-ai-{}-{}", manifest.version, manifest.platform);
    let archive_name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if root != expected || archive_name != format!("{expected}.tar.gz") {
        bail!("invalid_archive");
    }
    Ok(release)
}

fn public_download(url: &str, destination: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args([
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "180",
            "--retry",
            "2",
            "--max-filesize",
            "104857600",
            "--output",
        ])
        .arg(destination)
        .arg(url)
        .stdin(Stdio::null())
        .status()
        .map_err(|_| command_failed())?;
    anyhow::ensure!(status.success(), "command_failed");
    Ok(())
}

/// Fetch an anonymous public release.
fn download(tag: Option<&str>, destination: &Path) -> Result<PathBuf> {
    let platform_name = platform()?;
    let requested = tag.map(|value| value.trim_start_matches('v'));
    if let Some(version) = requested {
        anyhow::ensure!(valid_version(version), "invalid_version");
    }
    fs::create_dir_all(destination).map_err(|_| anyhow!("filesystem_error"))?;
    let metadata = tempfile::NamedTempFile::new().map_err(|_| anyhow!("filesystem_error"))?;
    let endpoint = requested.map_or_else(|| "latest".into(), |version| format!("tags/v{version}"));
    public_download(
        &format!("https://api.github.com/repos/{REPOSITORY}/releases/{endpoint}"),
        metadata.path(),
    )?;
    let reply: serde_json::Value = serde_json::from_slice(&fs::read(metadata.path())?)
        .map_err(|_| anyhow!("invalid_version"))?;
    let actual = reply
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .context("invalid_version")?;
    let version = actual.strip_prefix('v').context("invalid_version")?;
    anyhow::ensure!(valid_version(version), "invalid_version");
    anyhow::ensure!(
        requested.is_none_or(|requested| requested == version),
        "invalid_version"
    );
    anyhow::ensure!(
        reply.get("draft").and_then(serde_json::Value::as_bool) == Some(false),
        "invalid_version"
    );
    let name = format!("kdbx-ai-{version}-{platform_name}.tar.gz");
    let checksum = format!("{name}.sha256");
    if lexists(&destination.join(&name)) || lexists(&destination.join(&checksum)) {
        bail!("download_already_exists");
    }
    let base = format!("https://github.com/{REPOSITORY}/releases/download/{actual}");
    public_download(&format!("{base}/{name}"), &destination.join(&name))?;
    public_download(&format!("{base}/{checksum}"), &destination.join(checksum))?;
    Ok(destination.join(name))
}

/// Install a release from a local archive or a public GitHub release.
///
/// The caller retains the temporary directory while running its entrypoint.
/// When `download_only` is set, the download is verified and `None` is
/// returned.
pub fn update(
    archive: Option<&Path>,
    tag: Option<&str>,
    download_only: Option<&Path>,
) -> Result<Option<(tempfile::TempDir, PathBuf)>> {
    let temporary = tempfile::Builder::new()
        .prefix("kdbx-ai-update-")
        .tempdir()
        .map_err(|_| anyhow!("update_failed"))?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))
        .map_err(|_| anyhow!("update_failed"))?;
    let work = temporary.path().to_path_buf();
    let archive = match archive {
        Some(archive) => archive.to_path_buf(),
        None => download(tag, download_only.unwrap_or(&work.join("download")))?,
    };
    let release = checked_archive(&archive, &work.join("extract"), None)?;
    verify(&release)?;
    if download_only.is_some() {
        println!(
            "{}",
            serde_json::json!({"ok":true,"status":"downloaded","archive":archive.canonicalize()?})
        );
        return Ok(None);
    }
    Ok(Some((temporary, release)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn invalid_entrypoint_never_publishes_a_partial_version() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = fixture(dir.path(), MACOS, "1.0.0");
        let manifest = verify(&artifact).unwrap();
        let prefix = dir.path().join("runtime");
        fs::create_dir(&prefix).unwrap();
        assert!(
            install_release(
                &artifact,
                &prefix,
                &dir.path().join("bin"),
                &manifest,
                LINUX
            )
            .is_err()
        );
        assert!(!prefix.join("releases/1.0.0").exists());
        assert!(!prefix.join("current").exists());
        assert_eq!(fs::read_dir(prefix.join("releases")).unwrap().count(), 0);
    }
    #[test]
    fn copying_assets_creates_owned_files_and_refuses_existing_targets() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        fs::write(&source, b"signed executable bytes").unwrap();
        copy_asset(&source, &target, 0o755).unwrap();
        assert_eq!(fs::read(&target).unwrap(), fs::read(&source).unwrap());
        assert_eq!(fs::metadata(&target).unwrap().uid(), euid());
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o755);
        assert!(copy_asset(&source, &target, 0o755).is_err());
    }

    fn write_file(path: &Path, contents: &[u8], mode: u32) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn scan(top: &Path, platform_name: &str, version: &str) -> Manifest {
        let mut files = BTreeMap::new();
        let mut stack = vec![top.to_path_buf()];
        while let Some(directory) = stack.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                let info = fs::symlink_metadata(&path).unwrap();
                if info.is_dir() {
                    stack.push(path);
                    continue;
                }
                let relative = path
                    .strip_prefix(top)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                if relative == MANIFEST {
                    continue;
                }
                files.insert(relative, sha256(&path).unwrap());
            }
        }
        Manifest {
            version: version.to_string(),
            native_version: version.to_string(),
            platform: platform_name.to_string(),
            commit: "b".repeat(40),
            files,
        }
    }

    fn write_manifest(top: &Path, manifest: &Manifest) {
        let mut data = serde_json::to_vec_pretty(manifest).unwrap();
        data.push(b'\n');
        write_file(&top.join(MANIFEST), &data, 0o644);
    }

    fn fixture(root: &Path, platform_name: &str, version: &str) -> PathBuf {
        let top = root.join(format!("kdbx-ai-{version}-{platform_name}"));
        write_file(&top.join(ENTRYPOINT), b"#!/bin/sh\nexit 0\n", 0o755);
        write_file(&top.join(NATIVE), b"native backend", 0o755);
        if platform_name == LINUX {
            write_file(
                &top.join(format!("kdbx_ai-{version}-py3-none-any.whl")),
                b"wheel",
                0o644,
            );
            write_file(
                &top.join(REQUIREMENTS),
                b"pykeepass==4.2.0 --hash=sha256:0000\n",
                0o644,
            );
            write_file(&top.join("deploy/kdbx-ai.service"), b"[Unit]\n", 0o644);
        }
        let manifest = scan(&top, platform_name, version);
        write_manifest(&top, &manifest);
        top
    }

    #[test]
    fn platform_allowlist_and_prefixes() {
        assert_eq!(platform_from("Darwin", "arm64", "").unwrap(), MACOS);
        assert_eq!(
            platform_from("Linux", "x86_64", "ID=ubuntu\nVERSION_ID=\"24.04\"\n").unwrap(),
            LINUX
        );
        for (system, machine, release) in [
            ("Darwin", "x86_64", ""),
            ("Linux", "aarch64", "ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            ("Linux", "x86_64", "ID=debian\nVERSION_ID=\"12\"\n"),
            ("Linux", "x86_64", "ID=ubuntu\nVERSION_ID=\"22.04\"\n"),
        ] {
            assert!(platform_from(system, machine, release).is_err());
        }
        assert_eq!(
            defaults(MACOS).unwrap(),
            (
                PathBuf::from("/Library/Application Support/KDBX AI/runtime"),
                PathBuf::from("/usr/local/bin")
            )
        );
        assert_eq!(
            defaults(LINUX).unwrap(),
            (
                PathBuf::from("/opt/kdbx-ai"),
                PathBuf::from("/usr/local/bin")
            )
        );
        assert!(defaults("windows").is_err());
        if let Ok(name) = platform() {
            assert_eq!(default_prefix(), defaults(&name).unwrap().0);
        }
    }

    #[test]
    fn manifest_identifiers_are_strict() {
        for version in ["1.0.0", "0.4.0", "10.20.30"] {
            assert!(valid_version(version), "{version}");
        }
        for version in ["1.0", "1.0.0.0", "01.0.0", "1.0.0-rc1", "", "a.b.c"] {
            assert!(!valid_version(version), "{version}");
        }
        assert!(valid_commit(&"a".repeat(40)));
        assert!(!valid_commit(&"A".repeat(40)));
        assert!(!valid_commit(&"a".repeat(39)));
        assert!(valid_digest(&"0".repeat(64)));
        assert!(!valid_digest(&"0".repeat(63)));
        assert!(!valid_digest(&"g".repeat(64)));
        for relative in [
            "",
            "/etc/passwd",
            "../escape",
            "a/../b",
            "a//b",
            "a\\b",
            "a/./b",
        ] {
            assert!(safe_relative(relative).is_err(), "{relative}");
        }
        for relative in ["kda", "libexec/kdbx-ai-vault", "deploy/kdbx-ai.service"] {
            assert!(safe_relative(relative).is_ok(), "{relative}");
        }
    }

    #[test]
    fn verify_accepts_well_formed_artifacts() {
        let temporary = tempfile::tempdir().unwrap();
        let top = fixture(temporary.path(), MACOS, "1.0.0");
        let manifest = verify(&top).unwrap();
        assert_eq!(manifest.version, "1.0.0");
        assert!(manifest.files.contains_key(ENTRYPOINT));
        assert!(manifest.files.contains_key(NATIVE));

        let linux = fixture(temporary.path(), LINUX, "1.0.0");
        let manifest = verify(&linux).unwrap();
        assert!(manifest.files.keys().any(|name| name.ends_with(".whl")));
    }

    #[test]
    fn verify_rejects_tampered_manifests() {
        let temporary = tempfile::tempdir().unwrap();
        let top = fixture(temporary.path(), MACOS, "1.0.0");
        let good = verify(&top).unwrap();

        let mut manifest = good.clone();
        manifest.version = "1.0".into();
        write_manifest(&top, &manifest);
        assert_eq!(verify(&top).unwrap_err().to_string(), "invalid_manifest");

        let mut manifest = good.clone();
        manifest.commit = "B".repeat(40);
        write_manifest(&top, &manifest);
        assert_eq!(verify(&top).unwrap_err().to_string(), "invalid_manifest");

        let mut manifest = good.clone();
        manifest.files.insert("../escape".into(), "0".repeat(64));
        write_manifest(&top, &manifest);
        assert_eq!(verify(&top).unwrap_err().to_string(), "unsafe_path");

        let mut manifest = good.clone();
        manifest.files.remove(ENTRYPOINT);
        write_manifest(&top, &manifest);
        assert_eq!(verify(&top).unwrap_err().to_string(), "invalid_manifest");

        let mut manifest = good.clone();
        manifest
            .files
            .insert("kdbx_ai-1.0.0-py3-none-any.whl".into(), "0".repeat(64));
        write_manifest(&top, &manifest);
        assert_eq!(verify(&top).unwrap_err().to_string(), "invalid_manifest");

        write_manifest(&top, &good);
        assert!(verify(&top).is_ok());
    }

    #[test]
    fn verify_rejects_unsafe_artifact_trees() {
        let temporary = tempfile::tempdir().unwrap();

        let top = fixture(temporary.path(), MACOS, "1.0.0");
        write_file(&top.join("unexpected.txt"), b"extra", 0o644);
        assert_eq!(verify(&top).unwrap_err().to_string(), "unexpected_file");

        let top = fixture(temporary.path(), MACOS, "2.0.0");
        symlink(top.join(ENTRYPOINT), top.join("link")).unwrap();
        assert_eq!(verify(&top).unwrap_err().to_string(), "unsafe_symlink");

        let top = fixture(temporary.path(), MACOS, "3.0.0");
        symlink(top.join("libexec"), top.join("linked-dir")).unwrap();
        assert_eq!(verify(&top).unwrap_err().to_string(), "unsafe_symlink");

        let top = fixture(temporary.path(), MACOS, "4.0.0");
        fs::set_permissions(top.join("kda"), fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            verify(&top).unwrap_err().to_string(),
            "writable_release_asset"
        );

        let top = fixture(temporary.path(), MACOS, "5.0.0");
        fs::set_permissions(top.join(NATIVE), fs::Permissions::from_mode(0o4755)).unwrap();
        // macOS sandbox filesystems can silently clear setuid during chmod.
        if fs::symlink_metadata(top.join(NATIVE)).unwrap().mode() & 0o4000 != 0 {
            assert_eq!(
                verify(&top).unwrap_err().to_string(),
                "unsafe_release_asset"
            );
        }

        let top = fixture(temporary.path(), MACOS, "6.0.0");
        fs::set_permissions(top.join(MANIFEST), fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            verify(&top).unwrap_err().to_string(),
            "writable_release_asset"
        );

        let top = fixture(temporary.path(), MACOS, "7.0.0");
        let listed = fs::read(top.join(ENTRYPOINT)).unwrap();
        fs::write(top.join(ENTRYPOINT), b"tampered").unwrap();
        assert_ne!(listed, b"tampered".to_vec());
        assert_eq!(verify(&top).unwrap_err().to_string(), "digest_mismatch");

        let top = fixture(temporary.path(), MACOS, "8.0.0");
        fs::remove_file(top.join(NATIVE)).unwrap();
        assert_eq!(verify(&top).unwrap_err().to_string(), "missing_file");
    }

    #[test]
    fn install_rejects_platform_mismatch_and_non_root() {
        let temporary = tempfile::tempdir().unwrap();
        let prefix = temporary.path().join("prefix");
        let bin = temporary.path().join("bin");
        let Ok(host) = platform() else { return };
        let other = if host == MACOS { LINUX } else { MACOS };
        let top = fixture(temporary.path(), other, "1.0.0");
        assert_eq!(
            install(&top, &prefix, &bin).unwrap_err().to_string(),
            "platform_mismatch"
        );
        assert!(!prefix.exists());

        if euid() != 0 {
            let top = fixture(temporary.path(), &host, "2.0.0");
            assert_eq!(
                install(&top, &prefix, &bin).unwrap_err().to_string(),
                "install_requires_root"
            );
            assert!(!prefix.exists());
        }
    }

    #[test]
    fn current_and_previous_switch_atomically() {
        let temporary = tempfile::tempdir().unwrap();
        let prefix = temporary.path();
        fs::create_dir_all(prefix.join("releases/1.0.0")).unwrap();
        fs::create_dir_all(prefix.join("releases/2.0.0")).unwrap();

        let first = switch_current(prefix, &prefix.join("releases/1.0.0")).unwrap();
        assert!(first.changed);
        assert_eq!(first.previous, None);
        assert_eq!(
            fs::read_link(prefix.join("current")).unwrap(),
            PathBuf::from("releases/1.0.0")
        );
        assert!(!lexists(&prefix.join("previous")));

        let second = switch_current(prefix, &prefix.join("releases/2.0.0")).unwrap();
        assert!(second.changed);
        assert_eq!(second.previous, Some(PathBuf::from("releases/1.0.0")));
        assert!(!second.had_previous_link);
        assert_eq!(
            fs::read_link(prefix.join("previous")).unwrap(),
            PathBuf::from("releases/1.0.0")
        );
        assert_eq!(
            fs::read_link(prefix.join("current")).unwrap(),
            PathBuf::from("releases/2.0.0")
        );

        // Rolling back restores current and removes the link it introduced.
        restore_current(prefix, &second).unwrap();
        assert_eq!(
            fs::read_link(prefix.join("current")).unwrap(),
            PathBuf::from("releases/1.0.0")
        );
        assert!(!lexists(&prefix.join("previous")));

        // A second upgrade keeps the older `previous` for exact rollback.
        switch_current(prefix, &prefix.join("releases/2.0.0")).unwrap();
        let third = switch_current(prefix, &prefix.join("releases/1.0.0")).unwrap();
        assert!(third.had_previous_link);
        assert_eq!(third.previous_link, Some(PathBuf::from("releases/1.0.0")));
        restore_current(prefix, &third).unwrap();
        assert_eq!(
            fs::read_link(prefix.join("current")).unwrap(),
            PathBuf::from("releases/2.0.0")
        );
        assert_eq!(
            fs::read_link(prefix.join("previous")).unwrap(),
            PathBuf::from("releases/1.0.0")
        );

        // Switching to the current target is a no-op.
        let same = switch_current(prefix, &prefix.join("releases/2.0.0")).unwrap();
        assert!(!same.changed);
        restore_current(prefix, &same).unwrap();
        assert_eq!(
            fs::read_link(prefix.join("current")).unwrap(),
            PathBuf::from("releases/2.0.0")
        );
        assert!(fs::read_dir(prefix).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")
        }));
    }

    #[test]
    fn current_must_be_a_symlink() {
        let temporary = tempfile::tempdir().unwrap();
        let prefix = temporary.path();
        fs::create_dir_all(prefix.join("releases/1.0.0")).unwrap();
        write_file(&prefix.join("current"), b"not a link", 0o644);
        assert_eq!(
            switch_current(prefix, &prefix.join("releases/1.0.0"))
                .unwrap_err()
                .to_string(),
            "unsafe_current"
        );
    }

    #[test]
    fn bin_conflicts_are_preflighted_and_legacy_link_is_removed() {
        let temporary = tempfile::tempdir().unwrap();
        let prefix = temporary.path().join("prefix");
        let bin = temporary.path().join("bin");
        fs::create_dir_all(prefix.join("current")).unwrap();
        fs::create_dir_all(&bin).unwrap();
        write_file(&prefix.join("current/kda"), b"#!/bin/sh\n", 0o755);

        write_file(&bin.join("kda"), b"user file", 0o644);
        assert_eq!(
            register_bin(&bin, &prefix).unwrap_err().to_string(),
            "bin_conflict"
        );
        assert!(!lexists(&bin.join("kdbx-ai")));
        assert_eq!(fs::read(bin.join("kda")).unwrap(), b"user file");

        fs::remove_file(bin.join("kda")).unwrap();
        register_bin(&bin, &prefix).unwrap();
        for name in ["kdbx-ai", "kda"] {
            assert_eq!(
                fs::read_link(bin.join(name)).unwrap(),
                prefix.join("current/kda")
            );
        }

        let legacy = bin.join("kdbx-ai-update");
        symlink(prefix.join("current/kdbx-ai-update"), &legacy).unwrap();
        register_bin(&bin, &prefix).unwrap();
        assert!(!lexists(&legacy));

        symlink("/tmp/other-update", &legacy).unwrap();
        register_bin(&bin, &prefix).unwrap();
        assert!(lexists(&legacy));
    }

    #[test]
    fn legacy_current_user_alias_is_migrated_but_foreign_links_conflict() {
        let temporary = tempfile::tempdir().unwrap();
        let prefix = temporary.path().join("prefix");
        let bin = temporary.path().join("bin");
        fs::create_dir_all(prefix.join("current")).unwrap();
        fs::create_dir_all(prefix.join("current/venv/bin")).unwrap();
        fs::create_dir_all(&bin).unwrap();
        write_file(&prefix.join("current/kda"), b"#!/bin/sh\n", 0o755);
        write_file(
            &prefix.join("current/venv/bin/kdbx-ai"),
            b"#!/bin/sh\n",
            0o755,
        );
        let old = prefix.join("current/venv/bin/kdbx-ai");
        let new = prefix.join("current/kda");

        symlink(&old, bin.join("kdbx-ai")).unwrap();
        register_bin(&bin, &prefix).unwrap();
        assert_eq!(fs::read_link(bin.join("kdbx-ai")).unwrap(), new);
        assert_eq!(fs::read_link(bin.join("kda")).unwrap(), new);

        // A foreign target on either name is still a conflict and preflight
        // leaves the owned alias untouched.
        fs::remove_file(bin.join("kdbx-ai")).unwrap();
        symlink(&old, bin.join("kdbx-ai")).unwrap();
        fs::remove_file(bin.join("kda")).unwrap();
        symlink("/opt/other/kda", bin.join("kda")).unwrap();
        assert_eq!(
            register_bin(&bin, &prefix).unwrap_err().to_string(),
            "bin_conflict"
        );
        assert_eq!(fs::read_link(bin.join("kdbx-ai")).unwrap(), old);
        assert_eq!(
            fs::read_link(bin.join("kda")).unwrap(),
            PathBuf::from("/opt/other/kda")
        );
    }

    #[test]
    fn bin_rollback_restores_created_and_migrated_aliases() {
        let temporary = tempfile::tempdir().unwrap();
        let prefix = temporary.path().join("prefix");
        let bin = temporary.path().join("bin");
        fs::create_dir_all(prefix.join("current")).unwrap();
        fs::create_dir_all(&bin).unwrap();
        write_file(&prefix.join("current/kda"), b"#!/bin/sh\n", 0o755);
        let old = prefix.join("current/venv/bin/kdbx-ai");
        symlink(&old, bin.join("kdbx-ai")).unwrap();

        let changes = BinChanges {
            created: vec![bin.join("kda")],
            replaced: vec![(bin.join("kdbx-ai"), old.clone())],
        };
        symlink(prefix.join("current/kda"), bin.join("kda")).unwrap();
        fs::remove_file(bin.join("kdbx-ai")).unwrap();
        symlink(prefix.join("current/kda"), bin.join("kdbx-ai")).unwrap();
        rollback_bin(&changes);
        assert!(!lexists(&bin.join("kda")));
        assert_eq!(fs::read_link(bin.join("kdbx-ai")).unwrap(), old);
    }

    #[test]
    fn ancestors_must_be_root_owned() {
        if euid() == 0 {
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        let error = validate_ancestors(temporary.path())
            .unwrap_err()
            .to_string();
        assert_eq!(error, "unsafe_parent_directory");
        let error = validate_prefix(&temporary.path().join("prefix"))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "install_requires_root");
    }

    type TarMember<'a> = (&'a str, tar::EntryType, u32, &'a [u8], Option<&'a str>);

    fn write_tar(path: &Path, members: &[TarMember<'_>]) {
        let file = File::create(path).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (name, kind, mode, data, link) in members {
            let mut header = tar::Header::new_gnu();
            // Write the raw name so hostile archives can be built for testing.
            if name.len() <= 100 {
                let gnu = header.as_gnu_mut().unwrap();
                gnu.name[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                header.set_path(name).unwrap();
            }
            header.set_entry_type(*kind);
            header.set_mode(*mode);
            header.set_size(data.len() as u64);
            if let Some(link) = link {
                header.set_link_name(link).unwrap();
                header.set_size(0);
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    fn seal(archive: &Path) {
        let digest = sha256(archive).unwrap();
        let name = archive.file_name().unwrap().to_str().unwrap();
        fs::write(
            archive.with_file_name(format!("{name}.sha256")),
            format!("{digest}  {name}\n"),
        )
        .unwrap();
    }

    const ROOT: &str = "kdbx-ai-0.3.0-macos-arm64";

    fn update_archive(directory: &Path, members: &[TarMember<'_>]) -> PathBuf {
        let archive = directory.join(format!("{ROOT}.tar.gz"));
        write_tar(&archive, members);
        seal(&archive);
        archive
    }

    fn manifest_bytes(version: &str, platform_name: &str) -> &'static [u8] {
        let json = format!(
            r#"{{"version":"{version}","native_version":"{version}","platform":"{platform_name}","commit":"{}","files":{{"kda":"{}","libexec/kdbx-ai-vault":"{}"}}}}"#,
            "b".repeat(40),
            "0".repeat(64),
            "0".repeat(64)
        );
        Box::leak(json.into_bytes().into_boxed_slice())
    }

    fn valid_members() -> Vec<TarMember<'static>> {
        vec![
            (ROOT, tar::EntryType::Directory, 0o755, b"" as &[u8], None),
            (
                "kdbx-ai-0.3.0-macos-arm64/release.json",
                tar::EntryType::Regular,
                0o644,
                manifest_bytes("0.3.0", MACOS),
                None,
            ),
        ]
    }

    #[test]
    fn archive_round_trip_and_checksum() {
        let temporary = tempfile::tempdir().unwrap();
        let archive = update_archive(temporary.path(), &valid_members());
        let release =
            checked_archive(&archive, &temporary.path().join("extract"), Some(MACOS)).unwrap();
        assert_eq!(release, temporary.path().join("extract").join(ROOT));
        assert!(release.join(MANIFEST).is_file());

        fs::write(&archive, b"corrupt").unwrap();
        let bad = temporary.path().join("bad");
        let error = checked_archive(&archive, &bad, Some(MACOS))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "checksum_mismatch");
        assert!(!bad.exists());
    }

    #[test]
    fn archive_rejects_links_traversal_and_writable_entries() {
        let temporary = tempfile::tempdir().unwrap();
        let cases: [(&str, tar::EntryType, u32, Option<&str>); 6] = [
            ("../escape", tar::EntryType::Regular, 0o644, None),
            ("a/b/../../escape", tar::EntryType::Regular, 0o644, None),
            (
                "kdbx-ai-0.3.0-macos-arm64/link",
                tar::EntryType::Symlink,
                0o644,
                Some("/tmp/escape"),
            ),
            (
                "kdbx-ai-0.3.0-macos-arm64/hard",
                tar::EntryType::Link,
                0o644,
                Some("/tmp/escape"),
            ),
            (
                "kdbx-ai-0.3.0-macos-arm64/device",
                tar::EntryType::Char,
                0o644,
                None,
            ),
            (
                "kdbx-ai-0.3.0-macos-arm64/writable",
                tar::EntryType::Regular,
                0o666,
                None,
            ),
        ];
        for (index, (name, kind, mode, link)) in cases.into_iter().enumerate() {
            let directory = temporary.path().join(format!("case-{index}"));
            fs::create_dir_all(&directory).unwrap();
            let mut members = valid_members();
            members.push((name, kind, mode, b"payload" as &[u8], link));
            let archive = update_archive(&directory, &members);
            let destination = directory.join("extract");
            let error = checked_archive(&archive, &destination, Some(MACOS))
                .unwrap_err()
                .to_string();
            assert_eq!(error, "unsafe_archive", "{name}");
            assert!(!destination.exists());
        }
    }

    #[test]
    fn archive_rejects_many_entries() {
        let temporary = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..=ENTRY_LIMIT)
            .map(|index| format!("{ROOT}/d{index:05}"))
            .collect();
        let mut members: Vec<TarMember<'_>> =
            vec![(ROOT, tar::EntryType::Directory, 0o755, b"" as &[u8], None)];
        for name in &names {
            members.push((name, tar::EntryType::Directory, 0o755, b"", None));
        }
        let archive = update_archive(temporary.path(), &members);
        let destination = temporary.path().join("extract");
        let error = checked_archive(&archive, &destination, Some(MACOS))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "archive_too_large");
    }

    #[test]
    fn update_keeps_the_extracted_package_in_private_temp() {
        let temporary = tempfile::tempdir().unwrap();
        let top = fixture(temporary.path(), MACOS, "0.3.0");
        let archive = temporary.path().join(format!("{ROOT}.tar.gz"));
        let file = File::create(&archive).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        builder.append_dir_all(ROOT, &top).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
        seal(&archive);
        let downloads = temporary.path().join("downloads");
        assert!(
            update(Some(&archive), None, Some(&downloads))
                .unwrap()
                .is_none()
        );

        let (lifetime, release) = update(Some(&archive), None, None).unwrap().unwrap();
        assert_eq!(release.file_name().unwrap(), ROOT);
        assert!(release.join(MANIFEST).is_file());
        let kept = release.parent().unwrap().parent().unwrap();
        assert_eq!(
            fs::symlink_metadata(kept).unwrap().mode() & 0o077,
            0,
            "extracted package must live in a private directory"
        );
        let kept = kept.to_path_buf();
        drop(lifetime);
        assert!(!kept.exists());

        let invalid = update_archive(temporary.path(), &valid_members());
        assert!(update(Some(&invalid), None, None).is_err());
    }
}
