use crate::{chrome, tui, util, vaults};
use anyhow::{Context, Result, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const LABEL: &str = "com.kdbx-ai.agent";

#[derive(Serialize, Deserialize)]
struct Progress {
    vault: PathBuf,
    create: bool,
    config: PathBuf,
    key: PathBuf,
    enrolled_version: Option<String>,
}

fn save(file: &Path, state: &Progress) -> Result<()> {
    util::atomic_write(file, &serde_json::to_vec(state)?, 0o600)
}

fn load(file: &Path) -> Result<Option<Progress>> {
    if !file.try_exists()? {
        return Ok(None);
    }
    let state: Progress = serde_json::from_slice(&util::read_private(file, 65536)?)?;
    anyhow::ensure!(
        state.vault.is_absolute() && state.config.is_absolute() && state.key.is_absolute(),
        "invalid_setup_progress"
    );
    Ok(Some(state))
}

fn paused() -> Result<()> {
    println!("Installed. Setup paused. Run kda to continue.");
    Ok(())
}

pub fn run(config: Option<PathBuf>, key: Option<PathBuf>, reconfigure: bool) -> Result<()> {
    anyhow::ensure!(
        cfg!(target_os = "macos") && util::uid() != 0,
        "run_setup_as_login_user"
    );
    let exe = std::env::current_exe()?.canonicalize()?;
    util::trusted_tree(&exe)?;
    let folder = util::support()?;
    util::private_dir(&folder)?;
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(folder.join("setup.lock"))?;
    let info = lock.metadata()?;
    anyhow::ensure!(
        info.is_file() && info.uid() == util::uid() && info.mode() & 0o077 == 0,
        "unsafe_setup_lock"
    );
    lock.try_lock_exclusive().context("setup_already_running")?;
    let state_file = folder.join("setup.json");
    let mut state = load(&state_file)?;
    let shared_config = config
        .clone()
        .or_else(|| state.as_ref().map(|s| s.config.clone()))
        .unwrap_or(folder.join("sites.json"));
    let shared_key = key
        .clone()
        .or_else(|| state.as_ref().map(|s| s.key.clone()))
        .unwrap_or(folder.join("native-host.key"));
    if !reconfigure
        && state
            .as_ref()
            .is_some_and(|s| s.enrolled_version.as_deref() == Some(util::VERSION))
        && crate::cli::ready()
    {
        let registry = vaults::Registry::load(&vaults::path()?)?;
        let status = crate::cli::request(
            &PathBuf::from(format!("/tmp/kdbx-ai-{}/request.sock", util::uid())),
            &serde_json::json!({"op":"status"}),
            Duration::from_millis(500),
        )?;
        let names = registry
            .vaults
            .iter()
            .map(|v| {
                let ready = status["vaults"].as_array().is_some_and(|rows| {
                    rows.iter()
                        .any(|row| row["id"] == v.id && row["status"] == "ready")
                });
                format!(
                    "{}  {}  [{}]",
                    v.name,
                    v.id,
                    if ready {
                        "ready"
                    } else {
                        "needs authorization"
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        match tui::choose(
            "Background unlock is ready",
            &format!("{}\n\nkda entries  Search all vaults", names),
            &["Done", "Add a vault", "Verify all vault authorizations"],
        )? {
            Some(1) => state = None,
            Some(2) => {
                let saved = state.as_ref().unwrap();
                for vault in registry.vaults {
                    enroll(&vault.path, &saved.config, &saved.key, false, true)?;
                }
                return tui::complete(
                    "Background unlock is ready",
                    "All vault authorizations verified.",
                );
            }
            _ => return Ok(()),
        }
    }
    if let Some(saved) = &state {
        let description = format!(
            "Selected vault\n{}\n\nYour vault selection has been saved.",
            tui::display(&saved.vault)
        );
        match tui::choose("Resume setup", &description, &["Continue", "Add a vault"])? {
            None => return paused(),
            Some(1) => state = None,
            _ => {}
        }
    }
    if state.is_none() {
        let choice = tui::choose(
            "Choose a vault",
            "Use an existing .kdbx file or create a new vault.",
            &["Use an existing vault", "Create a new vault"],
        )?;
        let (vault, create) = match choice {
            None => return paused(),
            Some(1) => {
                let registry = vaults::Registry::load(&vaults::path()?)?;
                let filename = if registry.vaults.is_empty() {
                    "vault.kdbx".to_owned()
                } else {
                    format!(
                        "vault-{}.kdbx",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_nanos()
                    )
                };
                let vault = folder.join(filename);
                anyhow::ensure!(
                    !vault.try_exists()? && fs::symlink_metadata(&vault).is_err(),
                    "vault_already_exists"
                );
                (vault, true)
            }
            _ => loop {
                let Some(value) = tui::path(
                    "Vault path",
                    "Paste a .kdbx path or drag a file into this terminal.",
                )?
                else {
                    return paused();
                };
                match resolve_vault(&value) {
                    Ok(vault) => break (vault, false),
                    Err(_) => {
                        tui::complete(
                            "Vault not found",
                            "Check the file path and permissions, then try again.",
                        )?;
                    }
                }
            },
        };
        state = Some(Progress {
            vault,
            create,
            config: shared_config,
            key: shared_key,
            enrolled_version: None,
        });
    }
    let mut state = state.unwrap();
    if let Some(config) = config {
        state.config = absolute(&config)?;
    }
    if let Some(key) = key {
        state.key = absolute(&key)?;
    }
    if state.create && state.vault.try_exists()? {
        state.create = false;
    }
    state.vault = vaults::register(&state.vault)?.path;
    save(&state_file, &state)?;
    let detail = format!(
        "{}\n\nSave the unlock credential in Keychain and start the background service.\nThe native KeePassXC process reads your master password with echo off.",
        tui::display(&state.vault)
    );
    if tui::choose(
        "Authorize background unlock",
        &detail,
        &["Continue", "Do this later"],
    )? != Some(0)
    {
        return paused();
    }
    let result = authorize(&state, &exe);
    match result {
        Ok(()) => {
            state.create = false;
            state.enrolled_version = Some(util::VERSION.into());
            save(&state_file, &state)?;
            tui::complete(
                "Background unlock is ready",
                &format!(
                    "Keychain authorized\nBackground service verified\n\nkda entries  Find entries\nFor web logins, load or reload this extension in Chrome:\n{}",
                    tui::display(&chrome::extension_dir())
                ),
            )?;
            println!("KDBX AI {} is ready. Run kda to open.", util::VERSION);
            Ok(())
        }
        Err(error) => {
            if state.create && state.vault.try_exists()? {
                state.create = false;
            }
            save(&state_file, &state)?;
            tui::complete(
                "Setup is incomplete",
                &format!(
                    "{}\n\nYour vault selection is saved. Run kda to continue.",
                    explain(&error)
                ),
            )?;
            Err(error)
        }
    }
}

fn explain(error: &anyhow::Error) -> &str {
    match error.to_string().as_str() {
        "vault_authentication_failed" => "The master password could not unlock this vault.",
        "keychain_enrollment_failed" => {
            "Keychain authorization is incomplete. Check the system authorization prompt."
        }
        "enrollment_cancelled" | "vault_creation_cancelled" => "Password entry was cancelled.",
        "password_confirmation_mismatch" => "The two master passwords did not match.",
        "agent_not_ready" => "Keychain is authorized, but the background service is not ready yet.",
        _ => "Setup could not finish. Check the system message in this terminal.",
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_absolute() {
        path.into()
    } else {
        std::env::current_dir()?.join(path)
    })
}

fn resolve_vault(value: &str) -> Result<PathBuf> {
    let mut text = value.trim().to_owned();
    if text.len() >= 2
        && ((text.starts_with('\'') && text.ends_with('\''))
            || (text.starts_with('"') && text.ends_with('"')))
    {
        text = text[1..text.len() - 1].into();
    }
    let path = if let Some(relative) = text.strip_prefix("~/") {
        util::home()?.join(relative)
    } else {
        PathBuf::from(&text)
    };
    let path = if path.is_file() {
        path
    } else {
        PathBuf::from(text.replace("\\ ", " "))
    };
    anyhow::ensure!(fs::symlink_metadata(&path)?.is_file(), "vault_unreadable");
    path.canonicalize().context("vault_unreadable")
}

pub fn agent(registry: &Path, config: &Path, key: &Path, child: &Path) -> Result<()> {
    let folder = util::home()?.join("Library/LaunchAgents");
    util::private_dir(&folder)?;
    let path = folder.join(format!("{LABEL}.plist"));
    if let Ok(info) = fs::symlink_metadata(&path) {
        use std::os::unix::fs::MetadataExt;
        anyhow::ensure!(
            info.is_file() && info.uid() == util::uid(),
            "unsafe_launch_agent"
        );
    }
    let args = vec![
        child.to_string_lossy().into_owned(),
        "--mac-serve".into(),
        registry.to_string_lossy().into_owned(),
        config.to_string_lossy().into_owned(),
        key.to_string_lossy().into_owned(),
        String::new(),
    ];
    let mut settings = plist::Dictionary::new();
    settings.insert("Label".into(), LABEL.into());
    settings.insert(
        "ProgramArguments".into(),
        plist::Value::Array(args.into_iter().map(plist::Value::String).collect()),
    );
    settings.insert("RunAtLoad".into(), true.into());
    let mut alive = plist::Dictionary::new();
    alive.insert("SuccessfulExit".into(), false.into());
    settings.insert("KeepAlive".into(), alive.into());
    settings.insert("ThrottleInterval".into(), 30.into());
    settings.insert("ProcessType".into(), "Background".into());
    settings.insert("LimitLoadToSessionType".into(), "Aqua".into());
    let mut bytes = Vec::new();
    plist::to_writer_xml(&mut bytes, &settings)?;
    util::atomic_write(&path, &bytes, 0o600)?;
    let domain = format!("gui/{}", util::uid());
    Command::new("/bin/launchctl")
        .args(["bootout", &format!("{domain}/{LABEL}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    let target = format!("{domain}/{LABEL}");
    println!("Restarting the background service...");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while Command::new("/bin/launchctl")
        .args(["print", &target])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success()
        || crate::cli::ready()
    {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "launch_agent_stop_failed"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    util::checked_status(
        Command::new("/bin/launchctl")
            .args(["bootstrap", &domain])
            .arg(&path),
    )
    .context("launch_agent_failed")?;
    Ok(())
}

pub fn enroll(vault: &Path, config: &Path, key: &Path, create: bool, reuse: bool) -> Result<Value> {
    let child = util::child()?;
    enroll_with_child(&child, vault, config, key, create, reuse)
}

pub fn enroll_with_child(
    child: &Path,
    vault: &Path,
    config: &Path,
    key: &Path,
    create: bool,
    reuse: bool,
) -> Result<Value> {
    ensure_shared_connection(config, key)?;
    let selected = vaults::register(vault)?;
    if reuse
        && !create
        && Command::new(child)
            .arg("--mac-check")
            .args([vault, config, key])
            .arg(&selected.id)
            .stdout(Stdio::null())
            .status()?
            .success()
    {
        register_agent(vault, config, key, child)?;
        return Ok(serde_json::json!({"ok":true,"status":"enrolled"}));
    }
    let mut command = Command::new(child);
    command
        .arg("--mac-enroll")
        .args([vault, config, key])
        .arg(&selected.id);
    if create {
        command.arg("--create");
    }
    let reply = util::native(&mut command)?;
    register_agent(vault, config, key, child)?;
    Ok(reply)
}

fn ensure_shared_connection(config: &Path, key: &Path) -> Result<()> {
    let existing_agent = util::home()?.join("Library/LaunchAgents/com.kdbx-ai.agent.plist");
    if existing_agent.try_exists()? {
        let agent: plist::Value = plist::from_bytes(&util::read_private(&existing_agent, 65536)?)?;
        let arguments = agent
            .as_dictionary()
            .and_then(|a| a.get("ProgramArguments"))
            .and_then(plist::Value::as_array)
            .context("invalid_launch_agent")?;
        for (index, selected) in [(3, config), (4, key)] {
            let existing = arguments
                .get(index)
                .and_then(plist::Value::as_string)
                .context("invalid_launch_agent")?;
            anyhow::ensure!(
                Path::new(existing).canonicalize()? == selected.canonicalize()?,
                "shared_configuration_required"
            );
        }
    }
    Ok(())
}

fn register_agent(vault: &Path, config: &Path, key: &Path, child: &Path) -> Result<()> {
    let file = vaults::path()?;
    vaults::register(vault)?;
    agent(&file, config, key, &stable_child(child))
}

fn stable_child(child: &Path) -> PathBuf {
    if let Some(releases) = child.parent().and_then(Path::parent).and_then(Path::parent)
        && releases.file_name().is_some_and(|name| name == "releases")
    {
        return releases
            .parent()
            .unwrap()
            .join("current/libexec/kdbx-ai-vault");
    }
    child.into()
}

fn authorize(state: &Progress, cli: &Path) -> Result<()> {
    ensure_shared_connection(&state.config, &state.key)?;
    if !state.config.try_exists()? {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&state.config)?;
        use std::io::Write;
        (&file).write_all(b"{}\n")?;
    }
    let extension = chrome::extension_dir();
    println!("Preparing the Chrome connection. Enter your Mac administrator password if prompted.");
    util::checked_status(
        Command::new("/usr/bin/sudo")
            .arg("--")
            .arg(cli)
            .arg("prepare-chrome")
            .arg("--config")
            .arg(&state.config)
            .arg("--output")
            .arg(&extension),
    )?;
    let id = chrome::extension_id(&extension)?;
    let launcher = state.key.with_extension("");
    let manifest = util::home()?.join(
        "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.kdbx_ai.handoff.json",
    );
    let previous = save_pairing(&[
        launcher.clone(),
        launcher.with_extension("identity.json"),
        manifest,
    ])?;
    let enrollment = (|| -> Result<()> {
        chrome::register(&id, Some(&launcher), None, &util::child()?, &extension)?;
        println!("Authorizing the vault. Enter its master password below.");
        enroll(&state.vault, &state.config, &state.key, state.create, true)?;
        // A core update must verify every independent Keychain grant.
        let registry = vaults::Registry::load(&vaults::path()?)?;
        if state
            .enrolled_version
            .as_deref()
            .is_some_and(|version| version != util::VERSION)
        {
            for vault in registry.vaults {
                if vault.path != state.vault {
                    println!("Verifying vault authorization: {}", vault.name);
                    enroll(&vault.path, &state.config, &state.key, false, true)?;
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = enrollment {
        restore_pairing(previous)?;
        return Err(error);
    }
    println!("Checking the background service...");
    for _ in 0..60 {
        if let Ok(reply) = crate::cli::request(
            &PathBuf::from(format!("/tmp/kdbx-ai-{}/request.sock", util::uid())),
            &serde_json::json!({"op":"status"}),
            Duration::from_millis(500),
        ) {
            let registry = vaults::Registry::load(&vaults::path()?)?;
            let id = &registry
                .vaults
                .iter()
                .find(|v| v.path == state.vault)
                .context("unknown_vault")?
                .id;
            if reply["vaults"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|v| v["id"] == *id && v["status"] == "ready")
            }) {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    bail!("agent_not_ready")
}

type SavedPairing = Vec<(PathBuf, Option<(Vec<u8>, u32)>)>;

fn save_pairing(paths: &[PathBuf]) -> Result<SavedPairing> {
    use std::io::Read;
    paths
        .iter()
        .map(|path| {
            let saved = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
            {
                Ok(file) => {
                    let info = file.metadata()?;
                    anyhow::ensure!(
                        info.is_file()
                            && info.uid() == util::uid()
                            && info.mode() & 0o022 == 0
                            && info.len() <= 65536,
                        "unsafe_chrome_pairing"
                    );
                    let mut bytes = Vec::new();
                    file.take(65537).read_to_end(&mut bytes)?;
                    anyhow::ensure!(bytes.len() <= 65536, "unsafe_chrome_pairing");
                    Some((bytes, info.mode() & 0o777))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            Ok((path.clone(), saved))
        })
        .collect()
}

fn restore_pairing(saved: SavedPairing) -> Result<()> {
    for (path, previous) in saved {
        if let Some((bytes, mode)) = previous {
            util::atomic_write(&path, &bytes, mode)?;
        } else if path.try_exists()? {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn failed_authorization_restores_existing_pairing_and_removes_new_identity() {
        let folder = tempfile::tempdir().unwrap();
        let launcher = folder.path().join("host");
        let identity = launcher.with_extension("identity.json");
        util::atomic_write(&launcher, b"previous", 0o700).unwrap();
        let saved = save_pairing(&[launcher.clone(), identity.clone()]).unwrap();
        util::atomic_write(&launcher, b"replacement", 0o700).unwrap();
        util::atomic_write(&identity, b"new", 0o600).unwrap();
        restore_pairing(saved).unwrap();
        assert_eq!(fs::read(&launcher).unwrap(), b"previous");
        assert!(!identity.exists());
        assert_eq!(fs::metadata(launcher).unwrap().mode() & 0o777, 0o700);
    }
    #[test]
    fn interrupted_creation_can_be_resumed_without_recreating_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("setup.json");
        let progress = Progress {
            vault: dir.path().join("vault.kdbx"),
            create: true,
            config: dir.path().join("sites.json"),
            key: dir.path().join("native-host.key"),
            enrolled_version: None,
        };
        save(&file, &progress).unwrap();
        let restored = load(&file).unwrap().unwrap();
        assert!(restored.create);
        assert_eq!(restored.vault, progress.vault);
        assert!(restored.enrolled_version.is_none());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&file).is_err());
    }
}
