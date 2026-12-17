use crate::{chrome, homebrew, install, setup, tui, util, vaults};
use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt},
    net::UnixStream,
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "kda",
    version,
    about = "KDBX AI · Local vault and secure web logins"
)]
struct Cli {
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Operation>,
}

#[derive(Args)]
struct Vault {
    vault: PathBuf,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    pair_key: Option<PathBuf>,
    #[arg(long)]
    child: Option<PathBuf>,
}

#[derive(Args)]
struct Login {
    /// Prepared operation ID for registration or website password change
    #[cfg(target_os = "macos")]
    #[arg(long)]
    operation: Option<String>,
    /// Chrome tab that the agent has already opened
    #[cfg(target_os = "macos")]
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    tab: i32,
    #[cfg(not(target_os = "macos"))]
    site: String,
    #[arg(long)]
    entry: Option<String>,
    #[arg(long)]
    vault: Option<String>,
    #[arg(long, default_value = "none", value_parser = ["none", "codex"])]
    handoff: String,
    #[arg(long)]
    show_login: bool,
    #[arg(long)]
    keep_timeout_page: bool,
    #[arg(long)]
    state: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Operation {
    /// Verify an extracted release package
    Verify {
        package: PathBuf,
    },
    /// Install this release and continue setup
    Install {
        #[arg(long)]
        prefix: Option<PathBuf>,
        #[arg(long)]
        bin_dir: Option<PathBuf>,
    },
    /// Configure a vault or resume unfinished authorization
    Setup {
        #[arg(long)]
        pair_key: Option<PathBuf>,
    },
    Update {
        #[arg(long, conflicts_with = "release")]
        archive: Option<PathBuf>,
        #[arg(long)]
        release: Option<String>,
        #[arg(long)]
        download_only: Option<PathBuf>,
    },
    Status,
    /// List registered vaults and their independent unlock states
    Vaults,
    Finish,
    Entries {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long, default_value = "")]
        query: String,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// Manage a single vault. Writes need version (from info) and a unique request_id.
    Manage {
        #[arg(long)]
        vault: String,
        #[arg(value_parser = ["info","verify","close","backup","groups","list","trash","show","history","health",
            "operations","operation","mkdir","move-group","rename-group","rmdir","restore-group","add",
            "edit","move","remove","restore","revert","restore-password","prepare-register","prepare-change","confirm","reject"])]
        action: String,
        /// Public metadata only. No passwords, keys or OTP seeds.
        #[arg(long, default_value = "{}")]
        json: String,
    },
    #[cfg(target_os = "macos")]
    Change(Login),
    Login(Login),
    Register(Login),
    Connector {
        #[arg(long)]
        vault: Option<String>,
        #[arg(value_parser = ["inbox", "openseo", "crawly", "bing", "api-key", "token", "postgres", "ssh"])]
        connector: String,
        #[arg(value_parser = ["tools", "call", "backlinks", "status"])]
        action: String,
        target: Option<String>,
        #[arg(long, default_value = "{}")]
        json: String,
    },
    /// Local terminal only. Requires fresh master-password authentication.
    Owner {
        vault: PathBuf,
        #[arg(value_parser = ["password","totp","remove-totp","add-url","field","purge","purge-group","empty-trash","delete-history","clear-history"])]
        action: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        field: Option<String>,
        /// History index from manage history, only for delete-history.
        #[arg(long)]
        index: Option<u32>,
    },
    Passwd(Vault),
    Enroll(Vault),
    Start {
        registry: PathBuf,
        #[arg(long)]
        pair_key: PathBuf,
        #[arg(long)]
        child: Option<PathBuf>,
        #[arg(long)]
        log: Option<PathBuf>,
    },
    PrepareChrome {
        #[arg(long)]
        output: Option<PathBuf>,
    },
    RegisterChrome {
        extension_id: String,
        #[arg(long)]
        launcher: Option<PathBuf>,
        #[arg(long)]
        chrome_data_dir: Option<PathBuf>,
        #[arg(long)]
        extension_dir: Option<PathBuf>,
    },
    ReloadExtension {
        #[arg(long)]
        expect_version: String,
        #[arg(long)]
        pair_key: Option<PathBuf>,
    },
}

pub fn run() -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if error.kind() == clap::error::ErrorKind::DisplayHelp
                || error.kind() == clap::error::ErrorKind::DisplayVersion =>
        {
            print!("{error}");
            return Ok(());
        }
        Err(_) => {
            println!("{}", json!({"ok":false,"error":"invalid_arguments"}));
            std::process::exit(2);
        }
    };
    let operation = cli.command;
    let interactive = matches!(
        operation,
        None | Some(Operation::Setup { .. }) | Some(Operation::Install { .. })
    );
    let result = dispatch(operation, cli.socket);
    match result {
        Ok(Some(reply)) => {
            println!("{reply}");
            if reply["ok"] == false {
                std::process::exit(1);
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(error) => {
            if interactive && std::io::stdout().is_terminal() {
                eprintln!("Setup did not finish. Run kda to continue.\n{error}");
            } else {
                let text = error.to_string();
                let code = if text.len() <= 80
                    && text.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                {
                    text.as_str()
                } else {
                    "operation_failed"
                };
                println!("{}", json!({"ok":false,"error":code}));
            }
            std::process::exit(1);
        }
    }
}

fn default_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from(format!("/tmp/kdbx-ai-{}/request.sock", util::uid()))
    } else {
        "/run/kdbx-ai/broker.sock".into()
    }
}

pub fn request(socket: &Path, request: &Value, timeout: Duration) -> Result<Value> {
    let mut stream = UnixStream::connect(socket).context("service_unavailable")?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut message = serde_json::to_vec(request)?;
    anyhow::ensure!(message.len() <= 128 * 1024, "invalid_message");
    message.push(b'\n');
    stream.write_all(&message)?;
    let mut bytes = Vec::new();
    BufReader::new(stream)
        .take(128 * 1024 + 1)
        .read_until(b'\n', &mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= 128 * 1024 && bytes.last() == Some(&b'\n'),
        "invalid_message"
    );
    let reply: Value = serde_json::from_slice(&bytes).context("invalid_message")?;
    anyhow::ensure!(reply.is_object(), "invalid_message");
    Ok(reply)
}

pub fn service_status() -> Result<Option<Value>> {
    // Cold vaults can take substantially longer to verify than a socket ping.
    match request(
        &default_socket(),
        &json!({"op":"status"}),
        Duration::from_secs(30),
    ) {
        Ok(reply) => {
            setup::check_keychain(&reply)?;
            Ok(Some(reply))
        }
        Err(error) if error.to_string() == "service_unavailable" => Ok(None),
        Err(error) => Err(error),
    }
}

fn dispatch(operation: Option<Operation>, socket: Option<PathBuf>) -> Result<Option<Value>> {
    if util::uid() != 0
        && !matches!(operation, Some(Operation::Verify { .. }))
        && let Some(managed) = homebrew::detect(&std::env::current_exe()?)?
    {
        let manager = match &managed {
            homebrew::Installation::Frontend(m) | homebrew::Installation::Runtime(m) => m,
        };
        if let Some(Operation::Update {
            archive,
            release,
            download_only,
        }) = &operation
        {
            anyhow::ensure!(
                archive.is_none() && release.is_none() && download_only.is_none(),
                "homebrew_manages_versions"
            );
            manager.update()?;
            return Ok(None);
        }
        let interactive = matches!(
            operation,
            None | Some(Operation::Setup { .. }) | Some(Operation::Install { .. })
        );
        if let Some(Operation::Install { prefix, bin_dir }) = &operation {
            anyhow::ensure!(
                prefix.is_none() && bin_dir.is_none(),
                "homebrew_manages_install_paths"
            );
        }
        let arguments: Vec<_> = if matches!(operation, Some(Operation::Install { .. })) {
            vec!["setup".into()]
        } else {
            std::env::args_os().skip(1).collect()
        };
        match managed {
            homebrew::Installation::Frontend(manager) => {
                let runtime = manager.activate(interactive)?;
                util::checked_status(Command::new(runtime).args(arguments))?;
                return Ok(None);
            }
            homebrew::Installation::Runtime(manager) if manager.version()? != util::VERSION => {
                anyhow::ensure!(interactive, "homebrew_activation_required");
                manager.forward(&arguments)?;
                return Ok(None);
            }
            _ => {}
        }
    }
    let socket = socket.unwrap_or_else(default_socket);
    let timeout = Duration::from_secs(360);
    let reply = match operation {
        Some(Operation::Verify { package }) => {
            json!({"ok":true,"manifest":install::verify(&package)?})
        }
        None => {
            let release = util::current_release()?;
            if release.join("release.json").is_file()
                && release
                    .parent()
                    .and_then(Path::file_name)
                    .is_none_or(|p| p != "releases")
            {
                install_flow(None, None)?;
            } else {
                setup::run(None, false)?;
            }
            return Ok(None);
        }
        Some(Operation::Install { prefix, bin_dir }) => {
            install_flow(prefix, bin_dir)?;
            return Ok(None);
        }
        Some(Operation::Setup { pair_key }) => {
            setup::run(pair_key, true)?;
            return Ok(None);
        }
        Some(Operation::Update {
            archive,
            release,
            download_only,
        }) => {
            if let Some((_temporary, package)) = install::update(
                archive.as_deref(),
                release.as_deref(),
                download_only.as_deref(),
            )? {
                anyhow::ensure!(
                    install::verify(&package)?.platform == install::platform()?,
                    "platform_mismatch"
                );
                let status = Command::new(package.join("kda")).arg("install").status()?;
                anyhow::ensure!(status.success(), "update_failed");
            }
            return Ok(None);
        }
        Some(Operation::Owner {
            vault,
            action,
            id,
            field,
            index,
        }) => {
            anyhow::ensure!(fs::symlink_metadata(&vault)?.is_file(), "unsafe_vault");
            anyhow::ensure!(
                (action == "empty-trash" && id.is_none())
                    || (action != "empty-trash" && id.as_deref().is_some_and(valid_entry)),
                "invalid_entry"
            );
            anyhow::ensure!((action == "field") == field.is_some(), "invalid_arguments");
            anyhow::ensure!(
                (action == "delete-history") == index.is_some(),
                "invalid_arguments"
            );
            let error = Command::new(util::child()?)
                .arg("--owner")
                .arg(vault.canonicalize()?)
                .arg(action)
                .arg(id.unwrap_or_default())
                .arg(
                    field
                        .or_else(|| index.map(|n| n.to_string()))
                        .unwrap_or_default(),
                )
                .exec();
            return Err(error.into());
        }
        Some(Operation::Status) => request(&socket, &json!({"op":"status"}), timeout)?,
        Some(Operation::Vaults) => {
            if cfg!(target_os = "macos") {
                let registry = vaults::Registry::load(&vaults::path()?)?;
                let status = request(&socket, &json!({"op":"status"}), timeout).ok();
                if let Some(reply) = &status {
                    if reply["ok"] == false {
                        return Ok(Some(reply.clone()));
                    }
                }
                let rows: Vec<_> = registry
                    .vaults
                    .iter()
                    .map(|vault| {
                        let state = status
                            .as_ref()
                            .and_then(|s| s["vaults"].as_array())
                            .and_then(|rows| rows.iter().find(|r| r["id"] == vault.id))
                            .and_then(|r| r["status"].as_str())
                            .unwrap_or("needs_authorization");
                        json!({"id":vault.id,"name":vault.name,"status":state})
                    })
                    .collect();
                json!({"ok":true,"vaults":rows})
            } else {
                request(&socket, &json!({"op":"status"}), timeout)?
            }
        }
        Some(Operation::Finish) => request(&socket, &json!({"op":"finish"}), timeout)?,
        Some(Operation::Entries {
            query,
            offset,
            vault,
            snapshot,
        }) => {
            anyhow::ensure!(query.len() <= 1024 && offset <= 1_000_000, "invalid_query");
            anyhow::ensure!(
                offset == 0 || snapshot.is_some(),
                "pagination_snapshot_required"
            );
            let mut message = json!({"op":"entries","query":query,"offset":offset});
            if let Some(snapshot) = snapshot {
                anyhow::ensure!(
                    snapshot.len() == 64
                        && snapshot
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "invalid_snapshot"
                );
                message["snapshot"] = snapshot.into();
            }
            if let Some(id) = vault {
                anyhow::ensure!(vaults::valid_id(&id), "invalid_vault_id");
                message["vault_id"] = id.into();
            }
            request(&socket, &message, timeout)?
        }
        Some(Operation::Manage {
            vault,
            action,
            json,
        }) => {
            anyhow::ensure!(vaults::valid_id(&vault), "invalid_vault_id");
            let mut args: Value = serde_json::from_str(&json).context("invalid_arguments")?;
            let fields = args.as_object_mut().context("invalid_arguments")?;
            anyhow::ensure!(
                fields.keys().all(|key| matches!(
                    key.as_str(),
                    "id" | "group"
                        | "tag"
                        | "expired"
                        | "offset"
                        | "index"
                        | "operation"
                        | "version"
                        | "request_id"
                        | "title"
                        | "username"
                        | "url"
                        | "tags"
                        | "expires"
                        | "length"
                        | "symbols"
                        | "words"
                        | "separator"
                        | "exclude"
                )),
                "invalid_arguments"
            );
            fields.insert("action".into(), action.into());
            let reply = request(
                &socket,
                &json!({"op":"manage","vault_id":vault,"args":args}),
                timeout,
            )?;
            anyhow::ensure!(
                reply["ok"] != true || reply["vault_id"] == vault,
                "request_scope_mismatch"
            );
            reply
        }
        #[cfg(target_os = "macos")]
        Some(Operation::Change(args)) => login(&socket, "change", args)?,
        Some(Operation::Login(args)) => login(&socket, "login", args)?,
        Some(Operation::Register(args)) => login(&socket, "register", args)?,
        Some(Operation::Connector {
            vault,
            connector,
            action,
            target,
            json: values,
        }) => {
            let values: Value =
                serde_json::from_str(&values).context("invalid_connector_arguments")?;
            anyhow::ensure!(values.is_object(), "invalid_connector_arguments");
            let vault = vault.context("vault_required")?;
            anyhow::ensure!(vaults::valid_id(&vault), "invalid_vault_id");
            request(
                &socket,
                &json!({"op":"connector","connector":connector,"action":action,"vault_id":vault,
                "tool":target,"domain":target,"arguments":values}),
                timeout,
            )?
        }
        Some(Operation::PrepareChrome { output }) => {
            chrome::prepare(&output.unwrap_or_else(chrome::extension_dir))?;
            json!({"ok":true,"status":"extension_prepared"})
        }
        Some(Operation::RegisterChrome {
            extension_id,
            launcher,
            chrome_data_dir,
            extension_dir,
        }) => {
            chrome::register(
                &extension_id,
                launcher.as_deref(),
                chrome_data_dir.as_deref(),
                &util::child()?,
                &extension_dir.unwrap_or_else(chrome::extension_dir),
            )?;
            json!({"ok":true,"status":"chrome_registered"})
        }
        Some(Operation::ReloadExtension {
            expect_version,
            pair_key,
        }) => match request(
            &socket,
            &json!({"op":"reload-extension","expect_version":expect_version}),
            timeout,
        ) {
            Ok(reply) => reply,
            Err(error)
                if cfg!(target_os = "macos") && error.to_string() == "service_unavailable" =>
            {
                let key = pair_key.unwrap_or(util::support()?.join("native-host.key"));
                let identity: Value = serde_json::from_slice(&util::read_private(
                    &key.with_extension("identity.json"),
                    16384,
                )?)?;
                let directory = Path::new(
                    identity["extension_dir"]
                        .as_str()
                        .context("chrome_pairing_required")?,
                );
                let id = chrome::extension_id(directory)?;
                anyhow::ensure!(identity["extension_id"] == id, "chrome_pairing_required");
                util::native(
                    Command::new(util::child()?)
                        .arg("--chrome-reload")
                        .arg(key)
                        .arg(id)
                        .arg(expect_version),
                )?
            }
            Err(error) => return Err(error),
        },
        Some(Operation::Enroll(args)) => {
            let folder = util::support()?;
            let key = args.pair_key.unwrap_or(folder.join("native-host.key"));
            setup::enroll_with_child(
                &args.child.unwrap_or(util::child()?),
                &args.vault.canonicalize()?,
                &key.canonicalize()?,
                false,
                false,
            )?
        }
        Some(Operation::Start {
            registry,
            pair_key,
            child,
            log,
        }) => {
            let mut process = Command::new(child.unwrap_or(util::child()?));
            process
                .arg("--mac-serve")
                .arg(registry.canonicalize()?)
                .arg(pair_key.canonicalize()?)
                .arg(log.unwrap_or_default());
            return Err(process.exec().into());
        }
        Some(Operation::Passwd(args)) => password(args)?,
    };
    Ok(Some(reply))
}

fn valid_entry(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn login(socket: &Path, op: &str, args: Login) -> Result<Value> {
    if let Some(entry) = &args.entry {
        anyhow::ensure!(valid_entry(entry), "invalid_entry");
    }
    let selected_vault = args.vault.context("vault_required")?;
    anyhow::ensure!(vaults::valid_id(&selected_vault), "invalid_vault_id");
    #[cfg(target_os = "macos")]
    let request_value = {
        let mut message = json!({"op":op,"tab_id":args.tab,"entry_id":args.entry.context("entry_required")?,"vault_id":selected_vault,
            "handoff":args.handoff,"show_login":args.show_login,"keep_timeout_page":args.keep_timeout_page});
        if let Some(operation) = args.operation {
            anyhow::ensure!(
                op != "login" && valid_entry(&operation) && !args.keep_timeout_page,
                "invalid_operation"
            );
            message["operation"] = operation.into();
        } else {
            anyhow::ensure!(op != "change", "operation_required");
        }
        message
    };
    #[cfg(not(target_os = "macos"))]
    let request_value = {
        let site: Value =
            serde_json::from_slice(&fs::read(&args.site)?).context("invalid_site_config")?;
        anyhow::ensure!(
            site.is_object() && site["mode"] == op,
            "site_operation_mismatch"
        );
        let mut request = json!({"op":op,"site":site,"vault_id":selected_vault});
        request["entry"] = args.entry.context("entry_required")?.into();
        anyhow::ensure!(args.state.is_some(), "state_required");
        request
    };
    let mut reply = request(socket, &request_value, Duration::from_secs(360))?;
    if reply["ok"] == true {
        let entry = request_value
            .get("entry_id")
            .or_else(|| request_value.get("entry"));
        anyhow::ensure!(
            reply["vault_id"] == request_value["vault_id"]
                && request_value
                    .get("operation")
                    .is_none_or(|id| reply["operation"] == *id)
                && request_value
                    .get("tab_id")
                    .is_none_or(|id| reply["tab_id"] == *id)
                && entry.is_some_and(|entry| reply["entry_id"] == *entry),
            "request_scope_mismatch"
        );
    }
    if let Some(state) = reply
        .as_object_mut()
        .and_then(|r| r.remove("storage_state"))
    {
        let state_path = args.state.context("state_required")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&state_path)
            .context("state_file_exists")?;
        let write = file
            .write_all(&serde_json::to_vec(&state)?)
            .and_then(|_| file.sync_all());
        if let Err(error) = write {
            let _ = fs::remove_file(&state_path);
            return Err(error.into());
        }
        reply["state_file"] = state_path.to_string_lossy().into_owned().into();
    }
    Ok(reply)
}

fn password(args: Vault) -> Result<Value> {
    anyhow::ensure!(fs::symlink_metadata(&args.vault)?.is_file(), "unsafe_vault");
    let vault = args.vault.canonicalize()?;
    let child = args.child.unwrap_or(util::child()?);
    let mut command = Command::new(child);
    command
        .arg(if cfg!(target_os = "macos") {
            "--mac-passwd"
        } else {
            "--passwd"
        })
        .arg(&vault);
    let config = args
        .config
        .unwrap_or_else(|| PathBuf::from("/etc/kdbx-ai/config.json"));
    if cfg!(target_os = "linux") && config.try_exists()? {
        let info = fs::symlink_metadata(&config)?;
        anyhow::ensure!(
            info.is_file() && info.uid() == 0 && info.mode() & 0o022 == 0 && info.len() <= 65536,
            "unsafe_config"
        );
        let settings: Value = serde_json::from_slice(&fs::read(&config)?)?;
        if let Some(rows) = settings["vaults"].as_array() {
            for record in rows {
                if Path::new(record["database"].as_str().context("invalid_config")?)
                    .canonicalize()
                    .is_ok_and(|path| path == vault)
                {
                    anyhow::ensure!(util::uid() == 0, "root_terminal_required");
                    let credential = record["master_credential"]
                        .as_str()
                        .context("invalid_config")?;
                    let id = record["id"].as_str().context("invalid_config")?;
                    anyhow::ensure!(
                        vaults::valid_id(id) && credential == format!("vaults_master-{id}"),
                        "invalid_config"
                    );
                    command.arg(
                        config
                            .canonicalize()?
                            .parent()
                            .unwrap()
                            .join("credentials")
                            .join(format!("master-{id}")),
                    );
                }
            }
        } else {
            anyhow::bail!("invalid_vault_registry");
        }
    }
    let mut reply = util::native(&mut command)?;
    if reply["credential_updated"] == true {
        let restart = if cfg!(target_os = "macos") && !agent_uses(&vault)? {
            true
        } else if cfg!(target_os = "macos") {
            Command::new("/bin/launchctl")
                .args([
                    "kickstart",
                    "-k",
                    &format!("gui/{}/com.kdbx-ai.agent", util::uid()),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?
                .success()
        } else {
            config == Path::new("/etc/kdbx-ai/config.json")
                && Command::new("systemctl")
                    .args(["try-restart", "kdbx-ai.service"])
                    .status()?
                    .success()
        };
        reply["restart_required"] = (!restart).into();
    }
    Ok(reply)
}

fn agent_uses(vault: &Path) -> Result<bool> {
    let path = util::home()?.join("Library/LaunchAgents/com.kdbx-ai.agent.plist");
    if !path.try_exists()? {
        return Ok(false);
    }
    let settings: plist::Value = plist::from_bytes(&util::read_private(&path, 65536)?)?;
    let args = settings
        .as_dictionary()
        .and_then(|s| s.get("ProgramArguments"))
        .and_then(plist::Value::as_array)
        .context("invalid_launch_agent")?;
    Ok(
        args.get(1).and_then(plist::Value::as_string) == Some("--mac-serve")
            && args
                .get(2)
                .and_then(plist::Value::as_string)
                .is_some_and(|registry| {
                    vaults::Registry::load(Path::new(registry))
                        .is_ok_and(|r| r.vaults.iter().any(|v| v.path == vault))
                }),
    )
}

fn install_flow(prefix: Option<PathBuf>, bin_dir: Option<PathBuf>) -> Result<()> {
    install_runtime(prefix, bin_dir, true)
}

pub(crate) fn install_runtime(
    prefix: Option<PathBuf>,
    bin_dir: Option<PathBuf>,
    setup_after: bool,
) -> Result<()> {
    let package = util::current_release()?;
    let prefix = prefix.unwrap_or_else(install::default_prefix);
    let bin_dir = bin_dir.unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
    if util::uid() == 0 {
        let release = install::install(&package, &prefix, &bin_dir)?;
        println!(
            "{}",
            json!({"ok":true,"status":"installed","version":util::VERSION,"release":release})
        );
        return Ok(());
    }
    let manifest = install::verify(&package)?;
    let detail = format!(
        "Version   {}\nLocation  {}\n\nAfter installation, choose a vault and authorize background unlock here.",
        manifest.version,
        tui::display(&prefix)
    );
    if tui::choose(
        "Install KDBX AI",
        &detail,
        &["Install and configure", "Install later"],
    )? != Some(0)
    {
        return Ok(());
    }
    println!("Installing the runtime. Enter your Mac administrator password if prompted.");
    util::checked_status(
        Command::new("/usr/bin/sudo")
            .arg("--")
            .arg(std::env::current_exe()?)
            .arg("install")
            .arg("--prefix")
            .arg(&prefix)
            .arg("--bin-dir")
            .arg(&bin_dir),
    )?;
    let cli = prefix.join(format!("releases/{}/kda", manifest.version));
    util::trusted_tree(&cli)?;
    println!("Runtime installed");
    if cfg!(target_os = "macos") && setup_after {
        util::checked_status(Command::new(cli).arg("setup"))?;
    }
    Ok(())
}
