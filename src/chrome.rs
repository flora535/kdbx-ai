//! Chrome extension preparation and native-messaging registration.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::util;

const HOST: &str = "com.kdbx_ai.handoff";
const MAX_SELECTOR: usize = 512;
const MAX_FIXED_VALUE: usize = 1000;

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

#[derive(Debug, Clone)]
struct Step {
    url: String,
    post_url: String,
    fields: Vec<(String, Option<String>)>,
    submit: Option<String>,
    javascript: bool,
    fixed_fields: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct Site {
    steps: Vec<Step>,
    success_url: String,
    success_selector: String,
    mode: String,
}

fn invalid<T>() -> Result<T> {
    bail!("invalid_site_config")
}

fn selector(value: &Value) -> Result<String> {
    value
        .as_str()
        .filter(|text| !text.is_empty() && text.chars().count() <= MAX_SELECTOR)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("invalid_site_config"))
}

fn page_url(value: &Value) -> Result<String> {
    let text = value
        .as_str()
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    if !text.is_ascii() || text.chars().any(char::is_whitespace) || text.contains('\\') {
        return invalid();
    }
    let rest = text
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    let end = rest
        .find(['/', '?', '#'])
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    if !rest[end..].starts_with('/') || rest[..end].contains('@') {
        return invalid();
    }
    let parsed = url::Url::parse(text).map_err(|_| anyhow!("invalid_site_config"))?;
    let scheme = parsed.scheme();
    let host = host_name(&parsed).ok_or_else(|| anyhow!("invalid_site_config"))?;
    if scheme != "https" && scheme != "http" {
        return invalid();
    }
    if scheme == "http" && host != "localhost" && host != "127.0.0.1" {
        return invalid();
    }
    if parsed
        .fragment()
        .is_some_and(|fragment| !fragment.is_empty())
    {
        return invalid();
    }
    Ok(text.to_owned())
}

fn host_name(url: &url::Url) -> Option<String> {
    match url.host()? {
        url::Host::Domain(host) => Some(host.to_owned()),
        url::Host::Ipv4(address) => Some(address.to_string()),
        url::Host::Ipv6(address) => Some(address.to_string()),
    }
}

fn origin(value: &str) -> Result<(String, String, u16)> {
    let parsed = url::Url::parse(value).map_err(|_| anyhow!("invalid_site_config"))?;
    let scheme = parsed.scheme();
    let host = host_name(&parsed).ok_or_else(|| anyhow!("invalid_site_config"))?;
    if (scheme != "https" && scheme != "http")
        || (scheme == "http" && host != "localhost" && host != "127.0.0.1")
    {
        return invalid();
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    Ok((scheme.to_owned(), host, port))
}

fn site_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn load_sites(path: &Path) -> Result<Vec<(String, Site)>> {
    let info = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        info.is_file() && info.len() <= 128 * 1024,
        "invalid_site_config"
    );
    let contents = fs::read(path).map_err(|_| anyhow!("invalid_site_config"))?;
    let data: Value =
        serde_json::from_slice(&contents).map_err(|_| anyhow!("invalid_site_config"))?;
    let object = data
        .as_object()
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    let mut sites = Vec::with_capacity(object.len());
    for (key, value) in object {
        if !site_id(key) {
            return invalid();
        }
        if let Some(grants) = value.get("entry_ids") {
            let grants = grants
                .as_array()
                .ok_or_else(|| anyhow!("invalid_site_config"))?;
            for grant in grants {
                let row = grant
                    .as_object()
                    .ok_or_else(|| anyhow!("invalid_site_config"))?;
                anyhow::ensure!(
                    row.len() == 2
                        && row
                            .get("vault_id")
                            .and_then(Value::as_str)
                            .is_some_and(crate::vaults::valid_id)
                        && row
                            .get("entry_id")
                            .and_then(Value::as_str)
                            .is_some_and(crate::vaults::valid_id),
                    "invalid_site_config"
                );
            }
        }
        let site = load_site(value).map_err(|_| anyhow!("invalid_site_config"))?;
        sites.push((key.clone(), site));
    }
    Ok(sites)
}

fn load_step(value: &Value) -> Result<Step> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    let javascript = match object.get("javascript") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return invalid(),
    };
    let fields = object
        .get("fields")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("invalid_site_config"))?
        .iter()
        .map(|(name, value)| {
            let css = if value.is_null() {
                None
            } else {
                Some(selector(value)?)
            };
            Ok((name.clone(), css))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut fixed_fields = Vec::new();
    match object.get("fixed_fields") {
        None => {}
        Some(Value::Array(items)) => {
            for item in items {
                let item = item
                    .as_object()
                    .ok_or_else(|| anyhow!("invalid_site_config"))?;
                if item.len() != 2 || !item.contains_key("selector") || !item.contains_key("value")
                {
                    return invalid();
                }
                let fixed_selector = selector(&item["selector"])?;
                let fixed_value = match &item["value"] {
                    Value::String(value)
                        if value.chars().count() <= MAX_FIXED_VALUE && !value.contains('\0') =>
                    {
                        value.clone()
                    }
                    _ => return invalid(),
                };
                fixed_fields.push((fixed_selector, fixed_value));
            }
        }
        _ => return invalid(),
    }
    let mut seen = HashSet::new();
    if fixed_fields
        .iter()
        .any(|(item, _)| !seen.insert(item.clone()))
    {
        return invalid();
    }
    if fixed_fields.iter().any(|(item, _)| {
        fields
            .iter()
            .any(|(_, css)| css.as_deref() == Some(item.as_str()))
    }) {
        return invalid();
    }
    let submit = match object.get("submit") {
        None | Some(Value::Null) => None,
        Some(value) => Some(selector(value)?),
    };
    Ok(Step {
        url: page_url(
            object
                .get("url")
                .ok_or_else(|| anyhow!("invalid_site_config"))?,
        )?,
        post_url: page_url(
            object
                .get("post_url")
                .ok_or_else(|| anyhow!("invalid_site_config"))?,
        )?,
        fields,
        submit,
        javascript,
        fixed_fields,
    })
}

fn load_site(value: &Value) -> Result<Site> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("invalid_site_config"))?;
    let mode = match object.get("mode") {
        None => "login".to_owned(),
        Some(Value::String(mode)) if mode == "login" || mode == "register" => mode.clone(),
        _ => return invalid(),
    };
    let steps = object
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("invalid_site_config"))?
        .iter()
        .map(load_step)
        .collect::<Result<Vec<_>>>()?;
    let layouts = steps
        .iter()
        .map(|step| {
            let mut names: Vec<&str> = step.fields.iter().map(|(name, _)| name.as_str()).collect();
            names.sort_unstable();
            names.join(",")
        })
        .collect::<Vec<_>>();
    let valid = matches!(
        layouts
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["password,username"]
            | ["otp,password,username"]
            | ["password,username", "otp"]
            | ["username", "password"]
            | ["username", "password", "otp"]
    );
    if !valid {
        return invalid();
    }
    let success_url = page_url(
        object
            .get("success_url")
            .ok_or_else(|| anyhow!("invalid_site_config"))?,
    )?;
    let success_origin = origin(&success_url)?;
    if steps.iter().any(|step| {
        origin(&step.url).ok() != Some(success_origin.clone())
            || origin(&step.post_url).ok() != Some(success_origin.clone())
            || step.url == success_url
    }) {
        return invalid();
    }
    Ok(Site {
        steps,
        success_url,
        success_selector: selector(
            object
                .get("success_selector")
                .ok_or_else(|| anyhow!("invalid_site_config"))?,
        )?,
        mode,
    })
}

fn browser_config(site: &Site) -> Value {
    let steps = site
        .steps
        .iter()
        .map(|step| {
            let fields: Map<String, Value> = step
                .fields
                .iter()
                .map(|(name, css)| (name.clone(), Value::String(css.clone().unwrap_or_default())))
                .collect();
            let fixed_fields = step
                .fixed_fields
                .iter()
                .map(|(selector, value)| json!({"selector": selector, "value": value}))
                .collect::<Vec<_>>();
            json!({
                "url": step.url,
                "post_url": step.post_url,
                "fields": fields,
                "submit": step.submit.clone().unwrap_or_default(),
                "javascript": step.javascript,
                "fixed_fields": fixed_fields,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "protocol": 7,
        "mode": site.mode,
        "steps": steps,
        "success_url": site.success_url,
        "success_selector": site.success_selector,
    })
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

fn root_guards(config: &Path, output: &Path) -> Result<()> {
    if util::uid() != 0 {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(config).map_err(|_| anyhow!("invalid_site_config"))?;
    let caller = std::env::var("SUDO_UID")
        .ok()
        .map(|v| v.parse::<u32>())
        .transpose()
        .context("unsafe_site_config")?
        .unwrap_or(0);
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.mode() & 0o022 != 0 {
        bail!("unsafe_site_config");
    }
    anyhow::ensure!(
        metadata.uid() == 0 || metadata.uid() == caller,
        "unsafe_site_config"
    );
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

fn versioned_module(source: &str, assets: &[String; 5]) -> String {
    let replacements = [
        ("./sites.js", assets[0].as_str()),
        ("./chrome-guard.mjs", assets[1].as_str()),
        ("./chrome-login.mjs", assets[2].as_str()),
        ("./keepassxc-form.mjs", assets[3].as_str()),
    ];
    let mut output = source.to_owned();
    for (original, versioned) in replacements {
        output = output.replace(&format!("\"{original}\""), &format!("\"./{versioned}\""));
    }
    output
}

pub fn prepare(config: &Path, output: &Path) -> Result<()> {
    root_guards(config, output)?;
    let sites = load_sites(config)?;
    let mut permissions = BTreeSet::new();
    let mut settings = Map::new();
    for (key, site) in &sites {
        let (scheme, host, port) = origin(&site.success_url)?;
        permissions.insert(format!("{scheme}://{host}:{port}/*"));
        settings.insert(key.clone(), browser_config(site));
    }
    let settings = Value::Object(settings);
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&settings)?));
    let revision = format!("{}-{}", util::VERSION, &digest[..16]);
    let assets = [
        format!("sites-{revision}.js"),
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
        "background": {"service_worker": assets[4], "type": "module"},
        "permissions": ["nativeMessaging", "management", "storage", "scripting", "alarms", "debugger", "webRequest"],
        "host_permissions": permissions,
        "action": {"default_title": "Connect KDBX AI"},
    }))? + "\n";
    let files = vec![
        (
            assets[0].clone(),
            format!(
                "export const sites = {};\n",
                serde_json::to_string(&settings)?
            ),
        ),
        (assets[1].clone(), versioned_module(CHROME_GUARD, &assets)),
        (assets[2].clone(), versioned_module(CHROME_LOGIN, &assets)),
        (assets[3].clone(), versioned_module(KEEPASSXC_FORM, &assets)),
        (
            "keepassxc-browser.LICENSE".to_owned(),
            KEEPASSXC_LICENSE.to_owned(),
        ),
        (assets[4].clone(), versioned_module(EXTENSION_JS, &assets)),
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
    fn invalid_config_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("sites.json");
        fs::write(&config, b"{not json").unwrap();
        let error = prepare(&config, &directory.path().join("extension")).unwrap_err();
        assert!(error.to_string().contains("invalid_site_config"));

        fs::write(
            &config,
            br##"{"site":{"steps":[{"url":"https://example.com/login","post_url":"https://example.com/login","fields":{"username":"#u"}}],"success_url":"https://example.com/dashboard","success_selector":"#ok"}}"##,
        )
        .unwrap();
        let error = prepare(&config, &directory.path().join("extension")).unwrap_err();
        assert!(error.to_string().contains("invalid_site_config"));
    }

    #[test]
    fn empty_config_writes_a_scoped_manifest() {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("sites.json");
        fs::write(&config, b"{}").unwrap();
        let output = directory.path().join("extension");
        prepare(&config, &output).unwrap();

        let manifest: Value =
            serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["manifest_version"], 3);
        assert_eq!(manifest["host_permissions"], json!([]));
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
        let sites = fs::read_dir(&output)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .find(|entry| entry.file_name().to_string_lossy().starts_with("sites-"))
            .unwrap();
        assert_eq!(
            fs::read_to_string(sites.path()).unwrap(),
            "export const sites = {};\n"
        );
    }
}
