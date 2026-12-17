//! Homebrew owns the package; activation keeps vault-facing code root-owned.
use crate::{install, util};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const RECEIPT: &str = "install-manager.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manager {
    brew: PathBuf,
    formula: String,
    entrypoint: PathBuf,
}

pub enum Installation {
    Frontend(Manager),
    Runtime(Manager),
}

fn component(value: &str) -> bool {
    !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate(manager: &Manager) -> Result<()> {
    let parts: Vec<_> = manager.formula.split('/').collect();
    anyhow::ensure!(
        parts.len() == 3 && parts.iter().all(|p| component(p)),
        "invalid_installation_manager"
    );
    anyhow::ensure!(
        parts[2] == "kdbx-ai" && manager.brew.is_absolute() && manager.entrypoint.is_absolute(),
        "invalid_installation_manager"
    );
    Ok(())
}

/// Recognize a real keg and its Homebrew-generated receipt, not PATH names.
pub fn package_manager(executable: &Path) -> Result<Option<Manager>> {
    let executable = executable.canonicalize()?;
    let package = executable.parent().context("missing_runtime")?;
    let Some(keg) = package.parent() else {
        return Ok(None);
    };
    let Some(rack) = keg.parent() else {
        return Ok(None);
    };
    let Some(cellar) = rack.parent() else {
        return Ok(None);
    };
    if package.file_name().is_none_or(|n| n != "libexec")
        || rack.file_name().is_none_or(|n| n != "kdbx-ai")
        || cellar.file_name().is_none_or(|n| n != "Cellar")
    {
        return Ok(None);
    }
    let receipt = keg.join("INSTALL_RECEIPT.json");
    anyhow::ensure!(
        fs::metadata(&receipt)?.len() <= 1 << 20,
        "invalid_homebrew_receipt"
    );
    let receipt: serde_json::Value = serde_json::from_slice(&fs::read(receipt)?)?;
    let tap = receipt
        .pointer("/source/tap")
        .and_then(serde_json::Value::as_str)
        .context("invalid_homebrew_receipt")?;
    let prefix = cellar.parent().context("invalid_homebrew_receipt")?;
    let manager = Manager {
        brew: prefix.join("bin/brew"),
        formula: format!("{tap}/kdbx-ai"),
        entrypoint: prefix.join("opt/kdbx-ai/libexec/kda"),
    };
    validate(&manager)?;
    anyhow::ensure!(manager.brew.is_file(), "homebrew_unavailable");
    Ok(Some(manager))
}

fn saved_manager(prefix: &Path) -> Result<Option<Vec<u8>>> {
    let path = prefix.join(RECEIPT);
    if !path.try_exists()? {
        return Ok(None);
    }
    util::trusted_tree(&path)?;
    anyhow::ensure!(
        fs::metadata(&path)?.len() <= 65536,
        "invalid_installation_manager"
    );
    Ok(Some(fs::read(path)?))
}

pub fn detect(executable: &Path) -> Result<Option<Installation>> {
    if let Some(manager) = package_manager(executable)? {
        return Ok(Some(Installation::Frontend(manager)));
    }
    let executable = executable.canonicalize()?;
    let prefix = install::default_prefix();
    if !executable.starts_with(prefix.join("releases")) {
        return Ok(None);
    }
    let Some(bytes) = saved_manager(&prefix)? else {
        return Ok(None);
    };
    let manager: Manager =
        serde_json::from_slice(&bytes).context("invalid_installation_manager")?;
    validate(&manager)?;
    Ok(Some(Installation::Runtime(manager)))
}

/// Record the manager under the install lock, restoring it if activation fails.
pub struct ReceiptChange {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    committed: bool,
}

impl ReceiptChange {
    pub fn prepare(package: &Path, prefix: &Path) -> Result<Self> {
        let path = prefix.join(RECEIPT);
        let previous = saved_manager(prefix)?;
        match package_manager(&package.join("kda"))? {
            Some(manager) => util::atomic_write(&path, &serde_json::to_vec(&manager)?, 0o644)?,
            None if previous.is_some() => fs::remove_file(&path)?,
            None => {}
        }
        Ok(Self {
            path,
            previous,
            committed: false,
        })
    }

    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ReceiptChange {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        match &self.previous {
            Some(bytes) => {
                let _ = util::atomic_write(&self.path, bytes, 0o644);
            }
            None => {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

impl Manager {
    pub fn version(&self) -> Result<String> {
        let package = self
            .entrypoint
            .canonicalize()?
            .parent()
            .context("missing_runtime")?
            .to_path_buf();
        anyhow::ensure!(
            package_manager(&self.entrypoint)?.as_ref() == Some(self),
            "invalid_homebrew_receipt"
        );
        Ok(install::verify(&package)?.version)
    }

    pub fn activate(&self, interactive: bool) -> Result<PathBuf> {
        let version = self.version()?;
        anyhow::ensure!(version == util::VERSION, "homebrew_package_changed");
        let package = util::current_release()?;
        let prefix = install::default_prefix();
        let release = prefix.join("releases").join(&version);
        let cli = release.join("kda");
        let selected = prefix.join("current").canonicalize().ok();
        let recorded = saved_manager(&prefix)?
            .and_then(|bytes| serde_json::from_slice::<Manager>(&bytes).ok());
        let matches = selected.as_deref() == Some(release.as_path())
            && recorded.as_ref() == Some(self)
            && util::trusted_tree(&cli).is_ok()
            && install::verify(&release)
                .is_ok_and(|m| install::verify(&package).is_ok_and(|p| p == m));
        if !matches {
            anyhow::ensure!(interactive, "homebrew_activation_required");
            crate::cli::install_runtime(Some(prefix.clone()), Some(prefix.join("bin")), false)?;
        }
        util::trusted_tree(&cli)?;
        Ok(cli)
    }

    pub fn forward(&self, arguments: &[std::ffi::OsString]) -> Result<()> {
        util::checked_status(Command::new(&self.entrypoint).args(arguments))
    }

    pub fn update(&self) -> Result<()> {
        anyhow::ensure!(util::uid() != 0, "run_homebrew_as_login_user");
        println!("Updating Homebrew…");
        util::checked_status(
            Command::new(&self.brew)
                .arg("update")
                .env("HOMEBREW_NO_ENV_HINTS", "1")
                .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                .env("NONINTERACTIVE", "1"),
        )?;
        println!("Upgrading KDBX AI with Homebrew…");
        util::checked_status(
            Command::new(&self.brew)
                .arg("upgrade")
                .arg(&self.formula)
                .env("HOMEBREW_NO_ENV_HINTS", "1")
                .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                .env("NONINTERACTIVE", "1"),
        )?;
        if self.version()? == util::VERSION
            && crate::cli::service_status()?
                .is_some_and(|r| r["ok"] == true && r["status"] == "ready")
        {
            println!("KDBX AI {} is up to date.", util::VERSION);
            return Ok(());
        }
        self.forward(&["setup".into()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn keg(root: &Path, version: &str, tap: &str) -> PathBuf {
        let path = root.join(format!("Cellar/kdbx-ai/{version}/libexec/kda"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/brew"), b"brew").unwrap();
        fs::write(&path, b"kda").unwrap();
        fs::write(
            path.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("INSTALL_RECEIPT.json"),
            serde_json::to_vec(&serde_json::json!({"source":{"tap":tap}})).unwrap(),
        )
        .unwrap();
        path
    }

    #[test]
    fn recognizes_keg_receipt_through_a_command_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let exe = keg(temp.path(), "1.2.3", "owner/tools");
        let link = temp.path().join("bin/kda");
        symlink(&exe, &link).unwrap();
        let manager = package_manager(&link).unwrap().unwrap();
        assert_eq!(manager.formula, "owner/tools/kdbx-ai");
        assert_eq!(
            manager.entrypoint,
            temp.path()
                .canonicalize()
                .unwrap()
                .join("opt/kdbx-ai/libexec/kda")
        );
    }

    #[test]
    fn ordinary_script_installs_are_not_homebrew() {
        let temp = tempfile::tempdir().unwrap();
        let exe = temp.path().join("kda");
        fs::write(&exe, b"kda").unwrap();
        assert!(package_manager(&exe).unwrap().is_none());
    }

    #[test]
    fn rejects_missing_and_malformed_receipts_in_a_keg() {
        let temp = tempfile::tempdir().unwrap();
        let exe = keg(temp.path(), "1.2.3", "--evil/arg");
        assert!(package_manager(&exe).is_err());
        fs::remove_file(
            exe.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("INSTALL_RECEIPT.json"),
        )
        .unwrap();
        assert!(package_manager(&exe).is_err());
    }
}
