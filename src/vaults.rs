use crate::util;
use anyhow::{Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub version: u32,
    pub vaults: Vec<Vault>,
}

pub fn path() -> Result<PathBuf> {
    Ok(util::support()?.join("vaults.json"))
}

pub fn register(path: &Path) -> Result<Vault> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = self::path()?;
    util::private_dir(file.parent().unwrap())?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file.with_extension("lock"))?;
    use std::os::unix::fs::MetadataExt;
    let info = lock.metadata()?;
    anyhow::ensure!(
        info.is_file() && info.uid() == util::uid() && info.mode() & 0o077 == 0,
        "unsafe_registry_lock"
    );
    lock.lock_exclusive()?;
    let mut registry = Registry::load(&file)?;
    let vault = registry.register(path, None)?;
    registry.save(&file)?;
    Ok(vault)
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Registry {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.try_exists()? {
            return Ok(Self {
                version: 1,
                vaults: vec![],
            });
        }
        let registry: Self = serde_json::from_slice(&util::read_private(path, 65536)?)
            .context("invalid_vault_registry")?;
        registry.validate()?;
        Ok(registry)
    }

    fn validate(&self) -> Result<()> {
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        anyhow::ensure!(
            self.version == 1 && self.vaults.len() <= 64,
            "invalid_vault_registry"
        );
        for vault in &self.vaults {
            let path = vault
                .path
                .canonicalize()
                .unwrap_or_else(|_| vault.path.clone());
            anyhow::ensure!(
                valid_id(&vault.id)
                    && ids.insert(&vault.id)
                    && paths.insert(path)
                    && vault.path.is_absolute()
                    && !vault.name.is_empty()
                    && vault.name.encode_utf16().count() <= 128
                    && !vault.name.chars().any(char::is_control),
                "invalid_vault_registry"
            );
        }
        Ok(())
    }

    pub fn register(&mut self, path: &Path, name: Option<&str>) -> Result<Vault> {
        let path = if path.exists() {
            path.canonicalize()?
        } else {
            path.parent()
                .context("invalid_vault_path")?
                .canonicalize()?
                .join(path.file_name().context("invalid_vault_path")?)
        };
        if let Some(existing) = self.vaults.iter().find(|v| v.path == path) {
            return Ok(existing.clone());
        }
        let mut random = [0u8; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let vault = Vault {
            id: hex::encode(random),
            name: name.map(str::to_owned).unwrap_or_else(|| {
                path.file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            }),
            path,
        };
        self.vaults.push(vault.clone());
        self.validate()?;
        Ok(vault)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        util::atomic_write(path, &serde_json::to_vec(self)?, 0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_new_vault_keeps_its_id_after_creation_through_a_directory_alias() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage");
        fs::create_dir(&storage).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&storage, &alias).unwrap();
        let requested = alias.join("new.kdbx");
        let mut registry = Registry {
            version: 1,
            vaults: vec![],
        };
        let first = registry.register(&requested, None).unwrap();
        assert_eq!(first.path, storage.canonicalize().unwrap().join("new.kdbx"));
        fs::write(&requested, b"synthetic fixture").unwrap();
        assert_eq!(registry.register(&requested, None).unwrap().id, first.id);
        assert_eq!(registry.vaults.len(), 1);
    }
    #[test]
    fn copied_databases_have_independent_persistent_ids() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("personal.kdbx");
        let second = dir.path().join("work.kdbx");
        fs::write(&first, b"same bytes and entry UUIDs").unwrap();
        fs::copy(&first, &second).unwrap();
        let file = dir.path().join("vaults.json");
        let mut registry = Registry::load(&file).unwrap();
        let a = registry.register(&first, None).unwrap();
        let b = registry.register(&second, None).unwrap();
        assert_ne!(a.id, b.id);
        registry.save(&file).unwrap();
        let mut registry = Registry::load(&file).unwrap();
        assert_eq!(registry.register(&first, None).unwrap().id, a.id);
        assert_eq!(registry.vaults.len(), 2);
        let alias = dir.path().join("alias.kdbx");
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        assert_eq!(registry.register(&alias, None).unwrap().id, a.id);
    }
    #[test]
    fn malformed_and_ambiguous_registries_are_rejected() {
        let v = Vault {
            id: "a".repeat(32),
            name: "Personal".into(),
            path: "/a.kdbx".into(),
        };
        let registry = Registry {
            version: 1,
            vaults: vec![v.clone(), v],
        };
        assert!(registry.validate().is_err());
        assert!(
            serde_json::from_str::<Registry>(r#"{"version":1,"vaults":[],"default":"x"}"#).is_err()
        );
    }
}
