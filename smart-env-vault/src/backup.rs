//! Backup files of a vault (F10, [[Plany/F10 - Plan wdrożenia]]).
//!
//! A backup is one SQLite file: a consistent copy of `vault.db` plus a
//! `backup_info` table with the format version and the creation time. It
//! holds only ciphertext and wrapped keys, never `state.db` or the device
//! key, so it opens only for a recipient of the vault (a device or the
//! recovery key).

use std::path::Path;

use crate::{Unwrapper, VarName, Vault, VaultError, VaultId};

/// Version of the backup file format this build writes and reads.
pub const BACKUP_FORMAT: u32 = 1;

/// What a backup holds, read without any key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSummary {
    /// The vault the backup was made of.
    pub vault: VaultId,
    /// Backup file format ([`BACKUP_FORMAT`] for backups of this build).
    pub format: u32,
    /// When the backup was made, UTC, `YYYY-MM-DD HH:MM:SS`.
    pub created_at: String,
    /// Number of projects.
    pub projects: usize,
    /// Number of environments, in all projects.
    pub environments: usize,
    /// Number of live (not removed) variables, in all environments.
    pub variables: usize,
}

/// Where an environment is, compared by id between the vault and a backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// In both; its variables differ.
    Both,
    /// Only in the vault: restoring removes it with its variables.
    OnlyInVault,
    /// Only in the backup: restoring brings it back.
    OnlyInBackup,
}

/// A variable whose version differs between the vault and a backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableDiff {
    /// Variable name.
    pub name: VarName,
    /// Current version in the vault; `None` if it is not there (or removed).
    pub vault_version: Option<u32>,
    /// Version in the backup; `None` if it is not there (or removed).
    pub backup_version: Option<u32>,
}

/// An environment that restoring a backup would change. Names only, never
/// values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentDiff {
    /// Project name (from the vault if the environment is there, else from
    /// the backup).
    pub project: String,
    /// Environment name (same rule as `project`).
    pub environment: String,
    /// Where the environment is.
    pub presence: Presence,
    /// Changed variables, sorted by name; empty unless `presence` is
    /// [`Presence::Both`].
    pub variables: Vec<VariableDiff>,
}

/// An opened, checked backup file. Opening never changes the file.
#[derive(Debug)]
pub struct Backup {
    summary: BackupSummary,
}

impl Vault {
    /// Writes a consistent copy of the vault to a new file `path` (mode
    /// 0600) and returns what it holds. Needs no key: it copies ciphertext.
    ///
    /// # Errors
    /// [`VaultError::BackupExists`] if anything exists at `path` (it is left
    /// untouched), [`VaultError::Io`] or [`VaultError::Storage`].
    pub fn backup(&self, path: &Path) -> Result<BackupSummary, VaultError> {
        let _ = path;
        todo!("F10: Vault::backup")
    }
}

impl Backup {
    /// Opens a backup read-only and checks it: SQLite integrity,
    /// `backup_info`, format version and vault schema.
    ///
    /// # Errors
    /// [`VaultError::BackupCorrupted`] for a file that is not a smart-env
    /// backup or is damaged (also a plain `vault.db`),
    /// [`VaultError::UnsupportedBackup`] for an unknown format or a newer
    /// vault schema, [`VaultError::Io`] if it cannot be read.
    pub fn open(path: &Path) -> Result<Backup, VaultError> {
        let _ = path;
        todo!("F10: Backup::open")
    }

    /// What the backup holds.
    pub fn summary(&self) -> &BackupSummary {
        &self.summary
    }

    /// Unwraps every DEK version of every environment with `key` and
    /// decrypts every stored value (current and history). Returns nothing
    /// and never reveals a value.
    ///
    /// # Errors
    /// [`VaultError::Key`] (`Unwrap`) if `key` is not a recipient of every
    /// DEK, [`VaultError::Secret`] (`Decrypt`) for a damaged or tampered
    /// value.
    pub fn verify(&self, key: &impl Unwrapper) -> Result<(), VaultError> {
        let _ = key;
        todo!("F10: Backup::verify")
    }

    /// What restoring this backup over `vault` would change, from metadata
    /// only (no key): environments matched by id, variables by name and
    /// version. Only changed environments, sorted by project and name.
    ///
    /// # Errors
    /// [`VaultError::Storage`].
    pub fn compare(&self, vault: &Vault) -> Result<Vec<EnvironmentDiff>, VaultError> {
        let _ = vault;
        todo!("F10: Backup::compare")
    }

    /// Replaces the vault file at `path` (existing or not) with this backup,
    /// atomically (temporary file with mode 0600, then rename), and opens
    /// it.
    ///
    /// # Errors
    /// [`VaultError::Io`] or [`VaultError::Storage`]; the old file stays
    /// as it was.
    pub fn restore(&self, path: &Path) -> Result<Vault, VaultError> {
        let _ = path;
        todo!("F10: Backup::restore")
    }
}
