//! Backup files of a vault (F10, [[Plany/F10 - Plan wdrożenia]]).
//!
//! A backup is one SQLite file: a consistent copy of `vault.db` plus a
//! `backup_info` table with the format version and the creation time. It
//! holds only ciphertext and wrapped keys, never `state.db` or the device
//! key, so it opens only for a recipient of the vault (a device or the
//! recovery key).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension};

use crate::vault::SCHEMA_VERSION;
use crate::{EnvironmentId, SecretMeta, Unwrapper, VarName, Vault, VaultError, VaultId};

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
    path: PathBuf,
    vault: Vault,
    summary: BackupSummary,
}

/// Added to the copy of `vault.db`; its absence marks a file that is not a
/// backup (a plain `vault.db`, for example).
const BACKUP_INFO: &str = "
    CREATE TABLE backup_info (
        format INTEGER NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) STRICT;
";

impl Vault {
    /// Writes a consistent copy of the vault to a new file `path` (mode
    /// 0600) and returns what it holds. Needs no key: it copies ciphertext.
    ///
    /// # Errors
    /// [`VaultError::BackupExists`] if anything exists at `path` (it is left
    /// untouched), [`VaultError::Io`] or [`VaultError::Storage`].
    pub fn backup(&self, path: &Path) -> Result<BackupSummary, VaultError> {
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::BackupExists);
        }
        // Created empty and owner-only first: SQLite writes into it and
        // keeps the mode.
        create_private(path).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => VaultError::BackupExists,
            _ => VaultError::Io(error),
        })?;
        self.write_backup(path)
            .and_then(|()| Backup::open(path))
            .map(|backup| backup.summary)
            .inspect_err(|_| {
                let _ = std::fs::remove_file(path);
            })
    }

    fn write_backup(&self, path: &Path) -> Result<(), VaultError> {
        let target = path
            .to_str()
            .ok_or_else(|| VaultError::Io(io::ErrorKind::InvalidFilename.into()))?;
        // One read transaction: a consistent copy without free pages.
        self.connection().execute("VACUUM INTO ?1", [target])?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch(BACKUP_INFO)?;
        conn.execute(
            "INSERT INTO backup_info (format) VALUES (?1)",
            [BACKUP_FORMAT],
        )?;
        Ok(())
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
        // Fails for a missing or unreadable file before SQLite sees it.
        File::open(path).map_err(VaultError::Io)?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| VaultError::BackupCorrupted)?;
        check(&conn)?;
        let created_at: String = conn
            .query_row("SELECT created_at FROM backup_info", [], |row| row.get(0))
            .map_err(|_| VaultError::BackupCorrupted)?;
        let vault = Vault::from_connection(conn).map_err(|_| VaultError::BackupCorrupted)?;
        let (projects, environments, variables) =
            vault.counts().map_err(|_| VaultError::BackupCorrupted)?;
        let summary = BackupSummary {
            vault: vault.id(),
            format: BACKUP_FORMAT,
            created_at,
            projects,
            environments,
            variables,
        };
        Ok(Backup {
            path: path.to_owned(),
            vault,
            summary,
        })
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
        self.vault.verify_all(key)
    }

    /// What restoring this backup over `vault` would change, from metadata
    /// only (no key): environments matched by id, variables by name and
    /// version. Only changed environments, sorted by project and name.
    ///
    /// # Errors
    /// [`VaultError::Storage`].
    pub fn compare(&self, vault: &Vault) -> Result<Vec<EnvironmentDiff>, VaultError> {
        let ours = contents(vault)?;
        let theirs = contents(&self.vault)?;
        let ids: HashSet<EnvironmentId> = ours.keys().chain(theirs.keys()).copied().collect();
        let mut diffs = Vec::new();
        for id in ids {
            let diff = match (ours.get(&id), theirs.get(&id)) {
                (Some(now), Some(then)) => {
                    let variables = variable_diffs(&now.variables, &then.variables);
                    if variables.is_empty() {
                        continue;
                    }
                    now.diff(Presence::Both, variables)
                }
                (Some(now), None) => now.diff(Presence::OnlyInVault, Vec::new()),
                (None, Some(then)) => then.diff(Presence::OnlyInBackup, Vec::new()),
                (None, None) => continue,
            };
            diffs.push(diff);
        }
        diffs.sort_by(|a, b| (&a.project, &a.environment).cmp(&(&b.project, &b.environment)));
        Ok(diffs)
    }

    /// Replaces the vault file at `path` (existing or not) with this backup,
    /// atomically (temporary file with mode 0600, then rename), and opens
    /// it.
    ///
    /// # Errors
    /// [`VaultError::Io`] or [`VaultError::Storage`]; the old file stays
    /// as it was.
    pub fn restore(&self, path: &Path) -> Result<Vault, VaultError> {
        let temporary = temporary_path(path)?;
        let written = copy_private(&self.path, &temporary)
            .map_err(VaultError::Io)
            .and_then(|()| strip_backup_info(&temporary))
            .and_then(|()| std::fs::rename(&temporary, path).map_err(VaultError::Io));
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        Vault::open(path)
    }
}

/// SQLite integrity, then the backup format, then the vault schema.
fn check(conn: &Connection) -> Result<(), VaultError> {
    let integrity: Vec<String> = conn
        .prepare("PRAGMA integrity_check")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()
        })
        .map_err(|_| VaultError::BackupCorrupted)?;
    if integrity != ["ok"] {
        return Err(VaultError::BackupCorrupted);
    }
    let format: Option<i64> = conn
        .query_row("SELECT format FROM backup_info", [], |row| row.get(0))
        .optional()
        .map_err(|_| VaultError::BackupCorrupted)?;
    match format {
        None => return Err(VaultError::BackupCorrupted),
        Some(format) if format != i64::from(BACKUP_FORMAT) => {
            return Err(VaultError::UnsupportedBackup);
        }
        Some(_) => {}
    }
    let schema: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| VaultError::BackupCorrupted)?;
    if schema != SCHEMA_VERSION {
        return Err(VaultError::UnsupportedBackup);
    }
    Ok(())
}

/// An environment with its live variables, for [`Backup::compare`].
struct Contents {
    project: String,
    environment: String,
    variables: BTreeMap<String, SecretMeta>,
}

impl Contents {
    fn diff(&self, presence: Presence, variables: Vec<VariableDiff>) -> EnvironmentDiff {
        EnvironmentDiff {
            project: self.project.clone(),
            environment: self.environment.clone(),
            presence,
            variables,
        }
    }
}

fn contents(vault: &Vault) -> Result<HashMap<EnvironmentId, Contents>, VaultError> {
    let mut all = HashMap::new();
    for project in vault.projects()? {
        for info in vault.environments(project.id)? {
            let variables = vault
                .list(info.id)?
                .into_iter()
                .map(|meta| (meta.name.as_str().to_owned(), meta))
                .collect();
            all.insert(
                info.id,
                Contents {
                    project: project.name.clone(),
                    environment: info.name,
                    variables,
                },
            );
        }
    }
    Ok(all)
}

/// Variables whose key or version differ, sorted by name.
fn variable_diffs(
    now: &BTreeMap<String, SecretMeta>,
    then: &BTreeMap<String, SecretMeta>,
) -> Vec<VariableDiff> {
    let names: BTreeSet<&String> = now.keys().chain(then.keys()).collect();
    names
        .into_iter()
        .filter_map(|name| {
            let (a, b) = (now.get(name), then.get(name));
            let same = matches!((a, b), (Some(a), Some(b))
                if a.key_id == b.key_id && a.version == b.version);
            (!same).then(|| VariableDiff {
                name: a.or(b).map(|meta| meta.name.clone()).unwrap(),
                vault_version: a.map(|meta| meta.version),
                backup_version: b.map(|meta| meta.version),
            })
        })
        .collect()
}

/// `.<name>.restore-<random>` next to `path`, on the same file system, so
/// the final rename is atomic.
fn temporary_path(path: &Path) -> Result<PathBuf, VaultError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| VaultError::Io(io::ErrorKind::InvalidFilename.into()))?;
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| VaultError::Key(crate::KeyError::Random))?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(path.with_file_name(format!(".{name}.restore-{suffix}")))
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Copies `from` into a new owner-only file `to` (not `fs::copy`, which
/// would copy the source's permissions) and syncs it.
fn copy_private(from: &Path, to: &Path) -> io::Result<()> {
    let mut source = File::open(from)?;
    let mut target = create_private(to)?;
    io::copy(&mut source, &mut target)?;
    target.sync_all()
}

/// Turns the copy back into a plain vault file.
fn strip_backup_info(path: &Path) -> Result<(), VaultError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.pragma_update(None, "secure_delete", true)?;
    conn.execute_batch("DROP TABLE backup_info")?;
    Ok(())
}
