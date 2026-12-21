use crate::{EnvironmentId, KeyId, ProjectId, VarName, Vault, VaultError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, ffi};
use std::{
    fs::{OpenOptions, create_dir_all, remove_file},
    path::{Path, PathBuf},
};
use thiserror::Error;

const STATE_SCHEMA_VERSION: i64 = 7;

/// Schema 2: shell hook trust (`smart-env allow` / `deny`).
const STATE_SCHEMA_2: &str = "
    CREATE TABLE trust (
        path BLOB PRIMARY KEY,
        decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
        file_hash BLOB CHECK (file_hash IS NULL OR length(file_hash) = 32),
        project_id TEXT,
        decided_at INTEGER NOT NULL,
        CHECK ((decision = 'allow') = (file_hash IS NOT NULL AND project_id IS NOT NULL))
    ) STRICT;
";

/// Schema 4: device settings (`smart-env auto-activate`).
const STATE_SCHEMA_4: &str = "
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) STRICT;
";

/// Schema 5: environment chosen with `smart-env use`, per project
/// directory (F03).
const STATE_SCHEMA_5: &str = "
    CREATE TABLE env_choice (
        path BLOB PRIMARY KEY,
        project_id TEXT NOT NULL,
        environment_id TEXT NOT NULL,
        chosen_at INTEGER NOT NULL
    ) STRICT;
";

/// Schema 6: what `smart-env sync` sent where (F12): identity and version,
/// never a value or its hash. `environment` is empty for secrets of the
/// whole repository.
const STATE_SCHEMA_6: &str = "
    CREATE TABLE sync_sent (
        provider TEXT NOT NULL,
        repository TEXT NOT NULL,
        environment TEXT NOT NULL,
        name TEXT NOT NULL,
        key_id TEXT NOT NULL,
        version INTEGER NOT NULL CHECK (version >= 1),
        sent_at INTEGER NOT NULL,
        PRIMARY KEY (provider, repository, environment, name)
    ) STRICT;
";

/// Schema 7: local audit log (F08 3): what was done on this device, names
/// only, never a value. `names` holds one variable name per line.
const STATE_SCHEMA_7: &str = "
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        command TEXT NOT NULL,
        project_id TEXT,
        environment_id TEXT,
        target TEXT,
        names TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN ('done', 'refused')),
        reason TEXT,
        detail TEXT
    ) STRICT;
    CREATE INDEX audit_environment ON audit (environment_id, id);
";

/// Schema 3: consent to pass reserved names (`smart-env allow --var`).
const STATE_SCHEMA_3: &str = "
    CREATE TABLE var_consent (
        environment_id TEXT NOT NULL,
        name TEXT NOT NULL,
        key_id TEXT NOT NULL,
        version INTEGER NOT NULL CHECK (version >= 1),
        decided_at INTEGER NOT NULL,
        PRIMARY KEY (environment_id, name)
    ) STRICT;
";

/// Errors while locating or initializing smart-env application data.
#[derive(Debug, Error)]
pub enum DataPathsError {
    /// The operating system did not provide a user data directory.
    #[error("could not locate a user data directory")]
    NoDataDirectory,
    /// An application data file or directory could not be accessed.
    #[error("i/o error")]
    Io(#[source] std::io::Error),
    /// Opening or initializing an SQLite state file failed.
    #[error("state storage error")]
    Storage(#[source] rusqlite::Error),
    /// An existing state file is not a smart-env state database.
    #[error("not a smart-env state database or unsupported schema version")]
    UnsupportedState,
    /// Vault storage failed.
    #[error(transparent)]
    Vault(#[from] VaultError),
}

impl From<rusqlite::Error> for DataPathsError {
    fn from(error: rusqlite::Error) -> Self {
        match sqlite_code(&error) {
            Some(ffi::SQLITE_NOTADB) => Self::UnsupportedState,
            _ => Self::Storage(error),
        }
    }
}

fn sqlite_code(error: &rusqlite::Error) -> Option<i32> {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) => Some(failure.extended_code),
        _ => None,
    }
}

/// Paths to the portable vault database and the local device state database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPaths {
    directory: PathBuf,
    vault_db: PathBuf,
    state_db: PathBuf,
    key_file: PathBuf,
}

impl DataPaths {
    /// Resolves the platform-specific smart-env data directory.
    pub fn discover() -> Result<Self, DataPathsError> {
        let data_dir = dirs::data_dir().ok_or(DataPathsError::NoDataDirectory)?;
        Ok(Self::from_root(data_dir.join("smart-env")))
    }

    /// Builds paths below an explicit directory.
    pub fn from_root(directory: impl Into<PathBuf>) -> Self {
        let directory = directory.into();
        let vault_db = directory.join("vault.db");
        let state_db = directory.join("state.db");
        let key_file = directory.join("device.key");
        Self {
            directory,
            vault_db,
            state_db,
            key_file,
        }
    }

    /// Directory containing both database files.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Portable vault database path.
    pub fn vault_db(&self) -> &Path {
        &self.vault_db
    }

    /// Passphrase-encrypted device key file; it exists only in passphrase
    /// mode (no system keychain).
    pub fn key_file(&self) -> &Path {
        &self.key_file
    }

    /// Local, device-specific state database path.
    pub fn state_db(&self) -> &Path {
        &self.state_db
    }

    /// Creates or opens both databases.
    ///
    /// Existing files are opened and never replaced.
    pub fn initialize(&self) -> Result<(Vault, StateStore), DataPathsError> {
        create_dir_all(&self.directory).map_err(DataPathsError::Io)?;
        #[cfg(unix)]
        set_directory_mode(&self.directory)?;

        let vault_created = !self.vault_db.exists();
        let vault = if vault_created {
            Vault::create(&self.vault_db)?
        } else {
            Vault::open(&self.vault_db)?
        };

        let state = match if self.state_db.exists() {
            StateStore::open(&self.state_db)
        } else {
            StateStore::create(&self.state_db)
        } {
            Ok(state) => state,
            Err(error) => {
                if vault_created {
                    let _ = remove_file(&self.vault_db);
                }
                return Err(error);
            }
        };

        Ok((vault, state))
    }

    /// Opens the state database, creating it (and the directory) if it is
    /// missing; an older schema is upgraded in place.
    ///
    /// # Errors
    /// [`DataPathsError::UnsupportedState`] for a file that is not a
    /// smart-env state database or comes from a newer version; I/O and
    /// storage errors.
    pub fn state(&self) -> Result<StateStore, DataPathsError> {
        create_dir_all(&self.directory).map_err(DataPathsError::Io)?;
        #[cfg(unix)]
        set_directory_mode(&self.directory)?;
        if self.state_db.exists() {
            StateStore::open(&self.state_db)
        } else {
            StateStore::create(&self.state_db)
        }
    }
}

/// Consent to pass a variable with a reserved name (ADR-005): exactly this
/// secret at exactly this version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VarConsent {
    /// Stable identity of the secret.
    pub key_id: KeyId,
    /// Version of the value the user saw and allowed.
    pub version: u32,
}

/// A secret store outside this device that `smart-env sync` writes to
/// (ADR-011).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SyncDestination {
    /// Provider name as in `[sync.*]`, e.g. `github`.
    pub provider: String,
    /// Repository, e.g. `firma/payments`.
    pub repository: String,
    /// The provider's environment; `None`: secrets of the whole repository.
    pub environment: Option<String>,
}

/// What this device last sent to a [`SyncDestination`] under one name:
/// exactly this secret at exactly this version, never the value or its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentSecret {
    /// Variable name at the time it was sent.
    pub name: VarName,
    /// Stable identity of the secret.
    pub key_id: KeyId,
    /// Version of the value that was sent.
    pub version: u32,
}

/// How an audited operation ended (F08 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The operation was done.
    Done,
    /// A policy refused it (protected environment not confirmed, value not
    /// revealed on a terminal, directory not allowed).
    Refused,
}

/// One operation on this device, as the local audit log keeps it: never a
/// value (F08 3, [[Plany/audyt - Plan wdrożenia]]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// Command as typed, e.g. `set`, `environment rm`, `allow --var`.
    pub command: String,
    /// Project the operation was about, if any.
    pub project: Option<ProjectId>,
    /// Environment the operation was about, if any.
    pub environment: Option<EnvironmentId>,
    /// `<project>/<environment>` at the time of the operation.
    pub target: Option<String>,
    /// Variable names involved, in the order the command gave them.
    pub names: Vec<VarName>,
    /// Done or refused.
    pub outcome: AuditOutcome,
    /// Error code of a refusal.
    pub reason: Option<String>,
    /// Anything else worth knowing, without values (export format, sync
    /// destination, directory).
    pub detail: Option<String>,
}

/// A recorded [`AuditEvent`] with its time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Order of recording.
    pub id: i64,
    /// `YYYY-MM-DD HH:MM:SS`, UTC (as `created_at` in history).
    pub at: String,
    /// What happened.
    pub event: AuditEvent,
}

/// Which entries [`StateStore::audit`] returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// Only entries about this environment.
    pub environment: Option<EnvironmentId>,
    /// Only entries at or after this time (seconds since the Unix epoch).
    pub since: Option<i64>,
    /// At most this many, the newest ones.
    pub limit: Option<usize>,
}

/// What the user decided about loading a project directory in the shell
/// hook (`smart-env allow` / `deny`), on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustDecision {
    /// Allowed for this exact `smart-env.toml` content.
    Allowed {
        /// SHA-256 of `smart-env.toml` when it was allowed.
        file_hash: [u8; 32],
        /// `project_id` from that file.
        project_id: ProjectId,
    },
    /// Never load it (until allowed again).
    Denied,
}

#[cfg(unix)]
fn set_directory_mode(directory: &Path) -> Result<(), DataPathsError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
        .map_err(DataPathsError::Io)
}

/// The local state database, kept separate from portable vault data.
pub struct StateStore {
    conn: Connection,
}

impl StateStore {
    fn create(path: &Path) -> Result<Self, DataPathsError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path).map_err(DataPathsError::Io)?;

        match Self::initialize(path) {
            Ok(store) => Ok(store),
            Err(error) => {
                let _ = remove_file(path);
                Err(error)
            }
        }
    }

    fn initialize(path: &Path) -> Result<Self, DataPathsError> {
        let mut conn = connect_state(path)?;
        let tx = conn.transaction()?;
        tx.execute_batch(STATE_SCHEMA_2)?;
        tx.execute_batch(STATE_SCHEMA_3)?;
        tx.execute_batch(STATE_SCHEMA_4)?;
        tx.execute_batch(STATE_SCHEMA_5)?;
        tx.execute_batch(STATE_SCHEMA_6)?;
        tx.execute_batch(STATE_SCHEMA_7)?;
        tx.pragma_update(None, "user_version", STATE_SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(Self { conn })
    }

    fn open(path: &Path) -> Result<Self, DataPathsError> {
        let mut conn = connect_state(path)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        // Before release the format may still change: older schemas are
        // upgraded in place (schema 1 had no tables).
        let upgrades: &[&str] = match version {
            STATE_SCHEMA_VERSION => &[],
            1 => &[
                STATE_SCHEMA_2,
                STATE_SCHEMA_3,
                STATE_SCHEMA_4,
                STATE_SCHEMA_5,
                STATE_SCHEMA_6,
                STATE_SCHEMA_7,
            ],
            2 => &[
                STATE_SCHEMA_3,
                STATE_SCHEMA_4,
                STATE_SCHEMA_5,
                STATE_SCHEMA_6,
                STATE_SCHEMA_7,
            ],
            3 => &[
                STATE_SCHEMA_4,
                STATE_SCHEMA_5,
                STATE_SCHEMA_6,
                STATE_SCHEMA_7,
            ],
            4 => &[STATE_SCHEMA_5, STATE_SCHEMA_6, STATE_SCHEMA_7],
            5 => &[STATE_SCHEMA_6, STATE_SCHEMA_7],
            6 => &[STATE_SCHEMA_7],
            _ => return Err(DataPathsError::UnsupportedState),
        };
        if !upgrades.is_empty() {
            let tx = conn.transaction()?;
            for schema in upgrades {
                tx.execute_batch(schema)?;
            }
            tx.pragma_update(None, "user_version", STATE_SCHEMA_VERSION)?;
            tx.commit()?;
        }
        Ok(Self { conn })
    }
}

impl StateStore {
    /// The decision stored for the project directory `dir` (canonical
    /// path), if any.
    ///
    /// # Errors
    /// Storage errors.
    pub fn trust(&self, dir: &Path) -> Result<Option<TrustDecision>, DataPathsError> {
        let row = self
            .conn
            .query_row(
                "SELECT decision, file_hash, project_id FROM trust WHERE path = ?1",
                [path_key(dir)],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((decision, file_hash, project_id)) = row else {
            return Ok(None);
        };
        match (decision.as_str(), file_hash, project_id) {
            ("deny", _, _) => Ok(Some(TrustDecision::Denied)),
            ("allow", Some(hash), Some(id)) => Ok(Some(TrustDecision::Allowed {
                file_hash: hash
                    .try_into()
                    .map_err(|_| DataPathsError::UnsupportedState)?,
                project_id: id.parse().map_err(|_| DataPathsError::UnsupportedState)?,
            })),
            _ => Err(DataPathsError::UnsupportedState),
        }
    }

    /// Stores `decision` for `dir`, replacing an earlier one.
    ///
    /// # Errors
    /// Storage errors.
    pub fn set_trust(&self, dir: &Path, decision: &TrustDecision) -> Result<(), DataPathsError> {
        let (kind, file_hash, project_id) = match decision {
            TrustDecision::Allowed {
                file_hash,
                project_id,
            } => (
                "allow",
                Some(file_hash.to_vec()),
                Some(project_id.to_string()),
            ),
            TrustDecision::Denied => ("deny", None, None),
        };
        let now = unix_now();
        self.conn.execute(
            "INSERT INTO trust (path, decision, file_hash, project_id, decided_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (path) DO UPDATE SET decision = excluded.decision,
                 file_hash = excluded.file_hash, project_id = excluded.project_id,
                 decided_at = excluded.decided_at",
            rusqlite::params![path_key(dir), kind, file_hash, project_id, now],
        )?;
        Ok(())
    }
}

impl StateStore {
    /// Whether the shell hook activates projects on `cd` (default: yes).
    ///
    /// # Errors
    /// Storage errors.
    pub fn auto_activate(&self) -> Result<bool, DataPathsError> {
        let value = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'auto_activate'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value.as_deref() != Some("off"))
    }

    /// Turns activation on `cd` on or off on this device.
    ///
    /// # Errors
    /// Storage errors.
    pub fn set_auto_activate(&self, on: bool) -> Result<(), DataPathsError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES ('auto_activate', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [if on { "on" } else { "off" }],
        )?;
        Ok(())
    }
}

impl StateStore {
    /// Consent for variable `name` in environment `env`, if any.
    ///
    /// # Errors
    /// Storage errors.
    pub fn var_consent(
        &self,
        env: EnvironmentId,
        name: &VarName,
    ) -> Result<Option<VarConsent>, DataPathsError> {
        let row = self
            .conn
            .query_row(
                "SELECT key_id, version FROM var_consent
                  WHERE environment_id = ?1 AND name = ?2",
                rusqlite::params![env.to_string(), name.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        row.map(|(key_id, version)| {
            Ok(VarConsent {
                key_id: key_id
                    .parse()
                    .map_err(|_| DataPathsError::UnsupportedState)?,
                version: u32::try_from(version).map_err(|_| DataPathsError::UnsupportedState)?,
            })
        })
        .transpose()
    }

    /// Stores `consent` for `name` in `env`, replacing an earlier one.
    ///
    /// # Errors
    /// Storage errors.
    pub fn set_var_consent(
        &self,
        env: EnvironmentId,
        name: &VarName,
        consent: &VarConsent,
    ) -> Result<(), DataPathsError> {
        self.conn.execute(
            "INSERT INTO var_consent (environment_id, name, key_id, version, decided_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (environment_id, name) DO UPDATE SET key_id = excluded.key_id,
                 version = excluded.version, decided_at = excluded.decided_at",
            rusqlite::params![
                env.to_string(),
                name.as_str(),
                consent.key_id.to_string(),
                consent.version,
                unix_now()
            ],
        )?;
        Ok(())
    }

    /// Removes the consent for `name` in `env`; returns whether there was one.
    ///
    /// # Errors
    /// Storage errors.
    pub fn remove_var_consent(
        &self,
        env: EnvironmentId,
        name: &VarName,
    ) -> Result<bool, DataPathsError> {
        let removed = self.conn.execute(
            "DELETE FROM var_consent WHERE environment_id = ?1 AND name = ?2",
            rusqlite::params![env.to_string(), name.as_str()],
        )?;
        Ok(removed > 0)
    }
}

impl StateStore {
    /// Environment chosen with `smart-env use` in the project directory
    /// `dir` (canonical path of the directory with `smart-env.toml`), if it
    /// was chosen for `project`; a choice made for another project (the
    /// file now names a different `project_id`) does not count.
    ///
    /// # Errors
    /// Storage errors.
    pub fn chosen_environment(
        &self,
        dir: &Path,
        project: ProjectId,
    ) -> Result<Option<EnvironmentId>, DataPathsError> {
        let row = self
            .conn
            .query_row(
                "SELECT project_id, environment_id FROM env_choice WHERE path = ?1",
                [path_key(dir)],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((chosen_for, env)) = row else {
            return Ok(None);
        };
        let chosen_for: ProjectId = chosen_for
            .parse()
            .map_err(|_| DataPathsError::UnsupportedState)?;
        if chosen_for != project {
            return Ok(None);
        }
        env.parse()
            .map(Some)
            .map_err(|_| DataPathsError::UnsupportedState)
    }

    /// Stores `env` of `project` as the choice for `dir`, replacing an
    /// earlier one (schema 5).
    ///
    /// # Errors
    /// Storage errors.
    pub fn set_chosen_environment(
        &self,
        dir: &Path,
        project: ProjectId,
        env: EnvironmentId,
    ) -> Result<(), DataPathsError> {
        self.conn.execute(
            "INSERT INTO env_choice (path, project_id, environment_id, chosen_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (path) DO UPDATE SET project_id = excluded.project_id,
                 environment_id = excluded.environment_id, chosen_at = excluded.chosen_at",
            rusqlite::params![
                path_key(dir),
                project.to_string(),
                env.to_string(),
                unix_now()
            ],
        )?;
        Ok(())
    }

    /// Forgets the choice for `dir` (`smart-env use --reset`); returns
    /// whether there was one.
    ///
    /// # Errors
    /// Storage errors.
    pub fn clear_chosen_environment(&self, dir: &Path) -> Result<bool, DataPathsError> {
        let removed = self
            .conn
            .execute("DELETE FROM env_choice WHERE path = ?1", [path_key(dir)])?;
        Ok(removed > 0)
    }

    /// Forgets everything this device keeps about a deleted environment:
    /// `use` choices and `allow --var` consents.
    ///
    /// # Errors
    /// Storage errors.
    pub fn forget_environment(&self, env: EnvironmentId) -> Result<(), DataPathsError> {
        let env = env.to_string();
        self.conn
            .execute("DELETE FROM env_choice WHERE environment_id = ?1", [&env])?;
        self.conn
            .execute("DELETE FROM var_consent WHERE environment_id = ?1", [&env])?;
        Ok(())
    }
}

impl StateStore {
    /// Everything this device sent to `destination`, sorted by name.
    ///
    /// # Errors
    /// Storage errors.
    pub fn sent(&self, destination: &SyncDestination) -> Result<Vec<SentSecret>, DataPathsError> {
        let mut statement = self.conn.prepare(
            "SELECT name, key_id, version FROM sync_sent
              WHERE provider = ?1 AND repository = ?2 AND environment = ?3
              ORDER BY name",
        )?;
        let rows = statement.query_map(
            rusqlite::params![
                destination.provider,
                destination.repository,
                environment_key(destination)
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        rows.map(|row| {
            let (name, key_id, version) = row?;
            Ok(SentSecret {
                name: VarName::parse(&name).map_err(|_| DataPathsError::UnsupportedState)?,
                key_id: key_id
                    .parse()
                    .map_err(|_| DataPathsError::UnsupportedState)?,
                version: u32::try_from(version).map_err(|_| DataPathsError::UnsupportedState)?,
            })
        })
        .collect()
    }

    /// Records that `secret` was sent to `destination`, replacing an earlier
    /// record with the same name (schema 6).
    ///
    /// # Errors
    /// Storage errors.
    pub fn record_sent(
        &self,
        destination: &SyncDestination,
        secret: &SentSecret,
    ) -> Result<(), DataPathsError> {
        self.conn.execute(
            "INSERT INTO sync_sent
                 (provider, repository, environment, name, key_id, version, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (provider, repository, environment, name) DO UPDATE SET
                 key_id = excluded.key_id, version = excluded.version,
                 sent_at = excluded.sent_at",
            rusqlite::params![
                destination.provider,
                destination.repository,
                environment_key(destination),
                secret.name.as_str(),
                secret.key_id.to_string(),
                secret.version,
                unix_now()
            ],
        )?;
        Ok(())
    }

    /// Forgets that `name` was sent to `destination` (it was deleted there);
    /// returns whether there was a record.
    ///
    /// # Errors
    /// Storage errors.
    pub fn forget_sent(
        &self,
        destination: &SyncDestination,
        name: &VarName,
    ) -> Result<bool, DataPathsError> {
        let removed = self.conn.execute(
            "DELETE FROM sync_sent
              WHERE provider = ?1 AND repository = ?2 AND environment = ?3 AND name = ?4",
            rusqlite::params![
                destination.provider,
                destination.repository,
                environment_key(destination),
                name.as_str()
            ],
        )?;
        Ok(removed > 0)
    }
}

impl StateStore {
    /// Appends `event` to the local audit log, stamped with the current
    /// time (schema 7).
    ///
    /// # Errors
    /// Storage errors (e.g. a read-only state file).
    pub fn record_audit(&self, event: &AuditEvent) -> Result<(), DataPathsError> {
        let names: Vec<&str> = event.names.iter().map(VarName::as_str).collect();
        let outcome = match event.outcome {
            AuditOutcome::Done => "done",
            AuditOutcome::Refused => "refused",
        };
        self.conn.execute(
            "INSERT INTO audit (at, command, project_id, environment_id, target, names,
                                outcome, reason, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                unix_now(),
                event.command,
                event.project.map(|id| id.to_string()),
                event.environment.map(|id| id.to_string()),
                event.target,
                names.join("\n"),
                outcome,
                event.reason,
                event.detail,
            ],
        )?;
        Ok(())
    }

    /// Entries matching `query`, newest first.
    ///
    /// # Errors
    /// Storage errors; [`DataPathsError::UnsupportedState`] for a damaged
    /// entry.
    pub fn audit(&self, query: &AuditQuery) -> Result<Vec<AuditEntry>, DataPathsError> {
        let limit = query
            .limit
            .map_or(-1, |limit| i64::try_from(limit).unwrap_or(i64::MAX));
        let mut statement = self.conn.prepare(
            "SELECT id, datetime(at, 'unixepoch'), command, project_id, environment_id, target,
                    names, outcome, reason, detail
               FROM audit
              WHERE (?1 IS NULL OR environment_id = ?1) AND (?2 IS NULL OR at >= ?2)
              ORDER BY id DESC
              LIMIT ?3",
        )?;
        let rows = statement.query_map(
            rusqlite::params![
                query.environment.map(|id| id.to_string()),
                query.since,
                limit
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                ))
            },
        )?;
        rows.map(|row| {
            let (id, at, command, project, environment, target, names, outcome, reason, detail) =
                row?;
            let damaged = |_| DataPathsError::UnsupportedState;
            Ok(AuditEntry {
                id,
                at,
                event: AuditEvent {
                    command,
                    project: project.map(|id| id.parse()).transpose().map_err(damaged)?,
                    environment: environment
                        .map(|id| id.parse())
                        .transpose()
                        .map_err(damaged)?,
                    target,
                    names: names
                        .split('\n')
                        .filter(|name| !name.is_empty())
                        .map(VarName::parse)
                        .collect::<Result<_, _>>()
                        .map_err(|_| DataPathsError::UnsupportedState)?,
                    outcome: match outcome.as_str() {
                        "done" => AuditOutcome::Done,
                        "refused" => AuditOutcome::Refused,
                        _ => return Err(DataPathsError::UnsupportedState),
                    },
                    reason,
                    detail,
                },
            })
        })
        .collect()
    }
}

/// `environment` column of `sync_sent`; no provider has an environment with
/// an empty name.
fn environment_key(destination: &SyncDestination) -> &str {
    destination.environment.as_deref().unwrap_or_default()
}

/// Seconds since the Unix epoch (0 if the clock is before it).
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The exact bytes of a path (not UTF-8 on every system).
fn path_key(dir: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        dir.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        dir.to_string_lossy().into_owned().into_bytes()
    }
}

fn connect_state(path: &Path) -> Result<Connection, DataPathsError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "secure_delete", true)?;
    conn.pragma_update(None, "trusted_schema", false)?;
    conn.pragma_update(None, "busy_timeout", 5_000)?;
    Ok(conn)
}
