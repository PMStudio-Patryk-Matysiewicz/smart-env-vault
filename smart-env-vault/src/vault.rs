use crate::{
    Aad, AccountId, Dek, EncryptedValue, EnvironmentId, FORMAT_VERSION, KeyError, KeyId, ProjectId,
    PublicKey, RecipientId, SecretError, SecretValue, Unwrapper, VarName, VaultId, WrappedDek,
};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, ffi, params};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::{fs::OpenOptions, path::Path};
use thiserror::Error;

const SCHEMA: &str = include_str!("../migrations/20261102000000_init_schema.sql");
/// Upgrade of schema 1 vaults (operations of value versions).
const UPGRADE_TO_2: &str = include_str!("../migrations/20261126000000_operations.sql");
/// Upgrade of schema 2 vaults (events: rename, remove, restore).
const UPGRADE_TO_3: &str = include_str!("../migrations/20261126000001_events.sql");
pub(crate) const SCHEMA_VERSION: i64 = 3;

/// Errors of [`Vault`] operations. Never carries a secret value.
#[derive(Debug, Error)]
pub enum VaultError {
    /// [`Vault::create`] found a file at the path and left it untouched.
    #[error("vault file already exists")]
    AlreadyExists,
    /// The file is not a SQLite database, or its schema version is unknown.
    #[error("not a smart-env vault or unsupported schema version")]
    UnsupportedSchema,
    /// No project with this id.
    #[error("project not found")]
    ProjectNotFound,
    /// No environment with this id.
    #[error("environment not found")]
    EnvironmentNotFound,
    /// No (live) secret with this name in the environment.
    #[error("secret not found")]
    SecretNotFound,
    /// No recipient with this id.
    #[error("recipient not found")]
    RecipientNotFound,
    /// No account with this id.
    #[error("account not found")]
    AccountNotFound,
    /// The account is not a member of this vault, so its devices get no DEK.
    #[error("account is not a member of this vault")]
    NotAMember,
    /// The account is already a member of this vault.
    #[error("account is already a member of this vault")]
    AlreadyMember,
    /// [`Vault::add_recipient`] got [`RecipientKind::Device`]; devices are
    /// added with [`Vault::add_device`], which ties them to an account.
    #[error("a device must belong to an account")]
    DeviceNeedsAccount,
    /// A project with this name already exists in the vault.
    #[error("project name already taken")]
    ProjectNameTaken,
    /// An environment with this name already exists in the project.
    #[error("environment name already taken")]
    EnvironmentNameTaken,
    /// A project or environment name breaks the rules of F03: 1 to 64
    /// characters `[A-Za-z0-9._-]`, starting with a letter or a digit.
    #[error("invalid project or environment name")]
    InvalidName,
    /// A secret with this name already exists in the environment (a removed
    /// one too, until purged).
    #[error("secret name already taken")]
    SecretNameTaken,
    /// This public key is already a recipient of the vault.
    #[error("public key is already a recipient")]
    RecipientKeyTaken,
    /// [`Vault::import`] got the same name twice; nothing was written.
    #[error("duplicate variable name in import: {0}")]
    DuplicateName(VarName),
    /// [`Vault::undo`] found no previous version of the secret.
    #[error("no previous version to restore")]
    NothingToUndo,
    /// [`Vault::restore`] asked for a version that is not in the history
    /// (never existed or dropped beyond [`HISTORY_LIMIT`]).
    #[error("version not found in the history")]
    VersionNotFound,
    /// [`Vault::create_environment`] found no active recipient to wrap the
    /// new DEK for; add one with [`Vault::add_recipient`] first.
    #[error("vault has no active recipients")]
    NoRecipients,
    /// [`Vault::backup`] found something at the target path and left it
    /// untouched.
    #[error("backup file already exists")]
    BackupExists,
    /// The file is not a smart-env backup or is damaged (not SQLite,
    /// truncated, failed integrity check, no `backup_info`).
    #[error("not a smart-env backup or the backup is damaged")]
    BackupCorrupted,
    /// The backup has an unknown format version or a newer vault schema.
    #[error("unsupported backup format")]
    UnsupportedBackup,
    /// Key error, e.g. [`KeyError::Unwrap`] when the key cannot open the environment DEK.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Validation or encryption error, e.g. [`SecretError::Decrypt`] for tampered data.
    #[error(transparent)]
    Secret(#[from] SecretError),
    /// Any other SQLite error.
    #[error("storage error")]
    Storage(#[source] rusqlite::Error),
    /// File system error while creating the vault file.
    #[error("i/o error")]
    Io(#[source] std::io::Error),
}

/// Does not guess what was missing or taken: operations check that
/// explicitly and return a specific variant. Anything left over is a
/// [`VaultError::Storage`] error.
impl From<rusqlite::Error> for VaultError {
    fn from(error: rusqlite::Error) -> Self {
        match sqlite_code(&error) {
            Some(ffi::SQLITE_NOTADB) => Self::UnsupportedSchema,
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

/// Maps a `UNIQUE` violation to `taken`; any other error as usual.
fn unique_as(error: rusqlite::Error, taken: VaultError) -> VaultError {
    if sqlite_code(&error) == Some(ffi::SQLITE_CONSTRAINT_UNIQUE) {
        taken
    } else {
        error.into()
    }
}

/// Environment classification, stored as data (F03), so production rules
/// do not depend on the environment's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvKind {
    /// Local development.
    Dev,
    /// Pre-production.
    Staging,
    /// Production.
    Prod,
    /// Anything else.
    Custom,
}

impl EnvKind {
    fn from_db(kind: &str) -> Self {
        match kind {
            "dev" => Self::Dev,
            "staging" => Self::Staging,
            "prod" => Self::Prod,
            _ => Self::Custom,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Prod => "prod",
            Self::Custom => "custom",
        }
    }
}

/// An environment to create with [`Vault::import_project`].
pub struct NewEnvironment<'a> {
    /// Environment name, unique in the project.
    pub name: &'a str,
    /// Classification (F03).
    pub kind: EnvKind,
    /// Variables to store (version 1); names must be unique.
    pub entries: &'a [(VarName, SecretValue)],
}

/// An environment of a project, as listed by [`Vault::environments`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentInfo {
    /// Stable id.
    pub id: EnvironmentId,
    /// Current name.
    pub name: String,
    /// Classification (F03).
    pub kind: EnvKind,
    /// Never loaded by the shell hook; other commands ask first (F03).
    /// New environments of kind [`EnvKind::Prod`] start protected.
    pub protected: bool,
    /// How values reach this device (ADR-006).
    pub access: Access,
}

/// How an environment's values are used (ADR-006, F11). Stored as data in
/// `environments.access`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    /// Values are decrypted on this device (default).
    #[default]
    Direct,
    /// Values stay behind the zero-knowledge proxy (stage 2.5): never
    /// revealed, exported or passed by `run`.
    Proxied,
}

impl FromSql for Access {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "direct" => Ok(Self::Direct),
            "proxied" => Ok(Self::Proxied),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// A project of the vault, as listed by [`Vault::projects`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectInfo {
    /// Stable id.
    pub id: ProjectId,
    /// Current name.
    pub name: String,
}

/// Who a [`Recipient`] is. Stored as data (ADR-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientKind {
    /// A device of the user ([`DeviceKey`](crate::DeviceKey)).
    Device,
    /// The recovery key ([`RecoveryKey`](crate::RecoveryKey)).
    Recovery,
    /// A machine identity, e.g. CI or the zero-knowledge proxy.
    Machine,
}

impl RecipientKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Recovery => "recovery",
            Self::Machine => "machine",
        }
    }
}

impl FromSql for RecipientKind {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "device" => Ok(Self::Device),
            "recovery" => Ok(Self::Recovery),
            "machine" => Ok(Self::Machine),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// Role of an account in a vault (F04). Stored from stage 1, enforced from
/// stage 2 (ADR-012).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Owns the vault: recovery key, policies, deleting the vault.
    Owner,
    /// Manages members, environments, tokens and rotation.
    Admin,
    /// Works with the environments it has access to.
    Member,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }
}

impl FromSql for Role {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "owner" => Ok(Self::Owner),
            "admin" => Ok(Self::Admin),
            "member" => Ok(Self::Member),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// An account that is a member of the vault, returned by [`Vault::members`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The account.
    pub account: AccountId,
    /// Account label, e.g. the system user name.
    pub label: String,
    /// Role in this vault.
    pub role: Role,
}

/// What a DEK rotation of one environment does ([`Vault::rotation_plan`])
/// or did ([`Vault::rotate`]). Never carries a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    /// The rotated environment.
    pub environment: EnvironmentId,
    /// Active DEK version before the rotation.
    pub from: u32,
    /// The new DEK version (`from + 1`).
    pub to: u32,
    /// Encrypted values re-encrypted with the new DEK: current, removed
    /// and in history.
    pub values: usize,
    /// Who gets the new DEK: every active recipient, in the order added.
    pub recipients: Vec<Recipient>,
    /// Revoked recipients that hold an envelope of some DEK of the
    /// environment and lose access with the rotation.
    pub cut_off: Vec<Recipient>,
}

/// A public key the vault wraps environment DEKs for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// Stable identity of the recipient.
    pub id: RecipientId,
    /// Device, recovery key or machine.
    pub kind: RecipientKind,
    /// Owner of a device; `None` for the recovery key and machines.
    pub account: Option<AccountId>,
    /// Human label, e.g. `laptop Oli`.
    pub label: String,
    /// The key DEKs are wrapped for.
    pub public_key: PublicKey,
    /// Revoked recipients get no envelope for new DEKs, but keep the ones
    /// they already have until the DEK is rotated.
    pub revoked: bool,
}

/// Where a secret is injected (ADR-005). An attribute of the secret, not of
/// a value version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Inject {
    /// Exported by the shell hook and by `smart-env run` (default).
    #[default]
    Shell,
    /// Only for `smart-env run`; never exported into the shell, so
    /// editors, package scripts or agents started from it do not inherit it.
    Run,
}

impl Inject {
    fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Run => "run",
        }
    }
}

impl FromSql for Inject {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "shell" => Ok(Self::Shell),
            "run" => Ok(Self::Run),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// Secret metadata returned by [`Vault::list`], without the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretMeta {
    /// Current variable name.
    pub name: VarName,
    /// Stable identity of the secret.
    pub key_id: KeyId,
    /// Version of the current value.
    pub version: u32,
    /// Shell hook and `run`, or `run` only.
    pub inject: Inject,
    /// Time of the last value change (UTC, `YYYY-MM-DD HH:MM:SS`).
    pub updated_at: String,
}

/// How many previous values [`Vault`] keeps per secret (the current value
/// does not count).
pub const HISTORY_LIMIT: usize = 10;

/// Result of [`Vault::set`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetOutcome {
    /// Stable identity of the secret (kept when overwriting).
    pub key_id: KeyId,
    /// Version of the value just written: 1 for a new secret, then +1.
    pub version: u32,
}

/// What wrote a version of a value. Stored with the version and moved to
/// the history with it; never says anything about the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Imported from a `.env` file ([`Vault::import_project`],
    /// [`Vault::import`]).
    Import,
    /// Set by hand ([`Vault::set`], [`Vault::set_with`]).
    Set,
    /// Written by [`Vault::undo`] with the value of version `restored`.
    Undo {
        /// Version whose value was restored.
        restored: u32,
    },
    /// Written before operations were recorded (schema version 1).
    Unknown,
}

impl Operation {
    /// `(operation, restored_version)` columns.
    fn to_columns(self) -> (&'static str, Option<u32>) {
        match self {
            Self::Import => ("import", None),
            Self::Set => ("set", None),
            Self::Undo { restored } => ("undo", Some(restored)),
            Self::Unknown => ("unknown", None),
        }
    }

    /// From the `(operation, restored_version)` columns; the schema
    /// guarantees an undo has its version.
    fn from_columns(operation: &str, restored: Option<u32>) -> rusqlite::Result<Self> {
        match (operation, restored) {
            ("import", None) => Ok(Self::Import),
            ("set", None) => Ok(Self::Set),
            ("undo", Some(restored)) => Ok(Self::Undo { restored }),
            ("unknown", None) => Ok(Self::Unknown),
            _ => Err(rusqlite::Error::InvalidColumnType(
                0,
                "operation".to_owned(),
                rusqlite::types::Type::Text,
            )),
        }
    }
}

/// One entry of [`Vault::history`]: a version, when and how it was written,
/// never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMeta {
    /// Version number of the value.
    pub version: u32,
    /// When this version was written (UTC, `YYYY-MM-DD HH:MM:SS`).
    pub created_at: String,
    /// What wrote this version.
    pub operation: Operation,
}

/// A change of a secret that is not a new value: it is recorded next to the
/// value versions so [`Vault::timeline`] shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// [`Vault::rename`].
    Rename {
        /// Name before.
        from: VarName,
        /// Name after.
        to: VarName,
    },
    /// [`Vault::remove`].
    Remove,
    /// [`Vault::undo`] of a removed secret.
    Restore,
}

/// One [`Event`] and when it happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventMeta {
    /// When (UTC, `YYYY-MM-DD HH:MM:SS`).
    pub at: String,
    /// Version that was current when it happened.
    pub after_version: u32,
    /// What happened.
    pub event: Event,
}

/// One line of [`Vault::timeline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryEntry {
    /// A value version.
    Version(VersionMeta),
    /// A change without a new value.
    Event(EventMeta),
}

/// Everything that happened to a secret, newest first, never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timeline {
    /// The secret is removed (and can be brought back with
    /// [`Vault::undo`]).
    pub removed: bool,
    /// Versions and events, newest first; events that happened while
    /// version `n` was current come right before (above) version `n`.
    pub entries: Vec<HistoryEntry>,
}

/// What [`Vault::undo_last`] undid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Undone {
    /// A value change: the value of `restored` is now version `version`.
    Value {
        /// New version.
        version: u32,
        /// Version whose value was restored.
        restored: u32,
    },
    /// A removal: the secret is back, at version `version`.
    Removal {
        /// Current version.
        version: u32,
    },
    /// A restore: the secret is removed again.
    Restore,
    /// A rename: the secret called `from` is called `to` again.
    Rename {
        /// Name before the undo.
        from: VarName,
        /// Name after the undo (the one before the rename).
        to: VarName,
    },
}

/// A secret row together with everything needed to rebuild its AAD.
struct StoredSecret {
    key_id: KeyId,
    project: ProjectId,
    format_version: u32,
    dek_version: u32,
    version: u32,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Local encrypted secret store: one SQLite file holding only ciphertext and
/// wrapped DEKs.
///
/// Every operation that touches values takes a key (`&impl Unwrapper`) and
/// unwraps the environment DEK first, so a wrong key cannot read or write
/// anything.
pub struct Vault {
    conn: Connection,
    id: VaultId,
}

/// Shows only the vault id: the connection holds nothing worth printing.
impl std::fmt::Debug for Vault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vault")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Creates a new vault file with mode 0600. Refuses to touch an existing file.
    ///
    /// Applies the schema and generates a new [`VaultId`]. If initialization
    /// fails, the half-created file is removed.
    ///
    /// # Errors
    /// [`VaultError::AlreadyExists`] if the path exists, [`VaultError::Io`] or
    /// [`VaultError::Storage`] on file system or SQLite failure.
    pub fn create(path: &Path) -> Result<Vault, VaultError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path).map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => VaultError::AlreadyExists,
            _ => VaultError::Io(error),
        })?;

        Self::initialize(path).inspect_err(|_| {
            let _ = std::fs::remove_file(path);
        })
    }

    fn initialize(path: &Path) -> Result<Vault, VaultError> {
        let mut conn = connect(path)?;
        let id = VaultId::new();
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.execute("INSERT INTO vaults (id) VALUES (?1)", [id])?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(Vault { conn, id })
    }

    /// Opens an existing vault. Never creates a file. A schema 1 vault is
    /// upgraded in place, in one transaction (versions written before then
    /// get [`Operation::Unknown`]).
    ///
    /// # Errors
    /// [`VaultError::UnsupportedSchema`] for a non-database file or an unknown
    /// schema version, [`VaultError::Storage`] if the file cannot be opened.
    pub fn open(path: &Path) -> Result<Vault, VaultError> {
        let mut conn = connect(path)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            SCHEMA_VERSION => {}
            1 | 2 => upgrade(&mut conn)?,
            _ => return Err(VaultError::UnsupportedSchema),
        }
        let id = conn.query_row("SELECT id FROM vaults", [], |row| row.get(0))?;
        Ok(Vault { conn, id })
    }

    /// Identifier of this vault (part of every [`Aad`]).
    pub fn id(&self) -> VaultId {
        self.id
    }

    /// A vault over an already opened connection, e.g. a read-only backup
    /// file; the schema is not checked or upgraded here.
    pub(crate) fn from_connection(conn: Connection) -> Result<Vault, VaultError> {
        let id = conn.query_row("SELECT id FROM vaults", [], |row| row.get(0))?;
        Ok(Vault { conn, id })
    }

    /// The connection, for reading the vault as a backup.
    pub(crate) fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Number of projects, environments and live variables.
    pub(crate) fn counts(&self) -> Result<(usize, usize, usize), VaultError> {
        let count = |sql: &str| -> Result<usize, VaultError> {
            let n: i64 = self.conn.query_row(sql, [], |row| row.get(0))?;
            usize::try_from(n).map_err(|_| VaultError::UnsupportedSchema)
        };
        Ok((
            count("SELECT count(*) FROM projects")?,
            count("SELECT count(*) FROM environments")?,
            count("SELECT count(*) FROM secrets WHERE deleted_at IS NULL")?,
        ))
    }

    /// Unwraps every DEK version of every environment with `key` and
    /// decrypts every stored value: current, removed and in history. The
    /// values are dropped at once.
    pub(crate) fn verify_all(&self, key: &impl Unwrapper) -> Result<(), VaultError> {
        let versions = {
            let mut statement = self.conn.prepare(&format!(
                "SELECT d.environment_id, d.version
                   FROM environment_deks d
                   JOIN environments e ON e.id = d.environment_id
                   JOIN projects p ON p.id = e.project_id
                  WHERE p.vault_id = ?1 AND {DEK_IN_USE}"
            ))?;
            statement
                .query_map([self.id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<(EnvironmentId, u32)>, _>>()?
        };
        let mut deks = HashMap::with_capacity(versions.len());
        for (env, version) in versions {
            deks.insert((env, version), dek_at(&self.conn, env, version, key)?);
        }

        let mut statement = self.conn.prepare(
            "SELECT e.project_id, s.environment_id, s.key_id, s.version, s.format_version,
                    s.dek_version, s.nonce, s.ciphertext
               FROM secrets s JOIN environments e ON e.id = s.environment_id
             UNION ALL
             SELECT e.project_id, s.environment_id, v.key_id, v.version, v.format_version,
                    v.dek_version, v.nonce, v.ciphertext
               FROM secret_versions v
               JOIN secrets s ON s.key_id = v.key_id
               JOIN environments e ON e.id = s.environment_id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let environment: EnvironmentId = row.get(1)?;
            let dek_version: u32 = row.get(5)?;
            let aad = Aad {
                format_version: row.get(4)?,
                vault: self.id,
                project: row.get(0)?,
                environment,
                key: row.get(2)?,
                dek_version,
                version: row.get(3)?,
            };
            let sealed = EncryptedValue {
                nonce: row
                    .get::<_, Vec<u8>>(6)?
                    .try_into()
                    .map_err(|_| SecretError::Decrypt)?,
                ciphertext: row.get(7)?,
            };
            // A value sealed with a DEK version the vault does not have
            // cannot be opened: the data is damaged.
            let dek = deks
                .get(&(environment, dek_version))
                .ok_or(SecretError::Decrypt)?;
            dek.decrypt(&sealed, &aad)?;
        }
        Ok(())
    }

    /// Creates a project.
    ///
    /// # Errors
    /// [`VaultError::InvalidName`] for a name against the rules of F03,
    /// [`VaultError::ProjectNameTaken`] if a project with this name already
    /// exists (also when it differs only in case).
    pub fn create_project(&mut self, name: &str) -> Result<ProjectId, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = insert_project(&tx, self.id, name)?;
        tx.commit()?;
        Ok(id)
    }

    /// Creates a project with its environments and their variables in one
    /// transaction (`init`): every environment gets its own DEK wrapped for
    /// all active recipients; non-empty environments end at revision 1.
    /// Returns the project id and the environment ids in input order.
    ///
    /// # Errors
    /// [`VaultError::InvalidName`], [`VaultError::ProjectNameTaken`],
    /// [`VaultError::EnvironmentNameTaken`] (a name repeated in
    /// `environments`, also in another case), [`VaultError::DuplicateName`] (a
    /// variable repeated in one environment), [`VaultError::NoRecipients`].
    /// Nothing is written on error.
    pub fn import_project(
        &mut self,
        name: &str,
        environments: &[NewEnvironment<'_>],
    ) -> Result<(ProjectId, Vec<EnvironmentId>), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = {
            let mut statement = tx.prepare(
                "SELECT id, public_key FROM recipients
                  WHERE vault_id = ?1 AND revoked_at IS NULL ORDER BY rowid",
            )?;
            statement
                .query_map([self.id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<(RecipientId, PublicKey)>, _>>()?
        };
        if active.is_empty() {
            return Err(VaultError::NoRecipients);
        }

        let project = insert_project(&tx, self.id, name)?;

        let mut ids = Vec::with_capacity(environments.len());
        for environment in environments {
            let id = insert_environment(&tx, project, environment.name, environment.kind)?;
            tx.execute(
                "INSERT INTO environment_deks (environment_id, version) VALUES (?1, 1)",
                [id],
            )?;
            let dek = Dek::generate()?;
            for (recipient, public_key) in &active {
                store_wrap(&tx, id, 1, &dek, *recipient, public_key)?;
            }

            let dek = ActiveDek {
                project,
                version: 1,
                dek,
            };
            let mut seen = HashSet::new();
            for (name, value) in environment.entries {
                if !seen.insert(name) {
                    return Err(VaultError::DuplicateName(name.clone()));
                }
                write_value(&tx, self.id, id, name, None, value, &dek, Operation::Import)?;
            }
            if !environment.entries.is_empty() {
                bump_revision(&tx, id)?;
            }
            ids.push(id);
        }
        tx.commit()?;
        Ok((project, ids))
    }

    /// Environments of a project, sorted by name.
    ///
    /// # Errors
    /// [`VaultError::ProjectNotFound`] for an unknown project.
    pub fn environments(&self, project: ProjectId) -> Result<Vec<EnvironmentInfo>, VaultError> {
        self.conn
            .query_row(
                "SELECT 1 FROM projects WHERE id = ?1 AND vault_id = ?2",
                params![project, self.id],
                |_| Ok(()),
            )
            .optional()?
            .ok_or(VaultError::ProjectNotFound)?;
        let mut statement = self.conn.prepare(
            "SELECT id, name, kind, protected, access FROM environments
              WHERE project_id = ?1 ORDER BY name",
        )?;
        let environments = statement
            .query_map([project], |row| {
                Ok(EnvironmentInfo {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    kind: EnvKind::from_db(&row.get::<_, String>(2)?),
                    protected: row.get(3)?,
                    access: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(environments)
    }

    /// Current name of a project (the name may change, the id does not).
    ///
    /// # Errors
    /// [`VaultError::ProjectNotFound`] if no project has this id.
    pub fn project_name(&self, id: ProjectId) -> Result<String, VaultError> {
        self.conn
            .query_row(
                "SELECT name FROM projects WHERE id = ?1 AND vault_id = ?2",
                params![id, self.id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(VaultError::ProjectNotFound)
    }

    /// Projects of the vault, sorted by name.
    ///
    /// # Errors
    /// Storage errors.
    pub fn projects(&self) -> Result<Vec<ProjectInfo>, VaultError> {
        let mut statement = self
            .conn
            .prepare("SELECT id, name FROM projects WHERE vault_id = ?1 ORDER BY name")?;
        let projects = statement
            .query_map([self.id], |row| {
                Ok(ProjectInfo {
                    id: row.get(0)?,
                    name: row.get(1)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(projects)
    }

    /// Renames a project. Only the label changes: its id, the ids of its
    /// environments and secrets, and so every [`Aad`] and ciphertext, stay
    /// as they are.
    ///
    /// # Errors
    /// [`VaultError::ProjectNotFound`], [`VaultError::InvalidName`],
    /// [`VaultError::ProjectNameTaken`] (also when it differs only in case).
    pub fn rename_project(&mut self, project: ProjectId, name: &str) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_project(&tx, self.id, project)?;
        check_name(name)?;
        if project_name_taken(&tx, self.id, name, Some(project))? {
            return Err(VaultError::ProjectNameTaken);
        }
        tx.execute(
            "UPDATE projects SET name = ?1 WHERE id = ?2",
            params![name, project],
        )
        .map_err(|error| unique_as(error, VaultError::ProjectNameTaken))?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes a project with all its environments, their DEKs, wraps,
    /// secrets, history and events, in one transaction. Cannot be undone.
    ///
    /// # Errors
    /// [`VaultError::ProjectNotFound`]; nothing is deleted on error.
    pub fn remove_project(&mut self, project: ProjectId) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_project(&tx, self.id, project)?;
        // Environments, DEKs, wraps, secrets, history and events follow
        // through `ON DELETE CASCADE`.
        tx.execute("DELETE FROM projects WHERE id = ?1", [project])?;
        tx.commit()?;
        Ok(())
    }

    /// Id of the project with this name, `None` if there is none.
    pub fn find_project(&self, name: &str) -> Result<Option<ProjectId>, VaultError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM projects WHERE name = ?1 AND vault_id = ?2",
                params![name, self.id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Creates an account (a person). It has no access to anything until
    /// [`Vault::add_member`].
    pub fn create_account(&mut self, label: &str) -> Result<AccountId, VaultError> {
        let id = AccountId::new();
        self.conn.execute(
            "INSERT INTO accounts (id, label) VALUES (?1, ?2)",
            params![id, label],
        )?;
        Ok(id)
    }

    /// Makes an account a member of this vault with a role.
    ///
    /// # Errors
    /// [`VaultError::AccountNotFound`], [`VaultError::AlreadyMember`].
    pub fn add_member(&mut self, account: AccountId, role: Role) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if member_role(&tx, self.id, account)?.is_some() {
            return Err(VaultError::AlreadyMember);
        }
        tx.execute(
            "INSERT INTO members (vault_id, account_id, role) VALUES (?1, ?2, ?3)",
            params![self.id, account, role.as_str()],
        )
        .map_err(|error| {
            if sqlite_code(&error) == Some(ffi::SQLITE_CONSTRAINT_FOREIGNKEY) {
                VaultError::AccountNotFound
            } else {
                error.into()
            }
        })?;
        tx.commit()?;
        Ok(())
    }

    /// Members of this vault, in the order they were added.
    pub fn members(&self) -> Result<Vec<Member>, VaultError> {
        let mut statement = self.conn.prepare(
            "SELECT a.id, a.label, m.role
               FROM members m
               JOIN accounts a ON a.id = m.account_id
              WHERE m.vault_id = ?1
              ORDER BY m.rowid",
        )?;
        let members = statement
            .query_map([self.id], |row| {
                Ok(Member {
                    account: row.get(0)?,
                    label: row.get(1)?,
                    role: row.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(members)
    }

    /// Adds a device of a member account; like [`Vault::add_recipient`] it
    /// wraps every existing DEK for it in one transaction.
    ///
    /// # Errors
    /// [`VaultError::AccountNotFound`], [`VaultError::NotAMember`] (nothing
    /// is written), [`VaultError::Key`] (`Unwrap`),
    /// [`VaultError::RecipientKeyTaken`].
    pub fn add_device(
        &mut self,
        account: AccountId,
        label: &str,
        public_key: &PublicKey,
        key: &impl Unwrapper,
    ) -> Result<RecipientId, VaultError> {
        self.insert_recipient(RecipientKind::Device, Some(account), label, public_key, key)
    }

    /// Adds a recipient and wraps every existing DEK version of every
    /// environment for it, in one transaction (retired versions too, so
    /// values not yet re-encrypted by a rotation stay readable).
    ///
    /// `key` must open all those DEKs (on an empty vault it is not used).
    /// New environments are wrapped for every active recipient
    /// automatically.
    ///
    /// # Errors
    /// [`VaultError::Key`] (`Unwrap`) if `key` cannot open some DEK
    /// (nothing is written); [`VaultError::RecipientKeyTaken`] if this public
    /// key is already a recipient; [`VaultError::DeviceNeedsAccount`] for
    /// [`RecipientKind::Device`] (use [`Vault::add_device`]).
    pub fn add_recipient(
        &mut self,
        kind: RecipientKind,
        label: &str,
        public_key: &PublicKey,
        key: &impl Unwrapper,
    ) -> Result<RecipientId, VaultError> {
        if kind == RecipientKind::Device {
            return Err(VaultError::DeviceNeedsAccount);
        }
        self.insert_recipient(kind, None, label, public_key, key)
    }

    /// Inserts a recipient and wraps every existing DEK version for it, in
    /// one transaction. A device's account must be a member of this vault.
    fn insert_recipient(
        &mut self,
        kind: RecipientKind,
        account: Option<AccountId>,
        label: &str,
        public_key: &PublicKey,
        key: &impl Unwrapper,
    ) -> Result<RecipientId, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(account) = account {
            let exists = tx
                .query_row(
                    "SELECT 1 FROM accounts WHERE id = ?1",
                    [account],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !exists {
                return Err(VaultError::AccountNotFound);
            }
            if member_role(&tx, self.id, account)?.is_none() {
                return Err(VaultError::NotAMember);
            }
        }
        let id = RecipientId::new();
        tx.execute(
            "INSERT INTO recipients (id, vault_id, kind, account_id, label, public_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, self.id, kind.as_str(), account, label, public_key],
        )
        .map_err(|error| unique_as(error, VaultError::RecipientKeyTaken))?;

        let deks = {
            let mut statement = tx.prepare(&format!(
                "SELECT d.environment_id, d.version
                   FROM environment_deks d
                   JOIN environments e ON e.id = d.environment_id
                   JOIN projects p ON p.id = e.project_id
                  WHERE p.vault_id = ?1 AND {DEK_IN_USE}"
            ))?;
            statement
                .query_map([self.id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<(EnvironmentId, u32)>, _>>()?
        };
        for (env, version) in deks {
            let dek = dek_at(&tx, env, version, key)?;
            store_wrap(&tx, env, version, &dek, id, public_key)?;
        }
        tx.commit()?;
        Ok(id)
    }

    /// Revokes a recipient: it gets no envelope for new DEKs. Envelopes it
    /// already has stay until the DEK is rotated (F08). Revoking twice is a
    /// no-op.
    ///
    /// # Errors
    /// [`VaultError::RecipientNotFound`] for an unknown recipient.
    pub fn revoke_recipient(&mut self, id: RecipientId) -> Result<(), VaultError> {
        let found = self.conn.execute(
            "UPDATE recipients SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP)
              WHERE id = ?1",
            [id],
        )?;
        if found == 0 {
            return Err(VaultError::RecipientNotFound);
        }
        Ok(())
    }

    /// All recipients of the vault, including revoked ones, in the order
    /// they were added.
    pub fn recipients(&self) -> Result<Vec<Recipient>, VaultError> {
        let mut statement = self.conn.prepare(&format!(
            "SELECT {RECIPIENT_COLUMNS} FROM recipients r ORDER BY r.rowid"
        ))?;
        let recipients = statement
            .query_map([], recipient_from_row)?
            .collect::<Result<_, _>>()?;
        Ok(recipients)
    }

    /// Who can open the active DEK of an environment: every recipient with
    /// an envelope for it (a revoked one too, until rotation).
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn environment_recipients(&self, env: EnvironmentId) -> Result<Vec<Recipient>, VaultError> {
        ensure_environment(&self.conn, env)?;
        let mut statement = self.conn.prepare(&format!(
            "SELECT {RECIPIENT_COLUMNS}
               FROM dek_wraps w
               JOIN environment_deks d
                 ON d.environment_id = w.environment_id AND d.version = w.dek_version
                AND d.retired_at IS NULL
               JOIN recipients r ON r.id = w.recipient_id
              WHERE w.environment_id = ?1
              ORDER BY r.rowid"
        ))?;
        let recipients = statement
            .query_map([env], recipient_from_row)?
            .collect::<Result<_, _>>()?;
        Ok(recipients)
    }

    /// Creates an environment with a new DEK (version 1) wrapped separately
    /// for every active recipient of the vault. An environment of kind
    /// [`EnvKind::Prod`] starts protected.
    ///
    /// # Errors
    /// [`VaultError::NoRecipients`] if the vault has no active recipient,
    /// [`VaultError::ProjectNotFound`] for an unknown project,
    /// [`VaultError::InvalidName`], [`VaultError::EnvironmentNameTaken`] for
    /// a duplicate name in the project (also in another case). Nothing is
    /// written on error.
    pub fn create_environment(
        &mut self,
        project: ProjectId,
        name: &str,
        kind: EnvKind,
    ) -> Result<EnvironmentId, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = {
            let mut statement = tx.prepare(
                "SELECT id, public_key FROM recipients
                  WHERE vault_id = ?1 AND revoked_at IS NULL ORDER BY rowid",
            )?;
            statement
                .query_map([self.id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<(RecipientId, PublicKey)>, _>>()?
        };
        if active.is_empty() {
            return Err(VaultError::NoRecipients);
        }
        tx.query_row(
            "SELECT 1 FROM projects WHERE id = ?1 AND vault_id = ?2",
            params![project, self.id],
            |_| Ok(()),
        )
        .optional()?
        .ok_or(VaultError::ProjectNotFound)?;

        let id = insert_environment(&tx, project, name, kind)?;
        tx.execute(
            "INSERT INTO environment_deks (environment_id, version) VALUES (?1, 1)",
            [id],
        )?;
        let dek = Dek::generate()?;
        for (recipient, public_key) in &active {
            store_wrap(&tx, id, 1, &dek, *recipient, public_key)?;
        }
        tx.commit()?;
        Ok(id)
    }

    /// Renames an environment. Only the label changes: ids, ciphertexts,
    /// [`Aad`], history and [`revision`](Vault::revision) stay as they are.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`], [`VaultError::InvalidName`],
    /// [`VaultError::EnvironmentNameTaken`] (also when it differs only in
    /// case from another environment of the project).
    pub fn rename_environment(&mut self, env: EnvironmentId, name: &str) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let project = environment_project(&tx, env)?;
        check_name(name)?;
        if environment_name_taken(&tx, project, name, Some(env))? {
            return Err(VaultError::EnvironmentNameTaken);
        }
        tx.execute(
            "UPDATE environments SET name = ?1 WHERE id = ?2",
            params![name, env],
        )
        .map_err(|error| unique_as(error, VaultError::EnvironmentNameTaken))?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes an environment with its DEKs, wraps, secrets, history and
    /// events, in one transaction. Cannot be undone.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`]; nothing is deleted on error.
    pub fn remove_environment(&mut self, env: EnvironmentId) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        environment_project(&tx, env)?;
        // DEKs, wraps, secrets, history and events follow through
        // `ON DELETE CASCADE`.
        tx.execute("DELETE FROM environments WHERE id = ?1", [env])?;
        tx.commit()?;
        Ok(())
    }

    /// Marks an environment protected or not (F03).
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`].
    pub fn set_protected(&mut self, env: EnvironmentId, protected: bool) -> Result<(), VaultError> {
        let changed = self.conn.execute(
            "UPDATE environments SET protected = ?1 WHERE id = ?2",
            params![protected, env],
        )?;
        if changed == 0 {
            return Err(VaultError::EnvironmentNotFound);
        }
        Ok(())
    }

    /// Saves a secret: creates it or overwrites its value.
    ///
    /// Encrypts with the active DEK and a fresh nonce. Unwraps the DEK before
    /// writing anything. Overwriting keeps the existing [`KeyId`], moves the
    /// previous value to the history (at most [`HISTORY_LIMIT`] kept) and
    /// increments the version; setting a removed name brings the secret back
    /// with its history. Every successful call increments the environment
    /// [`revision`](Vault::revision).
    ///
    /// # Errors
    /// [`VaultError::Key`] (`Unwrap`) for a wrong key (nothing is written);
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn set(
        &mut self,
        env: EnvironmentId,
        name: &VarName,
        value: &SecretValue,
        key: &impl Unwrapper,
    ) -> Result<SetOutcome, VaultError> {
        self.set_with(env, name, value, None, key)
    }

    /// Like [`set`](Vault::set), and in the same transaction sets where the
    /// secret is injected: `Some` sets it, `None` keeps the current one (a new
    /// secret gets [`Inject::Shell`]). The environment
    /// [`revision`](Vault::revision) grows by exactly 1.
    ///
    /// # Errors
    /// As [`set`](Vault::set); on error nothing changes, `inject` included.
    pub fn set_with(
        &mut self,
        env: EnvironmentId,
        name: &VarName,
        value: &SecretValue,
        inject: Option<Inject>,
        key: &impl Unwrapper,
    ) -> Result<SetOutcome, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = active_dek(&tx, env, key)?;
        let existing = current(&tx, env, name)?;
        let outcome = write_value(
            &tx,
            self.id,
            env,
            name,
            existing,
            value,
            &active,
            Operation::Set,
        )?;
        if let Some(inject) = inject {
            tx.execute(
                "UPDATE secrets SET inject = ?2 WHERE key_id = ?1",
                params![outcome.key_id, inject.as_str()],
            )?;
        }
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Reads and decrypts a secret; `Ok(None)` if no secret has this name.
    ///
    /// Uses the DEK version stored in the row (not the active one), so values
    /// stay readable during a DEK rotation.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment (so a
    /// typo in its name does not look like a missing variable);
    /// [`VaultError::Key`] (`Unwrap`) for a wrong key; [`VaultError::Secret`]
    /// (`Decrypt`) if the stored data was tampered with or moved.
    pub fn get(
        &self,
        env: EnvironmentId,
        name: &VarName,
        key: &impl Unwrapper,
    ) -> Result<Option<SecretValue>, VaultError> {
        ensure_environment(&self.conn, env)?;
        let stored = self
            .conn
            .query_row(
                "SELECT s.key_id, e.project_id, s.format_version, s.dek_version, s.version,
                        s.nonce, s.ciphertext
                   FROM secrets s
                   JOIN environments e ON e.id = s.environment_id
                  WHERE s.environment_id = ?1 AND s.name = ?2 AND s.deleted_at IS NULL",
                params![env, name.as_str()],
                |row| {
                    Ok(StoredSecret {
                        key_id: row.get(0)?,
                        project: row.get(1)?,
                        format_version: row.get(2)?,
                        dek_version: row.get(3)?,
                        version: row.get(4)?,
                        nonce: row.get(5)?,
                        ciphertext: row.get(6)?,
                    })
                },
            )
            .optional()?;
        let Some(stored) = stored else {
            return Ok(None);
        };

        let dek = dek_at(&self.conn, env, stored.dek_version, key)?;
        let sealed = EncryptedValue {
            nonce: stored.nonce.try_into().map_err(|_| SecretError::Decrypt)?,
            ciphertext: stored.ciphertext,
        };
        let aad = Aad {
            format_version: stored.format_version,
            vault: self.id,
            project: stored.project,
            environment: env,
            key: stored.key_id,
            dek_version: stored.dek_version,
            version: stored.version,
        };
        Ok(Some(dek.decrypt(&sealed, &aad)?))
    }

    /// Lists names without a key and without decrypting, sorted by name.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn list(&self, env: EnvironmentId) -> Result<Vec<SecretMeta>, VaultError> {
        ensure_environment(&self.conn, env)?;
        let mut statement = self.conn.prepare(&format!(
            "SELECT {META_COLUMNS} FROM secrets
              WHERE environment_id = ?1 AND deleted_at IS NULL ORDER BY name"
        ))?;
        let rows = statement
            .query_map([env], meta_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().collect()
    }

    /// Soft-deletes a secret: it disappears from [`get`](Vault::get),
    /// [`list`](Vault::list) and [`history`](Vault::history), but the value and
    /// its history stay until [`purge`](Vault::purge), so [`undo`](Vault::undo)
    /// can bring it back. Returns `true` if a live secret was removed (and the
    /// [`revision`](Vault::revision) incremented), `false` otherwise.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn remove(&mut self, env: EnvironmentId, name: &VarName) -> Result<bool, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_environment(&tx, env)?;
        let removed = tx.execute(
            "UPDATE secrets SET deleted_at = CURRENT_TIMESTAMP
              WHERE environment_id = ?1 AND name = ?2 AND deleted_at IS NULL",
            params![env, name.as_str()],
        )?;
        if removed == 0 {
            return Ok(false);
        }
        record_event(&tx, env, name, &Event::Remove)?;
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(true)
    }

    /// Renames a secret without re-encrypting it: only the label changes,
    /// while `key_id`, version, nonce and ciphertext stay unchanged.
    /// Increments the environment [`revision`](Vault::revision).
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if `from` does not exist or was removed,
    /// [`VaultError::SecretNameTaken`] if `to` is used, also by a removed
    /// secret (both secrets stay intact); [`VaultError::EnvironmentNotFound`].
    pub fn rename(
        &mut self,
        env: EnvironmentId,
        from: &VarName,
        to: &VarName,
    ) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_environment(&tx, env)?;
        let renamed = tx
            .execute(
                "UPDATE secrets SET name = ?3
                  WHERE environment_id = ?1 AND name = ?2 AND deleted_at IS NULL",
                params![env, from.as_str(), to.as_str()],
            )
            .map_err(|error| unique_as(error, VaultError::SecretNameTaken))?;
        if renamed == 0 {
            return Err(VaultError::SecretNotFound);
        }
        let event = Event::Rename {
            from: from.clone(),
            to: to.clone(),
        };
        record_event(&tx, env, to, &event)?;
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(())
    }

    /// Change counter of an environment: starts at 0 and grows by exactly 1
    /// with every successful change of its secrets (`set`, `remove`, `rename`,
    /// `undo`, `purge`). Lets callers detect changes without decrypting.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn revision(&self, env: EnvironmentId) -> Result<u64, VaultError> {
        let revision: i64 = self
            .conn
            .query_row(
                "SELECT revision FROM environments WHERE id = ?1",
                [env],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(VaultError::EnvironmentNotFound)?;
        u64::try_from(revision)
            .map_err(|_| VaultError::Storage(rusqlite::Error::IntegralValueOutOfRange(0, revision)))
    }

    /// Versions of a secret, newest first: the current one followed by up to
    /// [`HISTORY_LIMIT`] previous ones. No key needed; never returns values.
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if the secret does not exist or was
    /// removed; [`VaultError::EnvironmentNotFound`].
    pub fn history(
        &self,
        env: EnvironmentId,
        name: &VarName,
    ) -> Result<Vec<VersionMeta>, VaultError> {
        ensure_environment(&self.conn, env)?;
        let (key_id, current): (KeyId, VersionMeta) = self
            .conn
            .query_row(
                "SELECT key_id, version, updated_at, operation, restored_version FROM secrets
                  WHERE environment_id = ?1 AND name = ?2 AND deleted_at IS NULL",
                params![env, name.as_str()],
                |row| Ok((row.get(0)?, version_meta(row, 1)?)),
            )
            .optional()?
            .ok_or(VaultError::SecretNotFound)?;
        let mut statement = self.conn.prepare(
            "SELECT version, created_at, operation, restored_version FROM secret_versions
              WHERE key_id = ?1 ORDER BY version DESC",
        )?;
        let previous = statement.query_map([key_id], |row| version_meta(row, 0))?;
        std::iter::once(Ok(current))
            .chain(previous)
            .collect::<Result<_, _>>()
            .map_err(VaultError::from)
    }

    /// Versions and events ([`Event`]) of a secret, newest first. Works for a
    /// removed secret too (`removed` is then `true`). No key needed; never
    /// returns values.
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if no secret has this name (or it was
    /// purged); [`VaultError::EnvironmentNotFound`].
    pub fn timeline(&self, env: EnvironmentId, name: &VarName) -> Result<Timeline, VaultError> {
        ensure_environment(&self.conn, env)?;
        let (key_id, removed, current): (KeyId, bool, VersionMeta) = self
            .conn
            .query_row(
                "SELECT key_id, deleted_at IS NOT NULL,
                        version, updated_at, operation, restored_version
                   FROM secrets WHERE environment_id = ?1 AND name = ?2",
                params![env, name.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, version_meta(row, 2)?)),
            )
            .optional()?
            .ok_or(VaultError::SecretNotFound)?;

        let mut statement = self.conn.prepare(
            "SELECT version, created_at, operation, restored_version FROM secret_versions
              WHERE key_id = ?1 ORDER BY version DESC",
        )?;
        let versions = std::iter::once(Ok(current))
            .chain(statement.query_map([key_id], |row| version_meta(row, 0))?)
            .collect::<Result<Vec<_>, _>>()?;

        let mut statement = self.conn.prepare(
            "SELECT at, after_version, kind, from_name, to_name FROM secret_events
              WHERE key_id = ?1 ORDER BY id DESC",
        )?;
        let events = statement
            .query_map([key_id], |row| {
                let kind: String = row.get(2)?;
                let names = (
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                );
                Ok((row.get(0)?, row.get(1)?, kind, names))
            })?
            .map(|row| {
                let (at, after_version, kind, names): (String, u32, String, _) = row?;
                let event = match (kind.as_str(), names) {
                    ("rename", (Some(from), Some(to))) => Event::Rename {
                        from: VarName::parse(&from)?,
                        to: VarName::parse(&to)?,
                    },
                    ("remove", (None, None)) => Event::Remove,
                    ("restore", (None, None)) => Event::Restore,
                    _ => return Err(VaultError::UnsupportedSchema),
                };
                Ok(EventMeta {
                    at,
                    after_version,
                    event,
                })
            })
            .collect::<Result<Vec<_>, VaultError>>()?;

        // Newest first: events that happened while version n was current
        // come right before version n.
        let mut entries = Vec::with_capacity(versions.len() + events.len());
        let mut events = events.into_iter().peekable();
        for version in versions {
            while let Some(event) = events.next_if(|event| event.after_version >= version.version) {
                entries.push(HistoryEntry::Event(event));
            }
            entries.push(HistoryEntry::Version(version));
        }
        // Events at versions dropped beyond the history limit.
        entries.extend(events.map(HistoryEntry::Event));
        Ok(Timeline { removed, entries })
    }

    /// Undoes the newest change on the secret's [`timeline`](Vault::timeline),
    /// whatever it was: a value change (the previous value becomes a new
    /// version), a removal (brought back), a restore (removed again) or a
    /// rename (renamed back). Every undo is itself a change, so the next one
    /// reverts it. Needs the key for every kind, like any undo; increments
    /// the environment [`revision`](Vault::revision).
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`], [`VaultError::NothingToUndo`] (a single
    /// version and no events), [`VaultError::SecretNameTaken`] (renaming back
    /// onto a name used meanwhile), [`VaultError::Key`] (`Unwrap`) for a wrong
    /// key; nothing changes on error.
    pub fn undo_last(
        &mut self,
        env: EnvironmentId,
        name: &VarName,
        key: &impl Unwrapper,
    ) -> Result<Undone, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = active_dek(&tx, env, key)?;
        let current = current(&tx, env, name)?.ok_or(VaultError::SecretNotFound)?;

        // The newest event, if it happened after the current version was
        // written (the same rule as the timeline order).
        let last_event = tx
            .query_row(
                "SELECT kind, from_name, after_version FROM secret_events
                  WHERE key_id = ?1 ORDER BY id DESC LIMIT 1",
                [current.key_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, u32>(2)?,
                    ))
                },
            )
            .optional()?
            .filter(|(_, _, after_version)| *after_version >= current.version);

        let undone = match last_event {
            Some((kind, Some(from), _)) if kind == "rename" => {
                let back = VarName::parse(&from)?;
                tx.execute(
                    "UPDATE secrets SET name = ?2 WHERE key_id = ?1",
                    params![current.key_id, back.as_str()],
                )
                .map_err(|error| unique_as(error, VaultError::SecretNameTaken))?;
                let event = Event::Rename {
                    from: name.clone(),
                    to: back.clone(),
                };
                record_event(&tx, env, &back, &event)?;
                Undone::Rename {
                    from: name.clone(),
                    to: back,
                }
            }
            Some((kind, _, _)) if kind == "restore" && !current.deleted => {
                tx.execute(
                    "UPDATE secrets SET deleted_at = CURRENT_TIMESTAMP WHERE key_id = ?1",
                    [current.key_id],
                )?;
                record_event(&tx, env, name, &Event::Remove)?;
                Undone::Restore
            }
            // A removal, with or without its event (removed before events
            // were recorded).
            _ if current.deleted => {
                bring_back(&tx, env, name, current.key_id)?;
                Undone::Removal {
                    version: current.version,
                }
            }
            _ => {
                let (version, restored) =
                    undo_value(&tx, self.id, env, name, current, &active, key)?;
                Undone::Value { version, restored }
            }
        };
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(undone)
    }

    /// Current name of the secret most recently renamed away from `name` in
    /// this environment, if it is not called `name` again. Used for hints
    /// when someone types the old name.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`].
    pub fn renamed_to(
        &self,
        env: EnvironmentId,
        name: &VarName,
    ) -> Result<Option<VarName>, VaultError> {
        ensure_environment(&self.conn, env)?;
        let current: Option<String> = self
            .conn
            .query_row(
                "SELECT s.name FROM secret_events e JOIN secrets s ON s.key_id = e.key_id
                  WHERE s.environment_id = ?1 AND e.kind = 'rename' AND e.from_name = ?2
                    AND s.name <> ?2
                  ORDER BY e.id DESC LIMIT 1",
                params![env, name.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(current.map(|name| VarName::parse(&name)).transpose()?)
    }

    /// Restores the previous state of a secret. History only grows:
    ///
    /// - a removed secret comes back with its value and version unchanged;
    /// - otherwise the newest previous value is written as a new version, and
    ///   the current one moves to the history (so a second `undo` reverts the
    ///   first).
    ///
    /// Unwraps the DEK before writing anything. Returns the version after the
    /// operation and increments the environment [`revision`](Vault::revision).
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if the secret does not exist (or was purged),
    /// [`VaultError::NothingToUndo`] if there is no previous version,
    /// [`VaultError::Key`] (`Unwrap`) for a wrong key (nothing is written).
    pub fn undo(
        &mut self,
        env: EnvironmentId,
        name: &VarName,
        key: &impl Unwrapper,
    ) -> Result<u32, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = active_dek(&tx, env, key)?;
        let current = current(&tx, env, name)?.ok_or(VaultError::SecretNotFound)?;

        let version = if current.deleted {
            bring_back(&tx, env, name, current.key_id)?;
            current.version
        } else {
            undo_value(&tx, self.id, env, name, current, &active, key)?.0
        };
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(version)
    }

    /// Writes the value of `version` (from the history) as a new version,
    /// recorded as [`Operation::Undo`] with `restored: version`. History only
    /// grows, so this can be undone like any other change. Unwraps the DEK
    /// before writing anything; increments the environment
    /// [`revision`](Vault::revision). Returns the new version.
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if the secret does not exist or was
    /// removed (bring it back with [`undo`](Vault::undo) first);
    /// [`VaultError::NothingToUndo`] if `version` is the current one;
    /// [`VaultError::VersionNotFound`] if `version` is not in the history;
    /// [`VaultError::Key`] (`Unwrap`) for a wrong key (nothing is written).
    pub fn restore(
        &mut self,
        env: EnvironmentId,
        name: &VarName,
        version: u32,
        key: &impl Unwrapper,
    ) -> Result<u32, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = active_dek(&tx, env, key)?;
        let current = current(&tx, env, name)?
            .filter(|current| !current.deleted)
            .ok_or(VaultError::SecretNotFound)?;
        if version == current.version {
            return Err(VaultError::NothingToUndo);
        }
        let outcome = write_from_history(&tx, self.id, env, name, current, version, &active, key)?;
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Deletes a secret permanently, together with its history; works on
    /// removed secrets too. Returns `true` if something was deleted (and the
    /// [`revision`](Vault::revision) incremented).
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn purge(&mut self, env: EnvironmentId, name: &VarName) -> Result<bool, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_environment(&tx, env)?;
        let purged = tx.execute(
            "DELETE FROM secrets WHERE environment_id = ?1 AND name = ?2",
            params![env, name.as_str()],
        )?;
        if purged == 0 {
            return Ok(false);
        }
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(true)
    }

    /// Sets where a secret is injected ([`Inject`]). Metadata only: no key
    /// needed, value and version unchanged; increments the environment
    /// [`revision`](Vault::revision) so the shell hook notices.
    ///
    /// # Errors
    /// [`VaultError::SecretNotFound`] if the secret does not exist or was
    /// removed.
    pub fn set_inject(
        &mut self,
        env: EnvironmentId,
        name: &VarName,
        inject: Inject,
    ) -> Result<(), VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_environment(&tx, env)?;
        let updated = tx.execute(
            "UPDATE secrets SET inject = ?3
              WHERE environment_id = ?1 AND name = ?2 AND deleted_at IS NULL",
            params![env, name.as_str(), inject.as_str()],
        )?;
        if updated == 0 {
            return Err(VaultError::SecretNotFound);
        }
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(())
    }

    /// Reads and decrypts every live secret of an environment, sorted by
    /// name: what `run` and the shell hook need. Unwraps each DEK version
    /// once (normally once per environment) and always checks the key, even
    /// for an empty environment.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`], [`VaultError::Key`] (`Unwrap`)
    /// for a wrong key, [`VaultError::Secret`] (`Decrypt`) for tampered data.
    pub fn read_all(
        &self,
        env: EnvironmentId,
        key: &impl Unwrapper,
    ) -> Result<Vec<(SecretMeta, SecretValue)>, VaultError> {
        let active = active_dek(&self.conn, env, key)?;
        let project = active.project;
        let mut deks = HashMap::from([(active.version, active.dek)]);

        let mut statement = self.conn.prepare(&format!(
            "SELECT {META_COLUMNS}, format_version, dek_version, nonce, ciphertext
               FROM secrets
              WHERE environment_id = ?1 AND deleted_at IS NULL ORDER BY name"
        ))?;
        let rows = statement
            .query_map([env], |row| {
                Ok((
                    meta_from_row(row)?,
                    row.get::<_, u32>(5)?,
                    row.get::<_, u32>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut secrets = Vec::with_capacity(rows.len());
        for (meta, format_version, dek_version, nonce, ciphertext) in rows {
            let meta = meta?;
            let dek = match deks.entry(dek_version) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(dek_at(&self.conn, env, dek_version, key)?),
            };
            let sealed = EncryptedValue {
                nonce: nonce.try_into().map_err(|_| SecretError::Decrypt)?,
                ciphertext,
            };
            let aad = Aad {
                format_version,
                vault: self.id,
                project,
                environment: env,
                key: meta.key_id,
                dek_version,
                version: meta.version,
            };
            let value = dek.decrypt(&sealed, &aad)?;
            secrets.push((meta, value));
        }
        Ok(secrets)
    }

    /// What [`Vault::rotate`] would do now: next DEK version, how many
    /// values it re-encrypts, who keeps and who loses access. Needs no key
    /// and writes nothing.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`] for an unknown environment.
    pub fn rotation_plan(&self, env: EnvironmentId) -> Result<Rotation, VaultError> {
        rotation_plan(&self.conn, self.id, env)
    }

    /// Rotates the DEK of an environment in one transaction (F08 4): a new
    /// DEK version wrapped for every active recipient, every value
    /// (current, removed, in history) re-encrypted with it, older versions
    /// retired and their envelopes deleted, so a revoked recipient loses
    /// access here. Names, versions, history and times stay; the
    /// [`revision`](Vault::revision) is incremented once.
    ///
    /// # Errors
    /// [`VaultError::EnvironmentNotFound`], [`VaultError::NoRecipients`] if
    /// no recipient is active, [`VaultError::Key`] (`Unwrap`) if `key`
    /// cannot open a DEK version in use, [`VaultError::Secret`] (`Decrypt`)
    /// for a damaged value. Nothing is written on error.
    pub fn rotate(
        &mut self,
        env: EnvironmentId,
        key: &impl Unwrapper,
    ) -> Result<Rotation, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let plan = rotation_plan(&tx, self.id, env)?;
        if plan.recipients.is_empty() {
            return Err(VaultError::NoRecipients);
        }
        let project = environment_project(&tx, env)?;

        // Every DEK version a value uses, opened before the first write.
        let mut deks = HashMap::new();
        let used = {
            let mut statement = tx.prepare(
                "SELECT dek_version FROM secrets WHERE environment_id = ?1
                 UNION
                 SELECT v.dek_version FROM secret_versions v
                   JOIN secrets s ON s.key_id = v.key_id
                  WHERE s.environment_id = ?1",
            )?;
            statement
                .query_map([env], |row| row.get(0))?
                .collect::<Result<Vec<u32>, _>>()?
        };
        for version in used.into_iter().chain([plan.from]) {
            if let Entry::Vacant(entry) = deks.entry(version) {
                entry.insert(dek_at(&tx, env, version, key)?);
            }
        }

        tx.execute(
            "UPDATE environment_deks SET retired_at = CURRENT_TIMESTAMP
              WHERE environment_id = ?1 AND retired_at IS NULL",
            [env],
        )?;
        tx.execute(
            "INSERT INTO environment_deks (environment_id, version) VALUES (?1, ?2)",
            params![env, plan.to],
        )?;
        let dek = Dek::generate()?;
        for recipient in &plan.recipients {
            store_wrap(&tx, env, plan.to, &dek, recipient.id, &recipient.public_key)?;
        }

        let sealed = {
            let mut statement = tx.prepare(
                "SELECT 0, key_id, version, format_version, dek_version, nonce, ciphertext
                   FROM secrets WHERE environment_id = ?1
                 UNION ALL
                 SELECT 1, v.key_id, v.version, v.format_version, v.dek_version, v.nonce,
                        v.ciphertext
                   FROM secret_versions v JOIN secrets s ON s.key_id = v.key_id
                  WHERE s.environment_id = ?1",
            )?;
            statement
                .query_map([env], |row| {
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, KeyId>(1)?,
                        row.get::<_, u32>(2)?,
                        row.get::<_, u32>(3)?,
                        row.get::<_, u32>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, Vec<u8>>(6)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?
        };
        for (history, key_id, version, format_version, dek_version, nonce, ciphertext) in sealed {
            let old = EncryptedValue {
                nonce: nonce.try_into().map_err(|_| SecretError::Decrypt)?,
                ciphertext,
            };
            let aad = Aad {
                format_version,
                vault: self.id,
                project,
                environment: env,
                key: key_id,
                dek_version,
                version,
            };
            let old_dek = deks.get(&dek_version).ok_or(SecretError::Decrypt)?;
            let value = old_dek.decrypt(&old, &aad)?;
            let aad = Aad {
                format_version: FORMAT_VERSION,
                dek_version: plan.to,
                ..aad
            };
            let new = dek.encrypt(&value, &aad)?;
            let sql = if history {
                "UPDATE secret_versions SET format_version = ?3, dek_version = ?4, nonce = ?5,
                        ciphertext = ?6
                  WHERE key_id = ?1 AND version = ?2"
            } else {
                "UPDATE secrets SET format_version = ?3, dek_version = ?4, nonce = ?5,
                        ciphertext = ?6
                  WHERE key_id = ?1 AND version = ?2"
            };
            tx.execute(
                sql,
                params![
                    key_id,
                    version,
                    FORMAT_VERSION,
                    plan.to,
                    &new.nonce[..],
                    new.ciphertext
                ],
            )?;
        }

        tx.execute(
            "DELETE FROM dek_wraps WHERE environment_id = ?1 AND dek_version <> ?2",
            params![env, plan.to],
        )?;
        bump_revision(&tx, env)?;
        tx.commit()?;
        Ok(plan)
    }

    /// Writes many secrets in one transaction: all or nothing. A name that
    /// already exists gets a new version (the old value goes to history).
    /// Increments the [`revision`](Vault::revision) once. Returns the
    /// outcomes in input order.
    ///
    /// # Errors
    /// [`VaultError::DuplicateName`] if a name appears twice in `entries`,
    /// [`VaultError::EnvironmentNotFound`], [`VaultError::Key`] (`Unwrap`) for
    /// a wrong key. Nothing is written on error.
    pub fn import(
        &mut self,
        env: EnvironmentId,
        entries: &[(VarName, SecretValue)],
        key: &impl Unwrapper,
    ) -> Result<Vec<SetOutcome>, VaultError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active = active_dek(&tx, env, key)?;
        let mut seen = HashSet::new();
        let mut outcomes = Vec::with_capacity(entries.len());
        for (name, value) in entries {
            if !seen.insert(name) {
                return Err(VaultError::DuplicateName(name.clone()));
            }
            let existing = current(&tx, env, name)?;
            outcomes.push(write_value(
                &tx,
                self.id,
                env,
                name,
                existing,
                value,
                &active,
                Operation::Import,
            )?);
        }
        if !outcomes.is_empty() {
            bump_revision(&tx, env)?;
        }
        tx.commit()?;
        Ok(outcomes)
    }
}

/// The active DEK of an environment, unwrapped with the caller's key.
struct ActiveDek {
    project: ProjectId,
    version: u32,
    dek: Dek,
}

/// The row of a secret by name, including a soft-deleted one.
struct Current {
    key_id: KeyId,
    version: u32,
    deleted: bool,
}

/// [`Vault::rotation_plan`] on any connection (also inside the rotation's
/// transaction).
fn rotation_plan(
    conn: &Connection,
    vault: VaultId,
    env: EnvironmentId,
) -> Result<Rotation, VaultError> {
    let from: u32 = conn
        .query_row(
            "SELECT version FROM environment_deks
              WHERE environment_id = ?1 AND retired_at IS NULL",
            [env],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(VaultError::EnvironmentNotFound)?;
    let values: i64 = conn.query_row(
        "SELECT (SELECT count(*) FROM secrets WHERE environment_id = ?1)
              + (SELECT count(*) FROM secret_versions v JOIN secrets s ON s.key_id = v.key_id
                  WHERE s.environment_id = ?1)",
        [env],
        |row| row.get(0),
    )?;
    let recipients = {
        let mut statement = conn.prepare(&format!(
            "SELECT {RECIPIENT_COLUMNS} FROM recipients r
              WHERE r.vault_id = ?1 AND r.revoked_at IS NULL ORDER BY r.rowid"
        ))?;
        statement
            .query_map([vault], recipient_from_row)?
            .collect::<Result<Vec<_>, _>>()?
    };
    let cut_off = {
        let mut statement = conn.prepare(&format!(
            "SELECT {RECIPIENT_COLUMNS} FROM recipients r
              WHERE r.revoked_at IS NOT NULL
                AND EXISTS (SELECT 1 FROM dek_wraps w
                             WHERE w.environment_id = ?1 AND w.recipient_id = r.id)
              ORDER BY r.rowid"
        ))?;
        statement
            .query_map([env], recipient_from_row)?
            .collect::<Result<Vec<_>, _>>()?
    };
    Ok(Rotation {
        environment: env,
        from,
        to: from + 1,
        values: usize::try_from(values).map_err(|_| VaultError::UnsupportedSchema)?,
        recipients,
        cut_off,
    })
}

/// Loads and unwraps the active DEK. Fails before any write for a wrong key
/// ([`KeyError::Unwrap`]) or an unknown environment
/// ([`VaultError::EnvironmentNotFound`]).
fn active_dek(
    conn: &Connection,
    env: EnvironmentId,
    key: &impl Unwrapper,
) -> Result<ActiveDek, VaultError> {
    let (project, version): (ProjectId, u32) = conn
        .query_row(
            "SELECT e.project_id, d.version
               FROM environments e
               JOIN environment_deks d ON d.environment_id = e.id AND d.retired_at IS NULL
              WHERE e.id = ?1",
            [env],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(VaultError::EnvironmentNotFound)?;
    let dek = dek_at(conn, env, version, key)?;
    Ok(ActiveDek {
        project,
        version,
        dek,
    })
}

/// Unwraps a specific (possibly retired) DEK version of an environment with
/// the caller's own envelope, found by its public key.
///
/// No envelope for this key is [`KeyError::Unwrap`], the same as a key
/// that fails to open one, so a stranger cannot tell the two apart.
fn dek_at(
    conn: &Connection,
    env: EnvironmentId,
    version: u32,
    key: &impl Unwrapper,
) -> Result<Dek, VaultError> {
    let wrapped: Vec<u8> = conn
        .query_row(
            "SELECT w.wrapped
               FROM dek_wraps w
               JOIN recipients r ON r.id = w.recipient_id
              WHERE w.environment_id = ?1 AND w.dek_version = ?2 AND r.public_key = ?3",
            params![env, version, key.public()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(KeyError::Unwrap)?;
    Ok(Dek::unwrap(&WrappedDek::from_bytes(wrapped), key)?)
}

/// Wraps `dek` for one recipient and stores the envelope.
fn store_wrap(
    conn: &Connection,
    env: EnvironmentId,
    dek_version: u32,
    dek: &Dek,
    recipient: RecipientId,
    public_key: &PublicKey,
) -> Result<(), VaultError> {
    let wrapped = dek.wrap(&[public_key])?;
    conn.execute(
        "INSERT INTO dek_wraps (environment_id, dek_version, recipient_id, wrapped)
         VALUES (?1, ?2, ?3, ?4)",
        params![env, dek_version, recipient, wrapped.as_bytes()],
    )?;
    Ok(())
}

/// Role of `account` in `vault`, `None` if it is not a member.
fn member_role(
    conn: &Connection,
    vault: VaultId,
    account: AccountId,
) -> Result<Option<Role>, VaultError> {
    Ok(conn
        .query_row(
            "SELECT role FROM members WHERE vault_id = ?1 AND account_id = ?2",
            params![vault, account],
            |row| row.get(0),
        )
        .optional()?)
}

fn recipient_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Recipient> {
    Ok(Recipient {
        id: row.get(0)?,
        kind: row.get(1)?,
        account: row.get(5)?,
        label: row.get(2)?,
        public_key: row.get(3)?,
        revoked: row.get(4)?,
    })
}

/// A DEK version (`d`) still in use: it has envelopes. A rotation deletes
/// the envelopes of the versions it retires, and nothing refers to those.
const DEK_IN_USE: &str = "EXISTS (SELECT 1 FROM dek_wraps w
                 WHERE w.environment_id = d.environment_id AND w.dek_version = d.version)";

const RECIPIENT_COLUMNS: &str =
    "r.id, r.kind, r.label, r.public_key, r.revoked_at IS NOT NULL, r.account_id";

/// Columns read by [`meta_from_row`], always first in the `SELECT`.
const META_COLUMNS: &str = "name, key_id, version, inject, updated_at";

/// The outer `Result` is SQLite's, the inner one rejects a stored name that
/// is not a valid [`VarName`].
fn meta_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SecretMeta, VaultError>> {
    let name: String = row.get(0)?;
    let (key_id, version, inject, updated_at) =
        (row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?);
    Ok(VarName::parse(&name)
        .map(|name| SecretMeta {
            name,
            key_id,
            version,
            inject,
            updated_at,
        })
        .map_err(VaultError::from))
}

/// [`VaultError::EnvironmentNotFound`] unless the environment exists.
/// Longest project or environment name (F03).
const MAX_LABEL_LEN: usize = 64;

/// F03 name rules for projects and environments: 1 to 64 characters
/// `[A-Za-z0-9._-]`, the first a letter or a digit (not a flag, not a path).
fn check_name(name: &str) -> Result<(), VaultError> {
    let valid = name.len() <= MAX_LABEL_LEN
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(())
    } else {
        Err(VaultError::InvalidName)
    }
}

/// Whether another project of the vault has this name in any case. Names
/// are ASCII (see [`check_name`]), so SQLite's ASCII `lower` is enough.
fn project_name_taken(
    conn: &Connection,
    vault: VaultId,
    name: &str,
    except: Option<ProjectId>,
) -> Result<bool, VaultError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM projects
              WHERE vault_id = ?1 AND lower(name) = lower(?2) AND id IS NOT ?3",
            params![vault, name, except],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Whether another environment of the project has this name in any case.
fn environment_name_taken(
    conn: &Connection,
    project: ProjectId,
    name: &str,
    except: Option<EnvironmentId>,
) -> Result<bool, VaultError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM environments
              WHERE project_id = ?1 AND lower(name) = lower(?2) AND id IS NOT ?3",
            params![project, name, except],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn insert_project(conn: &Connection, vault: VaultId, name: &str) -> Result<ProjectId, VaultError> {
    check_name(name)?;
    if project_name_taken(conn, vault, name, None)? {
        return Err(VaultError::ProjectNameTaken);
    }
    let id = ProjectId::new();
    conn.execute(
        "INSERT INTO projects (id, vault_id, name) VALUES (?1, ?2, ?3)",
        params![id, vault, name],
    )
    .map_err(|error| unique_as(error, VaultError::ProjectNameTaken))?;
    Ok(id)
}

/// Inserts the environment row; `prod` starts protected (policy as data).
fn insert_environment(
    conn: &Connection,
    project: ProjectId,
    name: &str,
    kind: EnvKind,
) -> Result<EnvironmentId, VaultError> {
    check_name(name)?;
    if environment_name_taken(conn, project, name, None)? {
        return Err(VaultError::EnvironmentNameTaken);
    }
    let id = EnvironmentId::new();
    conn.execute(
        "INSERT INTO environments (id, project_id, name, kind, protected)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, project, name, kind.as_str(), kind == EnvKind::Prod],
    )
    .map_err(|error| unique_as(error, VaultError::EnvironmentNameTaken))?;
    Ok(id)
}

fn ensure_project(conn: &Connection, vault: VaultId, project: ProjectId) -> Result<(), VaultError> {
    conn.query_row(
        "SELECT 1 FROM projects WHERE id = ?1 AND vault_id = ?2",
        params![project, vault],
        |_| Ok(()),
    )
    .optional()?
    .ok_or(VaultError::ProjectNotFound)
}

/// The project of an environment; [`VaultError::EnvironmentNotFound`] if
/// there is no such environment.
fn environment_project(conn: &Connection, env: EnvironmentId) -> Result<ProjectId, VaultError> {
    conn.query_row(
        "SELECT project_id FROM environments WHERE id = ?1",
        [env],
        |row| row.get(0),
    )
    .optional()?
    .ok_or(VaultError::EnvironmentNotFound)
}

fn ensure_environment(conn: &Connection, env: EnvironmentId) -> Result<(), VaultError> {
    conn.query_row(
        "SELECT 1 FROM environments WHERE id = ?1",
        [env],
        |_| Ok(()),
    )
    .optional()?
    .ok_or(VaultError::EnvironmentNotFound)
}

fn current(
    conn: &Connection,
    env: EnvironmentId,
    name: &VarName,
) -> Result<Option<Current>, VaultError> {
    Ok(conn
        .query_row(
            "SELECT key_id, version, deleted_at IS NOT NULL FROM secrets
              WHERE environment_id = ?1 AND name = ?2",
            params![env, name.as_str()],
            |row| {
                Ok(Current {
                    key_id: row.get(0)?,
                    version: row.get(1)?,
                    deleted: row.get(2)?,
                })
            },
        )
        .optional()?)
}

/// `version, created_at, operation, restored_version` starting at column
/// `first`.
fn version_meta(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<VersionMeta> {
    let operation: String = row.get(first + 2)?;
    Ok(VersionMeta {
        version: row.get(first)?,
        created_at: row.get(first + 1)?,
        operation: Operation::from_columns(&operation, row.get(first + 3)?)?,
    })
}

/// Schema 1 or 2 -> current in one transaction; re-checks the version inside
/// it, so a concurrent upgrade by another process is not applied twice.
fn upgrade(conn: &mut Connection) -> Result<(), VaultError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version == 1 {
        tx.execute_batch(UPGRADE_TO_2)?;
    }
    if version <= 2 {
        tx.execute_batch(UPGRADE_TO_3)?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

/// Brings back a removed secret and records [`Event::Restore`].
fn bring_back(
    conn: &Connection,
    env: EnvironmentId,
    name: &VarName,
    key_id: KeyId,
) -> Result<(), VaultError> {
    conn.execute(
        "UPDATE secrets SET deleted_at = NULL WHERE key_id = ?1",
        [key_id],
    )?;
    record_event(conn, env, name, &Event::Restore)
}

/// Writes the newest previous value as a new version; returns `(new
/// version, restored version)`.
fn undo_value(
    conn: &Connection,
    vault: VaultId,
    env: EnvironmentId,
    name: &VarName,
    current: Current,
    active: &ActiveDek,
    key: &impl Unwrapper,
) -> Result<(u32, u32), VaultError> {
    let restored = conn
        .query_row(
            "SELECT max(version) FROM secret_versions WHERE key_id = ?1",
            [current.key_id],
            |row| row.get::<_, Option<u32>>(0),
        )?
        .ok_or(VaultError::NothingToUndo)?;
    let version = write_from_history(conn, vault, env, name, current, restored, active, key)?;
    Ok((version, restored))
}

/// Records an [`Event`] of the secret now called `name`, at its current
/// version.
fn record_event(
    conn: &Connection,
    env: EnvironmentId,
    name: &VarName,
    event: &Event,
) -> Result<(), VaultError> {
    let (kind, from, to) = match event {
        Event::Rename { from, to } => ("rename", Some(from.as_str()), Some(to.as_str())),
        Event::Remove => ("remove", None, None),
        Event::Restore => ("restore", None, None),
    };
    conn.execute(
        "INSERT INTO secret_events (key_id, after_version, kind, from_name, to_name)
         SELECT key_id, version, ?3, ?4, ?5 FROM secrets
          WHERE environment_id = ?1 AND name = ?2",
        params![env, name.as_str(), kind, from, to],
    )?;
    Ok(())
}

fn bump_revision(conn: &Connection, env: EnvironmentId) -> Result<(), VaultError> {
    conn.execute(
        "UPDATE environments SET revision = revision + 1 WHERE id = ?1",
        [env],
    )?;
    Ok(())
}

/// Writes `value` as the next version of a secret (or version 1 of a new one)
/// with the active DEK: archives the current value, trims the history to
/// [`HISTORY_LIMIT`] and clears a soft delete. Does not touch the revision:
/// each caller increments it once per operation.
/// Decrypts `version` from the history (with its own DEK version and
/// AAD) and writes it as a new version, recorded as an undo of it.
/// Returns the new version; the caller bumps the revision and commits.
#[allow(clippy::too_many_arguments)] // private; mirrors `write_value`
fn write_from_history(
    tx: &Connection,
    vault: VaultId,
    env: EnvironmentId,
    name: &VarName,
    current: Current,
    version: u32,
    active: &ActiveDek,
    key: &impl Unwrapper,
) -> Result<u32, VaultError> {
    let (format_version, dek_version, nonce, ciphertext) = tx
        .query_row(
            "SELECT format_version, dek_version, nonce, ciphertext
               FROM secret_versions WHERE key_id = ?1 AND version = ?2",
            params![current.key_id, version],
            |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?
        .ok_or(VaultError::VersionNotFound)?;

    let old_dek;
    let dek = if dek_version == active.version {
        &active.dek
    } else {
        old_dek = dek_at(tx, env, dek_version, key)?;
        &old_dek
    };
    let sealed = EncryptedValue {
        nonce: nonce.try_into().map_err(|_| SecretError::Decrypt)?,
        ciphertext,
    };
    let aad = Aad {
        format_version,
        vault,
        project: active.project,
        environment: env,
        key: current.key_id,
        dek_version,
        version,
    };
    let restored = dek.decrypt(&sealed, &aad)?;
    let outcome = write_value(
        tx,
        vault,
        env,
        name,
        Some(current),
        &restored,
        active,
        Operation::Undo { restored: version },
    )?;
    Ok(outcome.version)
}

// Private; every argument is a different part of the row being written.
#[allow(clippy::too_many_arguments)]
fn write_value(
    conn: &Connection,
    vault: VaultId,
    env: EnvironmentId,
    name: &VarName,
    existing: Option<Current>,
    value: &SecretValue,
    active: &ActiveDek,
    operation: Operation,
) -> Result<SetOutcome, VaultError> {
    let (operation, restored_version) = operation.to_columns();
    let (key_id, version) = match &existing {
        Some(current) => (current.key_id, current.version + 1),
        None => (KeyId::new(), 1),
    };
    let aad = Aad {
        format_version: FORMAT_VERSION,
        vault,
        project: active.project,
        environment: env,
        key: key_id,
        dek_version: active.version,
        version,
    };
    let sealed = active.dek.encrypt(value, &aad)?;

    if existing.is_some() {
        conn.execute(
            "INSERT INTO secret_versions
                 (key_id, version, format_version, dek_version, nonce, ciphertext, created_at,
                  operation, restored_version)
             SELECT key_id, version, format_version, dek_version, nonce, ciphertext, updated_at,
                    operation, restored_version
               FROM secrets WHERE key_id = ?1",
            [key_id],
        )?;
        conn.execute(
            "DELETE FROM secret_versions
              WHERE key_id = ?1
                AND version NOT IN (SELECT version FROM secret_versions WHERE key_id = ?1
                                     ORDER BY version DESC LIMIT ?2)",
            params![key_id, HISTORY_LIMIT as i64],
        )?;
        conn.execute(
            "UPDATE secrets SET
                 format_version = ?2, dek_version = ?3, version = ?4,
                 nonce = ?5, ciphertext = ?6,
                 operation = ?7, restored_version = ?8,
                 updated_at = CURRENT_TIMESTAMP, deleted_at = NULL
              WHERE key_id = ?1",
            params![
                key_id,
                FORMAT_VERSION,
                active.version,
                version,
                &sealed.nonce[..],
                sealed.ciphertext,
                operation,
                restored_version
            ],
        )?;
    } else {
        conn.execute(
            "INSERT INTO secrets
                 (key_id, environment_id, name, format_version, dek_version, version, nonce, ciphertext,
                  operation, restored_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                key_id,
                env,
                name.as_str(),
                FORMAT_VERSION,
                active.version,
                version,
                &sealed.nonce[..],
                sealed.ciphertext,
                operation,
                restored_version
            ],
        )?;
    }
    Ok(SetOutcome { key_id, version })
}

/// Opens an existing file (never creates one) with foreign keys enforced.
fn connect(path: &Path) -> Result<Connection, VaultError> {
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
