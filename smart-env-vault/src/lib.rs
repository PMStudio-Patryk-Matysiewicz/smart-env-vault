//! Client-side encrypted secret store for `smart-env`.
//!
//! Key model (ADR-001):
//!
//! ```text
//! DeviceKey (X25519, keychain) ──┐
//!                                ├─ wrap ──> Dek per environment ── AES-256-GCM + Aad ──> secret values
//! RecoveryKey ───────────────────┘
//! ```
//!
//! Entry point: [`Vault`]. The database holds only ciphertext and wrapped keys.
#![forbid(unsafe_code)]

mod backup;
mod data;
mod dek;
mod device;
mod error;
mod ids;
mod recovery;
mod secret;
mod store;
mod vault;

pub use backup::{BACKUP_FORMAT, Backup, BackupSummary, EnvironmentDiff, Presence, VariableDiff};
pub use data::{
    AuditEntry, AuditEvent, AuditOutcome, AuditQuery, DataPaths, DataPathsError, SentSecret,
    StateStore, SyncDestination, TrustDecision, VarConsent,
};
pub use dek::{Dek, Unwrapper, WrappedDek};
pub use device::{DeviceKey, PublicKey, SigningPublicKey};
pub use error::KeyError;
pub use ids::{AccountId, EnvironmentId, IdParseError, KeyId, ProjectId, RecipientId, VaultId};
pub use recovery::RecoveryKey;
pub use secret::{
    Aad, EncryptedValue, FORMAT_VERSION, MAX_NAME_LEN, MAX_VALUE_LEN, SecretError, SecretValue,
    VarName,
};
pub use store::{KernelKeyringStore, KeyStore, KeychainStore, MemoryStore, PassphraseFileStore};
pub use vault::{
    Access, EnvKind, EnvironmentInfo, Event, EventMeta, HISTORY_LIMIT, HistoryEntry, Inject,
    Member, NewEnvironment, Operation, ProjectInfo, Recipient, RecipientKind, Role, Rotation,
    SecretMeta, SetOutcome, Timeline, Undone, Vault, VaultError, VersionMeta,
};
