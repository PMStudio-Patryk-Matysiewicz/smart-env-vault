//! `smart-env sync github [--dry-run] [--prune]`: sends the environment's
//! values to the provider's secret store, one way only
//! ([[Plany/sync github - Plan wdrożenia]], F12, ADR-011).
//!
//! Differences are computed from names and versions recorded in `state.db`;
//! a value is never read from the provider and never printed. The
//! destination comes from `smart-env.toml`, which anyone with write access
//! to the repository can change, so it counts only while the file is
//! allowed (`smart-env allow`), also with `--yes`.

use std::collections::BTreeMap;
use std::io::Write;

use smart_env_vault::{SecretValue, SyncDestination, VarName};

use crate::cli::ProviderArg;
use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// A provider's secret store. Write-only: there is no way to ask it for a
/// value.
pub trait SyncTarget {
    /// Names of the secrets at `destination`, as the provider writes them.
    ///
    /// # Errors
    /// [`SyncError`].
    fn names(&self, destination: &SyncDestination) -> Result<Vec<String>, SyncError>;
    /// Creates or overwrites one secret.
    ///
    /// # Errors
    /// [`SyncError`].
    fn put(
        &self,
        destination: &SyncDestination,
        name: &VarName,
        value: &SecretValue,
    ) -> Result<(), SyncError>;
    /// Deletes one secret.
    ///
    /// # Errors
    /// [`SyncError`].
    fn delete(&self, destination: &SyncDestination, name: &str) -> Result<(), SyncError>;
}

/// Why the provider did not do what was asked. Never carries a response
/// body or a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// The user has no token for the provider.
    NoToken,
    /// The token was not accepted (401).
    Unauthorized,
    /// The token may not do this (403).
    Forbidden,
    /// No such repository or environment, or the token cannot see it (404).
    NotFound,
    /// The repository was renamed or moved (3xx); redirects are not followed.
    Moved,
    /// The provider could not be reached.
    Network,
    /// The response was not what the API documents.
    InvalidResponse,
    /// Any other HTTP status.
    Status(u16),
}

/// `[sync.github]` of `smart-env.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubSync {
    /// `owner/name`.
    pub repository: String,
    /// Environment in the vault to environment on GitHub.
    pub environments: BTreeMap<String, String>,
    /// The one environment in the vault whose variables become secrets of
    /// the whole repository.
    pub repository_secrets: Option<String>,
}

/// What is wrong with `[sync.github]`. Carries key names, never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncConfigError {
    /// The file is not valid TOML.
    Syntax,
    /// No `repository`.
    MissingRepository,
    /// A key smart-env does not know (possibly a pasted token).
    UnknownKey(String),
    /// A known key has the wrong type or an invalid value.
    InvalidValue(&'static str),
    /// Two environments of the vault would overwrite each other on GitHub,
    /// or one is sent to two places.
    Ambiguous,
}

impl GitHubSync {
    /// Reads `[sync.github]` from the text of `smart-env.toml`; `None` when
    /// there is no such table.
    ///
    /// # Errors
    /// [`SyncConfigError`].
    pub fn parse(text: &str) -> Result<Option<Self>, SyncConfigError> {
        let _ = text;
        todo!("GitHubSync::parse")
    }

    /// Where the vault environment `environment` is sent; `None` when it is
    /// not configured.
    pub fn destination(&self, environment: &str) -> Option<SyncDestination> {
        let _ = environment;
        todo!("GitHubSync::destination")
    }
}

/// Flags of `sync`.
pub(crate) struct Options {
    /// Which provider.
    pub provider: ProviderArg,
    /// `--dry-run`: only show the differences.
    pub dry_run: bool,
    /// `--prune`: delete what smart-env sent and the vault no longer has.
    pub prune: bool,
}

/// Runs `sync` for the environment chosen by `env`.
pub(crate) fn sync(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    options: Options,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx.github, interaction, json, env, out);
    let _ = (options.provider, options.dry_run, options.prune);
    todo!("sync")
}
