//! `smart-env sync github [--dry-run] [--prune]`: sends the environment's
//! values to the provider's secret store, one way only
//! ([[Plany/sync github - Plan wdrożenia]], F12, ADR-011).
//!
//! Differences are computed from names and versions recorded in `state.db`;
//! a value is never read from the provider and never printed. The
//! destination comes from `smart-env.toml`, which anyone with write access
//! to the repository can change, so it counts only while the file is
//! allowed (`smart-env allow`), also with `--yes`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use serde_json::{Value, json};
use smart_env_vault::{
    Access, SecretMeta, SecretValue, SentSecret, StateStore, SyncDestination, TrustDecision,
    VarName, Vault,
};
use toml_edit::{DocumentMut, Item};

use crate::audit::Trail;
use crate::cli::ProviderArg;
use crate::env_ref::is_valid_part;
use crate::export::environment_proxied;
use crate::hook::Found;
use crate::keys::{device_key, no_data_directory};
use crate::target::{self, Target, no_current_directory};
use crate::trust::state_error;
use crate::variables::{count, print_json};
use crate::{CliError, Context, EnvRef, Exit, Interaction, ProjectFile};

/// Name of the provider in `[sync.*]`, `state.db` and `--json`.
const GITHUB: &str = "github";

/// GitHub refuses secrets over 48 KB.
const MAX_GITHUB_VALUE: usize = 48 * 1024;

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
        let doc: DocumentMut = text.parse().map_err(|_| SyncConfigError::Syntax)?;
        let Some(section) = doc.get("sync").and_then(|sync| sync.get(GITHUB)) else {
            return Ok(None);
        };
        let section = section
            .as_table_like()
            .ok_or(SyncConfigError::InvalidValue(GITHUB))?;

        let (mut repository, mut environments, mut repository_secrets) =
            (None, BTreeMap::new(), None);
        for (key, item) in section.iter() {
            match key {
                "repository" => {
                    let name = item.as_str().filter(|name| is_repository(name));
                    repository = Some(
                        name.ok_or(SyncConfigError::InvalidValue("repository"))?
                            .to_owned(),
                    );
                }
                "environments" => {
                    environments = environment_names(item)
                        .ok_or(SyncConfigError::InvalidValue("environments"))?;
                }
                "repository_secrets" => {
                    let name = item.as_str().filter(|name| is_valid_part(name));
                    repository_secrets = Some(
                        name.ok_or(SyncConfigError::InvalidValue("repository_secrets"))?
                            .to_owned(),
                    );
                }
                other => return Err(SyncConfigError::UnknownKey(other.to_owned())),
            }
        }

        // GitHub compares environment names without case.
        let places: BTreeSet<String> = environments
            .values()
            .map(|name: &String| name.to_lowercase())
            .collect();
        let sent_twice = repository_secrets
            .as_ref()
            .is_some_and(|name| environments.contains_key(name));
        if places.len() < environments.len() || sent_twice {
            return Err(SyncConfigError::Ambiguous);
        }
        Ok(Some(Self {
            repository: repository.ok_or(SyncConfigError::MissingRepository)?,
            environments,
            repository_secrets,
        }))
    }

    /// Where the vault environment `environment` is sent; `None` when it is
    /// not configured.
    pub fn destination(&self, environment: &str) -> Option<SyncDestination> {
        let place = match self.environments.get(environment) {
            Some(name) => Some(name.clone()),
            None if self.repository_secrets.as_deref() == Some(environment) => None,
            None => return None,
        };
        Some(SyncDestination {
            provider: GITHUB.to_owned(),
            repository: self.repository.clone(),
            environment: place,
        })
    }

    /// Every environment of the vault the section names, sorted.
    fn configured(&self) -> BTreeSet<&str> {
        self.environments
            .keys()
            .chain(&self.repository_secrets)
            .map(String::as_str)
            .collect()
    }
}

/// `owner/name` with the characters GitHub allows; the name becomes a part
/// of the request path.
fn is_repository(text: &str) -> bool {
    let allowed = |text: &str, extra: &[u8]| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
    };
    text.split_once('/').is_some_and(|(owner, name)| {
        allowed(owner, b"-_") && allowed(name, b"-_.") && !matches!(name, "." | "..")
    })
}

/// `{ vault environment = "GitHub environment" }`.
fn environment_names(item: &Item) -> Option<BTreeMap<String, String>> {
    item.as_table_like()?
        .iter()
        .map(|(name, item)| {
            let place = item
                .as_str()
                .filter(|place| !place.trim().is_empty() && !place.contains(char::is_control))?;
            is_valid_part(name).then(|| (name.to_owned(), place.to_owned()))
        })
        .collect()
}

// --- differences ---

/// What `sync` does with one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// Not at the provider.
    Added,
    /// Sent from here at another version.
    Changed,
    /// Another variable was sent from here under this name.
    Replaced,
    /// At the provider, but not sent from this device.
    Overwritten,
    /// Sent from here, no longer in the vault.
    Removed,
    /// Sent from here at this version.
    Unchanged,
    /// The provider does not accept the name.
    Skipped,
}

impl Change {
    fn is_sent(self) -> bool {
        matches!(
            self,
            Self::Added | Self::Changed | Self::Replaced | Self::Overwritten
        )
    }

    fn code(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Changed | Self::Replaced => "changed",
            Self::Overwritten => "overwritten",
            Self::Removed => "removed",
            Self::Unchanged => "unchanged",
            Self::Skipped => "skipped",
        }
    }
}

/// One name of the environment or of an earlier sync.
struct Variable {
    name: String,
    change: Change,
    /// Version sent earlier.
    from: Option<u32>,
    /// Version in the vault.
    to: Option<u32>,
}

/// Compares the environment (`live`) with what this device sent and with
/// the names at the provider, by identity and version; sorted by name.
///
/// # Errors
/// Two names GitHub cannot tell apart.
fn compare(
    live: &[SecretMeta],
    sent: &[SentSecret],
    at_provider: &BTreeSet<String>,
) -> Result<Vec<Variable>, (String, String)> {
    let sent: BTreeMap<String, &SentSecret> = sent
        .iter()
        .map(|secret| (github_name(&secret.name), secret))
        .collect();
    let mut names: BTreeMap<String, &str> = BTreeMap::new();
    let mut variables = Vec::new();
    for meta in live {
        let stored_as = github_name(&meta.name);
        let name = meta.name.as_str();
        if stored_as.starts_with("GITHUB_") {
            variables.push(Variable {
                name: name.to_owned(),
                change: Change::Skipped,
                from: None,
                to: Some(meta.version),
            });
            continue;
        }
        let before = sent
            .get(&stored_as)
            .filter(|_| at_provider.contains(&stored_as));
        let change = match before {
            None if at_provider.contains(&stored_as) => Change::Overwritten,
            None => Change::Added,
            Some(before) if before.key_id != meta.key_id => Change::Replaced,
            Some(before) if before.version != meta.version => Change::Changed,
            Some(_) => Change::Unchanged,
        };
        variables.push(Variable {
            name: name.to_owned(),
            change,
            from: before.map(|before| before.version),
            to: Some(meta.version),
        });
        if let Some(other) = names.insert(stored_as, name) {
            return Err((other.to_owned(), name.to_owned()));
        }
    }
    for (stored_as, secret) in &sent {
        if !names.contains_key(stored_as) && at_provider.contains(stored_as) {
            variables.push(Variable {
                name: stored_as.clone(),
                change: Change::Removed,
                from: Some(secret.version),
                to: None,
            });
        }
    }
    variables.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(variables)
}

/// GitHub keeps names in upper case. Records in `state.db` use this form
/// too, so renaming `db_url` to `DB_URL` does not leave two of them.
fn github_name(name: &VarName) -> String {
    name.as_str().to_ascii_uppercase()
}

// --- sync ---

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
///
/// Every refusal comes before the first write. Each variable is recorded
/// right after it was sent, so after a failure the next run sends the rest.
pub(crate) fn sync(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    options: Options,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let provider = match options.provider {
        ProviderArg::Github => ctx.github,
    };
    let (vault, target) = target::resolve(ctx, env)?;
    if !options.dry_run {
        trail.begin("sync github", Some(&target), Vec::new());
    }
    if target.environment.access == Access::Proxied {
        return Err(environment_proxied(&target));
    }
    let state = ctx
        .data
        .as_ref()
        .ok_or_else(no_data_directory)?
        .state()
        .map_err(state_error)?;
    let destination = destination(ctx, &state, &target)?;
    let place = place(&destination);
    trail.detail(place.clone());
    let failed = |error| provider_error(error, &place, None);

    let at_provider: BTreeSet<String> = provider
        .names(&destination)
        .map_err(failed)?
        .into_iter()
        .map(|name| name.to_ascii_uppercase())
        .collect();
    let live = vault.list(target.environment.id)?;
    let sent = state.sent(&destination).map_err(state_error)?;
    let variables =
        compare(&live, &sent, &at_provider).map_err(|(one, other)| name_conflict(&one, &other))?;

    let to_send = variables.iter().filter(|v| v.change.is_sent()).count();
    let removed = variables
        .iter()
        .filter(|v| v.change == Change::Removed)
        .count();
    let to_delete = if options.prune { removed } else { 0 };
    let nothing = to_send + to_delete == 0;
    let report = |status: &str, sent: usize, deleted: usize| {
        json!({
            "status": status,
            "environment": target.label(),
            "provider": destination.provider,
            "repository": destination.repository,
            "github_environment": destination.environment,
            "variables": variables.iter().map(variable_json).collect::<Vec<_>>(),
            "sent": sent,
            "deleted": deleted,
        })
    };

    if !json {
        for warning in &target.warnings {
            let _ = writeln!(out, "! {warning}");
        }
        let quiet = variables.iter().all(|v| v.change == Change::Unchanged);
        if options.dry_run || !quiet {
            print_changes(out, &target, &place, &variables, options.prune);
        }
    }
    if options.dry_run {
        if json {
            print_json(out, report("dry_run", 0, 0));
        }
        return Ok(Exit::Success);
    }

    // Deleted at the provider by someone else: whatever appears there under
    // this name later is not ours to prune.
    for secret in &sent {
        let name = github_name(&secret.name);
        if !at_provider.contains(&name) {
            state
                .forget_sent(&destination, &secret.name)
                .map_err(state_error)?;
        }
    }

    if nothing {
        if json {
            print_json(out, report("unchanged", 0, 0));
        } else if removed > 0 {
            let _ = writeln!(out, "✓ Nothing to send to {place}");
        } else {
            let _ = writeln!(out, "✓ Nothing to send: {place} is up to date");
        }
        return Ok(Exit::Success);
    }

    confirm(ctx, interaction, &target, &place, to_send, to_delete)?;
    // Names as sent (GitHub keeps them in upper case).
    trail.names(
        variables
            .iter()
            .filter(|v| v.change.is_sent() || (options.prune && v.change == Change::Removed))
            .filter_map(|v| VarName::parse(&v.name).ok())
            .collect(),
    );

    if to_send > 0 {
        let key = device_key(ctx)?;
        let wanted: BTreeSet<&str> = variables
            .iter()
            .filter(|v| v.change.is_sent())
            .map(|v| v.name.as_str())
            .collect();
        let mut values = vault.read_all(target.environment.id, &key)?;
        values.retain(|(meta, _)| wanted.contains(meta.name.as_str()));
        if let Some((meta, _)) = values
            .iter()
            .find(|(_, value)| value.expose().len() > MAX_GITHUB_VALUE)
        {
            return Err(value_too_large(&meta.name));
        }
        for (done, (meta, value)) in values.iter().enumerate() {
            provider
                .put(&destination, &meta.name, value)
                .map_err(|error| {
                    let progress = format!(
                        "Stopped at {}: sent {done} of {}",
                        meta.name,
                        count(to_send, "variable")
                    );
                    provider_error(error, &place, Some(&progress))
                })?;
            let record = SentSecret {
                name: VarName::parse(&github_name(&meta.name))
                    .map_err(smart_env_vault::VaultError::from)?,
                key_id: meta.key_id,
                version: meta.version,
            };
            state
                .record_sent(&destination, &record)
                .map_err(state_error)?;
        }
        if !json {
            let _ = writeln!(out, "✓ Sent {} to {place}", count(to_send, "variable"));
        }
    }

    if to_delete > 0 {
        let gone: BTreeSet<&str> = variables
            .iter()
            .filter(|v| v.change == Change::Removed)
            .map(|v| v.name.as_str())
            .collect();
        let gone = sent
            .iter()
            .filter(|secret| gone.contains(github_name(&secret.name).as_str()));
        for (done, secret) in gone.enumerate() {
            provider
                .delete(&destination, secret.name.as_str())
                .map_err(|error| {
                    let progress = format!(
                        "Stopped at {}: deleted {done} of {}",
                        secret.name,
                        count(to_delete, "variable")
                    );
                    provider_error(error, &place, Some(&progress))
                })?;
            state
                .forget_sent(&destination, &secret.name)
                .map_err(state_error)?;
        }
        if !json {
            let _ = writeln!(
                out,
                "✓ Deleted {} from {place}",
                count(to_delete, "variable")
            );
        }
    }
    if json {
        print_json(out, report("synced", to_send, to_delete));
    }
    Ok(Exit::Success)
}

/// Where `smart-env.toml` here sends `target`. The file is read once, so
/// what was allowed is what is used.
///
/// # Errors
/// `project_file_*`, `project_not_allowed`, `sync_project_mismatch`,
/// `sync_not_configured`, `sync_config_invalid`,
/// `sync_environment_not_mapped`.
fn destination(
    ctx: &Context<'_>,
    state: &StateStore,
    target: &Target,
) -> Result<SyncDestination, CliError> {
    let dir = ctx.current_dir.as_ref().ok_or_else(no_current_directory)?;
    let Some(found) = Found::nearest(dir) else {
        // Says why: no file, or one that cannot be read.
        return Err(match ProjectFile::find(dir) {
            Err(error) => error.into(),
            Ok(_) => crate::ProjectFileError::NotFound.into(),
        });
    };
    let file = found.file()?;
    if file.project_id != target.project_id {
        return Err(project_mismatch(&file.project, target));
    }
    let allowed = TrustDecision::Allowed {
        file_hash: found.hash,
        project_id: file.project_id,
    };
    let decision = state.trust(&found.dir).map_err(state_error)?;
    if decision.as_ref() != Some(&allowed) {
        return Err(not_allowed(decision.as_ref()));
    }
    let config = github_sync(&found)
        .map_err(|error| config_invalid(&error))?
        .ok_or_else(not_configured)?;
    config
        .destination(&target.environment.name)
        .ok_or_else(|| not_mapped(target))
}

/// `[sync.github]` of `found`.
fn github_sync(found: &Found) -> Result<Option<GitHubSync>, SyncConfigError> {
    std::str::from_utf8(&found.bytes)
        .map_err(|_| SyncConfigError::Syntax)
        .and_then(GitHubSync::parse)
}

/// One question: `[y/N]`, or the name of a protected environment.
fn confirm(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    target: &Target,
    place: &str,
    to_send: usize,
    to_delete: usize,
) -> Result<(), CliError> {
    let action = match (to_send, to_delete) {
        (0, _) => format!("delete {} from {place}", count(to_delete, "variable")),
        (_, 0) => format!("send {} to {place}", count(to_send, "variable")),
        _ => format!(
            "send {} to {place} and delete {to_delete}",
            count(to_send, "variable")
        ),
    };
    let name = &target.environment.name;
    let confirmed = interaction.confirm(&action, || {
        if target.environment.protected {
            let question = format!(
                "? {} is protected. Type {name} to {action}: ",
                target.label()
            );
            ctx.terminal
                .as_deref_mut()
                .and_then(|terminal| terminal.ask(&question).ok())
                .is_some_and(|answer| answer.trim() == name)
        } else {
            let (first, rest) = action.split_at(1);
            target::ask_no(
                ctx,
                &format!("? {}{rest}? [y/N] ", first.to_ascii_uppercase()),
            )
        }
    })?;
    if confirmed {
        Ok(())
    } else {
        Err(CliError::not_confirmed(format!(
            "Not sent: {place} stays as it was."
        )))
    }
}

// --- output ---

/// `firma/payments (staging)` or `firma/payments (repository secrets)`.
fn place(destination: &SyncDestination) -> String {
    let within = destination
        .environment
        .as_deref()
        .unwrap_or("repository secrets");
    format!("{} ({within})", destination.repository)
}

fn print_changes(
    out: &mut dyn Write,
    target: &Target,
    place: &str,
    variables: &[Variable],
    prune: bool,
) {
    let label = target.label();
    let _ = writeln!(out, "{label} to GitHub Actions: {place}");
    let with = |wanted: &'static [Change]| {
        variables
            .iter()
            .filter(move |variable| wanted.contains(&variable.change))
    };
    for variable in with(&[Change::Added]) {
        let _ = writeln!(out, "  + {}", variable.name);
    }
    for variable in with(&[Change::Changed, Change::Replaced, Change::Overwritten]) {
        let why = match (variable.change, variable.from, variable.to) {
            (Change::Changed, Some(from), Some(to)) => format!("version {from} → {to}"),
            (Change::Replaced, ..) => "another variable has this name now".to_owned(),
            _ => "already on GitHub, not sent from this device; will be overwritten".to_owned(),
        };
        let _ = writeln!(out, "  ~ {} ({why})", variable.name);
    }
    for variable in with(&[Change::Removed]) {
        let what = if prune {
            "will be deleted".to_owned()
        } else {
            format!("sent earlier, no longer in {label}; delete it with --prune")
        };
        let _ = writeln!(out, "  - {} ({what})", variable.name);
    }
    for variable in with(&[Change::Skipped]) {
        let _ = writeln!(
            out,
            "  ! {} (not sent: GitHub reserves names starting with GITHUB_)",
            variable.name
        );
    }
    let unchanged = with(&[Change::Unchanged]).count();
    if unchanged > 0 {
        let _ = writeln!(out, "  = {unchanged} unchanged");
    }
}

fn variable_json(variable: &Variable) -> Value {
    json!({
        "name": variable.name,
        "change": variable.change.code(),
        "from": variable.from,
        "to": variable.to,
    })
}

// --- status ---

/// An environment changed since it was last sent.
pub(crate) struct Unsent {
    /// `<project>/<environment>`.
    label: String,
    environment: String,
    changes: usize,
    /// Some of the changes need `--prune`.
    prune: bool,
}

impl Unsent {
    pub(crate) fn text(&self) -> String {
        format!(
            "{} has {} not sent to GitHub (smart-env sync github --env {}{})",
            self.label,
            count(self.changes, "change"),
            self.environment,
            if self.prune { " --prune" } else { "" }
        )
    }

    pub(crate) fn to_json(&self) -> Value {
        json!({
            "environment": self.label,
            "provider": GITHUB,
            "changes": self.changes,
        })
    }
}

/// Environments of the project in `found` with changes made since the last
/// `sync` from this device, for `status`. Only local records are used, the
/// provider is not asked.
///
/// # Errors
/// `[sync.github]` is invalid.
pub(crate) fn unsent(
    found: &Found,
    vault: &Vault,
    state: &StateStore,
) -> Result<Vec<Unsent>, SyncConfigError> {
    let Some(config) = github_sync(found)? else {
        return Ok(Vec::new());
    };
    // Other problems of the file or the vault are reported elsewhere.
    let Some((file, resolved)) = found
        .file()
        .ok()
        .and_then(|file| file.resolve(vault).ok().map(|resolved| (file, resolved)))
    else {
        return Ok(Vec::new());
    };
    let project = resolved.renamed_to.unwrap_or(file.project);
    let environments = vault.environments(resolved.id).unwrap_or_default();

    let unsent = config.configured().into_iter().filter_map(|name| {
        let environment = environments.iter().find(|info| info.name == name)?;
        let sent = state.sent(&config.destination(name)?).ok()?;
        if sent.is_empty() || environment.access == Access::Proxied {
            return None;
        }
        let assumed = sent
            .iter()
            .map(|secret| github_name(&secret.name))
            .collect();
        let variables = compare(&vault.list(environment.id).ok()?, &sent, &assumed).ok()?;
        let removed = variables
            .iter()
            .filter(|v| v.change == Change::Removed)
            .count();
        let changes = removed + variables.iter().filter(|v| v.change.is_sent()).count();
        (changes > 0).then(|| Unsent {
            label: format!("{project}/{name}"),
            environment: name.to_owned(),
            changes,
            prune: removed > 0,
        })
    });
    Ok(unsent.collect())
}

// --- errors ---

const EXAMPLE: &str = "repository = \"OWNER/NAME\" and environments = { staging = \"staging\" }";

fn not_configured() -> CliError {
    CliError::new(
        "sync_not_configured",
        Exit::Failure,
        "smart-env.toml does not say where to send variables.",
    )
    .with_hint(format!(
        "Add [sync.github] with {EXAMPLE}, then run: smart-env allow"
    ))
}

fn not_mapped(target: &Target) -> CliError {
    let name = &target.environment.name;
    CliError::new(
        "sync_environment_not_mapped",
        Exit::Failure,
        format!(
            "smart-env.toml does not say where to send {}.",
            target.label()
        ),
    )
    .with_hint(format!(
        "Add {name} to environments in [sync.github] (or repository_secrets = \"{name}\" for the whole repository), then run: smart-env allow"
    ))
}

fn config_invalid(error: &SyncConfigError) -> CliError {
    let (what, hint) = match error {
        SyncConfigError::Syntax => (
            "the file is not valid TOML".to_owned(),
            "Fix the file; syntax: https://toml.io".to_owned(),
        ),
        SyncConfigError::MissingRepository => (
            "missing key repository".to_owned(),
            format!("Example: {EXAMPLE}"),
        ),
        // A quoted TOML key may hold control characters.
        SyncConfigError::UnknownKey(key) => (
            format!("unknown key {}", key.escape_debug()),
            "Known keys: repository, environments, repository_secrets. A token does not belong in this file: use gh auth login".to_owned(),
        ),
        SyncConfigError::InvalidValue(key) => (
            format!("invalid value for {key}"),
            format!("Example: {EXAMPLE}"),
        ),
        SyncConfigError::Ambiguous => (
            "two environments share a destination, or one has two".to_owned(),
            "Give every environment exactly one destination of its own".to_owned(),
        ),
    };
    CliError::new(
        "sync_config_invalid",
        Exit::Failure,
        format!("smart-env.toml, [sync.github]: {what}."),
    )
    .with_hint(hint)
}

fn project_mismatch(here: &str, target: &Target) -> CliError {
    CliError::new(
        "sync_project_mismatch",
        Exit::Usage,
        format!(
            "smart-env.toml here belongs to project {here}, so {} is not sent to its repository.",
            target.label()
        ),
    )
    .with_hint(format!(
        "Run the command in the directory of {}",
        target.project
    ))
}

fn not_allowed(decision: Option<&TrustDecision>) -> CliError {
    let why = match decision {
        Some(TrustDecision::Allowed { .. }) => "smart-env.toml changed since you allowed it",
        Some(TrustDecision::Denied) => "This directory is denied (smart-env deny)",
        None => "This directory is not allowed yet",
    };
    CliError::new(
        "project_not_allowed",
        Exit::Access,
        format!("{why}, so its sync destination is not used."),
    )
    .with_hint("Check [sync.github] in smart-env.toml, then run: smart-env allow")
}

fn name_conflict(one: &str, other: &str) -> CliError {
    CliError::new(
        "sync_name_conflict",
        Exit::Conflict,
        format!("{one} and {other} are the same name on GitHub; nothing was sent."),
    )
    .with_hint("Rename one of them: smart-env rename OLD NEW")
}

fn value_too_large(name: &VarName) -> CliError {
    CliError::new(
        "sync_value_too_large",
        Exit::Usage,
        format!("The value of {name} is larger than 48 KB, the limit of GitHub; nothing was sent."),
    )
    .with_hint("Split the value into several variables")
}

/// `progress`: what was done before the failure.
fn provider_error(error: SyncError, place: &str, progress: Option<&str>) -> CliError {
    let (code, exit, message, hint) = match error {
        SyncError::NoToken => (
            "github_token_missing",
            Exit::Access,
            "No GitHub token found.".to_owned(),
            "Log in with the GitHub CLI: gh auth login (or set GH_TOKEN)",
        ),
        SyncError::Unauthorized => (
            "github_unauthorized",
            Exit::Access,
            "GitHub did not accept the token.".to_owned(),
            "Log in again: gh auth login (GH_TOKEN and GITHUB_TOKEN are used first when set)",
        ),
        SyncError::Forbidden => (
            "github_forbidden",
            Exit::Access,
            format!("GitHub refused access to the secrets of {place}."),
            "The token needs write access to secrets (classic token: scope repo), or the rate limit was reached",
        ),
        SyncError::NotFound => (
            "github_not_found",
            Exit::NotFound,
            format!("{place} was not found on GitHub, or the token has no access to it."),
            "Check [sync.github] in smart-env.toml; an environment must exist first (repository Settings, Environments)",
        ),
        SyncError::Moved => (
            "github_repository_moved",
            Exit::Conflict,
            format!("{place} was renamed or moved on GitHub."),
            "Update repository in smart-env.toml, then run: smart-env allow",
        ),
        SyncError::Network => (
            "github_unreachable",
            Exit::Failure,
            "Could not reach GitHub.".to_owned(),
            "Check the network connection and try again",
        ),
        SyncError::InvalidResponse => (
            "github_error",
            Exit::Failure,
            "GitHub sent an unexpected response.".to_owned(),
            "Try again; a proxy in the network may be changing the response",
        ),
        SyncError::Status(status) => (
            "github_error",
            Exit::Failure,
            format!("GitHub answered with HTTP status {status}."),
            "Try again later; status of GitHub: https://www.githubstatus.com",
        ),
    };
    let message = match progress {
        Some(progress) => format!("{message} {progress}; run the command again for the rest."),
        None => message,
    };
    CliError::new(code, exit, message).with_hint(hint)
}
