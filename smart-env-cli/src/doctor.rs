//! `smart-env doctor`: what does not work on this device and the command
//! that fixes it ([[Plany/doctor - Plan wdrożenia]], F06 9). Changes
//! nothing and never prints a value.
//!
//! Checks in order: `setup` (only when there is no vault), `permissions`,
//! `device_key`, `recovery_key`, `hook`, `project` (only inside a project)
//! and `plaintext`. Each one is `ok`, `warn` or `fail`; any `fail` makes the
//! exit code 1.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::json;
use smart_env_vault::{DataPaths, DeviceKey, KeyError, KeyStore, RecipientKind, Vault};

use crate::hook::{HookFile, display, hook_file};
use crate::init::environment_of;
use crate::keys::no_data_directory;
use crate::target::{self, project_dir};
use crate::{CliError, Context, Exit, ProjectFile, ProjectFileError, TrustStatus, check_trust};

/// Runs every check; exit 1 when one of them failed.
pub(crate) fn doctor(
    ctx: &mut Context<'_>,
    json: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let checks = run_checks(ctx);
    let problems = checks.iter().filter(|c| c.status == Status::Fail).count();
    let warnings = checks.iter().filter(|c| c.status == Status::Warn).count();

    if json {
        let status = match (problems, warnings) {
            (0, 0) => "ok",
            (0, _) => "warnings",
            _ => "problems",
        };
        let checks: Vec<_> = checks
            .iter()
            .map(|check| {
                json!({
                    "id": check.id,
                    "status": check.status.as_str(),
                    "message": check.message,
                    "hint": check.hint,
                })
            })
            .collect();
        let _ = writeln!(out, "{}", json!({"status": status, "checks": checks}));
    } else {
        for check in &checks {
            let _ = writeln!(
                out,
                "{} {}: {}",
                check.status.symbol(),
                check.label,
                check.message
            );
            if let Some(hint) = &check.hint {
                let _ = writeln!(out, "  Fix: {hint}");
            }
        }
        let mut summary = Vec::new();
        if problems > 0 {
            summary.push(plural(problems, "problem"));
        }
        if warnings > 0 {
            summary.push(plural(warnings, "warning"));
        }
        if summary.is_empty() {
            let _ = writeln!(out, "✓ No problems found");
        } else {
            let _ = writeln!(out, "{}", summary.join(", "));
        }
    }
    Ok(if problems > 0 {
        Exit::Failure
    } else {
        Exit::Success
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    fn symbol(self) -> char {
        match self {
            Self::Ok => '✓',
            Self::Warn => '!',
            Self::Fail => '✗',
        }
    }
}

/// One line of the report.
struct Check {
    id: &'static str,
    label: &'static str,
    status: Status,
    message: String,
    /// The command (or step) that fixes it; `None` for `ok`.
    hint: Option<String>,
}

impl Check {
    fn ok(id: &'static str, label: &'static str, message: impl Into<String>) -> Self {
        Self {
            id,
            label,
            status: Status::Ok,
            message: message.into(),
            hint: None,
        }
    }

    fn warn(
        id: &'static str,
        label: &'static str,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            status: Status::Warn,
            hint: Some(hint.into()),
            ..Self::ok(id, label, message)
        }
    }

    fn fail(
        id: &'static str,
        label: &'static str,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            status: Status::Fail,
            ..Self::warn(id, label, message, hint)
        }
    }
}

fn run_checks(ctx: &Context<'_>) -> Vec<Check> {
    let Some(data) = ctx.data.as_ref() else {
        let error = no_data_directory();
        return vec![Check::fail(
            "setup",
            "Setup",
            error.message(),
            error.hint().unwrap_or_default(),
        )];
    };
    if !data.vault_db().exists() {
        return vec![Check::fail(
            "setup",
            "Setup",
            "smart-env is not set up on this device",
            "smart-env setup (on a new device with a backup: smart-env recover FILE)",
        )];
    }

    let home = ctx.shell.home.as_deref();
    let mut checks = vec![permissions(data, home)];
    let vault = match Vault::open(data.vault_db()) {
        Ok(vault) => vault,
        Err(error) => {
            let error = CliError::from(error);
            checks.push(Check::fail(
                "vault",
                "Vault",
                error.message(),
                "Restore it from a backup: smart-env restore FILE",
            ));
            return checks;
        }
    };
    checks.push(device_key(ctx, data, &vault));
    checks.push(recovery_key(&vault));
    checks.push(hook(ctx, data));

    let project = ctx
        .current_dir
        .as_deref()
        .map(|dir| (dir, ProjectFile::find(dir)));
    let plaintext_dir = match project {
        Some((_, Ok((path, _)))) => {
            checks.push(project_check(ctx));
            Some(project_dir(&path))
        }
        Some((_, Err(ProjectFileError::NotFound))) => ctx.current_dir.clone(),
        Some((dir, Err(error))) => {
            let error = CliError::from(error);
            checks.push(Check::fail(
                "project",
                "Project",
                error.message(),
                error.hint().unwrap_or("Fix smart-env.toml"),
            ));
            Some(dir.to_path_buf())
        }
        None => None,
    };
    if let Some(dir) = plaintext_dir {
        checks.push(plaintext(&dir, home));
    }
    checks
}

// --- permissions ---

/// The data directory `0700`; `vault.db`, `state.db` and `device.key`
/// without access for group and others.
fn permissions(data: &DataPaths, home: Option<&Path>) -> Check {
    const ID: &str = "permissions";
    const LABEL: &str = "Data directory";
    let shown = display(data.directory(), home);
    let mut problems = Vec::new();
    let mut fixes = Vec::new();
    if let Some(mode) = open_mode(data.directory()) {
        problems.push(format!("{shown} can be read by others ({mode:04o})"));
        fixes.push(format!("chmod 700 {}", data.directory().display()));
    }
    for file in [data.vault_db(), data.state_db(), data.key_file()] {
        if let Some(mode) = open_mode(file) {
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            problems.push(format!("{name} can be read by others ({mode:04o})"));
            fixes.push(format!("chmod 600 {}", file.display()));
        }
    }
    if problems.is_empty() {
        Check::ok(ID, LABEL, format!("{shown} (owner only)"))
    } else {
        Check::fail(ID, LABEL, problems.join("; "), fixes.join(" && "))
    }
}

/// The permission bits when group or others have any access; `None` when
/// they have none or the path does not exist.
fn open_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

// --- device key ---

fn device_key(ctx: &Context<'_>, data: &DataPaths, vault: &Vault) -> Check {
    const ID: &str = "device_key";
    const LABEL: &str = "Device key";
    const RECOVER: &str = "smart-env recover FILE (a backup and your recovery key)";
    let passphrase = data.key_file().exists();
    let store: &dyn KeyStore = if passphrase { ctx.session } else { ctx.keys };
    let mode = if passphrase {
        "passphrase file, unlocked"
    } else {
        "system keychain"
    };
    match store.load() {
        Ok(Some(key)) if is_active_device(vault, &key) => {
            Check::ok(ID, LABEL, format!("{mode}, opens this vault"))
        }
        Ok(Some(_)) => Check::fail(
            ID,
            LABEL,
            format!(
                "the key in the {mode} is not a device of this vault (revoked or another vault)"
            ),
            RECOVER,
        ),
        Ok(None) | Err(KeyError::Locked) if passphrase => Check::warn(
            ID,
            LABEL,
            "passphrase file, locked: commands that read values stop",
            "smart-env unlock",
        ),
        Ok(None) => Check::fail(
            ID,
            LABEL,
            "no key for this vault in the system keychain",
            RECOVER,
        ),
        Err(error) => {
            let error = CliError::from(smart_env_vault::VaultError::Key(error));
            Check::fail(ID, LABEL, error.message(), error.hint().unwrap_or(RECOVER))
        }
    }
}

fn is_active_device(vault: &Vault, key: &DeviceKey) -> bool {
    let public = key.public();
    vault.recipients().is_ok_and(|recipients| {
        recipients
            .into_iter()
            .any(|r| r.kind == RecipientKind::Device && !r.revoked && r.public_key == public)
    })
}

// --- recovery key ---

/// An active recovery recipient with an envelope for the active DEK of
/// every environment. Metadata only: no key is needed.
fn recovery_key(vault: &Vault) -> Check {
    const ID: &str = "recovery_key";
    const LABEL: &str = "Recovery key";
    const HINT: &str = "Keep this device and back up now (smart-env backup create FILE); a new recovery key comes with smart-env recovery rotate";
    let recipients = match vault.recipients() {
        Ok(recipients) => recipients,
        Err(error) => return Check::fail(ID, LABEL, CliError::from(error).message(), HINT),
    };
    if !recipients
        .iter()
        .any(|r| r.kind == RecipientKind::Recovery && !r.revoked)
    {
        return Check::fail(ID, LABEL, "this vault has no active recovery key", HINT);
    }

    let mut missing = Vec::new();
    for project in vault.projects().unwrap_or_default() {
        for environment in vault.environments(project.id).unwrap_or_default() {
            let covered = vault
                .environment_recipients(environment.id)
                .is_ok_and(|recipients| {
                    recipients
                        .iter()
                        .any(|r| r.kind == RecipientKind::Recovery && !r.revoked)
                });
            if !covered {
                missing.push(format!("{}/{}", project.name, environment.name));
            }
        }
    }
    if missing.is_empty() {
        Check::ok(ID, LABEL, "every environment can be recovered with it")
    } else {
        Check::fail(
            ID,
            LABEL,
            format!(
                "environments that cannot be recovered: {}",
                missing.join(", ")
            ),
            HINT,
        )
    }
}

// --- hook ---

fn hook(ctx: &Context<'_>, data: &DataPaths) -> Check {
    const ID: &str = "hook";
    const LABEL: &str = "Shell hook";
    let home = ctx.shell.home.as_deref();
    match hook_file(&ctx.shell) {
        HookFile::UnknownShell => Check::warn(
            ID,
            LABEL,
            "your shell is not bash, zsh or fish, so variables do not load on cd",
            "use smart-env run -- <command>",
        ),
        HookFile::NoHome { file, .. } | HookFile::Missing { file, .. } => Check::warn(
            ID,
            LABEL,
            format!("not in {}", display(&file, home)),
            "smart-env setup",
        ),
        HookFile::Present { file, .. } if ctx.hook_state.is_none() => {
            let file = display(&file, home);
            Check::warn(
                ID,
                LABEL,
                format!("in {file}, but not loaded in this shell"),
                format!("open a new terminal (or: source {file})"),
            )
        }
        HookFile::Present { file, .. } => {
            let auto = data
                .state()
                .ok()
                .and_then(|state| state.auto_activate().ok())
                .unwrap_or(true);
            let note = if auto {
                ""
            } else {
                "; auto-activation is off (smart-env activate)"
            };
            Check::ok(
                ID,
                LABEL,
                format!("loaded from {}{note}", display(&file, home)),
            )
        }
    }
}

// --- project ---

/// Project and environment of `smart-env.toml` exist; the directory is
/// allowed for the hook.
fn project_check(ctx: &Context<'_>) -> Check {
    const ID: &str = "project";
    const LABEL: &str = "Project";
    let target = match target::resolve(ctx, None) {
        Ok((_, target)) => target,
        Err(error) => {
            return Check::fail(
                ID,
                LABEL,
                error.message(),
                error.hint().unwrap_or("Fix smart-env.toml"),
            );
        }
    };
    let label = target.label();
    let Some(dir) = ctx.current_dir.as_deref() else {
        return Check::ok(ID, LABEL, label);
    };
    match check_trust(ctx, dir).map(|trust| trust.status) {
        Ok(TrustStatus::Allowed) => Check::ok(ID, LABEL, format!("{label}, allowed for the hook")),
        Ok(TrustStatus::Changed) => Check::warn(
            ID,
            LABEL,
            format!("{label}: smart-env.toml changed since it was allowed, so the hook skips it"),
            "smart-env allow",
        ),
        Ok(TrustStatus::Denied) => Check::warn(
            ID,
            LABEL,
            format!("{label}: denied for the hook"),
            "smart-env allow",
        ),
        Ok(TrustStatus::NotAllowed) => Check::warn(
            ID,
            LABEL,
            format!("{label}: not allowed for the hook yet"),
            "smart-env allow",
        ),
        Err(error) => Check::fail(
            ID,
            LABEL,
            error.message(),
            error.hint().unwrap_or("smart-env allow"),
        ),
    }
}

// --- plaintext ---

/// `.env` files that `init` would import (templates such as
/// `.env.example` are left out) still in `dir`.
fn plaintext(dir: &Path, home: Option<&Path>) -> Check {
    const ID: &str = "plaintext";
    const LABEL: &str = "Plaintext";
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.path().is_file())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| environment_of(name).is_some())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let shown = display(&PathBuf::from(dir), home);
    if files.is_empty() {
        Check::ok(ID, LABEL, format!("no .env files in {shown}"))
    } else {
        Check::warn(
            ID,
            LABEL,
            format!("{} left in {shown}", files.join(", ")),
            "check that they are imported (smart-env ls), then delete them",
        )
    }
}

/// `1 problem`, `2 warnings`.
fn plural(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}
