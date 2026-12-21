//! `smart-env backup create | verify`, `smart-env restore` and
//! `smart-env recover` (F10, [[Plany/F10 - Plan wdrożenia]]): an encrypted
//! copy of the vault, checked, restored on this device or recovered on a
//! new one with the recovery key alone.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use smart_env_vault::{
    Backup, BackupSummary, DataPaths, DeviceKey, EnvironmentDiff, KeyError, Presence, RecoveryKey,
    Role, SecretError, VariableDiff, Vault, VaultError,
};

use crate::audit::Trail;
use crate::keys::{device_key, key_error, no_data_directory, not_set_up};
use crate::lock::unlocked_line;
use crate::setup::{self, NewKey, Source};
use crate::target::ask_no;
use crate::variables::{count, print_json};
use crate::{CliError, Context, Exit, Interaction, Terminal};

/// Typos allowed when typing the recovery key.
const KEY_ATTEMPTS: usize = 3;

/// `smart-env backup create FILE`: a new file with a consistent copy of
/// the vault; needs no key.
pub(crate) fn create(
    ctx: &mut Context<'_>,
    json: bool,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (_, vault) = open_vault(ctx)?;
    let path = resolve(ctx, file);
    let summary = vault.backup(&path)?;
    if json {
        let mut value = summary_json(&summary);
        value["status"] = json!("created");
        value["path"] = json!(path.display().to_string());
        print_json(out, value);
    } else {
        let _ = writeln!(
            out,
            "✓ Backup written to {} ({})",
            path.display(),
            contents(&summary)
        );
        let _ = writeln!(
            out,
            "  Encrypted: it opens only on this device or with your recovery key."
        );
    }
    Ok(Exit::Success)
}

/// `smart-env backup verify FILE`: the file is intact and the device key
/// opens every DEK and value in it.
pub(crate) fn verify(
    ctx: &mut Context<'_>,
    json: bool,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    open_vault(ctx)?;
    let backup = open_backup(ctx, file)?;
    let key = device_key(ctx)?;
    backup.verify(&key).map_err(device_verify_error)?;
    let summary = backup.summary();
    if json {
        let mut value = summary_json(summary);
        value["status"] = json!("ok");
        print_json(out, value);
    } else {
        let _ = writeln!(
            out,
            "✓ Backup is intact: {} (made {} UTC)",
            contents(summary),
            summary.created_at
        );
        let _ = writeln!(out, "✓ This device can open every environment");
    }
    Ok(Exit::Success)
}

/// `smart-env restore FILE [--dry-run]`: shows what changes, asks, then
/// replaces `vault.db`; `state.db` stays.
pub(crate) fn restore(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    file: &Path,
    dry_run: bool,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (data, vault) = open_vault(ctx).map_err(|error| {
        if error.code() == "not_set_up" {
            error.with_hint(format!(
                "On a new machine: smart-env recover {}",
                file.display()
            ))
        } else {
            error
        }
    })?;
    let backup = open_backup(ctx, file)?;
    let key = device_key(ctx)?;
    backup.verify(&key).map_err(device_verify_error)?;
    let changes = backup.compare(&vault)?;
    let summary = backup.summary().clone();

    if changes.is_empty() {
        if json {
            print_json(out, restore_json("unchanged", &summary, &changes));
        } else {
            let _ = writeln!(out, "✓ Nothing to restore: the vault matches this backup.");
        }
        return Ok(Exit::Success);
    }
    if !json {
        print_changes(out, &summary, &changes);
    }
    if dry_run {
        if json {
            print_json(out, restore_json("dry_run", &summary, &changes));
        }
        return Ok(Exit::Success);
    }

    trail.begin("restore", None, Vec::new());
    trail.detail(file.display().to_string());
    let confirmed = interaction.confirm("replace the vault with a backup", || {
        ask_no(
            ctx,
            "? Replace the vault with this backup? Changes made since then are lost. [y/N] ",
        )
    })?;
    if !confirmed {
        return Err(CliError::not_confirmed(
            "Not restored: the vault stays as it was.",
        ));
    }
    drop(vault);
    backup.restore(data.vault_db())?;

    if json {
        print_json(out, restore_json("restored", &summary, &changes));
    } else {
        let _ = writeln!(
            out,
            "✓ Vault restored from the backup of {} UTC",
            summary.created_at
        );
    }
    Ok(Exit::Success)
}

/// `smart-env recover FILE`: on a machine without a vault, asks for the
/// recovery key, restores the backup and adds this device.
pub(crate) fn recover(
    ctx: &mut Context<'_>,
    json: bool,
    file: &Path,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let data = ctx.data.clone().ok_or_else(no_data_directory)?;
    trail.begin("recover", None, Vec::new());
    trail.detail(file.display().to_string());
    if data.vault_db().exists() {
        return Err(already_set_up(file));
    }
    let backup = open_backup(ctx, file)?;
    let source = setup::key_source(ctx, &data)?;
    let terminal = ctx.terminal.as_deref_mut().ok_or_else(terminal_required)?;

    let recovery = ask_recovery_key(terminal)?;
    backup.verify(&recovery).map_err(|error| match error {
        VaultError::Key(KeyError::Unwrap) => recovery_key_mismatch(),
        VaultError::Secret(SecretError::Decrypt) => VaultError::BackupCorrupted.into(),
        other => other.into(),
    })?;
    let mut lines = vec!["✓ Recovery key accepted".to_owned()];

    let (device, new_key) = match source {
        Source::Keychain(Some(stored)) => (stored, None),
        Source::Keychain(None) => (DeviceKey::generate(), Some(NewKey::Keychain)),
        Source::Passphrase {
            file_exists: true,
            unlocked,
        } => (unlocked.ok_or_else(|| key_error(KeyError::Locked))?, None),
        Source::Passphrase {
            file_exists: false, ..
        } => {
            let passphrase = setup::choose_passphrase(terminal)?;
            (DeviceKey::generate(), Some(NewKey::File(passphrase)))
        }
    };

    let account_label = setup::label(&ctx.account_label, "owner");
    let device_label = setup::device_label(&ctx.device_label, &account_label);
    let state_existed = data.state_db().exists();
    let written = setup::create_private_dir(data.directory())
        .and_then(|()| setup::store_key(ctx, &data, &device, new_key.as_ref()))
        .and_then(|()| restore_for_device(&data, &backup, &recovery, &device, &device_label));
    if let Err(error) = written {
        // Only what this run created.
        let _ = fs::remove_file(data.vault_db());
        if !state_existed {
            let _ = fs::remove_file(data.state_db());
        }
        match new_key {
            Some(NewKey::Keychain) => {
                let _ = ctx.keys.delete();
            }
            Some(NewKey::File(_)) => {
                let _ = fs::remove_file(data.key_file());
                let _ = ctx.session.delete();
            }
            None => {}
        }
        return Err(error);
    }

    let summary = backup.summary();
    if json {
        print_json(
            out,
            json!({
                "status": "recovered",
                "data_dir": data.directory().display().to_string(),
                "device": device_label,
                "projects": summary.projects,
                "environments": summary.environments,
                "variables": summary.variables,
            }),
        );
        return Ok(Exit::Success);
    }
    match new_key {
        Some(NewKey::Keychain) => {
            lines.push("✓ Device key saved in the system keychain".to_owned());
        }
        Some(NewKey::File(_)) => {
            lines.push(format!(
                "✓ Device key saved in an encrypted file ({})",
                data.key_file().display()
            ));
            lines.push(unlocked_line());
        }
        None => lines.push("✓ Using the device key saved earlier on this device".to_owned()),
    }
    lines.push(format!(
        "✓ Vault restored from the backup of {} UTC ({})",
        summary.created_at,
        contents(summary)
    ));
    lines.push(format!(
        "✓ This device ({device_label}) can open every environment"
    ));
    lines.push("Add the shell hook: smart-env setup".to_owned());
    lines.push("Next, in each project directory: smart-env allow".to_owned());
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    Ok(Exit::Success)
}

// --- helpers ---

/// The data directory and the vault; `not_set_up` without one.
fn open_vault(ctx: &Context<'_>) -> Result<(DataPaths, Vault), CliError> {
    let data = ctx.data.clone().ok_or_else(no_data_directory)?;
    if !data.vault_db().exists() {
        return Err(not_set_up());
    }
    let vault = Vault::open(data.vault_db())?;
    Ok((data, vault))
}

/// `file` relative to [`Context::current_dir`].
fn resolve(ctx: &Context<'_>, file: &Path) -> PathBuf {
    match &ctx.current_dir {
        Some(dir) => dir.join(file),
        None => file.to_path_buf(),
    }
}

fn open_backup(ctx: &Context<'_>, file: &Path) -> Result<Backup, CliError> {
    let path = resolve(ctx, file);
    if !path.exists() {
        return Err(backup_not_found(&path));
    }
    Backup::open(&path).map_err(|error| match error {
        VaultError::Io(_) => backup_unreadable(&path),
        other => other.into(),
    })
}

/// Restores the vault file, opens `state.db` and adds this device to the
/// owner's account with the recovery key.
fn restore_for_device(
    data: &DataPaths,
    backup: &Backup,
    recovery: &RecoveryKey,
    device: &DeviceKey,
    device_label: &str,
) -> Result<(), CliError> {
    let mut vault = backup.restore(data.vault_db())?;
    data.state().map_err(setup::data_error)?;
    let owner = vault
        .members()?
        .into_iter()
        .find(|member| member.role == Role::Owner)
        .ok_or(VaultError::NotAMember)?
        .account;
    vault.add_device(owner, device_label, &device.public(), recovery)?;
    Ok(())
}

/// Up to [`KEY_ATTEMPTS`] tries; a typo is caught by the checksum before
/// the key is tried on the backup.
fn ask_recovery_key(terminal: &mut dyn Terminal) -> Result<RecoveryKey, CliError> {
    for attempt in 1..=KEY_ATTEMPTS {
        let text = terminal
            .ask_secret("? Recovery key: ")
            .map_err(|_| invalid_recovery_key())?;
        if let Ok(key) = RecoveryKey::parse(&text) {
            return Ok(key);
        }
        if attempt < KEY_ATTEMPTS {
            terminal.show("✗ That is not a valid recovery key. Check it for typos.\n");
        }
    }
    Err(invalid_recovery_key())
}

/// `1 project, 3 environments, 4 variables`.
fn contents(summary: &BackupSummary) -> String {
    format!(
        "{}, {}, {}",
        count(summary.projects, "project"),
        count(summary.environments, "environment"),
        count(summary.variables, "variable")
    )
}

fn summary_json(summary: &BackupSummary) -> Value {
    json!({
        "vault": summary.vault.to_string(),
        "format": summary.format,
        "created_at": summary.created_at,
        "projects": summary.projects,
        "environments": summary.environments,
        "variables": summary.variables,
    })
}

fn print_changes(out: &mut dyn Write, summary: &BackupSummary, changes: &[EnvironmentDiff]) {
    let _ = writeln!(
        out,
        "Backup of {} UTC: {}",
        summary.created_at,
        contents(summary)
    );
    let _ = writeln!(out, "Restoring it changes:");
    for change in changes {
        let label = format!("{}/{}", change.project, change.environment);
        let _ = match change.presence {
            Presence::Both => writeln!(out, "  {label}"),
            Presence::OnlyInVault => writeln!(
                out,
                "  {label:<20} not in the backup (deleted with its variables)"
            ),
            Presence::OnlyInBackup => writeln!(out, "  {label:<20} comes back"),
        };
        for variable in &change.variables {
            let (sign, text) = variable_change(variable);
            let _ = writeln!(out, "    {sign} {:<16} {text}", variable.name.as_str());
        }
    }
}

fn variable_change(variable: &VariableDiff) -> (char, String) {
    match (variable.vault_version, variable.backup_version) {
        (Some(now), Some(then)) => ('~', format!("version {now} → {then}")),
        (Some(_), None) => ('-', "not in the backup".to_owned()),
        (None, _) => ('+', "comes back".to_owned()),
    }
}

fn restore_json(status: &str, summary: &BackupSummary, changes: &[EnvironmentDiff]) -> Value {
    let changes: Vec<Value> = changes
        .iter()
        .map(|change| {
            json!({
                "project": change.project,
                "environment": change.environment,
                "presence": match change.presence {
                    Presence::Both => "both",
                    Presence::OnlyInVault => "only_in_vault",
                    Presence::OnlyInBackup => "only_in_backup",
                },
                "variables": change.variables.iter().map(|variable| json!({
                    "name": variable.name.as_str(),
                    "vault_version": variable.vault_version,
                    "backup_version": variable.backup_version,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "status": status,
        "created_at": summary.created_at,
        "changes": changes,
    })
}

// --- errors ---

/// A device key that cannot open the backup points at `recover`; a value
/// that fails to decrypt means a damaged backup.
fn device_verify_error(error: VaultError) -> CliError {
    match error {
        VaultError::Key(KeyError::Unwrap) => CliError::new(
            "backup_key_mismatch",
            Exit::Access,
            "This device's key does not open this backup (another vault or device).",
        )
        .with_hint("Restore it with the recovery key of its vault: smart-env recover FILE"),
        VaultError::Secret(SecretError::Decrypt) => VaultError::BackupCorrupted.into(),
        other => other.into(),
    }
}

fn backup_not_found(path: &Path) -> CliError {
    CliError::new(
        "backup_not_found",
        Exit::NotFound,
        format!("No backup file at {}.", path.display()),
    )
    .with_hint("Check the path of the backup file")
}

fn backup_unreadable(path: &Path) -> CliError {
    CliError::new(
        "backup_unreadable",
        Exit::Failure,
        format!("The backup file {} cannot be read.", path.display()),
    )
    .with_hint("Check the file's permissions")
}

fn already_set_up(file: &Path) -> CliError {
    CliError::new(
        "already_set_up",
        Exit::Conflict,
        "This device already has a vault; recover is for a new machine.",
    )
    .with_hint(format!(
        "To bring back the backup here: smart-env restore {}",
        file.display()
    ))
}

fn terminal_required() -> CliError {
    CliError::new(
        "terminal_required",
        Exit::Usage,
        "smart-env recover asks for the recovery key and needs a terminal (also with --yes).",
    )
    .with_hint("Run smart-env recover in a terminal")
}

fn invalid_recovery_key() -> CliError {
    CliError::new(
        "invalid_recovery_key",
        Exit::Usage,
        "That is not a valid recovery key; nothing was saved.",
    )
    .with_hint("Check the saved key for typos and run smart-env recover again")
}

fn recovery_key_mismatch() -> CliError {
    CliError::new(
        "recovery_key_mismatch",
        Exit::Access,
        "This recovery key does not open the backup; nothing was saved.",
    )
    .with_hint("Use the recovery key shown by smart-env setup for this vault")
}
