//! `smart-env backup create | verify`, `smart-env restore` and
//! `smart-env recover` (F10, [[Plany/F10 - Plan wdrożenia]]): an encrypted
//! copy of the vault, checked, restored on this device or recovered on a
//! new one with the recovery key alone.

use std::io::Write;
use std::path::Path;

use crate::{CliError, Context, Exit, Interaction};

/// `smart-env backup create FILE`: a new file with a consistent copy of
/// the vault; needs no key.
pub(crate) fn create(
    ctx: &mut Context<'_>,
    json: bool,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, file, out);
    todo!("F10: backup create")
}

/// `smart-env backup verify FILE`: the file is intact and the device key
/// opens every DEK and value in it.
pub(crate) fn verify(
    ctx: &mut Context<'_>,
    json: bool,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, file, out);
    todo!("F10: backup verify")
}

/// `smart-env restore FILE [--dry-run]`: shows what changes, asks, then
/// replaces `vault.db`; `state.db` stays.
pub(crate) fn restore(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    file: &Path,
    dry_run: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, file, dry_run, out);
    todo!("F10: restore")
}

/// `smart-env recover FILE`: on a machine without a vault, asks for the
/// recovery key, restores the backup and adds this device.
pub(crate) fn recover(
    ctx: &mut Context<'_>,
    json: bool,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, file, out);
    todo!("F10: recover")
}
