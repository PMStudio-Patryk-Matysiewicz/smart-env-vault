//! `smart-env rotate [--dry-run]` (F08 4, [[Plany/rotate - Plan wdrożenia]]):
//! a new DEK for one environment, every value re-encrypted, revoked keys
//! cut off. Never prints values.

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// `smart-env rotate [--env [PROJECT/]ENV] [--dry-run]`.
///
/// Order: environment, `--dry-run` ends here (no key), protected
/// environment asks, device key, rotation.
pub(crate) fn rotate(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    dry_run: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, env, dry_run, out);
    todo!("F08 4: smart-env rotate")
}
