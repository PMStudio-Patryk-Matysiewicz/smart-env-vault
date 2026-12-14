//! `smart-env copy NAME`: the value to the clipboard, cleared after 30 s if
//! it is still there; `smart-env clipboard-clear` does the clearing in the
//! background ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]).

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// Copies `name` of the environment chosen by `env` and asks the clipboard
/// to clear it later.
pub(crate) fn copy(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    name: &str,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, env, name, out);
    todo!("copy")
}

/// `smart-env clipboard-clear --after SECONDS`: waits, then clears the
/// clipboard if its SHA-256 equals the hex digest read from stdin.
pub(crate) fn clipboard_clear(ctx: &mut Context<'_>, after: u64) -> Result<Exit, CliError> {
    let _ = (ctx, after);
    todo!("clipboard-clear")
}
