//! `smart-env edit NAME`: the value in the user's editor, through an
//! owner-only file in a private (memory-backed) directory that is always
//! removed ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]).

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// Opens `name` of the environment chosen by `env` in the editor and saves
/// the result as a new version when it changed.
pub(crate) fn edit(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    name: &str,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, env, name, out);
    todo!("edit")
}
