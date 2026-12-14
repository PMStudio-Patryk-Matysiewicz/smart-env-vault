//! `smart-env dump [--reveal]`: variables with masked values (ADR-007);
//! `--reveal` prints them in full, as `export` does.

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// Lists the environment chosen by `env`.
pub(crate) fn dump(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    reveal: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, env, reveal, out);
    todo!("dump")
}
