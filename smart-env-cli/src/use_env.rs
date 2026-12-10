//! `smart-env use [ENV | --reset]`: the environment of this project
//! directory on this device, kept in `state.db`; `smart-env.toml` stays as
//! it is ([[Plany/F03 - Plan wdrożenia]]).

use std::io::Write;

use crate::{CliError, Context, Exit};

/// `smart-env use`: shows the choice; with `environment` stores it, with
/// `reset` forgets it.
pub(crate) fn use_env(
    ctx: &mut Context<'_>,
    json: bool,
    environment: Option<&str>,
    reset: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, environment, reset, out);
    todo!("F03: smart-env use")
}
