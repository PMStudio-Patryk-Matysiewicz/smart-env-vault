//! `smart-env project ...` and `smart-env environment ...`: create, list,
//! rename, delete (confirmed by typing the name) and protect projects and
//! environments ([[Plany/F03 - Plan wdrożenia]]).

use std::io::Write;

use crate::{CliError, Context, EnvironmentAction, Exit, Interaction, ProjectAction};

/// `smart-env project ACTION`.
pub(crate) fn project(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    action: &ProjectAction,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, action, out);
    todo!("F03: smart-env project")
}

/// `smart-env environment ACTION`.
pub(crate) fn environment(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    action: &EnvironmentAction,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, action, out);
    todo!("F03: smart-env environment")
}
