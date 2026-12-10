//! `smart-env diff A B`: names missing on either side and names with
//! different values; values are compared locally and never printed
//! ([[Plany/F03 - Plan wdrożenia]]).

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit};

/// `smart-env diff LEFT RIGHT`.
pub(crate) fn diff(
    ctx: &mut Context<'_>,
    json: bool,
    left: &EnvRef,
    right: &EnvRef,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, left, right, out);
    todo!("F03: smart-env diff")
}
