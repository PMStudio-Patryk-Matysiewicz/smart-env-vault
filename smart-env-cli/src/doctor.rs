//! `smart-env doctor`: what does not work on this device and the command
//! that fixes it ([[Plany/doctor - Plan wdrożenia]], F06 9). Changes
//! nothing and never prints a value.

use std::io::Write;

use crate::{CliError, Context, Exit};

/// Runs every check; exit 1 when one of them failed.
pub(crate) fn doctor(
    ctx: &mut Context<'_>,
    json: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, out);
    todo!("doctor")
}
