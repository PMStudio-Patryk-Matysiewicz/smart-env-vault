//! `smart-env scan [--staged | --history]` (F06 10,
//! [[Plany/scan - Plan wdrożenia]]): `.env` files, known key formats and
//! exact values from the vault in the repository. Reports file, line and
//! variable name, never a value or the matched line.

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit};

/// `smart-env scan [--env [PROJECT/]ENV] [--staged | --history]`.
///
/// Values: current values of every environment of the project (or of
/// `--env`). Files: the work tree (default), the index (`--staged`) or every
/// commit (`--history`). Exit 1 when something is found.
pub(crate) fn scan(
    ctx: &mut Context<'_>,
    json: bool,
    env: Option<&EnvRef>,
    staged: bool,
    history: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, env, staged, history, out);
    todo!("F06 10: smart-env scan")
}
