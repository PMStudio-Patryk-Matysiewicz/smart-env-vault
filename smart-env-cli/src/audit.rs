//! `smart-env audit [--since 7d] [--limit N]` (F08 3,
//! [[Plany/audyt - Plan wdrożenia]]): the local audit log of this device,
//! newest first. Names, environments and outcomes only, never values.

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit};

/// `smart-env audit [--env [PROJECT/]ENV] [--since DURATION] [--limit N]`.
///
/// Reads only `state.db`: needs no key. Without `--env` every entry of this
/// device.
pub(crate) fn audit(
    ctx: &mut Context<'_>,
    json: bool,
    env: Option<&EnvRef>,
    since: Option<&str>,
    limit: Option<u32>,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, env, since, limit, out);
    todo!("F08 3: smart-env audit")
}
