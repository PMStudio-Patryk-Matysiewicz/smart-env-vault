//! `smart-env export [--format dotenv|json|shell] [--reveal]
//! [--include-reserved]`: the environment's values on stdout for tools that
//! read files ([[Plany/export - Plan wdrożenia]], F07 1–2).
//!
//! Values go only to stdout, and never to a terminal without `--reveal`
//! (ADR-003); warnings go to stderr without values. A `proxied` environment
//! is never exported; a `protected` one is confirmed first.

use std::io::Write;

use crate::{CliError, Context, EnvRef, Exit, FormatArg, Interaction};

/// Flags of `export`.
pub(crate) struct Options {
    /// `--format`; `None`: dotenv, or json with `--json`.
    pub format: Option<FormatArg>,
    /// `--reveal`: printing on a terminal is allowed.
    pub reveal: bool,
    /// `--include-reserved`: reserved names without consent too.
    pub include_reserved: bool,
}

/// Runs `export` for the environment chosen by `env`.
pub(crate) fn export(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    options: Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, env, options.format, out, err);
    let _ = (options.reveal, options.include_reserved);
    todo!("F07: export")
}
