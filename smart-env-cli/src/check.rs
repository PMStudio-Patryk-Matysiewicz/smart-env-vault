//! `smart-env check [FILE]`: syntax of a `.env` file with the import
//! parser, without importing it and without values (ADR-007).

use std::io::Write;
use std::path::Path;

use crate::{CliError, Context, Exit};

/// Parses `file` (default `.env` in the current directory).
pub(crate) fn check(
    ctx: &mut Context<'_>,
    json: bool,
    file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, json, file, out);
    todo!("check")
}
