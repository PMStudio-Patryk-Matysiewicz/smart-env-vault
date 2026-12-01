//! `smart-env import FILE`: one `.env` file into an existing environment, for
//! files found after `init` or skipped by it ([[Plany/init dla drzewa
//! katalogów - Plan wdrożenia]]).
//!
//! Environment: `--env`, else from the file name as in `init` (`.env` →
//! `dev`, `.env.production` → `prod`), else from `smart-env.toml`. A name
//! with the same value stays as it is; another value becomes a new version
//! after one confirmation. Everything is written in one transaction and
//! read back before the plaintext file is offered for deletion.

use std::io::Write;
use std::path::Path;

use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// Runs `import` for `file` (relative to [`Context::current_dir`]).
pub(crate) fn run(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let _ = (ctx, interaction, json, env, file, out);
    todo!("import")
}
