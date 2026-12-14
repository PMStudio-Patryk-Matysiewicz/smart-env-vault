//! `smart-env dump`: what a process started here gets
//! ([[Plany/dump jako diagnostyka - Plan wdrożenia]], ADR-007). For every
//! variable of the environment: its value masked, whether `smart-env run`
//! passes it, and whether the shell `smart-env` was started in has it (the
//! same value, another one, or none).
//!
//! Never prints a full value; those come from `smart-env export --reveal`.

use std::io::Write;

use secrecy::ExposeSecret;
use serde_json::json;
use smart_env_vault::Inject;

use crate::keys::device_key;
use crate::reserved::{Consent, consent, is_reserved};
use crate::target;
use crate::variables::print_json;
use crate::{CliError, Context, EnvRef, Exit};

/// Values this long or longer show their first [`SHOWN`] characters.
const MIN_SHOWN_LEN: usize = 12;
/// Characters shown of a long value.
const SHOWN: usize = 4;

/// What `smart-env run` does with a variable.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Run {
    Passed,
    /// Reserved name never allowed on this device.
    SkippedReserved,
    /// Reserved name allowed at an older value.
    SkippedChanged,
}

/// What the calling shell holds under the variable's name.
enum InShell {
    Same,
    /// Another value, masked.
    Different(String),
    Missing,
}

/// One variable of the report; holds no full value.
struct Line {
    name: String,
    masked: String,
    inject: Inject,
    run: Run,
    shell: InShell,
}

/// Reports the environment chosen by `env`.
pub(crate) fn dump(
    ctx: &mut Context<'_>,
    json: bool,
    env: Option<&EnvRef>,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (vault, target) = target::resolve(ctx, env)?;
    let key = device_key(ctx)?;
    let variables = vault.read_all(target.environment.id, &key)?;

    // Consent for reserved names lives in state.db (smart-env allow --var).
    let state = ctx.data.as_ref().and_then(|data| data.state().ok());
    let mut lines: Vec<Line> = variables
        .into_iter()
        .map(|(meta, value)| {
            let name = meta.name.as_str().to_owned();
            let run = if is_reserved(&name) {
                match consent(state.as_ref(), target.environment.id, &meta) {
                    Consent::Current => Run::Passed,
                    Consent::Stale => Run::SkippedChanged,
                    Consent::Missing => Run::SkippedReserved,
                }
            } else {
                Run::Passed
            };
            let shell = match ctx.environ.var(&name) {
                None => InShell::Missing,
                Some(current) if current.expose_secret() == value.expose() => InShell::Same,
                Some(current) => InShell::Different(mask(current.expose_secret())),
            };
            Line {
                masked: mask(value.expose()),
                name,
                inject: meta.inject,
                run,
                shell,
            }
        })
        .collect();
    lines.sort_by(|a, b| a.name.cmp(&b.name));

    let label = target.label();
    if json {
        let variables: Vec<_> = lines.iter().map(line_json).collect();
        print_json(out, json!({"environment": label, "variables": variables}));
        return Ok(Exit::Success);
    }
    for warning in &target.warnings {
        let _ = writeln!(out, "! {warning}");
    }
    if lines.is_empty() {
        let _ = writeln!(out, "{label} (no variables)");
        return Ok(Exit::Success);
    }
    let _ = writeln!(out, "{label}: what a process started here gets");
    let hook_loaded = ctx.hook_state.is_some();
    for line in &lines {
        let _ = writeln!(out, "{}", line_text(line, hook_loaded));
    }
    Ok(Exit::Success)
}

/// `✓ NAME=mask: <run part>; <shell part>`.
fn line_text(line: &Line, hook_loaded: bool) -> String {
    let Line {
        name,
        masked,
        inject,
        run,
        shell,
    } = line;
    let run_part = match run {
        Run::Passed => "smart-env run passes it".to_owned(),
        Run::SkippedReserved => {
            format!("smart-env run skips it (reserved; allow: smart-env allow --var {name})")
        }
        Run::SkippedChanged => format!(
            "smart-env run skips it (changed since allowed; allow: smart-env allow --var {name})"
        ),
    };
    let shell_part = match shell {
        InShell::Same => "this shell has it".to_owned(),
        InShell::Different(other) => format!("this shell has another value, {other}"),
        InShell::Missing if *inject == Inject::Run => "not in this shell (run only)".to_owned(),
        InShell::Missing if !hook_loaded => "not in this shell (shell hook not loaded)".to_owned(),
        InShell::Missing => "not in this shell".to_owned(),
    };
    let symbol = match (run, shell) {
        (_, InShell::Different(_)) | (Run::SkippedReserved | Run::SkippedChanged, _) => '!',
        (Run::Passed, InShell::Same) => '✓',
        (Run::Passed, InShell::Missing) => '-',
    };
    format!("{symbol} {name}={masked}: {run_part}; {shell_part}")
}

fn line_json(line: &Line) -> serde_json::Value {
    let (shell, shell_masked) = match &line.shell {
        InShell::Same => ("same", None),
        InShell::Different(other) => ("different", Some(other.as_str())),
        InShell::Missing => ("missing", None),
    };
    json!({
        "name": line.name,
        "masked": line.masked,
        "inject": match line.inject {
            Inject::Shell => "shell",
            Inject::Run => "run",
        },
        "run": match line.run {
            Run::Passed => "passed",
            Run::SkippedReserved => "skipped_reserved",
            Run::SkippedChanged => "skipped_changed",
        },
        "shell": shell,
        "shell_masked": shell_masked,
    })
}

/// `post…(32 chars)`, `…(6 chars)`, `…(1 char)` or `(empty)`.
fn mask(value: &str) -> String {
    let len = value.chars().count();
    if len == 0 {
        return "(empty)".to_owned();
    }
    let shown: String = if len >= MIN_SHOWN_LEN {
        value.chars().take(SHOWN).collect()
    } else {
        String::new()
    };
    let unit = if len == 1 { "char" } else { "chars" };
    format!("{shown}…({len} {unit})")
}
