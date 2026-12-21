//! `smart-env export [--format dotenv|json|shell] [--reveal]
//! [--include-reserved]`: the environment's values on stdout for tools that
//! read files ([[Plany/export - Plan wdrożenia]], F07 1–2).
//!
//! Values go only to stdout, and never to a terminal without `--reveal`
//! (ADR-003); warnings go to stderr without values. A `proxied` environment
//! is never exported; a `protected` one is confirmed first.

use std::io::Write;

use smart_env_vault::{Access, SecretValue};
use zeroize::Zeroizing;

use crate::audit::Trail;
use crate::keys::device_key;
use crate::reserved::{Consent, consent, is_reserved};
use crate::target::{self, Target};
use crate::{CliError, Context, EnvRef, Exit, FormatArg, Interaction, Shell};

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
///
/// Every refusal comes before the key is used, so stdout stays empty.
// Crate-private; the context, the global flags, the audit trail and each
// argument of the command.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    options: Options,
    trail: &mut Trail,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Exit, CliError> {
    let format = options.format.unwrap_or(if json {
        FormatArg::Json
    } else {
        FormatArg::Dotenv
    });
    let (vault, target) = target::resolve(ctx, env)?;
    trail.begin("export", Some(&target), Vec::new());
    trail.detail(format_name(format));
    if target.environment.access == Access::Proxied {
        return Err(environment_proxied(&target));
    }
    if ctx.stdout_is_terminal && !options.reveal {
        return Err(reveal_required());
    }
    target::confirm_protected(ctx, interaction, &target)?;
    let key = device_key(ctx)?;
    let variables = vault.read_all(target.environment.id, &key)?;

    // Consent for reserved names lives in state.db (smart-env allow --var).
    let state = ctx.data.as_ref().and_then(|data| data.state().ok());
    let mut skipped = Vec::new();
    let mut changed = Vec::new();
    let mut exported: Vec<(String, SecretValue)> = Vec::new();
    let mut exported_names = Vec::new();
    for (meta, value) in variables {
        let name = meta.name.as_str().to_owned();
        if is_reserved(&name) && !options.include_reserved {
            match consent(state.as_ref(), target.environment.id, &meta) {
                Consent::Current => {}
                Consent::Stale => {
                    changed.push(name);
                    continue;
                }
                Consent::Missing => {
                    skipped.push(name);
                    continue;
                }
            }
        }
        exported_names.push(meta.name);
        exported.push((name, value));
    }
    trail.names(exported_names);

    for warning in &target.warnings {
        let _ = writeln!(err, "! {warning}");
    }
    for name in &skipped {
        let _ = writeln!(
            err,
            "! {name} is a reserved name and was not exported. Add it with: smart-env allow --var {name} (or export --include-reserved)"
        );
    }
    for name in &changed {
        let _ = writeln!(
            err,
            "! {name} changed since you allowed it and was not exported. Allow the new value with: smart-env allow --var {name}"
        );
    }

    let text = render(format, &exported);
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
    Ok(Exit::Success)
}

/// `dotenv`, `json`, `shell`: the `--format` value, for the audit log.
fn format_name(format: FormatArg) -> &'static str {
    match format {
        FormatArg::Dotenv => "dotenv",
        FormatArg::Json => "json",
        FormatArg::Shell => "shell",
    }
}

/// The whole output, kept in memory that is wiped when dropped.
fn render(format: FormatArg, variables: &[(String, SecretValue)]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::new());
    match format {
        FormatArg::Dotenv => {
            for (name, value) in variables {
                text.push_str(name);
                text.push('=');
                text.push_str(&dotenv_value(value.expose()));
                text.push('\n');
            }
        }
        FormatArg::Shell => {
            for (name, value) in variables {
                text.push_str("export ");
                text.push_str(name);
                text.push('=');
                text.push_str(&Shell::Bash.quote(value.expose()));
                text.push('\n');
            }
        }
        FormatArg::Json => {
            let object: serde_json::Map<String, serde_json::Value> = variables
                .iter()
                .map(|(name, value)| (name.clone(), value.expose().into()))
                .collect();
            text.push_str(&serde_json::Value::Object(object).to_string());
            text.push('\n');
        }
    }
    text
}

/// A value for a `.env` line, quoted only when needed: plain values stay
/// as they are, so `docker run --env-file` (which knows no quotes) and the
/// smart-env parser read them the same.
pub(crate) fn dotenv_value(value: &str) -> Zeroizing<String> {
    let plain = !value.contains(['\n', '\r'])
        && value.trim() == value
        && !value.starts_with(['\'', '"', '#'])
        && !comment_inside(value);
    if plain {
        return Zeroizing::new(value.to_owned());
    }
    if !value.contains('\'') {
        // Nothing is an escape inside '…', newlines included.
        return Zeroizing::new(format!("'{value}'"));
    }
    let mut quoted = Zeroizing::new(String::with_capacity(value.len() + 2));
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

/// `#` after whitespace starts a comment in an unquoted value.
fn comment_inside(value: &str) -> bool {
    let mut previous_blank = false;
    value.chars().any(|character| {
        let comment = character == '#' && previous_blank;
        previous_blank = character.is_whitespace();
        comment
    })
}

// --- errors ---

fn reveal_required() -> CliError {
    CliError::new(
        "reveal_required",
        Exit::Usage,
        "export would print secret values on the terminal.",
    )
    .with_hint("Redirect the output (smart-env export > FILE, | TOOL) or add --reveal")
}

pub(crate) fn environment_proxied(target: &Target) -> CliError {
    CliError::new(
        "environment_proxied",
        Exit::Access,
        format!(
            "{} is proxied: its values are not available on this device.",
            target.label()
        ),
    )
    .with_hint("Use it through the proxy: smart-env run -- <command>")
}
