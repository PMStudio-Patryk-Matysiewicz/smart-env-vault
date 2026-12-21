//! `smart-env copy NAME`: the value to the clipboard, cleared after 30 s if
//! it is still there; `smart-env clipboard-clear` does the clearing in the
//! background ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]).
//!
//! The value never reaches the output or a command line: it goes to the
//! clipboard tool's stdin, and the clearing process gets only its SHA-256,
//! also on stdin.

use std::io::{self, Read, Write};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use sha2::{Digest, Sha256};
use smart_env_vault::{Access, VarName, VaultError};

use crate::audit::Trail;
use crate::export::environment_proxied;
use crate::keys::device_key;
use crate::target;
use crate::variables::print_json;
use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// How long the value stays on the clipboard.
const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Copies `name` of the environment chosen by `env` and asks the clipboard
/// to clear it later.
pub(crate) fn copy(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    name: &str,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let name = VarName::parse(name).map_err(|error| CliError::from(VaultError::Secret(error)))?;
    let (vault, target) = target::resolve(ctx, env)?;
    trail.begin("copy", Some(&target), vec![name.clone()]);
    if target.environment.access == Access::Proxied {
        return Err(environment_proxied(&target));
    }
    target::confirm_protected(ctx, interaction, &target)?;
    let key = device_key(ctx)?;
    let value = vault
        .get(target.environment.id, &name, &key)?
        .ok_or(VaultError::SecretNotFound)?;

    let text = SecretString::from(value.expose().to_owned());
    ctx.clipboard.copy(&text).map_err(clipboard_error)?;
    let hash: [u8; 32] = Sha256::digest(value.expose().as_bytes()).into();
    let scheduled = ctx.clipboard.clear_later(hash, CLEAR_AFTER).is_ok();

    let seconds = CLEAR_AFTER.as_secs();
    if json {
        let clear_after = if scheduled {
            json!(seconds)
        } else {
            serde_json::Value::Null
        };
        print_json(
            out,
            json!({"status": "copied", "name": name.as_str(), "clear_after": clear_after}),
        );
    } else if scheduled {
        let _ = writeln!(
            out,
            "✓ {name} copied to the clipboard; it is cleared in {seconds} s"
        );
    } else {
        let _ = writeln!(out, "✓ {name} copied to the clipboard");
        let _ = writeln!(
            out,
            "! It could not be scheduled for clearing: clear the clipboard yourself"
        );
    }
    Ok(Exit::Success)
}

/// `smart-env clipboard-clear --after SECONDS`: waits, then clears the
/// clipboard if its SHA-256 equals the hex digest read from stdin.
///
/// Runs in the background with nobody to read errors: anything unexpected
/// (no digest, no clipboard) leaves the clipboard as it is and succeeds.
pub(crate) fn clipboard_clear(ctx: &mut Context<'_>, after: u64) -> Result<Exit, CliError> {
    let mut input = String::new();
    // A digest is 64 hex characters; more is not a digest.
    let read = ctx.stdin.as_mut().take(130).read_to_string(&mut input);
    let Some(expected) = read.ok().and_then(|_| parse_digest(input.trim())) else {
        return Ok(Exit::Success);
    };
    if after > 0 {
        std::thread::sleep(Duration::from_secs(after));
    }
    if let Ok(Some(current)) = ctx.clipboard.paste() {
        let hash: [u8; 32] = Sha256::digest(current.expose_secret().as_bytes()).into();
        if hash == expected {
            let _ = ctx.clipboard.clear();
        }
    }
    Ok(Exit::Success)
}

/// 64 hex characters as 32 bytes.
fn parse_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut digest = [0u8; 32];
    for (byte, pair) in digest.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(digest)
}

// --- errors ---

fn clipboard_error(error: io::Error) -> CliError {
    if error.kind() == io::ErrorKind::NotFound {
        CliError::new(
            "clipboard_unavailable",
            Exit::Failure,
            "No clipboard is available: smart-env needs wl-copy (Wayland), xclip or xsel (X11), or pbcopy (macOS).",
        )
        .with_hint("Install wl-clipboard or xclip, or print the value: smart-env export --reveal")
    } else {
        CliError::new(
            "clipboard_failed",
            Exit::Failure,
            format!("Copying to the clipboard failed: {error}."),
        )
        .with_hint("Print the value instead: smart-env export --reveal")
    }
}
