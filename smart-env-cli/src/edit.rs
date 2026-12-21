//! `smart-env edit NAME`: the value in the user's editor, through an
//! owner-only file in a private (memory-backed) directory that is always
//! removed ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use smart_env_vault::{Access, MAX_VALUE_LEN, SecretError, SecretValue, VaultError};
use zeroize::Zeroizing;

use crate::audit::Trail;
use crate::export::environment_proxied;
use crate::keys::device_key;
use crate::reserved::is_reserved;
use crate::target;
use crate::variables::{
    empty_value, parse_name, print_json, print_warnings, value_not_utf8, warnings,
};
use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// Opens `name` of the environment chosen by `env` in the editor and saves
/// the result as a new version when it changed.
pub(crate) fn edit(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    name: &str,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let name = parse_name(name)?;
    let (mut vault, target) = target::resolve(ctx, env)?;
    trail.begin("edit", Some(&target), vec![name.clone()]);
    if target.environment.access == Access::Proxied {
        return Err(environment_proxied(&target));
    }
    if ctx.terminal.is_none() {
        return Err(terminal_required(name.as_str()));
    }
    let dir = ctx
        .private_temp_dir
        .clone()
        .ok_or_else(no_private_temp_dir)?;
    target::confirm_protected(ctx, interaction, &target)?;
    let key = device_key(ctx)?;
    let env_id = target.environment.id;
    let current = vault.get(env_id, &name, &key)?;

    let file = TempFile::create(&dir)?;
    {
        let mut handle = file.open_existing()?;
        if let Some(current) = &current {
            handle
                .write_all(current.expose().as_bytes())
                .map_err(|_| temp_file_failed(&dir))?;
        }
    }
    run_editor(ctx.editor.as_deref(), &file.path)?;
    let edited = file.read()?;
    drop(file);

    if current
        .as_ref()
        .is_some_and(|current| current.expose() == edited.expose())
    {
        if json {
            print_json(
                out,
                json!({
                    "status": "unchanged",
                    "project": target.project,
                    "environment": target.environment.name,
                    "name": name.as_str(),
                }),
            );
        } else {
            let _ = writeln!(out, "✓ {name} unchanged");
        }
        return Ok(Exit::Success);
    }
    if edited.expose().is_empty() {
        return Err(empty_value(&name));
    }

    let outcome = vault.set_with(env_id, &name, &edited, None, &key)?;
    let reserved = is_reserved(name.as_str());
    let warnings = warnings(&target, reserved.then_some(&name));
    if json {
        print_json(
            out,
            json!({
                "status": "saved",
                "project": target.project,
                "environment": target.environment.name,
                "name": name.as_str(),
                "version": outcome.version,
                "reserved": reserved,
                "warnings": warnings,
            }),
        );
    } else {
        print_warnings(out, &warnings);
        let _ = writeln!(
            out,
            "✓ {name} saved in {} (version {})",
            target.label(),
            outcome.version
        );
    }
    Ok(Exit::Success)
}

/// Runs the editor like git does, so `$EDITOR` may hold arguments
/// (`code --wait`): `sh -c '<editor> "$1"' sh <file>`.
fn run_editor(editor: Option<&std::ffi::OsStr>, file: &Path) -> Result<(), CliError> {
    let editor = editor.map_or_else(|| "vi".into(), |editor| editor.to_string_lossy());
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("{editor} \"$1\""))
        .arg("sh")
        .arg(file)
        .status()
        .map_err(|_| editor_failed(&editor))?;
    if status.success() {
        Ok(())
    } else {
        Err(editor_failed(&editor))
    }
}

/// `smart-env-<random>.txt`, `0600`, removed when dropped (also after an
/// error or a failing editor).
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn create(dir: &Path) -> Result<Self, CliError> {
        for _ in 0..8 {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).map_err(|_| temp_file_failed(dir))?;
            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = dir.join(format!("smart-env-{suffix}.txt"));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(_) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(temp_file_failed(dir)),
            }
        }
        Err(temp_file_failed(dir))
    }

    fn open_existing(&self) -> Result<File, CliError> {
        OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|_| temp_file_failed(&self.path))
    }

    /// The edited value: one trailing `\n` or `\r\n` cut (editors add one).
    fn read(&self) -> Result<SecretValue, CliError> {
        let mut bytes = Zeroizing::new(Vec::new());
        File::open(&self.path)
            .and_then(|file| file.take(MAX_VALUE_LEN as u64 + 3).read_to_end(&mut bytes))
            .map_err(|_| temp_file_failed(&self.path))?;
        let len = bytes.len();
        if bytes.ends_with(b"\r\n") {
            bytes.truncate(len - 2);
        } else if bytes.ends_with(b"\n") {
            bytes.truncate(len - 1);
        }
        if bytes.len() > MAX_VALUE_LEN {
            return Err(VaultError::Secret(SecretError::ValueTooLarge).into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| value_not_utf8())?;
        SecretValue::new(text.to_owned()).map_err(|error| VaultError::Secret(error).into())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        // Overwrite before unlinking, for a directory that is not in memory.
        if let Ok(metadata) = fs::metadata(&self.path)
            && let Ok(mut file) = OpenOptions::new().write(true).open(&self.path)
        {
            let zeros = vec![0u8; usize::try_from(metadata.len()).unwrap_or(0)];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

// --- errors ---

fn terminal_required(name: &str) -> CliError {
    CliError::new(
        "terminal_required",
        Exit::Usage,
        "smart-env edit opens an editor and needs a terminal (also with --yes).",
    )
    .with_hint(format!(
        "Without a terminal: printf '%s' \"$VALUE\" | smart-env set {name} --stdin"
    ))
}

fn no_private_temp_dir() -> CliError {
    CliError::new(
        "no_private_temp_dir",
        Exit::Failure,
        "There is no private directory in memory for the file to edit (XDG_RUNTIME_DIR is not set); nothing was written.",
    )
    .with_hint("Log in with a session that sets XDG_RUNTIME_DIR, or use: smart-env set NAME")
}

fn temp_file_failed(path: &Path) -> CliError {
    CliError::new(
        "temp_file_failed",
        Exit::Failure,
        format!("Could not use the file to edit in {}.", path.display()),
    )
    .with_hint("Use instead: smart-env set NAME")
}

fn editor_failed(editor: &str) -> CliError {
    CliError::new(
        "editor_failed",
        Exit::Failure,
        format!("The editor ({editor}) failed; nothing was saved."),
    )
    .with_hint("Set the editor with VISUAL or EDITOR, e.g. export EDITOR=nano")
}
