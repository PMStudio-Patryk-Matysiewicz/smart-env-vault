//! `smart-env use [ENV | --reset]`: the environment of this project
//! directory on this device, kept in `state.db`; `smart-env.toml` stays as
//! it is ([[Plany/F03 - Plan wdrożenia]]).

use std::io::Write;

use serde_json::json;
use smart_env_vault::Vault;

use crate::keys::{no_data_directory, not_set_up};
use crate::target::{self, no_current_directory};
use crate::trust::state_error;
use crate::variables::print_json;
use crate::{CliError, Context, Exit, ProjectFile};

/// `smart-env use`: shows the choice; with `environment` stores it, with
/// `reset` forgets it.
///
/// # Errors
/// `project_file_not_found` outside a project, `usage` for
/// `<project>/<environment>`, `environment_not_found`,
/// `environment_protected`.
pub(crate) fn use_env(
    ctx: &mut Context<'_>,
    json: bool,
    environment: Option<&str>,
    reset: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    if environment.is_some_and(|name| name.contains('/')) {
        return Err(CliError::new(
            "usage",
            Exit::Usage,
            "smart-env use chooses an environment of this project, not of another one.",
        )
        .with_hint("Name an environment of this project: smart-env use <environment>"));
    }
    let data = ctx.data.clone().ok_or_else(no_data_directory)?;
    if !data.vault_db().exists() {
        return Err(not_set_up());
    }
    let dir = ctx.current_dir.as_ref().ok_or_else(no_current_directory)?;
    let (path, file) = ProjectFile::find(dir)?;
    let vault = Vault::open(data.vault_db())?;
    let resolved = file.resolve(&vault)?;
    let project = resolved.renamed_to.unwrap_or(file.project);
    let dir = target::project_dir(&path);
    let state = data.state().map_err(state_error)?;
    let file_env = file.environment;

    if reset {
        state.clear_chosen_environment(&dir).map_err(state_error)?;
        if json {
            print_json(
                out,
                json!({ "status": "reset", "project": project, "environment": file_env }),
            );
        } else {
            let _ = writeln!(out, "✓ Back to {project}/{file_env} from smart-env.toml");
        }
        return Ok(Exit::Success);
    }

    let Some(name) = environment else {
        let chosen = target::chosen(&vault, Some(&state), &dir, resolved.id);
        let (environment, source) = match &chosen {
            Some(info) => (info.name.as_str(), "use"),
            None => (file_env.as_str(), "file"),
        };
        if json {
            print_json(
                out,
                json!({
                    "project": project,
                    "environment": environment,
                    "source": source,
                    "file_environment": file_env,
                }),
            );
        } else if chosen.is_some() {
            let _ = writeln!(
                out,
                "{project}/{environment} (chosen with smart-env use; smart-env.toml says {file_env})"
            );
        } else {
            let _ = writeln!(out, "{project}/{environment} (from smart-env.toml)");
        }
        return Ok(Exit::Success);
    };

    let info = target::find_environment(&vault, resolved.id, &project, name)?;
    if info.protected {
        return Err(target::environment_protected(&project, &info.name));
    }
    if info.name == file_env {
        state.clear_chosen_environment(&dir).map_err(state_error)?;
    } else {
        state
            .set_chosen_environment(&dir, resolved.id, info.id)
            .map_err(state_error)?;
    }

    if json {
        print_json(
            out,
            json!({
                "status": "chosen",
                "project": project,
                "environment": info.name,
                "file_environment": file_env,
            }),
        );
    } else if info.name == file_env {
        let _ = writeln!(
            out,
            "✓ Using {project}/{} here (from smart-env.toml)",
            info.name
        );
    } else {
        let _ = writeln!(
            out,
            "✓ Using {project}/{} here (smart-env.toml says {file_env})",
            info.name
        );
    }
    Ok(Exit::Success)
}
