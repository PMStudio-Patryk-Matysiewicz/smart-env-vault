//! Which environment a variable command works on: `--env <project>/<env>`
//! (by project name in the vault, no `smart-env.toml` needed), `--env <env>`
//! (project from the nearest `smart-env.toml`, its `project_id` decides) or
//! the project of `smart-env.toml` with the environment chosen with
//! `smart-env use` on this device, else the one the file names (F03).

use std::path::{Path, PathBuf};

use smart_env_vault::{EnvironmentInfo, ProjectId, StateStore, Vault};

use crate::keys::{no_data_directory, not_set_up};
use crate::{CliError, Context, EnvRef, Exit, Interaction, ProjectFile};

/// The environment a command works on.
#[derive(Debug)]
pub(crate) struct Target {
    /// Current project name in the vault.
    pub project: String,
    /// Stable project id.
    pub project_id: ProjectId,
    /// The environment.
    pub environment: EnvironmentInfo,
    /// Warnings to show (e.g. the project was renamed since `smart-env.toml`
    /// was written).
    pub warnings: Vec<String>,
}

impl Target {
    /// `<project>/<environment>` for messages.
    pub fn label(&self) -> String {
        format!("{}/{}", self.project, self.environment.name)
    }
}

/// Opens the vault and resolves `env` (`--env`) against it, `smart-env use`
/// and `smart-env.toml`.
///
/// # Errors
/// `not_set_up`, `no_data_directory`, `no_current_directory`,
/// `project_file_*`, `project_id_mismatch`, `project_not_found`,
/// `environment_not_found` (hint lists the project's environments).
pub(crate) fn resolve(
    ctx: &Context<'_>,
    env: Option<&EnvRef>,
) -> Result<(Vault, Target), CliError> {
    let data = ctx.data.as_ref().ok_or_else(no_data_directory)?;
    if !data.vault_db().exists() {
        return Err(not_set_up());
    }
    let vault = Vault::open(data.vault_db())?;

    if let Some(EnvRef {
        project: Some(project),
        environment,
    }) = env
    {
        let id = vault
            .find_project(project)?
            .ok_or_else(|| project_not_found(project))?;
        let info = find_environment(&vault, id, project, environment)?;
        return Ok((
            vault,
            Target {
                project: project.clone(),
                project_id: id,
                environment: info,
                warnings: Vec::new(),
            },
        ));
    }

    let dir = ctx.current_dir.as_ref().ok_or_else(no_current_directory)?;
    let (path, file) = ProjectFile::find(dir)?;
    let resolved = file.resolve(&vault)?;
    let warnings: Vec<String> = resolved.warning().into_iter().collect();
    let project = resolved
        .renamed_to
        .clone()
        .unwrap_or_else(|| file.project.clone());

    let info = match env {
        Some(env) => find_environment(&vault, resolved.id, &project, &env.environment)?,
        None => {
            let state = data.state().ok();
            match chosen(&vault, state.as_ref(), &project_dir(&path), resolved.id) {
                Some(info) => info,
                None => find_environment(&vault, resolved.id, &project, &file.environment)?,
            }
        }
    };
    Ok((
        vault,
        Target {
            project,
            project_id: resolved.id,
            environment: info,
            warnings,
        },
    ))
}

/// The directory of `smart-env.toml` at `path`, canonical when possible (the
/// key of `use` and `allow`).
pub(crate) fn project_dir(path: &Path) -> PathBuf {
    let dir = path.parent().unwrap_or(path);
    std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

/// The environment chosen with `smart-env use` for `project` in `dir`, if
/// there is one and it still exists.
pub(crate) fn chosen(
    vault: &Vault,
    state: Option<&StateStore>,
    dir: &Path,
    project: ProjectId,
) -> Option<EnvironmentInfo> {
    let env = state?.chosen_environment(dir, project).ok()??;
    vault
        .environments(project)
        .ok()?
        .into_iter()
        .find(|info| info.id == env)
}

/// The environment `name` of `project`.
///
/// # Errors
/// `environment_not_found` with the project's environments in the hint.
pub(crate) fn find_environment(
    vault: &Vault,
    project_id: ProjectId,
    project: &str,
    name: &str,
) -> Result<EnvironmentInfo, CliError> {
    let environments = vault.environments(project_id)?;
    environments
        .iter()
        .find(|info| info.name == name)
        .cloned()
        .ok_or_else(|| environment_not_found(project, name, &environments))
}

/// Asks before a command reads values for a process or changes an
/// environment that is protected (F03): `[y/N]` on a terminal, `--yes`
/// without one.
///
/// # Errors
/// `confirmation_required` without a terminal and `--yes`, `not_confirmed`
/// for any answer but yes.
pub(crate) fn confirm_protected(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    target: &Target,
) -> Result<(), CliError> {
    if !target.environment.protected {
        return Ok(());
    }
    let label = target.label();
    let question = format!("? {label} is protected. Continue? [y/N] ");
    let yes = interaction.confirm(&format!("{label} is protected"), || ask_no(ctx, &question))?;
    if yes {
        Ok(())
    } else {
        Err(CliError::not_confirmed(format!(
            "Stopped: {label} is protected and was not confirmed."
        )))
    }
}

/// `[y/N]`: only `y` / `yes` is yes; anything else or a closed terminal is no.
pub(crate) fn ask_no(ctx: &mut Context<'_>, question: &str) -> bool {
    let Some(terminal) = ctx.terminal.as_deref_mut() else {
        return false;
    };
    terminal
        .ask(question)
        .is_ok_and(|answer| matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// `activate` and `use` never take a protected environment.
pub(crate) fn environment_protected(project: &str, environment: &str) -> CliError {
    CliError::new(
        "environment_protected",
        Exit::Access,
        format!("{project}/{environment} is protected and is not loaded into a shell."),
    )
    .with_hint(format!(
        "Use: smart-env run --env {environment} -- <command>"
    ))
}

pub(crate) fn no_current_directory() -> CliError {
    CliError::new(
        "no_current_directory",
        Exit::Failure,
        "Cannot determine the current directory.",
    )
    .with_hint("Name the environment explicitly: --env <project>/<environment>")
}

pub(crate) fn project_not_found(project: &str) -> CliError {
    CliError::new(
        "project_not_found",
        Exit::NotFound,
        format!("Project {project} is not in this vault."),
    )
    .with_hint("Create it from the project's .env files: smart-env init")
}

fn environment_not_found(
    project: &str,
    environment: &str,
    existing: &[EnvironmentInfo],
) -> CliError {
    let names: Vec<&str> = existing.iter().map(|info| info.name.as_str()).collect();
    CliError::new(
        "environment_not_found",
        Exit::NotFound,
        format!("Environment {project}/{environment} not found."),
    )
    .with_hint(format!("Environments of {project}: {}", names.join(", ")))
}
