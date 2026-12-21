//! `smart-env project ...` and `smart-env environment ...`: create, list,
//! rename, delete (confirmed by typing the name) and protect projects and
//! environments ([[Plany/F03 - Plan wdrożenia]]).

use std::io::Write;

use serde_json::json;
use smart_env_vault::{EnvKind, EnvironmentId, ProjectId, Vault};

use crate::audit::Trail;
use crate::init::kind_of;
use crate::keys::{no_data_directory, not_set_up};
use crate::target::{self, Target, ask_no, no_current_directory, project_not_found};
use crate::variables::{count, print_json, print_warnings};
use crate::{
    CliError, Context, EnvRef, EnvironmentAction, Exit, Interaction, KindArg, ProjectAction,
    ProjectFile,
};

/// `smart-env project ACTION`.
pub(crate) fn project(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    action: &ProjectAction,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    match action {
        ProjectAction::Ls => project_ls(ctx, json, out),
        ProjectAction::Create { name } => project_create(ctx, json, name, trail, out),
        ProjectAction::Rename { from, to } => project_rename(ctx, json, from, to, trail, out),
        ProjectAction::Rm { name } => project_rm(ctx, interaction, json, name, trail, out),
    }
}

/// `smart-env environment ACTION`.
pub(crate) fn environment(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    action: &EnvironmentAction,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    match action {
        EnvironmentAction::Ls { project } => environment_ls(ctx, json, project.as_deref(), out),
        EnvironmentAction::Create {
            environment,
            kind,
            protected,
        } => environment_create(ctx, json, environment, *kind, *protected, trail, out),
        EnvironmentAction::Rename { from, to } => {
            environment_rename(ctx, json, from, to, trail, out)
        }
        EnvironmentAction::Rm { environment } => {
            environment_rm(ctx, interaction, json, environment, trail, out)
        }
        EnvironmentAction::Protect { environment } => {
            protect(ctx, interaction, json, environment, true, trail, out)
        }
        EnvironmentAction::Unprotect { environment } => {
            protect(ctx, interaction, json, environment, false, trail, out)
        }
    }
}

// --- projects ---

fn project_ls(ctx: &Context<'_>, json: bool, out: &mut dyn Write) -> Result<Exit, CliError> {
    let vault = open(ctx)?;
    let mut rows = Vec::new();
    for project in vault.projects()? {
        let environments = vault.environments(project.id)?.len();
        rows.push((project, environments));
    }

    if json {
        let projects: Vec<_> = rows
            .iter()
            .map(|(project, environments)| {
                json!({
                    "name": project.name,
                    "id": project.id.to_string(),
                    "environments": environments,
                })
            })
            .collect();
        print_json(out, json!({ "projects": projects }));
        return Ok(Exit::Success);
    }
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "No projects yet. In a project directory with .env files run: smart-env init"
        );
        return Ok(Exit::Success);
    }
    let width = rows
        .iter()
        .map(|(project, _)| project.name.len())
        .max()
        .unwrap_or(0);
    for (project, environments) in &rows {
        let environments = match environments {
            0 => "no environments".to_owned(),
            n => count(*n, "environment"),
        };
        let _ = writeln!(out, "{:<width$}  {environments}", project.name);
    }
    Ok(Exit::Success)
}

fn project_create(
    ctx: &Context<'_>,
    json: bool,
    name: &str,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let mut vault = open(ctx)?;
    let id = vault.create_project(name)?;
    trail.begin_project("project create", id, name);
    if json {
        print_json(
            out,
            json!({ "status": "created", "project": name, "id": id.to_string() }),
        );
    } else {
        let _ = writeln!(
            out,
            "✓ Created project {name}\nAdd an environment: smart-env environment create {name}/dev"
        );
    }
    Ok(Exit::Success)
}

fn project_rename(
    ctx: &Context<'_>,
    json: bool,
    from: &str,
    to: &str,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let mut vault = open(ctx)?;
    let id = find_project(&vault, from)?;
    vault.rename_project(id, to)?;
    trail.begin_project("project rename", id, to);
    trail.detail(format!("{from} → {to}"));
    if json {
        print_json(out, json!({ "status": "renamed", "from": from, "to": to }));
    } else {
        let _ = writeln!(
            out,
            "✓ Renamed project {from} to {to} (smart-env.toml files keep working through project_id)"
        );
    }
    Ok(Exit::Success)
}

fn project_rm(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    name: &str,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let mut vault = open(ctx)?;
    let id = find_project(&vault, name)?;
    trail.begin_project("project rm", id, name);
    let environments = vault.environments(id)?;
    let mut parts = Vec::new();
    for env in &environments {
        parts.push(format!(
            "{} ({})",
            env.name,
            count(vault.list(env.id)?.len(), "variable")
        ));
    }
    let what = if parts.is_empty() {
        format!("project {name} (no environments)")
    } else {
        format!("project {name}: {} and their history", parts.join(", "))
    };
    confirm_by_name(
        ctx,
        interaction,
        &format!("delete project {name}"),
        &format!("? This deletes {what}. It cannot be undone. Type {name} to confirm: "),
        name,
    )?;

    vault.remove_project(id)?;
    forget(ctx, environments.iter().map(|env| env.id));
    if json {
        print_json(
            out,
            json!({
                "status": "deleted",
                "project": name,
                "environments": environments.len(),
            }),
        );
    } else {
        let _ = writeln!(
            out,
            "✓ Deleted project {name} ({})",
            count(environments.len(), "environment")
        );
    }
    Ok(Exit::Success)
}

// --- environments ---

fn environment_ls(
    ctx: &Context<'_>,
    json: bool,
    project: Option<&str>,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let vault = open(ctx)?;
    let (project_id, project) = project_of(ctx, &vault, project)?;
    let current = current_environment(ctx, &vault, project_id);
    let mut rows = Vec::new();
    for env in vault.environments(project_id)? {
        let variables = vault.list(env.id)?.len();
        rows.push((env, variables));
    }

    if json {
        let environments: Vec<_> = rows
            .iter()
            .map(|(env, variables)| {
                json!({
                    "name": env.name,
                    "id": env.id.to_string(),
                    "kind": kind_str(env.kind),
                    "protected": env.protected,
                    "variables": variables,
                    "current": current == Some(env.id),
                })
            })
            .collect();
        print_json(
            out,
            json!({ "project": project, "environments": environments }),
        );
        return Ok(Exit::Success);
    }
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "{project} has no environments.\nAdd one: smart-env environment create {project}/dev"
        );
        return Ok(Exit::Success);
    }
    let _ = writeln!(out, "Environments of {project}:");
    let width = rows
        .iter()
        .map(|(env, _)| env.name.len())
        .max()
        .unwrap_or(0);
    for (env, variables) in &rows {
        let marker = if current == Some(env.id) { '*' } else { ' ' };
        let mut details = vec![count(*variables, "variable")];
        if kind_str(env.kind) != env.name {
            details.push(kind_str(env.kind).to_owned());
        }
        if env.protected {
            details.push("protected".to_owned());
        }
        let _ = writeln!(out, "{marker} {:<width$}  {}", env.name, details.join(", "));
    }
    Ok(Exit::Success)
}

fn environment_create(
    ctx: &Context<'_>,
    json: bool,
    environment: &EnvRef,
    kind: Option<KindArg>,
    protected: bool,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let mut vault = open(ctx)?;
    let (project_id, project) = project_of(ctx, &vault, environment.project.as_deref())?;
    let name = &environment.environment;
    let kind = kind.map_or_else(|| kind_of(name), env_kind);
    let id = vault.create_environment(project_id, name, kind)?;
    let protected = protected || kind == EnvKind::Prod;
    if protected {
        vault.set_protected(id, true)?;
    }
    trail.record_environment(
        "environment create",
        project_id,
        id,
        format!("{project}/{name}"),
        Vec::new(),
    );

    if json {
        print_json(
            out,
            json!({
                "status": "created",
                "project": project,
                "environment": name,
                "id": id.to_string(),
                "kind": kind_str(kind),
                "protected": protected,
            }),
        );
    } else {
        let marker = if protected { " (protected)" } else { "" };
        let _ = writeln!(out, "✓ Created {project}/{name}{marker}");
    }
    Ok(Exit::Success)
}

fn environment_rename(
    ctx: &Context<'_>,
    json: bool,
    from: &EnvRef,
    to: &str,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (mut vault, target) = target::resolve(ctx, Some(from))?;
    vault.rename_environment(target.environment.id, to)?;
    trail.begin("environment rename", Some(&target), Vec::new());
    trail.detail(format!("{} → {to}", target.environment.name));

    let mut warnings = target.warnings.clone();
    if names_here(ctx, &target) {
        warnings.push(format!(
            "smart-env.toml names {}; set environment = \"{to}\"",
            target.environment.name
        ));
    }
    let label_to = format!("{}/{to}", target.project);
    if json {
        print_json(
            out,
            json!({
                "status": "renamed",
                "project": target.project,
                "from": target.environment.name,
                "to": to,
                "warnings": warnings,
            }),
        );
    } else {
        print_warnings(out, &warnings);
        let _ = writeln!(out, "✓ Renamed {} to {label_to}", target.label());
    }
    Ok(Exit::Success)
}

fn environment_rm(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    environment: &EnvRef,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (mut vault, target) = target::resolve(ctx, Some(environment))?;
    trail.begin("environment rm", Some(&target), Vec::new());
    let label = target.label();
    let name = target.environment.name.clone();
    let variables = vault.list(target.environment.id)?.len();
    let with = match variables {
        0 => "with no variables".to_owned(),
        n => format!("with {} and their history", count(n, "variable")),
    };
    confirm_by_name(
        ctx,
        interaction,
        &format!("delete {label}"),
        &format!("? This deletes {label} {with}. It cannot be undone. Type {name} to confirm: "),
        &name,
    )?;

    vault.remove_environment(target.environment.id)?;
    forget(ctx, [target.environment.id]);
    let mut warnings = target.warnings.clone();
    if names_here(ctx, &target) {
        warnings.push(format!(
            "smart-env.toml names {name}, which no longer exists. Choose another: smart-env use <environment>"
        ));
    }
    if json {
        print_json(
            out,
            json!({
                "status": "deleted",
                "project": target.project,
                "environment": name,
                "variables": variables,
                "warnings": warnings,
            }),
        );
    } else {
        print_warnings(out, &warnings);
        let _ = writeln!(out, "✓ Deleted {label}");
    }
    Ok(Exit::Success)
}

fn protect(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    environment: &EnvRef,
    on: bool,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (mut vault, target) = target::resolve(ctx, Some(environment))?;
    let command = if on {
        "environment protect"
    } else {
        "environment unprotect"
    };
    trail.begin(command, Some(&target), Vec::new());
    let label = target.label();
    if !on && target.environment.protected {
        let question = format!(
            "? Stop protecting {label}? The shell hook will load it and commands will stop asking. [y/N] "
        );
        let yes = interaction.confirm(&format!("stop protecting {label}"), || {
            ask_no(ctx, &question)
        })?;
        if !yes {
            return Err(CliError::not_confirmed(format!(
                "{label} is still protected."
            )));
        }
    }
    vault.set_protected(target.environment.id, on)?;

    if json {
        print_json(
            out,
            json!({
                "status": if on { "protected" } else { "unprotected" },
                "project": target.project,
                "environment": target.environment.name,
            }),
        );
    } else if on {
        let _ = writeln!(
            out,
            "✓ {label} is protected: the shell hook never loads it, other commands ask first"
        );
    } else {
        let _ = writeln!(out, "✓ {label} is no longer protected");
    }
    Ok(Exit::Success)
}

// --- helpers ---

fn open(ctx: &Context<'_>) -> Result<Vault, CliError> {
    let data = ctx.data.as_ref().ok_or_else(no_data_directory)?;
    if !data.vault_db().exists() {
        return Err(not_set_up());
    }
    Ok(Vault::open(data.vault_db())?)
}

fn find_project(vault: &Vault, name: &str) -> Result<ProjectId, CliError> {
    vault
        .find_project(name)?
        .ok_or_else(|| project_not_found(name))
}

/// The project named on the command line, else the one of `smart-env.toml`.
fn project_of(
    ctx: &Context<'_>,
    vault: &Vault,
    name: Option<&str>,
) -> Result<(ProjectId, String), CliError> {
    if let Some(name) = name {
        return Ok((find_project(vault, name)?, name.to_owned()));
    }
    let dir = ctx.current_dir.as_ref().ok_or_else(no_current_directory)?;
    let (_, file) = ProjectFile::find(dir)?;
    let resolved = file.resolve(vault)?;
    let name = resolved.renamed_to.unwrap_or(file.project);
    Ok((resolved.id, name))
}

/// `smart-env.toml` of the current directory, if it belongs to `project`:
/// its directory and the environment it names.
fn file_here(ctx: &Context<'_>, project: ProjectId) -> Option<(std::path::PathBuf, String)> {
    let (path, file) = ProjectFile::find(ctx.current_dir.as_ref()?).ok()?;
    (file.project_id == project).then(|| (target::project_dir(&path), file.environment))
}

/// Whether `smart-env.toml` here names the target's environment.
fn names_here(ctx: &Context<'_>, target: &Target) -> bool {
    file_here(ctx, target.project_id)
        .is_some_and(|(_, environment)| environment == target.environment.name)
}

/// The environment commands use here by default (`use`, else the file).
fn current_environment(
    ctx: &Context<'_>,
    vault: &Vault,
    project: ProjectId,
) -> Option<EnvironmentId> {
    let (dir, environment) = file_here(ctx, project)?;
    let state = ctx.data.as_ref()?.state().ok();
    if let Some(info) = target::chosen(vault, state.as_ref(), &dir, project) {
        return Some(info.id);
    }
    vault
        .environments(project)
        .ok()?
        .into_iter()
        .find(|info| info.name == environment)
        .map(|info| info.id)
}

/// Forgets `use` choices and consents of deleted environments on this
/// device; the vault is already changed, so failures are not fatal.
fn forget(ctx: &Context<'_>, environments: impl IntoIterator<Item = EnvironmentId>) {
    let Some(state) = ctx.data.as_ref().and_then(|data| data.state().ok()) else {
        return;
    };
    for env in environments {
        let _ = state.forget_environment(env);
    }
}

/// Irreversible deletion: the user types `name`; `--yes` skips the question.
fn confirm_by_name(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    action: &str,
    question: &str,
    name: &str,
) -> Result<(), CliError> {
    let typed = interaction.confirm(action, || {
        ctx.terminal
            .as_deref_mut()
            .and_then(|terminal| terminal.ask(question).ok())
            .is_some_and(|answer| answer.trim() == name)
    })?;
    if typed {
        Ok(())
    } else {
        Err(CliError::not_confirmed(
            "Not deleted: the name did not match.",
        ))
    }
}

fn env_kind(kind: KindArg) -> EnvKind {
    match kind {
        KindArg::Dev => EnvKind::Dev,
        KindArg::Staging => EnvKind::Staging,
        KindArg::Prod => EnvKind::Prod,
        KindArg::Custom => EnvKind::Custom,
    }
}

fn kind_str(kind: EnvKind) -> &'static str {
    match kind {
        EnvKind::Dev => "dev",
        EnvKind::Staging => "staging",
        EnvKind::Prod => "prod",
        EnvKind::Custom => "custom",
    }
}
