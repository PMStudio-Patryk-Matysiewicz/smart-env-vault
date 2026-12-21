//! Local audit log (F08 3, [[Plany/audyt - Plan wdrożenia]]): commands note
//! what they do in a [`Trail`], `execute` writes it to `state.db` when the
//! command ends; `smart-env audit` shows it, newest first. Names,
//! environments and outcomes only, never values.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use smart_env_vault::{
    AuditEntry, AuditEvent, AuditOutcome, AuditQuery, DataPaths, EnvironmentId, ProjectId, VarName,
};

use crate::keys::no_data_directory;
use crate::target::{self, Target};
use crate::trust::state_error;
use crate::variables::print_json;
use crate::{CliError, Context, EnvRef, Exit};

/// Entries shown without `--limit`.
const DEFAULT_LIMIT: u32 = 50;

/// Error codes of refusals by policy: recorded as `refused`. Other errors
/// leave no entry (nothing was done and nothing was refused).
const REFUSALS: &[&str] = &[
    "confirmation_required",
    "not_confirmed",
    "reveal_required",
    "project_not_allowed",
];

/// What one command run does, for the audit log.
///
/// A command calls [`Trail::begin`] once it knows what it works on: the
/// entry is recorded as done when the command succeeds, as refused when a
/// policy stops it, and dropped on any other error. A `--dry-run` never
/// begins one. [`Trail::record`] adds an entry at once (one per environment
/// for `init`).
#[derive(Default)]
pub(crate) struct Trail {
    pending: Option<AuditEvent>,
    recorded: Vec<AuditEvent>,
}

impl Trail {
    /// The operation the command is about to do.
    pub fn begin(&mut self, command: &str, target: Option<&Target>, names: Vec<VarName>) {
        self.pending = Some(event(command, target, names));
    }

    /// An operation on a whole project; `label` is its name.
    pub fn begin_project(&mut self, command: &str, project: ProjectId, label: &str) {
        let mut event = event(command, None, Vec::new());
        event.project = Some(project);
        event.target = Some(label.to_owned());
        self.pending = Some(event);
    }

    /// Replaces the names of the operation begun (known only at the end,
    /// e.g. what `export` printed).
    pub fn names(&mut self, names: Vec<VarName>) {
        if let Some(event) = &mut self.pending {
            event.names = names;
        }
    }

    /// Adds a detail to the operation begun.
    pub fn detail(&mut self, detail: impl Into<String>) {
        if let Some(event) = &mut self.pending {
            event.detail = Some(detail.into());
        }
    }

    /// A done operation, recorded whatever happens next.
    pub fn record(
        &mut self,
        command: &str,
        target: Option<&Target>,
        names: Vec<VarName>,
        detail: Option<String>,
    ) {
        let mut event = event(command, target, names);
        event.detail = detail;
        self.recorded.push(event);
    }

    /// A done operation on an environment known by id and label (`init`
    /// creates them, there is no [`Target`] yet).
    pub fn record_environment(
        &mut self,
        command: &str,
        project: ProjectId,
        environment: EnvironmentId,
        label: String,
        names: Vec<VarName>,
    ) {
        let mut event = event(command, None, names);
        event.project = Some(project);
        event.environment = Some(environment);
        event.target = Some(label);
        self.recorded.push(event);
    }

    /// Writes the entries of a command that ended with `result` to
    /// `state.db`. A failure is only a warning on `err`: the command's
    /// outcome stays as it is.
    pub fn finish(
        self,
        result: &Result<Exit, CliError>,
        data: Option<&DataPaths>,
        err: &mut dyn Write,
    ) {
        let mut events = self.recorded;
        if let Some(mut event) = self.pending {
            match result {
                Ok(_) => events.push(event),
                Err(error) if REFUSALS.contains(&error.code()) => {
                    event.outcome = AuditOutcome::Refused;
                    event.reason = Some(error.code().to_owned());
                    events.push(event);
                }
                Err(_) => {}
            }
        }
        let Some(data) = data else {
            return;
        };
        if events.is_empty() {
            return;
        }
        let written = data.state().and_then(|state| {
            events
                .iter()
                .try_for_each(|event| state.record_audit(event))
        });
        if let Err(error) = written {
            let _ = writeln!(err, "! Not written to the audit log: {error}");
        }
    }
}

fn event(command: &str, target: Option<&Target>, names: Vec<VarName>) -> AuditEvent {
    AuditEvent {
        command: command.to_owned(),
        project: target.map(|target| target.project_id),
        environment: target.map(|target| target.environment.id),
        target: target.map(Target::label),
        names,
        outcome: AuditOutcome::Done,
        reason: None,
        detail: None,
    }
}

/// `--since`: a number and a unit, `m`, `h` or `d`; seconds.
///
/// # Errors
/// Anything else, as a message for clap.
pub(crate) fn parse_since(text: &str) -> Result<u64, String> {
    let invalid = || "expected a number and a unit: 30m, 24h, 7d".to_owned();
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let seconds = match unit {
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return Err(invalid()),
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let number: u64 = number.parse().map_err(|_| invalid())?;
    if number == 0 {
        return Err(invalid());
    }
    number.checked_mul(seconds).ok_or_else(invalid)
}

/// `smart-env audit [--env [PROJECT/]ENV] [--since DURATION] [--limit N]`.
///
/// Reads only `state.db`: needs no key. Without `--env` every entry of this
/// device.
pub(crate) fn audit(
    ctx: &mut Context<'_>,
    json: bool,
    env: Option<&EnvRef>,
    since: Option<u64>,
    limit: Option<u32>,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let target = env
        .map(|env| target::resolve(ctx, Some(env)).map(|(_, target)| target))
        .transpose()?;
    let data = ctx.data.as_ref().ok_or_else(no_data_directory)?;
    let limit = limit.unwrap_or(DEFAULT_LIMIT);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let query = AuditQuery {
        environment: target.as_ref().map(|target| target.environment.id),
        since: since.map(|since| i64::try_from(now.saturating_sub(since)).unwrap_or(i64::MAX)),
        limit: Some(limit as usize + 1),
    };
    let mut entries = if data.state_db().exists() {
        data.state()
            .and_then(|state| state.audit(&query))
            .map_err(state_error)?
    } else {
        Vec::new()
    };
    let more = entries.len() > limit as usize;
    entries.truncate(limit as usize);

    if json {
        let entries: Vec<_> = entries.iter().map(entry_json).collect();
        print_json(out, json!({"entries": entries, "more": more}));
        return Ok(Exit::Success);
    }

    if entries.is_empty() {
        let _ = match &target {
            Some(target) => writeln!(out, "No audit entries for {}.", target.label()),
            None => writeln!(out, "No audit entries on this device."),
        };
        return Ok(Exit::Success);
    }
    let command_width = width(entries.iter().map(|entry| entry.event.command.len()));
    let target_width = width(entries.iter().map(|entry| target_text(entry).len()));
    for entry in &entries {
        let line = format!(
            "{} UTC  {:<command_width$}  {:<target_width$}  {}",
            entry.at,
            entry.event.command,
            target_text(entry),
            what(&entry.event),
        );
        let _ = writeln!(out, "{}", line.trim_end());
    }
    if more {
        let _ = writeln!(
            out,
            "Older entries: smart-env audit --limit {}",
            limit.saturating_mul(2)
        );
    }
    Ok(Exit::Success)
}

fn width(lengths: impl Iterator<Item = usize>) -> usize {
    lengths.max().unwrap_or(0)
}

fn target_text(entry: &AuditEntry) -> &str {
    entry.event.target.as_deref().unwrap_or("-")
}

/// Names, detail in parentheses and the reason of a refusal.
fn what(event: &AuditEvent) -> String {
    let names: Vec<&str> = event.names.iter().map(VarName::as_str).collect();
    let mut text = names.join(", ");
    if let Some(detail) = &event.detail {
        if text.is_empty() {
            text.clone_from(detail);
        } else {
            text = format!("{text} ({detail})");
        }
    }
    if event.outcome == AuditOutcome::Refused {
        let reason = event.reason.as_deref().unwrap_or("refused");
        text = format!("{text}  refused: {reason}");
    }
    text.trim().to_owned()
}

fn entry_json(entry: &AuditEntry) -> serde_json::Value {
    let event = &entry.event;
    json!({
        "at": entry.at,
        "command": event.command,
        "environment": event.target,
        "names": event.names.iter().map(VarName::as_str).collect::<Vec<_>>(),
        "outcome": match event.outcome {
            AuditOutcome::Done => "done",
            AuditOutcome::Refused => "refused",
        },
        "reason": event.reason,
        "detail": event.detail,
    })
}
