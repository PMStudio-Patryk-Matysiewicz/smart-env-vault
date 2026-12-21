//! Local audit log in `state.db` (F08 3, [[Plany/audyt - Plan wdrożenia]]):
//! what happened on this device, when, about which environment and names,
//! never a value.

use smart_env_vault::{
    AuditEntry, AuditEvent, AuditOutcome, AuditQuery, DataPaths, EnvironmentId, KeyId, ProjectId,
    SentSecret, StateStore, SyncDestination, VarName,
};
use std::path::Path;
use tempfile::TempDir;

// --- helpers ---

fn state(temp: &TempDir) -> (DataPaths, StateStore) {
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let state = paths.state().unwrap();
    (paths, state)
}

fn var(name: &str) -> VarName {
    VarName::parse(name).unwrap()
}

/// `command` about `env` with `names`, done.
fn event(command: &str, env: Option<EnvironmentId>, names: &[&str]) -> AuditEvent {
    AuditEvent {
        command: command.to_owned(),
        project: None,
        environment: env,
        target: env.map(|_| "payments/dev".to_owned()),
        names: names.iter().map(|name| var(name)).collect(),
        outcome: AuditOutcome::Done,
        reason: None,
        detail: None,
    }
}

fn all(state: &StateStore) -> Vec<AuditEntry> {
    state.audit(&AuditQuery::default()).unwrap()
}

fn commands(entries: &[AuditEntry]) -> Vec<&str> {
    entries
        .iter()
        .map(|entry| entry.event.command.as_str())
        .collect()
}

/// Moves entry `id` `seconds` into the past, bypassing `StateStore`.
fn age(path: &Path, id: i64, seconds: i64) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE audit SET at = at - ?2 WHERE id = ?1",
            rusqlite::params![id, seconds],
        )
        .unwrap();
}

// --- recording and reading ---

#[test]
fn empty_log_has_no_entries() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);

    assert!(all(&state).is_empty());
}

#[test]
fn recorded_event_comes_back_with_every_field() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);
    let recorded = AuditEvent {
        command: "export".to_owned(),
        project: Some(ProjectId::new()),
        environment: Some(EnvironmentId::new()),
        target: Some("payments/prod".to_owned()),
        names: vec![var("DATABASE_URL"), var("API_KEY")],
        outcome: AuditOutcome::Refused,
        reason: Some("not_confirmed".to_owned()),
        detail: Some("dotenv".to_owned()),
    };

    state.record_audit(&recorded).unwrap();

    let entries = all(&state);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].event, recorded);
}

#[test]
fn entries_come_back_newest_first() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);

    for command in ["setup", "init", "set"] {
        state.record_audit(&event(command, None, &[])).unwrap();
    }

    let entries = all(&state);
    assert_eq!(commands(&entries), ["set", "init", "setup"]);
    assert!(entries[0].id > entries[1].id && entries[1].id > entries[2].id);
}

#[test]
fn query_by_environment_keeps_only_its_entries() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);
    let (dev, prod) = (EnvironmentId::new(), EnvironmentId::new());
    state
        .record_audit(&event("set", Some(dev), &["A"]))
        .unwrap();
    state
        .record_audit(&event("set", Some(prod), &["B"]))
        .unwrap();
    state.record_audit(&event("allow", None, &[])).unwrap();
    state.record_audit(&event("rm", Some(dev), &["A"])).unwrap();

    let entries = state
        .audit(&AuditQuery {
            environment: Some(dev),
            ..AuditQuery::default()
        })
        .unwrap();

    assert_eq!(commands(&entries), ["rm", "set"]);
    assert!(
        entries
            .iter()
            .all(|entry| entry.event.environment == Some(dev))
    );
}

#[test]
fn query_since_drops_older_entries() {
    let temp = TempDir::new().unwrap();
    let (paths, state) = state(&temp);
    state.record_audit(&event("setup", None, &[])).unwrap();
    state.record_audit(&event("set", None, &["A"])).unwrap();
    let old = all(&state)[1].id;
    age(paths.state_db(), old, 3 * 24 * 60 * 60);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let entries = state
        .audit(&AuditQuery {
            since: Some(now - 24 * 60 * 60),
            ..AuditQuery::default()
        })
        .unwrap();

    assert_eq!(commands(&entries), ["set"]);
}

#[test]
fn query_limit_keeps_the_newest() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);
    for command in ["setup", "init", "set", "rm"] {
        state.record_audit(&event(command, None, &[])).unwrap();
    }

    let entries = state
        .audit(&AuditQuery {
            limit: Some(2),
            ..AuditQuery::default()
        })
        .unwrap();

    assert_eq!(commands(&entries), ["rm", "set"]);
}

#[test]
fn at_is_utc_text_like_history() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);
    state.record_audit(&event("set", None, &["A"])).unwrap();

    let at = &all(&state)[0].at;

    // `YYYY-MM-DD HH:MM:SS`
    assert_eq!(at.len(), 19, "{at}");
    for (i, c) in at.chars().enumerate() {
        match i {
            4 | 7 => assert_eq!(c, '-', "{at}"),
            10 => assert_eq!(c, ' ', "{at}"),
            13 | 16 => assert_eq!(c, ':', "{at}"),
            _ => assert!(c.is_ascii_digit(), "{at}"),
        }
    }
    assert!(at.starts_with("20"), "{at}");
}

#[test]
fn forgetting_an_environment_keeps_its_entries() {
    let temp = TempDir::new().unwrap();
    let (_, state) = state(&temp);
    let dev = EnvironmentId::new();
    state
        .record_audit(&event("environment rm", Some(dev), &[]))
        .unwrap();

    state.forget_environment(dev).unwrap();

    assert_eq!(commands(&all(&state)), ["environment rm"]);
}

// --- schema ---

#[test]
fn state_schema_6_is_upgraded_keeping_sent_secrets() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let destination = SyncDestination {
        provider: "github".to_owned(),
        repository: "firma/payments".to_owned(),
        environment: None,
    };
    let sent = SentSecret {
        name: var("A"),
        key_id: KeyId::new(),
        version: 1,
    };
    {
        // Schema 6 as the `sync github` item wrote it.
        let state = paths.state().unwrap();
        state.record_sent(&destination, &sent).unwrap();
        drop(state);
        rusqlite::Connection::open(paths.state_db())
            .unwrap()
            .execute_batch("DROP TABLE IF EXISTS audit; PRAGMA user_version = 6;")
            .unwrap();
    }

    let state = paths.state().unwrap();

    state.record_audit(&event("set", None, &["A"])).unwrap();
    assert_eq!(commands(&all(&state)), ["set"]);
    assert_eq!(state.sent(&destination).unwrap(), [sent]);
}
