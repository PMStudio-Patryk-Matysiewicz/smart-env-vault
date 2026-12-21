//! `smart-env rotate` through `execute` (F08 4,
//! [[Plany/rotate - Plan wdrożenia]]): a new DEK for one environment,
//! values kept, nothing printed but names, versions and recipient labels.
mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use serde_json::json;
use smart_env_cli::Exit;
use smart_env_vault::{EnvironmentId, RecipientKind, VarName};

const SECRET: &str = "hunter2";
const QUESTION: &str = "? payments/prod is protected. Continue? [y/N]";

// --- helpers ---

/// After `setup` and `init`: project `payments` with `dev` (`API_KEY`,
/// `DATABASE_URL`) and protected `prod` (`API_KEY`); every value contains
/// `hunter2`.
fn project() -> Machine {
    let m = Machine::new();
    let (setup, _) = m.setup();
    assert_eq!(setup.exit, Exit::Success, "{}", printed(&setup));
    init(&m);
    m
}

/// `project()` in passphrase mode with the key locked again.
fn locked_project() -> Machine {
    let m = Machine::without_keychain();
    let (setup, _) = m.setup_with_passphrase("correct horse battery");
    assert_eq!(setup.exit, Exit::Success, "{}", printed(&setup));
    init(&m);
    m.session.delete().unwrap();
    m
}

fn init(m: &Machine) {
    m.write(
        ".env",
        "DATABASE_URL=postgres://u:hunter2@db\nAPI_KEY=dev-hunter2\n",
    );
    m.write(".env.production", "API_KEY=prod-hunter2\n");
    ok(m.run(&["init", "--yes"], None));
}

fn ok(run: Run) -> Run {
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

fn env_id(m: &Machine, environment: &str) -> EnvironmentId {
    let vault = m.vault();
    let project = vault.find_project("payments").unwrap().unwrap();
    vault
        .environments(project)
        .unwrap()
        .into_iter()
        .find(|info| info.name == environment)
        .unwrap_or_else(|| panic!("environment payments/{environment}"))
        .id
}

/// Active DEK version of an environment.
fn dek_version(m: &Machine, environment: &str) -> u32 {
    m.vault()
        .rotation_plan(env_id(m, environment))
        .unwrap()
        .from
}

fn value(m: &Machine, environment: &str, name: &str) -> Option<String> {
    let key = m.stored_key().expect("device key in the keychain");
    m.vault()
        .get(env_id(m, environment), &VarName::parse(name).unwrap(), &key)
        .unwrap()
        .map(|value| value.expose().to_owned())
}

fn vault_bytes(m: &Machine) -> Vec<u8> {
    std::fs::read(m.vault_db()).unwrap()
}

/// Answers the protected question with `answer`; any other question fails.
fn protected_answer(answer: &'static str) -> ScriptedTerminal {
    ScriptedTerminal::new(move |_, question| {
        assert!(
            question.starts_with(QUESTION),
            "unexpected question: {question}"
        );
        answer.to_owned()
    })
}

// --- rotate ---

#[test]
fn rotate_reencrypts_and_keeps_values() {
    let m = project();

    ok(m.run(&["rotate", "--env", "dev"], None));

    assert_eq!(dek_version(&m, "dev"), 2);
    assert_eq!(dek_version(&m, "prod"), 1, "only the chosen environment");
    assert_eq!(value(&m, "dev", "API_KEY").as_deref(), Some("dev-hunter2"));
    assert_eq!(
        value(&m, "dev", "DATABASE_URL").as_deref(),
        Some("postgres://u:hunter2@db")
    );
}

#[test]
fn rotate_uses_the_environment_of_smart_env_toml() {
    let m = project();

    ok(m.run(&["rotate"], None));

    assert_eq!(dek_version(&m, "dev"), 2);
}

#[test]
fn rotate_prints_versions_and_recipients_without_values() {
    let m = project();

    let run = ok(m.run(&["rotate", "--env", "dev"], None));

    assert!(run.stdout.contains("payments/dev"), "{}", run.stdout);
    assert!(run.stdout.contains("version 2"), "{}", run.stdout);
    assert!(run.stdout.contains("2 values"), "{}", run.stdout);
    assert!(run.stdout.contains("laptop, recovery"), "{}", run.stdout);
    assert!(!printed(&run).contains(SECRET));
}

#[test]
fn rotate_json_reports_rotation() {
    let m = project();

    let run = ok(m.run(&["rotate", "--env", "dev", "--json"], None));

    assert_eq!(
        json(&run.stdout),
        json!({
            "status": "rotated",
            "environment": "payments/dev",
            "from": 1,
            "to": 2,
            "values": 2,
            "recipients": ["laptop", "recovery"],
            "cut_off": [],
        })
    );
}

#[test]
fn rotate_reports_revoked_recipient_as_cut_off() {
    let m = project();
    {
        let mut vault = m.vault();
        let recovery = vault
            .recipients()
            .unwrap()
            .into_iter()
            .find(|r| r.kind == RecipientKind::Recovery)
            .unwrap();
        vault.revoke_recipient(recovery.id).unwrap();
    }

    let run = ok(m.run(&["rotate", "--env", "dev", "--dry-run"], None));
    assert!(
        run.stdout.contains("Will lose access: recovery"),
        "{}",
        run.stdout
    );

    let run = ok(m.run(&["rotate", "--env", "dev", "--json"], None));
    let reply = json(&run.stdout);
    assert_eq!(reply["recipients"], json!(["laptop"]));
    assert_eq!(reply["cut_off"], json!(["recovery"]));

    // Its envelopes are gone: a second rotation has nobody to cut off.
    let run = ok(m.run(&["rotate", "--env", "dev", "--json"], None));
    assert_eq!(json(&run.stdout)["cut_off"], json!([]));
}

#[test]
fn history_is_unchanged_by_rotate() {
    let m = project();
    ok(m.run_with_stdin(&["set", "API_KEY", "--stdin"], None, b"dev-hunter2-v2\n"));
    let before = ok(m.run(&["history", "API_KEY", "--json"], None)).stdout;

    ok(m.run(&["rotate", "--env", "dev"], None));

    let after = ok(m.run(&["history", "API_KEY", "--json"], None)).stdout;
    assert_eq!(json(&after), json(&before));
    ok(m.run(&["undo", "API_KEY"], None));
    assert_eq!(value(&m, "dev", "API_KEY").as_deref(), Some("dev-hunter2"));
}

// --- --dry-run ---

#[test]
fn dry_run_changes_nothing_and_needs_no_key() {
    let m = locked_project();
    let before = vault_bytes(&m);

    let run = ok(m.run(&["rotate", "--env", "dev", "--dry-run"], None));

    assert!(run.stdout.contains("payments/dev"), "{}", run.stdout);
    assert!(
        run.stdout.to_lowercase().contains("nothing changed"),
        "{}",
        run.stdout
    );
    assert!(!printed(&run).contains(SECRET));
    assert_eq!(vault_bytes(&m), before);
}

#[test]
fn dry_run_json_reports_plan() {
    let m = project();

    let run = ok(m.run(&["rotate", "--env", "dev", "--dry-run", "--json"], None));

    assert_eq!(
        json(&run.stdout),
        json!({
            "status": "dry_run",
            "environment": "payments/dev",
            "from": 1,
            "to": 2,
            "values": 2,
            "recipients": ["laptop", "recovery"],
            "cut_off": [],
        })
    );
    assert_eq!(dek_version(&m, "dev"), 1);
}

#[test]
fn dry_run_of_protected_environment_does_not_ask() {
    let m = project();
    let mut terminal = ScriptedTerminal::new(|_, q| panic!("unexpected question: {q}"));

    ok(m.run(
        &["rotate", "--env", "prod", "--dry-run"],
        Some(&mut terminal),
    ));

    assert_eq!(dek_version(&m, "prod"), 1);
}

// --- errors ---

#[test]
fn rotate_unknown_environment_is_not_found() {
    let m = project();

    let run = m.run(&["rotate", "--env", "nope", "--json"], None);

    assert_ne!(run.exit, Exit::Success);
    assert_eq!(error_code(&run), "environment_not_found");
}

#[test]
fn rotate_with_locked_key_changes_nothing() {
    let m = locked_project();
    let before = vault_bytes(&m);

    let run = m.run(&["rotate", "--env", "dev", "--json"], None);

    assert_ne!(run.exit, Exit::Success);
    assert_eq!(error_code(&run), "key_locked");
    assert_eq!(vault_bytes(&m), before);
}

// --- protected ---

#[test]
fn protected_environment_needs_confirmation() {
    let m = project();

    let run = m.run(&["--json", "rotate", "--env", "prod"], None);
    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "confirmation_required");

    let mut terminal = protected_answer("n");
    let run = m.run(&["--json", "rotate", "--env", "prod"], Some(&mut terminal));
    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_confirmed");

    assert_eq!(dek_version(&m, "prod"), 1);
}

#[test]
fn protected_environment_rotates_when_confirmed() {
    let m = project();
    let mut terminal = protected_answer("y");

    ok(m.run(&["rotate", "--env", "prod"], Some(&mut terminal)));
    assert_eq!(terminal.questions, 1);
    assert_eq!(dek_version(&m, "prod"), 2);

    ok(m.run(&["rotate", "--env", "prod", "--yes"], None));
    assert_eq!(dek_version(&m, "prod"), 3);
    assert_eq!(
        value(&m, "prod", "API_KEY").as_deref(),
        Some("prod-hunter2")
    );
}
