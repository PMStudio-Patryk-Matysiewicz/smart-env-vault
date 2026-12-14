//! `smart-env dump [--reveal]` ([[Plany/edit+copy+completions+check+dump -
//! Plan wdrożenia]], ADR-007): masked values, full ones with `--reveal`.

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use smart_env_cli::Exit;

// --- helpers ---

/// `payments`: `dev` with values of every masking case, `staging`
/// (`A`) and `prod` (`A`, protected).
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(
        ".env",
        concat!(
            "URL=postgres://user:pass@db:5432/app\n",
            "SHORT=abc123\n",
            "TWELVE=abcdefghijkl\n",
            "ELEVEN=abcdefghijk\n",
            "EMPTY=\n",
            "ONE=x\n",
            "UNICODE=zażółć gęślą jaźń\n",
        ),
    );
    m.write(".env.staging", "A=stg-a-9c1f-long\n");
    m.write(".env.production", "A=prod-a-9c1f-long\n");
    ok(&m, &["init", "--yes"]);
    m
}

fn ok(m: &Machine, args: &[&str]) -> Run {
    let run = m.run(args, None);
    assert_eq!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

fn failed(m: &Machine, args: &[&str]) -> Run {
    let mut argv = args.to_vec();
    argv.push("--json");
    let run = m.run(&argv, None);
    assert_ne!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

// --- masked ---

#[test]
fn dump_masks_every_value() {
    let m = project();

    let run = ok(&m, &["dump"]);

    assert_eq!(
        run.stdout,
        concat!(
            "ELEVEN=…(11 chars)\n",
            "EMPTY=(empty)\n",
            "ONE=…(1 char)\n",
            "SHORT=…(6 chars)\n",
            "TWELVE=abcd…(12 chars)\n",
            "UNICODE=zażó…(17 chars)\n",
            "URL=post…(32 chars)\n",
        )
    );
}

#[test]
fn masked_dump_of_a_protected_environment_asks_nothing() {
    let m = project();
    let mut terminal = ScriptedTerminal::new(|_, question| panic!("asked: {question}"));

    let run = m.run(&["dump", "--env", "prod"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(run.stdout, "A=prod…(16 chars)\n");
}

#[test]
fn masked_dump_of_a_proxied_environment_is_allowed() {
    let m = project();
    make_proxied(&m, "staging");

    let run = ok(&m, &["dump", "--env", "staging"]);

    assert_eq!(run.stdout, "A=stg-…(15 chars)\n");
}

#[test]
fn dump_json_is_masked() {
    let m = project();

    let run = ok(&m, &["dump", "--env", "staging", "--json"]);

    assert_eq!(
        json(&run.stdout),
        serde_json::json!({
            "environment": "payments/staging",
            "variables": [{"name": "A", "masked": "stg-…(15 chars)"}],
        })
    );
}

// --- --reveal ---

#[test]
fn dump_reveal_prints_full_values_like_export() {
    let m = project();

    let run = ok(&m, &["dump", "--reveal"]);

    assert_eq!(
        run.stdout,
        concat!(
            "ELEVEN=abcdefghijk\n",
            "EMPTY=\n",
            "ONE=x\n",
            "SHORT=abc123\n",
            "TWELVE=abcdefghijkl\n",
            "UNICODE=zażółć gęślą jaźń\n",
            "URL=postgres://user:pass@db:5432/app\n",
        )
    );
}

#[test]
fn dump_reveal_works_on_a_terminal() {
    let mut m = project();
    m.stdout_terminal = true;

    let run = ok(&m, &["dump", "--env", "staging", "--reveal"]);

    assert_eq!(run.stdout, "A=stg-a-9c1f-long\n");
}

#[test]
fn dump_reveal_json_adds_values() {
    let m = project();

    let run = ok(&m, &["dump", "--env", "staging", "--reveal", "--json"]);

    assert_eq!(
        json(&run.stdout)["variables"],
        serde_json::json!([
            {"name": "A", "masked": "stg-…(15 chars)", "value": "stg-a-9c1f-long"}
        ])
    );
}

#[test]
fn dump_reveal_of_a_protected_environment_needs_confirmation() {
    let m = project();

    let run = failed(&m, &["dump", "--env", "prod", "--reveal"]);
    assert_eq!(error_code(&run), "confirmation_required");
    assert!(!printed(&run).contains("prod-a-9c1f"));

    let run = ok(&m, &["dump", "--env", "prod", "--reveal", "--yes"]);
    assert_eq!(run.stdout, "A=prod-a-9c1f-long\n");
}

#[test]
fn dump_reveal_of_a_proxied_environment_is_refused() {
    let m = project();
    make_proxied(&m, "staging");

    let run = failed(&m, &["dump", "--env", "staging", "--reveal"]);

    assert_eq!(run.exit, Exit::Access);
    assert_eq!(error_code(&run), "environment_proxied");
    assert!(!printed(&run).contains("stg-a-9c1f"));
}

fn make_proxied(m: &Machine, environment: &str) {
    let changed = rusqlite::Connection::open(m.vault_db())
        .unwrap()
        .execute(
            "UPDATE environments SET access = 'proxied' WHERE name = ?1",
            [environment],
        )
        .unwrap();
    assert_eq!(changed, 1);
}
