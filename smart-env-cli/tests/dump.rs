//! `smart-env dump` ([[Plany/dump jako diagnostyka - Plan wdrożenia]],
//! ADR-007): what a process started here gets. For each variable: the
//! value masked, whether `smart-env run` passes it and whether this shell
//! has it. Never a full value.

mod common;

use common::{Machine, Run, ScriptedTerminal, json, printed};
use serde_json::Value;
use smart_env_cli::Exit;

// --- helpers ---

/// `payments`: `dev` with `A`, `B`, `D` and the reserved `NODE_OPTIONS`
/// (from `.env`) and `C` (`--inject run`); `staging` (`A`) and `prod`
/// (`A`, protected).
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(
        ".env",
        concat!(
            "A=alpha-value-1\n",
            "B=bravo-value-2\n",
            "D=delta-value-4\n",
            "NODE_OPTIONS=--max-old-space-size=4096\n",
        ),
    );
    m.write(".env.staging", "A=stg-a-9c1f-long\n");
    m.write(".env.production", "A=prod-a-9c1f-long\n");
    ok(&m, &["init", "--yes"]);
    let run = m.run_with_stdin(
        &["set", "C", "--stdin", "--inject", "run"],
        None,
        b"charlie-v3",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m
}

fn ok(m: &Machine, args: &[&str]) -> Run {
    let run = m.run(args, None);
    assert_eq!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

/// `allow --var NAME` on a terminal that answers yes (it shows the value
/// and asks).
fn allow_var(m: &Machine, name: &str) {
    let mut terminal = ScriptedTerminal::new(|_, _| "y".to_owned());
    let run = m.run(&["allow", "--var", name], Some(&mut terminal));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
}

/// The text line of `name`.
fn line(run: &Run, name: &str) -> String {
    let prefix = format!(" {name}=");
    run.stdout
        .lines()
        .find(|line| line.contains(&prefix))
        .unwrap_or_else(|| panic!("no line for {name} in:\n{}", run.stdout))
        .to_owned()
}

/// The `--json` entry of `name`.
fn entry(m: &Machine, args: &[&str], name: &str) -> Value {
    let mut argv = vec!["dump", "--json"];
    argv.extend_from_slice(args);
    let run = ok(m, &argv);
    json(&run.stdout)["variables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("no {name} in {}", run.stdout))
        .clone()
}

// --- masking ---

#[test]
fn values_are_masked_by_length() {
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
    ok(&m, &["init", "--yes"]);

    let run = ok(&m, &["dump", "--json"]);

    let masked: Vec<(String, String)> = json(&run.stdout)["variables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["name"].as_str().unwrap().to_owned(),
                entry["masked"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected = [
        ("ELEVEN", "…(11 chars)"),
        ("EMPTY", "(empty)"),
        ("ONE", "…(1 char)"),
        ("SHORT", "…(6 chars)"),
        ("TWELVE", "abcd…(12 chars)"),
        ("UNICODE", "zażó…(17 chars)"),
        ("URL", "post…(32 chars)"),
    ];
    let expected: Vec<(String, String)> = expected
        .iter()
        .map(|(name, mask)| ((*name).to_owned(), (*mask).to_owned()))
        .collect();
    assert_eq!(masked, expected, "sorted by name");
}

#[test]
fn dump_never_prints_a_full_value() {
    let m = project();
    m.environ.set("A", "alpha-value-1");
    m.environ.set("B", "bravo-OTHER-value");

    for args in [vec!["dump"], vec!["dump", "--json"]] {
        let all = printed(&ok(&m, &args));
        for value in [
            "alpha-value-1",
            "bravo-value-2",
            "bravo-OTHER-value",
            "charlie-v3",
            "delta-value-4",
            "--max-old-space-size=4096",
        ] {
            assert!(!all.contains(value), "{value} in:\n{all}");
        }
    }
}

// --- text report ---

#[test]
fn report_starts_with_the_environment() {
    let m = project();

    let run = ok(&m, &["dump"]);

    assert_eq!(
        run.stdout.lines().next(),
        Some("payments/dev: what a process started here gets")
    );
}

#[test]
fn variable_this_shell_has_with_the_vault_value() {
    let m = project();
    m.environ.set("A", "alpha-value-1");

    let run = ok(&m, &["dump"]);

    assert_eq!(
        line(&run, "A"),
        "✓ A=alph…(13 chars): smart-env run passes it; this shell has it"
    );
}

#[test]
fn variable_this_shell_has_with_another_value() {
    let m = project();
    m.environ.set("B", "bravo-OTHER");

    let run = ok(&m, &["dump"]);

    assert_eq!(
        line(&run, "B"),
        "! B=brav…(13 chars): smart-env run passes it; this shell has another value, …(11 chars)"
    );
}

#[test]
fn variable_missing_from_a_shell_without_the_hook() {
    let m = project();

    let run = ok(&m, &["dump"]);

    assert_eq!(
        line(&run, "D"),
        "- D=delt…(13 chars): smart-env run passes it; not in this shell (shell hook not loaded)"
    );
}

#[test]
fn variable_missing_from_a_shell_with_the_hook() {
    let mut m = project();
    m.hook_state = Some(String::new());

    let run = ok(&m, &["dump"]);

    assert_eq!(
        line(&run, "D"),
        "- D=delt…(13 chars): smart-env run passes it; not in this shell"
    );
}

#[test]
fn run_only_variable_is_never_in_the_shell() {
    let mut m = project();
    m.hook_state = Some(String::new());

    let run = ok(&m, &["dump"]);

    assert_eq!(
        line(&run, "C"),
        "- C=…(10 chars): smart-env run passes it; not in this shell (run only)"
    );
}

#[test]
fn reserved_variable_without_consent_is_skipped() {
    let m = project();

    let run = ok(&m, &["dump"]);

    assert_eq!(
        line(&run, "NODE_OPTIONS"),
        "! NODE_OPTIONS=--ma…(25 chars): smart-env run skips it (reserved; allow: smart-env allow --var NODE_OPTIONS); not in this shell (shell hook not loaded)"
    );
}

#[test]
fn reserved_variable_changed_since_allowed_is_skipped() {
    let m = project();
    allow_var(&m, "NODE_OPTIONS");
    let run = m.run_with_stdin(
        &["set", "NODE_OPTIONS", "--stdin"],
        None,
        b"--inspect=0.0.0.0",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let run = ok(&m, &["dump"]);

    assert!(
        line(&run, "NODE_OPTIONS").contains(
            "smart-env run skips it (changed since allowed; allow: smart-env allow --var NODE_OPTIONS)"
        ),
        "{}",
        run.stdout
    );
}

// --- --json ---

#[test]
fn json_reports_run_and_shell_for_each_variable() {
    let m = project();
    m.environ.set("A", "alpha-value-1");
    m.environ.set("B", "bravo-OTHER");

    let run = ok(&m, &["dump", "--json"]);

    let out = json(&run.stdout);
    assert_eq!(out["environment"], "payments/dev");
    let names: Vec<&str> = out["variables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["A", "B", "C", "D", "NODE_OPTIONS"]);

    assert_eq!(
        entry(&m, &[], "A"),
        serde_json::json!({
            "name": "A",
            "masked": "alph…(13 chars)",
            "inject": "shell",
            "run": "passed",
            "shell": "same",
            "shell_masked": null,
        })
    );
    assert_eq!(
        entry(&m, &[], "B"),
        serde_json::json!({
            "name": "B",
            "masked": "brav…(13 chars)",
            "inject": "shell",
            "run": "passed",
            "shell": "different",
            "shell_masked": "…(11 chars)",
        })
    );
    let c = entry(&m, &[], "C");
    assert_eq!(c["inject"], "run");
    assert_eq!(c["shell"], "missing");
    assert_eq!(entry(&m, &[], "NODE_OPTIONS")["run"], "skipped_reserved");
}

#[test]
fn json_reports_an_allowed_reserved_variable_as_passed() {
    let m = project();
    allow_var(&m, "NODE_OPTIONS");

    assert_eq!(entry(&m, &[], "NODE_OPTIONS")["run"], "passed");
}

#[test]
fn json_reports_a_reserved_variable_changed_since_allowed() {
    let m = project();
    allow_var(&m, "NODE_OPTIONS");
    let run = m.run_with_stdin(
        &["set", "NODE_OPTIONS", "--stdin"],
        None,
        b"--inspect=0.0.0.0",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    assert_eq!(entry(&m, &[], "NODE_OPTIONS")["run"], "skipped_changed");
}

// --- environments ---

#[test]
fn dump_of_a_protected_environment_asks_nothing() {
    let m = project();
    let mut terminal = ScriptedTerminal::new(|_, question| panic!("asked: {question}"));

    let run = m.run(&["dump", "--env", "prod"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(
        run.stdout.lines().next(),
        Some("payments/prod: what a process started here gets")
    );
    assert!(
        line(&run, "A").contains("A=prod…(16 chars)"),
        "{}",
        run.stdout
    );
}

#[test]
fn dump_of_an_empty_environment() {
    let m = project();
    ok(&m, &["environment", "create", "empty"]);

    let run = ok(&m, &["dump", "--env", "empty"]);

    assert_eq!(run.stdout, "payments/empty (no variables)\n");
}

#[test]
fn reveal_is_not_a_flag_of_dump() {
    let m = project();

    let run = m.run(&["dump", "--reveal"], None);

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert!(!printed(&run).contains("alpha-value-1"));
}
