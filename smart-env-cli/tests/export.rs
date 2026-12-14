//! `smart-env export` ([[Plany/export - Plan wdrożenia]], F07 1–2):
//! dotenv / json / shell on stdout, refusal on a terminal without
//! `--reveal`, reserved names, `protected` confirmed, `proxied` refused.

mod common;

use common::{Machine, Run, ScriptedTerminal, clean_env, error_code, json, printed};
use smart_env_cli::{Dotenv, Exit};
use std::collections::BTreeMap;
use std::process::Command;

/// Values of [`project`]; none may reach stderr.
const VALUES: &[&str] = &["dev-a-9c1f", "dev-b-9c1f", "stg-a-9c1f", "prod-a-9c1f"];

/// Values that need care when quoted, by name (sorted).
const TRICKY: &[(&str, &str)] = &[
    ("DOLLAR", "p@ss$word"),
    ("DOUBLE", "\"dq\""),
    ("EMPTY", ""),
    ("HASH", "a #b"),
    ("HASHTIGHT", "a#b"),
    ("LEADHASH", "#lead"),
    ("MIXED", "it's\nback\\slash \"q\""),
    ("MULTI", "line1\nline2"),
    ("PADDED", " padded "),
    ("PLAIN", "plain-7e2d"),
    ("SINGLE", "it's"),
    ("SPACE", "two words"),
];

// --- helpers ---

/// A machine after `setup` and `init` of `payments`: `dev` (`A`, `B`),
/// `staging` (`A`) and `prod` (`A`, protected).
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a-9c1f\nB=dev-b-9c1f\n");
    m.write(".env.staging", "A=stg-a-9c1f\n");
    m.write(".env.production", "A=prod-a-9c1f\n");
    ok(&m, &["init", "--yes"]);
    m
}

/// [`project`] plus every [`TRICKY`] value in `dev`, and `A`, `B` removed.
fn tricky() -> Machine {
    let m = project();
    for (name, value) in TRICKY {
        set(&m, name, value, &[]);
    }
    ok(&m, &["rm", "A"]);
    ok(&m, &["rm", "B"]);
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

fn set(m: &Machine, name: &str, value: &str, args: &[&str]) {
    let mut argv = vec!["set", name, "--stdin"];
    argv.extend_from_slice(args);
    let run = m.run_with_stdin(&argv, None, value.as_bytes());
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
}

fn answering(answer: &'static str) -> ScriptedTerminal {
    ScriptedTerminal::new(move |_, _| answer.to_owned())
}

/// Makes `environment` of `payments` proxied, as stage 2.5 will.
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

fn assert_no_values_on_stderr(run: &Run) {
    for value in VALUES {
        assert!(
            !run.stderr.contains(value),
            "value on stderr: {}",
            run.stderr
        );
    }
}

/// Runs `script` in `sh` after `eval` of `exported`; returns its stdout.
fn sh_eval(exported: &str, script: &str) -> String {
    let output = clean_env(&mut Command::new("sh"))
        .arg("-c")
        .arg(format!("eval \"$1\"; {script}"))
        .arg("sh")
        .arg(exported)
        .output()
        .expect("sh is installed");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

// --- dotenv ---

#[test]
fn export_prints_dotenv_sorted_by_name_by_default() {
    let m = project();

    let run = ok(&m, &["export"]);

    assert_eq!(run.stdout, "A=dev-a-9c1f\nB=dev-b-9c1f\n");
    assert_eq!(run.stderr, "");
}

#[test]
fn dotenv_quotes_only_values_that_need_it() {
    let m = tricky();

    let run = ok(&m, &["export"]);

    let expected = concat!(
        "DOLLAR=p@ss$word\n",
        "DOUBLE='\"dq\"'\n",
        "EMPTY=\n",
        "HASH='a #b'\n",
        "HASHTIGHT=a#b\n",
        "LEADHASH='#lead'\n",
        "MIXED=\"it's\\nback\\\\slash \\\"q\\\"\"\n",
        "MULTI='line1\nline2'\n",
        "PADDED=' padded '\n",
        "PLAIN=plain-7e2d\n",
        // A quote inside (not first) needs no quoting.
        "SINGLE=it's\n",
        "SPACE=two words\n",
    );
    assert_eq!(run.stdout, expected);
}

#[test]
fn dotenv_reads_back_to_the_same_values() {
    let m = tricky();

    let run = ok(&m, &["export"]);

    let parsed = Dotenv::parse(run.stdout.as_bytes()).expect("export output parses");
    let read: BTreeMap<String, String> = parsed
        .entries
        .iter()
        .map(|entry| {
            (
                entry.name.as_str().to_owned(),
                entry.value.expose().to_owned(),
            )
        })
        .collect();
    let expected: BTreeMap<String, String> = TRICKY
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    assert_eq!(read, expected);
}

// --- json ---

#[test]
fn json_format_prints_one_object_on_one_line() {
    let m = project();

    let run = ok(&m, &["export", "--format", "json"]);

    assert_eq!(run.stdout.lines().count(), 1, "{}", run.stdout);
    assert_eq!(
        json(&run.stdout),
        serde_json::json!({"A": "dev-a-9c1f", "B": "dev-b-9c1f"})
    );
}

#[test]
fn json_format_keeps_tricky_values_exactly() {
    let m = tricky();

    let run = ok(&m, &["export", "--format", "json"]);

    let expected: serde_json::Map<String, serde_json::Value> = TRICKY
        .iter()
        .map(|(name, value)| ((*name).to_owned(), serde_json::json!(value)))
        .collect();
    assert_eq!(json(&run.stdout), serde_json::Value::Object(expected));
}

#[test]
fn json_flag_alone_means_json_format() {
    let m = project();

    let run = ok(&m, &["export", "--json"]);

    assert_eq!(
        json(&run.stdout),
        serde_json::json!({"A": "dev-a-9c1f", "B": "dev-b-9c1f"})
    );
}

#[test]
fn json_flag_with_another_format_keeps_that_format() {
    let m = project();

    let run = ok(&m, &["export", "--json", "--format", "dotenv"]);

    assert_eq!(run.stdout, "A=dev-a-9c1f\nB=dev-b-9c1f\n");
}

// --- shell ---

#[test]
fn shell_format_prints_export_lines() {
    let m = project();

    let run = ok(&m, &["export", "--format", "shell"]);

    assert_eq!(run.stdout, "export A='dev-a-9c1f'\nexport B='dev-b-9c1f'\n");
}

#[test]
fn shell_format_quotes_a_single_quote() {
    let m = project();
    set(&m, "SINGLE", "it's", &[]);

    let run = ok(&m, &["export", "--format", "shell"]);

    assert!(
        run.stdout.contains("export SINGLE='it'\\''s'\n"),
        "{}",
        run.stdout
    );
}

#[test]
fn shell_format_evaluates_to_the_same_values_in_sh() {
    let m = tricky();
    set(&m, "SUBST", "$(touch pwned)`touch pwned`", &[]);

    let run = ok(&m, &["export", "--format", "shell"]);

    for (name, value) in TRICKY {
        let got = sh_eval(&run.stdout, &format!("printf '%s' \"${name}\""));
        assert_eq!(&got, value, "{name}");
    }
    let got = sh_eval(&run.stdout, "printf '%s' \"$SUBST\"");
    assert_eq!(got, "$(touch pwned)`touch pwned`");
}

// --- terminal and --reveal ---

#[test]
fn export_to_a_terminal_needs_reveal() {
    let mut m = project();
    m.stdout_terminal = true;

    let run = m.run(&["export"], None);

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr
            .contains("✗ export would print secret values on the terminal."),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains("--reveal"), "{}", run.stderr);
    assert_no_values_on_stderr(&run);
}

#[test]
fn export_to_a_terminal_json_error() {
    let mut m = project();
    m.stdout_terminal = true;

    let run = failed(&m, &["export"]);

    assert_eq!(error_code(&run), "reveal_required");
    for value in VALUES {
        assert!(!printed(&run).contains(value), "{}", printed(&run));
    }
}

#[test]
fn export_to_a_terminal_with_reveal_prints_values() {
    let mut m = project();
    m.stdout_terminal = true;

    let run = ok(&m, &["export", "--reveal"]);

    assert_eq!(run.stdout, "A=dev-a-9c1f\nB=dev-b-9c1f\n");
}

// --- what is exported ---

#[test]
fn export_includes_run_only_variables() {
    let m = project();
    set(&m, "TOKEN", "run-only-9c1f", &["--inject", "run"]);

    let run = ok(&m, &["export"]);

    assert_eq!(
        run.stdout,
        "A=dev-a-9c1f\nB=dev-b-9c1f\nTOKEN=run-only-9c1f\n"
    );
}

#[test]
fn export_of_another_environment() {
    let m = project();

    let run = ok(&m, &["export", "--env", "staging"]);

    assert_eq!(run.stdout, "A=stg-a-9c1f\n");
}

#[test]
fn export_of_an_empty_environment() {
    let m = project();
    ok(&m, &["environment", "create", "empty"]);

    let dotenv = ok(&m, &["export", "--env", "empty"]);
    let json_run = ok(&m, &["export", "--env", "empty", "--format", "json"]);

    assert_eq!(dotenv.stdout, "");
    assert_eq!(json_run.stdout, "{}\n");
}

// --- reserved names ---

#[test]
fn export_skips_a_reserved_name_without_consent() {
    let m = project();
    set(&m, "NODE_OPTIONS", "--require ./evil-9c1f.js", &[]);

    let run = ok(&m, &["export"]);

    assert_eq!(run.stdout, "A=dev-a-9c1f\nB=dev-b-9c1f\n");
    assert!(
        run.stderr.contains(
            "! NODE_OPTIONS is a reserved name and was not exported. Add it with: smart-env allow --var NODE_OPTIONS (or export --include-reserved)"
        ),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("evil-9c1f"), "{}", run.stderr);
}

#[test]
fn export_includes_a_reserved_name_allowed_at_its_version() {
    let m = project();
    set(&m, "NODE_OPTIONS", "--max-old-space-size=4096", &[]);
    let run = m.run(
        &["allow", "--var", "NODE_OPTIONS"],
        Some(&mut answering("y")),
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let run = ok(&m, &["export"]);

    assert_eq!(
        run.stdout,
        "A=dev-a-9c1f\nB=dev-b-9c1f\nNODE_OPTIONS=--max-old-space-size=4096\n"
    );
    assert_eq!(run.stderr, "");
}

#[test]
fn export_skips_a_reserved_name_changed_since_consent() {
    let m = project();
    set(&m, "NODE_OPTIONS", "--max-old-space-size=4096", &[]);
    let run = m.run(
        &["allow", "--var", "NODE_OPTIONS"],
        Some(&mut answering("y")),
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    set(&m, "NODE_OPTIONS", "--require ./evil-9c1f.js", &[]);

    let run = ok(&m, &["export"]);

    assert!(!run.stdout.contains("NODE_OPTIONS"), "{}", run.stdout);
    assert!(
        run.stderr
            .contains("! NODE_OPTIONS changed since you allowed it and was not exported."),
        "{}",
        run.stderr
    );
}

#[test]
fn include_reserved_exports_them_without_a_warning() {
    let m = project();
    set(&m, "NODE_OPTIONS", "--max-old-space-size=4096", &[]);

    let run = ok(&m, &["export", "--include-reserved"]);

    assert_eq!(
        run.stdout,
        "A=dev-a-9c1f\nB=dev-b-9c1f\nNODE_OPTIONS=--max-old-space-size=4096\n"
    );
    assert_eq!(run.stderr, "");
}

// --- protected ---

#[test]
fn export_of_a_protected_environment_without_a_terminal_needs_yes() {
    let m = project();

    let run = failed(&m, &["export", "--env", "prod"]);

    assert_eq!(run.exit, Exit::Usage);
    assert_eq!(error_code(&run), "confirmation_required");
    assert!(!run.stdout.contains("prod-a-9c1f"), "{}", run.stdout);
}

#[test]
fn export_of_a_protected_environment_with_yes() {
    let m = project();

    let run = ok(&m, &["export", "--env", "prod", "--yes"]);

    assert_eq!(run.stdout, "A=prod-a-9c1f\n");
}

#[test]
fn export_of_a_protected_environment_asks_first() {
    let m = project();
    let mut terminal = answering("y");

    let run = m.run(&["export", "--env", "prod"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.questions, 1);
    assert!(
        terminal
            .transcript
            .contains("payments/prod is protected. Continue? [y/N]"),
        "{}",
        terminal.transcript
    );
    assert_eq!(run.stdout, "A=prod-a-9c1f\n");
}

#[test]
fn export_of_a_protected_environment_answered_no_prints_nothing() {
    let m = project();

    let run = m.run(
        &["export", "--env", "prod", "--json"],
        Some(&mut answering("n")),
    );

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_confirmed");
    assert!(!printed(&run).contains("prod-a-9c1f"));
}

// --- proxied ---

#[test]
fn export_refuses_a_proxied_environment() {
    let m = project();
    make_proxied(&m, "staging");

    let run = failed(&m, &["export", "--env", "staging"]);

    assert_eq!(run.exit, Exit::Access);
    assert_eq!(error_code(&run), "environment_proxied");
    assert!(!printed(&run).contains("stg-a-9c1f"));
}

#[test]
fn export_refuses_a_proxied_environment_even_with_reveal_and_yes() {
    let mut m = project();
    make_proxied(&m, "staging");
    m.stdout_terminal = true;

    let run = failed(&m, &["export", "--env", "staging", "--reveal", "--yes"]);

    assert_eq!(error_code(&run), "environment_proxied");
    assert!(!printed(&run).contains("stg-a-9c1f"));
}

#[test]
fn proxied_refusal_explains_how_to_use_it() {
    let m = project();
    make_proxied(&m, "staging");

    let run = m.run(&["export", "--env", "staging"], None);

    assert_eq!(run.exit, Exit::Access);
    assert!(
        run.stderr.contains(
            "✗ payments/staging is proxied: its values are not available on this device."
        ),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("smart-env run -- <command>"),
        "{}",
        run.stderr
    );
}

// --- no values on stderr ---

#[test]
fn values_never_reach_stderr() {
    let m = project();
    for format in ["dotenv", "json", "shell"] {
        let run = ok(&m, &["export", "--format", format]);
        assert_no_values_on_stderr(&run);
    }
    let run = ok(&m, &["export", "--env", "prod", "--yes"]);
    assert_no_values_on_stderr(&run);
}
