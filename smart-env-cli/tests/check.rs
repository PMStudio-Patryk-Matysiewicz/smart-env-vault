//! `smart-env check [FILE]` ([[Plany/edit+copy+completions+check+dump - Plan
//! wdrożenia]], ADR-007): syntax of a `.env` file, no import, no values.

mod common;

use common::{Machine, error_code, json, printed};
use smart_env_cli::Exit;

#[test]
fn check_reports_a_valid_env_file_without_a_vault() {
    let m = Machine::new();
    m.write(
        ".env",
        "A=secret-a-9c1f\nexport B=\"secret b\"\n# comment\nC='c'\n",
    );

    let run = m.run(&["check"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(run.stdout, "✓ .env is valid: 3 variables\n");
    assert!(!m.vault_db().exists(), "check imports nothing");
}

#[test]
fn check_of_another_file() {
    let m = Machine::new();
    m.write("config/.env.staging", "A=1\n");

    let run = m.run(&["check", "config/.env.staging"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(run.stdout, "✓ config/.env.staging is valid: 1 variable\n");
}

#[test]
fn check_shows_warnings_without_values() {
    let m = Machine::new();
    m.write(
        ".env",
        "A=1\nURL=${HOST}-secret-9c1f\nNODE_OPTIONS=--inspect\n",
    );

    let run = m.run(&["check"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        run.stdout.contains("✓ .env is valid: 3 variables"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("! .env line 2: URL contains ${…} or $NAME, kept literally"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("! NODE_OPTIONS is a reserved name"),
        "{}",
        run.stdout
    );
    assert!(!printed(&run).contains("secret-9c1f"), "{}", printed(&run));
    assert!(!printed(&run).contains("--inspect"), "{}", printed(&run));
}

#[test]
fn check_of_an_invalid_file_names_the_line_and_no_value() {
    let m = Machine::new();
    m.write(".env", "A=1\nB='secret-9c1f\n");

    let run = m.run(&["check", "--json"], None);

    assert_eq!(run.exit, Exit::Failure, "{}", printed(&run));
    assert_eq!(error_code(&run), "env_file_invalid");
    let message = json(&run.stdout)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(message.contains(".env"), "{message}");
    assert!(message.contains("line 2"), "{message}");
    assert!(!printed(&run).contains("secret-9c1f"));
}

#[test]
fn check_without_the_file_is_not_found() {
    let m = Machine::new();

    let run = m.run(&["check", "--json"], None);

    assert_eq!(run.exit, Exit::NotFound, "{}", printed(&run));
    assert_eq!(error_code(&run), "env_file_not_found");
}

#[test]
fn check_json() {
    let m = Machine::new();
    m.write(".env", "A=1\nURL=${HOST}\n");

    let run = m.run(&["check", "--json"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let out = json(&run.stdout);
    assert_eq!(out["status"], "valid");
    assert_eq!(out["file"], ".env");
    assert_eq!(out["variables"], 2);
    let warnings = out["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{out}");
    assert!(warnings[0].as_str().unwrap().contains("line 2"), "{out}");
}
