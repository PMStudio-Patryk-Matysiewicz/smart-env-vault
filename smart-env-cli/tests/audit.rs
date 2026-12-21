//! Local audit log through `execute` (F08 3, [[Plany/audyt - Plan
//! wdrożenia]]): which commands leave an entry, refusals, what is never
//! recorded, and `smart-env audit` with `--env`, `--since`, `--limit`.

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use serde_json::{Value, json as object};
use smart_env_cli::Exit;
use std::path::PathBuf;

/// Part of every value; must never be printed or stored in `state.db`.
const CANARY: &str = "qz7x";

// --- helpers ---

fn ok(run: Run) -> Run {
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

/// After `setup` and `init`: `payments/dev` (`API_KEY`, `DATABASE_URL`) and
/// protected `payments/prod` (`API_KEY`).
fn project() -> Machine {
    project_on(Machine::new())
}

fn project_on(m: Machine) -> Machine {
    ok(m.setup().0);
    write_env(&m);
    ok(m.run(&["init", "--yes"], None));
    m
}

fn write_env(m: &Machine) {
    m.write(
        ".env",
        "DATABASE_URL=postgres://u:pw-qz7x@db\nAPI_KEY=dev-key-qz7x\n",
    );
    m.write(".env.production", "API_KEY=prod-key-qz7x\n");
}

/// `project()` in passphrase mode with the key locked again.
fn locked_project() -> Machine {
    let m = Machine::without_keychain();
    ok(m.setup_with_passphrase("correct horse battery").0);
    write_env(&m);
    ok(m.run(&["init", "--yes"], None));
    m.session.delete().unwrap();
    m
}

fn set(m: &Machine, args: &[&str], value: &str) -> Run {
    let mut argv = vec!["set"];
    argv.extend_from_slice(args);
    argv.push("--stdin");
    m.run_with_stdin(&argv, None, format!("{value}\n").as_bytes())
}

/// `audit --json` plus `args`: the entries, newest first.
fn entries(m: &Machine, args: &[&str]) -> Vec<Value> {
    let mut argv = vec!["audit", "--json"];
    argv.extend_from_slice(args);
    let run = ok(m.run(&argv, None));
    json(&run.stdout)["entries"].as_array().unwrap().clone()
}

fn newest(m: &Machine) -> Value {
    entries(m, &[]).remove(0)
}

fn count(m: &Machine) -> usize {
    entries(m, &["--limit", "1000"]).len()
}

/// Names of an entry, sorted.
fn names(entry: &Value) -> Vec<String> {
    let mut names: Vec<String> = entry["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

fn answering(answer: &'static str) -> ScriptedTerminal {
    ScriptedTerminal::new(move |_, _| answer.to_owned())
}

/// Runs SQL on `state.db`, bypassing smart-env.
fn state_sql(m: &Machine, sql: &str) {
    rusqlite::Connection::open(m.state_db())
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

/// Every file of the state database (`state.db` and SQLite side files).
fn state_files(m: &Machine) -> Vec<PathBuf> {
    std::fs::read_dir(&m.data)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("state.db"))
        })
        .collect()
}

/// Installs a fake `$EDITOR` that replaces the file with `content`.
fn editor(m: &mut Machine, content: &str) {
    let program = m.home.join("editor.sh");
    std::fs::write(
        &program,
        format!("#!/bin/sh\nfor file; do :; done\nprintf '%s' '{content}' > \"$file\"\n"),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    m.editor = Some(program.display().to_string());
}

// --- what is recorded ---

#[test]
fn set_is_recorded_with_name_and_environment() {
    let m = project();

    ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));

    let entry = newest(&m);
    assert_eq!(entry["command"], "set");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(entry["names"], object!(["API_KEY"]));
    assert_eq!(entry["outcome"], "done");
    assert_eq!(entry["reason"], Value::Null);
}

#[test]
fn rm_rename_and_undo_are_recorded() {
    let m = project();

    ok(m.run(&["rm", "API_KEY"], None));
    ok(m.run(&["undo", "API_KEY"], None));
    ok(m.run(&["rename", "DATABASE_URL", "DB_URL"], None));

    let recorded = entries(&m, &["--limit", "3"]);
    let commands: Vec<&str> = recorded
        .iter()
        .map(|entry| entry["command"].as_str().unwrap())
        .collect();
    assert_eq!(commands, ["rename", "undo", "rm"]);
    assert_eq!(recorded[0]["names"], object!(["DATABASE_URL", "DB_URL"]));
    assert_eq!(recorded[1]["names"], object!(["API_KEY"]));
    assert_eq!(recorded[2]["names"], object!(["API_KEY"]));
}

#[test]
fn init_records_imported_names_per_environment() {
    let m = project();

    let recorded = entries(&m, &[]);
    let init: Vec<&Value> = recorded
        .iter()
        .filter(|entry| entry["command"] == "init")
        .collect();

    assert_eq!(init.len(), 2, "{recorded:?}");
    let dev = init
        .iter()
        .find(|entry| entry["environment"] == "payments/dev")
        .expect("init entry for payments/dev");
    assert_eq!(names(dev), ["API_KEY", "DATABASE_URL"]);
    let prod = init
        .iter()
        .find(|entry| entry["environment"] == "payments/prod")
        .expect("init entry for payments/prod");
    assert_eq!(names(prod), ["API_KEY"]);
    assert!(recorded.iter().any(|entry| entry["command"] == "setup"));
}

#[test]
fn export_is_recorded_with_names_and_format() {
    let m = project();

    ok(m.run(&["export", "--format", "shell"], None));

    let entry = newest(&m);
    assert_eq!(entry["command"], "export");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(names(&entry), ["API_KEY", "DATABASE_URL"]);
    assert_eq!(entry["outcome"], "done");
    assert_eq!(entry["detail"], "shell");
}

#[test]
fn export_refused_on_a_terminal_is_recorded() {
    let mut m = project();
    m.stdout_terminal = true;

    let run = m.run(&["export", "--json"], None);
    assert_eq!(error_code(&run), "reveal_required");

    let entry = newest(&m);
    assert_eq!(entry["command"], "export");
    assert_eq!(entry["outcome"], "refused");
    assert_eq!(entry["reason"], "reveal_required");
}

#[test]
fn copy_is_recorded() {
    let m = project();

    ok(m.run(&["copy", "API_KEY"], None));

    let entry = newest(&m);
    assert_eq!(entry["command"], "copy");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(entry["names"], object!(["API_KEY"]));
}

#[test]
fn edit_is_recorded() {
    let mut m = project();
    editor(&mut m, "edited-qz7x");
    let mut terminal = ScriptedTerminal::new(|_, q| panic!("unexpected question: {q}"));

    ok(m.run(&["edit", "API_KEY"], Some(&mut terminal)));

    let entry = newest(&m);
    assert_eq!(entry["command"], "edit");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(entry["names"], object!(["API_KEY"]));
}

#[test]
fn allow_var_is_recorded() {
    let m = project();
    ok(set(&m, &["NODE_OPTIONS"], "--require ./tracing-qz7x.js"));

    ok(m.run(
        &["allow", "--var", "NODE_OPTIONS"],
        Some(&mut answering("y")),
    ));

    let entry = newest(&m);
    assert_eq!(entry["command"], "allow --var");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(entry["names"], object!(["NODE_OPTIONS"]));
}

#[test]
fn allow_and_deny_of_a_directory_are_recorded() {
    let m = project();

    ok(m.run(&["allow"], None));
    ok(m.run(&["deny"], None));

    let recorded = entries(&m, &["--limit", "2"]);
    assert_eq!(recorded[0]["command"], "deny");
    assert_eq!(recorded[1]["command"], "allow");
    for entry in &recorded {
        let detail = entry["detail"].as_str().expect("directory in detail");
        assert!(detail.ends_with("payments"), "{detail}");
        assert_eq!(entry["names"], object!([]));
    }
}

#[test]
fn sync_is_recorded_with_destination_and_names() {
    let m = project();
    let config = m.read("smart-env.toml").unwrap();
    m.write(
        "smart-env.toml",
        &format!(
            "{config}\n[sync.github]\nrepository = \"firma/payments\"\nenvironments = {{ dev = \"development\" }}\n"
        ),
    );
    ok(m.run(&["allow"], None));

    ok(m.run(&["sync", "github", "--env", "dev", "--yes"], None));

    let entry = newest(&m);
    assert_eq!(entry["command"], "sync github");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(names(&entry), ["API_KEY", "DATABASE_URL"]);
    assert_eq!(entry["detail"], "firma/payments (development)");
}

#[test]
fn protected_refusals_are_recorded() {
    let m = project();

    // No terminal and no --yes: confirmation required.
    let run = set(
        &m,
        &["API_KEY", "--env", "prod", "--json"],
        "prod-key-2-qz7x",
    );
    assert_eq!(error_code(&run), "confirmation_required");
    // Answered no.
    let run = m.run_with_stdin(
        &["set", "API_KEY", "--env", "prod", "--stdin", "--json"],
        Some(&mut answering("n")),
        b"prod-key-3-qz7x\n",
    );
    assert_eq!(error_code(&run), "not_confirmed");

    let recorded = entries(&m, &["--limit", "2"]);
    for (entry, reason) in recorded
        .iter()
        .zip(["not_confirmed", "confirmation_required"])
    {
        assert_eq!(entry["command"], "set");
        assert_eq!(entry["environment"], "payments/prod");
        assert_eq!(entry["names"], object!(["API_KEY"]));
        assert_eq!(entry["outcome"], "refused");
        assert_eq!(entry["reason"], reason);
    }
}

#[test]
fn rotate_is_recorded() {
    let m = project();

    ok(m.run(&["rotate", "--env", "dev"], None));

    let entry = newest(&m);
    assert_eq!(entry["command"], "rotate");
    assert_eq!(entry["environment"], "payments/dev");
    assert_eq!(entry["detail"], "key version 2");
}

#[test]
fn environment_rm_is_recorded() {
    let m = project();

    ok(m.run(&["environment", "create", "qa"], None));
    ok(m.run(&["environment", "rm", "qa", "--yes"], None));

    let recorded = entries(&m, &["--limit", "2"]);
    assert_eq!(recorded[0]["command"], "environment rm");
    assert_eq!(recorded[0]["environment"], "payments/qa");
    assert_eq!(recorded[1]["command"], "environment create");
}

// --- what is not recorded ---

#[test]
fn dry_runs_are_not_recorded() {
    let m = project();
    let before = count(&m);

    ok(m.run(&["rotate", "--env", "dev", "--dry-run"], None));

    assert_eq!(count(&m), before);
}

#[test]
fn reading_commands_and_run_are_not_recorded() {
    let m = project();
    let before = count(&m);

    for args in [
        &["ls"][..],
        &["history", "API_KEY"],
        &["status"],
        &["dump"],
        &["diff", "dev", "prod"],
        &["doctor"],
        &["use"],
        &["run", "--", "true"],
        &["backup", "verify", "missing.backup"],
    ] {
        // Results do not matter here, only that nothing is recorded.
        let _ = m.run(args, None);
    }

    assert_eq!(count(&m), before);
}

#[test]
fn hook_never_records() {
    let m = project();
    ok(m.run(&["allow"], None));
    let before = count(&m);

    let _ = m.run(&["hook-env", "bash"], None);
    let _ = m.run(&["hook-env", "bash", "--activate"], None);
    let _ = m.run(&["hook-env", "bash", "--deactivate"], None);

    assert_eq!(count(&m), before);
}

// --- smart-env audit ---

#[test]
fn audit_filters_by_environment() {
    let m = project();
    ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));
    ok(set(
        &m,
        &["API_KEY", "--env", "prod", "--yes"],
        "prod-key-2-qz7x",
    ));

    let recorded = entries(&m, &["--env", "prod"]);

    assert!(!recorded.is_empty());
    assert!(
        recorded
            .iter()
            .all(|entry| entry["environment"] == "payments/prod"),
        "{recorded:?}"
    );
    assert_eq!(recorded[0]["command"], "set");
}

#[test]
fn audit_since_drops_older_entries() {
    let m = project();
    ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));
    state_sql(
        &m,
        "UPDATE audit SET at = at - 3 * 24 * 60 * 60
          WHERE id < (SELECT max(id) FROM audit)",
    );

    let recorded = entries(&m, &["--since", "24h"]);

    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0]["command"], "set");
    assert!(entries(&m, &["--since", "7d"]).len() > 1);
}

#[test]
fn audit_limit_keeps_the_newest_and_says_there_are_more() {
    let m = project();
    ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));

    let run = ok(m.run(&["audit", "--json", "--limit", "1"], None));
    let reply = json(&run.stdout);
    assert_eq!(reply["entries"].as_array().unwrap().len(), 1);
    assert_eq!(reply["entries"][0]["command"], "set");
    assert_eq!(reply["more"], true);

    let run = ok(m.run(&["audit", "--limit", "1"], None));
    assert!(
        run.stdout
            .contains("Older entries: smart-env audit --limit"),
        "{}",
        run.stdout
    );

    let run = ok(m.run(&["audit", "--json", "--limit", "1000"], None));
    assert_eq!(json(&run.stdout)["more"], false);
}

#[test]
fn audit_human_output_lists_time_command_environment_and_names() {
    let m = project();
    ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));

    let run = ok(m.run(&["audit", "--limit", "1"], None));

    let line = run.stdout.lines().next().unwrap();
    assert!(line.contains(" UTC "), "{line}");
    assert!(line.contains("set"), "{line}");
    assert!(line.contains("payments/dev"), "{line}");
    assert!(line.contains("API_KEY"), "{line}");
}

#[test]
fn audit_on_an_empty_log_says_so() {
    let m = project();
    state_sql(&m, "DELETE FROM audit");

    let run = ok(m.run(&["audit"], None));
    assert!(
        run.stdout.contains("No audit entries on this device."),
        "{}",
        run.stdout
    );

    let run = ok(m.run(&["audit", "--env", "dev"], None));
    assert!(
        run.stdout.contains("No audit entries for payments/dev."),
        "{}",
        run.stdout
    );

    let run = ok(m.run(&["audit", "--json"], None));
    assert_eq!(json(&run.stdout), object!({"entries": [], "more": false}));
}

#[test]
fn audit_needs_no_key() {
    let m = locked_project();

    let recorded = entries(&m, &[]);

    assert!(recorded.iter().any(|entry| entry["command"] == "init"));
}

#[test]
fn audit_of_unknown_environment_is_not_found() {
    let m = project();

    let run = m.run(&["audit", "--env", "nope", "--json"], None);

    assert_eq!(run.exit, Exit::NotFound, "{}", printed(&run));
    assert_eq!(error_code(&run), "environment_not_found");
}

#[test]
fn invalid_since_is_a_usage_error() {
    let m = project();

    for since in ["soon", "7", "-1d", "3y"] {
        let run = m.run(&["audit", "--since", since], None);
        assert_eq!(run.exit, Exit::Usage, "--since {since}: {}", printed(&run));
    }
}

#[test]
fn no_value_reaches_state_db_or_the_output() {
    let mut m = project();
    ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));
    ok(m.run(&["export"], None));
    ok(m.run(&["copy", "DATABASE_URL"], None));
    editor(&mut m, "edited-qz7x");
    let mut terminal = ScriptedTerminal::new(|_, q| panic!("unexpected question: {q}"));
    ok(m.run(&["edit", "API_KEY"], Some(&mut terminal)));

    for path in state_files(&m) {
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
            "value in {}",
            path.display()
        );
    }
    for args in [&["audit"][..], &["audit", "--json"]] {
        let run = ok(m.run(args, None));
        assert!(!printed(&run).contains(CANARY), "{}", printed(&run));
    }
}

#[test]
fn unwritable_audit_log_warns_but_the_command_succeeds() {
    let m = project();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(m.state_db(), std::fs::Permissions::from_mode(0o400)).unwrap();
    }

    let run = ok(set(&m, &["API_KEY"], "dev-key-2-qz7x"));

    assert!(
        run.stderr.contains("Not written to the audit log"),
        "{}",
        printed(&run)
    );
    assert!(!printed(&run).contains(CANARY));
    let key = m.stored_key().unwrap();
    let vault = m.vault();
    let project = vault.find_project("payments").unwrap().unwrap();
    let dev = vault
        .environments(project)
        .unwrap()
        .into_iter()
        .find(|env| env.name == "dev")
        .unwrap();
    let value = vault
        .get(
            dev.id,
            &smart_env_vault::VarName::parse("API_KEY").unwrap(),
            &key,
        )
        .unwrap()
        .unwrap();
    assert_eq!(value.expose(), "dev-key-2-qz7x");
}
