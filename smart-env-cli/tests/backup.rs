//! `smart-env backup create | verify`, `smart-env restore` and
//! `smart-env recover` (F10, [[Plany/F10 - Plan wdrożenia]]).

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, is_passphrase_question, json, printed};
use smart_env_cli::Exit;
use smart_env_vault::{RecipientKind, RecoveryKey};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use secrecy::ExposeSecret;

/// Every value [`project`] stores; none may ever be printed.
const VALUES: &[&str] = &["dev-a-9c1f", "dev-b-9c1f", "stg-a-9c1f", "prod-a-9c1f"];

const PASSPHRASE: &str = "correct horse battery";

// --- helpers ---

/// A machine after `setup` and `init` of `payments`: `dev` (`A`, `B`),
/// `staging` (`A`) and `prod` (`A`, protected); 1 project, 3
/// environments, 4 variables. Returns it with its recovery key.
fn project() -> (Machine, String) {
    let m = Machine::new();
    let (run, key) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a-9c1f\nB=dev-b-9c1f\n");
    m.write(".env.staging", "A=stg-a-9c1f\n");
    m.write(".env.production", "A=prod-a-9c1f\n");
    ok(&m, &["init", "--yes"]);
    (m, key)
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

fn set(m: &Machine, name: &str, value: &str) {
    let run = m.run_with_stdin(&["set", name, "--stdin"], None, value.as_bytes());
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
}

/// Value of `var` in `env` as `smart-env run` passes it.
fn value(m: &Machine, env: &str, var: &str) -> Option<String> {
    let run = m.run(&["run", "--env", env, "--yes", "--", "true"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.launched.borrow().last().unwrap().env.get(var).cloned()
}

/// `backup create` into `$HOME/smart-env.backup`; returns the path.
fn backup(m: &Machine) -> PathBuf {
    let path = m.home.join("smart-env.backup");
    ok(m, &["backup", "create", path.to_str().unwrap()]);
    path
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Copies `file` into the home directory of `m`.
fn copy_to(m: &Machine, file: &Path) -> PathBuf {
    let target = m.home.join("copied.backup");
    std::fs::copy(file, &target).unwrap();
    target
}

/// Runs SQL on a backup file, as an attacker or a newer smart-env would.
fn sql(path: &Path, statement: &str) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

fn truncate(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    std::fs::write(path, &bytes[..bytes.len() / 2]).unwrap();
}

/// The line of `text` that starts (after indentation) with `start`.
fn line<'a>(text: &'a str, start: &str) -> &'a str {
    text.lines()
        .find(|line| line.trim_start().starts_with(start))
        .unwrap_or_else(|| panic!("no line starting with {start:?} in:\n{text}"))
}

fn assert_no_values(run: &Run) {
    let all = printed(run);
    for value in VALUES {
        assert!(!all.contains(value), "value printed: {all}");
    }
}

/// Answers with the first rule whose part the question contains. A question
/// without a rule fails the test.
fn answering(rules: &[(&'static str, &'static str)]) -> ScriptedTerminal {
    let rules = rules.to_vec();
    ScriptedTerminal::new(move |_, question| {
        rules
            .iter()
            .find(|(part, _)| question.contains(part))
            .map(|(_, answer)| (*answer).to_owned())
            .unwrap_or_else(|| panic!("unexpected question: {question}"))
    })
}

/// Answers the recovery key question with `keys` in turn, passphrase
/// questions with [`PASSPHRASE`]; any other question fails the test.
fn recovering(keys: &[&str]) -> ScriptedTerminal {
    let keys: Vec<String> = keys.iter().map(|key| (*key).to_owned()).collect();
    let next = Rc::new(Cell::new(0));
    ScriptedTerminal::new(move |_, question| {
        if is_passphrase_question(question) {
            return PASSPHRASE.to_owned();
        }
        assert!(
            question.contains("Recovery key"),
            "unexpected question: {question}"
        );
        let index = next.get();
        next.set(index + 1);
        keys.get(index).cloned().expect("asked too many times")
    })
}

/// A key with its last character changed: the checksum catches it.
fn typo(key: &str) -> String {
    let mut typo = key.to_owned();
    let last = typo.pop().unwrap();
    typo.push(if last == 'Q' { 'P' } else { 'Q' });
    typo
}

/// A clean machine `laptop-2` with `smart-env.toml` of `from`'s project
/// and a copy of `file`; returns it with the path of the copy.
fn clean_machine(from: &Machine, file: &Path) -> (Machine, PathBuf) {
    let mut m = Machine::new();
    m.device_label = "laptop-2".to_owned();
    m.write("smart-env.toml", &from.read("smart-env.toml").unwrap());
    let copy = copy_to(&m, file);
    (m, copy)
}

// --- backup create ---

#[test]
fn backup_create_writes_the_file_and_reports_what_it_holds() {
    let (m, _) = project();
    let path = m.home.join("smart-env.backup");

    let run = ok(&m, &["backup", "create", arg(&path)]);

    assert!(path.exists());
    assert!(
        run.stdout.contains(&format!(
            "✓ Backup written to {} (1 project, 3 environments, 4 variables)",
            path.display()
        )),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("Encrypted: it opens only on this device or with your recovery key."),
        "{}",
        run.stdout
    );
}

#[cfg(unix)]
#[test]
fn backup_create_file_is_readable_only_by_owner() {
    use std::os::unix::fs::PermissionsExt;
    let (m, _) = project();
    let path = backup(&m);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn backup_create_json() {
    let (m, _) = project();
    let path = m.home.join("smart-env.backup");

    let run = ok(&m, &["backup", "create", arg(&path), "--json"]);

    let out = json(&run.stdout);
    assert_eq!(out["status"], "created");
    assert_eq!(out["path"], path.display().to_string());
    assert_eq!(out["vault"], m.vault().id().to_string());
    assert_eq!(out["format"], 1);
    assert_eq!(out["projects"], 1);
    assert_eq!(out["environments"], 3);
    assert_eq!(out["variables"], 4);
    assert!(out["created_at"].is_string());
}

#[test]
fn backup_create_resolves_a_relative_path_from_the_working_directory() {
    let (m, _) = project();

    ok(&m, &["backup", "create", "smart-env.backup"]);

    assert!(m.exists("smart-env.backup"));
}

#[test]
fn backup_create_never_overwrites_a_file() {
    let (m, _) = project();
    let path = m.home.join("smart-env.backup");
    std::fs::write(&path, "keep me").unwrap();

    let run = failed(&m, &["backup", "create", arg(&path)]);

    assert_eq!(run.exit, Exit::Conflict);
    assert_eq!(error_code(&run), "backup_exists");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
}

#[test]
fn backup_create_without_a_vault_is_not_set_up() {
    let m = Machine::new();
    let path = m.home.join("smart-env.backup");

    let run = failed(&m, &["backup", "create", arg(&path)]);

    assert_eq!(error_code(&run), "not_set_up");
    assert!(!path.exists());
}

#[test]
fn backup_create_works_with_a_locked_key() {
    let m = Machine::without_keychain();
    let (run, _) = m.setup_with_passphrase(PASSPHRASE);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a-9c1f\n");
    ok(&m, &["init", "--yes"]);
    ok(&m, &["lock"]);

    let path = backup(&m);

    assert!(path.exists());
}

// --- backup verify ---

#[test]
fn backup_verify_reports_an_intact_backup_this_device_opens() {
    let (m, _) = project();
    let path = backup(&m);

    let run = ok(&m, &["backup", "verify", arg(&path)]);

    assert!(
        run.stdout
            .contains("✓ Backup is intact: 1 project, 3 environments, 4 variables"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("✓ This device can open every environment"),
        "{}",
        run.stdout
    );
}

#[test]
fn backup_verify_json() {
    let (m, _) = project();
    let path = backup(&m);

    let run = ok(&m, &["backup", "verify", arg(&path), "--json"]);

    let out = json(&run.stdout);
    assert_eq!(out["status"], "ok");
    assert_eq!(out["vault"], m.vault().id().to_string());
    assert_eq!(out["format"], 1);
    assert_eq!(out["environments"], 3);
    assert_eq!(out["variables"], 4);
}

#[test]
fn backup_verify_refuses_a_truncated_backup() {
    let (m, _) = project();
    let path = backup(&m);
    truncate(&path);

    let run = failed(&m, &["backup", "verify", arg(&path)]);

    assert_eq!(run.exit, Exit::Failure);
    assert_eq!(error_code(&run), "backup_corrupted");
}

#[test]
fn backup_verify_refuses_a_file_that_is_not_a_backup() {
    let (m, _) = project();
    let path = m.home.join("notes.txt");
    std::fs::write(&path, "just notes\n".repeat(100)).unwrap();

    let run = failed(&m, &["backup", "verify", arg(&path)]);

    assert_eq!(error_code(&run), "backup_corrupted");
}

#[test]
fn backup_verify_refuses_an_unknown_format_with_a_hint_to_update() {
    let (m, _) = project();
    let path = backup(&m);
    sql(&path, "UPDATE backup_info SET format = 99");

    let run = failed(&m, &["backup", "verify", arg(&path)]);

    assert_eq!(run.exit, Exit::Failure);
    assert_eq!(error_code(&run), "backup_unsupported");
    let hint = json(&run.stdout)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("Update smart-env"), "{hint}");
}

#[test]
fn backup_verify_detects_a_tampered_value() {
    let (m, _) = project();
    let path = backup(&m);
    sql(
        &path,
        "UPDATE secrets SET ciphertext = zeroblob(length(ciphertext)) WHERE name = 'B'",
    );

    let run = failed(&m, &["backup", "verify", arg(&path)]);

    assert_eq!(error_code(&run), "backup_corrupted");
}

#[test]
fn backup_verify_of_a_missing_file_is_not_found() {
    let (m, _) = project();
    let path = m.home.join("missing.backup");

    let run = failed(&m, &["backup", "verify", arg(&path)]);

    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "backup_not_found");
    assert!(!path.exists());
}

#[test]
fn backup_verify_of_another_machines_backup_points_at_recover() {
    let (a, _) = project();
    let path = backup(&a);
    let (b, _) = project();
    let copy = copy_to(&b, &path);

    let run = failed(&b, &["backup", "verify", arg(&copy)]);

    assert_eq!(run.exit, Exit::Access);
    assert_eq!(error_code(&run), "backup_key_mismatch");
    let hint = json(&run.stdout)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("smart-env recover"), "{hint}");
}

// --- restore ---

/// [`project`] with a backup, then changed: `dev` `A` at version 2, `NEW`
/// added, `B` removed, environment `qa` created.
fn changed_after_backup() -> (Machine, PathBuf) {
    let (m, _) = project();
    let path = backup(&m);
    set(&m, "A", "changed-9c1f");
    set(&m, "NEW", "new-9c1f");
    ok(&m, &["rm", "B"]);
    ok(&m, &["environment", "create", "qa"]);
    (m, path)
}

#[test]
fn restore_with_yes_brings_back_the_backup() {
    let (m, path) = changed_after_backup();

    let run = ok(&m, &["restore", arg(&path), "--yes"]);

    assert!(
        run.stdout.contains("✓ Vault restored from the backup of "),
        "{}",
        run.stdout
    );
    assert_eq!(value(&m, "dev", "A").as_deref(), Some("dev-a-9c1f"));
    assert_eq!(value(&m, "dev", "B").as_deref(), Some("dev-b-9c1f"));
    assert_eq!(value(&m, "dev", "NEW"), None);
    let run = failed(&m, &["ls", "--env", "qa"]);
    assert_eq!(error_code(&run), "environment_not_found");
}

#[test]
fn restore_shows_the_changes_and_asks_first() {
    let (m, path) = changed_after_backup();
    let mut terminal = answering(&[("Replace the vault with this backup?", "y")]);

    let run = m.run(&["restore", arg(&path)], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.questions, 1);
    let shown = format!("{}{}", run.stdout, terminal.transcript);
    assert!(shown.contains("Restoring it changes:"), "{shown}");
    assert!(
        line(&shown, "? Replace the vault").contains("Changes made since then are lost. [y/N]"),
        "{shown}"
    );
    assert_eq!(value(&m, "dev", "A").as_deref(), Some("dev-a-9c1f"));
}

#[test]
fn restore_answered_no_changes_nothing() {
    let (m, path) = changed_after_backup();
    let before = std::fs::read(m.vault_db()).unwrap();
    let mut terminal = answering(&[("Replace the vault with this backup?", "n")]);

    let run = m.run(&["restore", arg(&path), "--json"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_confirmed");
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_without_a_terminal_needs_yes() {
    let (m, path) = changed_after_backup();
    let before = std::fs::read(m.vault_db()).unwrap();

    let run = failed(&m, &["restore", arg(&path)]);

    assert_eq!(run.exit, Exit::Usage);
    assert_eq!(error_code(&run), "confirmation_required");
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_dry_run_lists_the_changes_and_changes_nothing() {
    let (m, path) = changed_after_backup();
    let before = std::fs::read(m.vault_db()).unwrap();

    let run = ok(&m, &["restore", arg(&path), "--dry-run"]);

    let out = &run.stdout;
    assert!(
        out.contains("Backup of ") && out.contains(": 1 project, 3 environments, 4 variables"),
        "{out}"
    );
    assert!(line(out, "payments/dev").trim() == "payments/dev", "{out}");
    assert!(line(out, "~ A").contains("version 2 → 1"), "{out}");
    assert!(line(out, "- NEW").contains("not in the backup"), "{out}");
    assert!(line(out, "+ B").contains("comes back"), "{out}");
    assert!(
        line(out, "payments/qa").contains("not in the backup (deleted with its variables)"),
        "{out}"
    );
    assert!(!out.contains("payments/staging"), "{out}");
    assert!(!out.contains("payments/prod"), "{out}");
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_dry_run_shows_an_environment_that_comes_back() {
    let (m, _) = project();
    let path = backup(&m);
    ok(&m, &["environment", "rm", "staging", "--yes"]);

    let run = ok(&m, &["restore", arg(&path), "--dry-run"]);

    assert!(
        line(&run.stdout, "payments/staging").contains("comes back"),
        "{}",
        run.stdout
    );
}

#[test]
fn restore_dry_run_json() {
    let (m, path) = changed_after_backup();

    let run = ok(&m, &["restore", arg(&path), "--dry-run", "--json"]);

    let out = json(&run.stdout);
    assert_eq!(out["status"], "dry_run");
    assert!(out["created_at"].is_string());
    let changes = out["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2, "{out}");
    assert_eq!(changes[0]["project"], "payments");
    assert_eq!(changes[0]["environment"], "dev");
    assert_eq!(changes[0]["presence"], "both");
    assert_eq!(
        changes[0]["variables"],
        serde_json::json!([
            {"name": "A", "vault_version": 2, "backup_version": 1},
            {"name": "B", "vault_version": null, "backup_version": 1},
            {"name": "NEW", "vault_version": 1, "backup_version": null},
        ])
    );
    assert_eq!(changes[1]["environment"], "qa");
    assert_eq!(changes[1]["presence"], "only_in_vault");
    assert_eq!(changes[1]["variables"], serde_json::json!([]));
}

#[test]
fn restore_of_an_unchanged_vault_does_nothing_and_asks_nothing() {
    let (m, _) = project();
    let path = backup(&m);
    let before = std::fs::read(m.vault_db()).unwrap();
    let mut terminal = answering(&[]);

    let run = m.run(&["restore", arg(&path)], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        run.stdout
            .contains("✓ Nothing to restore: the vault matches this backup."),
        "{}",
        run.stdout
    );
    assert_eq!(terminal.questions, 0);
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_refuses_a_damaged_backup_without_touching_the_vault() {
    let (m, path) = changed_after_backup();
    truncate(&path);
    let before = std::fs::read(m.vault_db()).unwrap();

    let run = failed(&m, &["restore", arg(&path), "--yes"]);

    assert_eq!(error_code(&run), "backup_corrupted");
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_refuses_a_tampered_backup_without_touching_the_vault() {
    let (m, path) = changed_after_backup();
    sql(
        &path,
        "UPDATE secrets SET ciphertext = zeroblob(length(ciphertext)) WHERE name = 'A'",
    );
    let before = std::fs::read(m.vault_db()).unwrap();

    let run = failed(&m, &["restore", arg(&path), "--yes"]);

    assert_eq!(error_code(&run), "backup_corrupted");
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_refuses_an_unknown_format_without_touching_the_vault() {
    let (m, path) = changed_after_backup();
    sql(&path, "UPDATE backup_info SET format = 99");
    let before = std::fs::read(m.vault_db()).unwrap();

    let run = failed(&m, &["restore", arg(&path), "--yes"]);

    assert_eq!(error_code(&run), "backup_unsupported");
    assert_eq!(std::fs::read(m.vault_db()).unwrap(), before);
}

#[test]
fn restore_of_another_machines_backup_points_at_recover() {
    let (a, _) = project();
    let path = backup(&a);
    let (b, _) = project();
    let copy = copy_to(&b, &path);
    let before = std::fs::read(b.vault_db()).unwrap();

    let run = failed(&b, &["restore", arg(&copy), "--yes"]);

    assert_eq!(run.exit, Exit::Access);
    assert_eq!(error_code(&run), "backup_key_mismatch");
    assert_eq!(std::fs::read(b.vault_db()).unwrap(), before);
}

#[test]
fn restore_leaves_state_db_untouched() {
    let (m, path) = changed_after_backup();
    ok(&m, &["allow"]);
    ok(&m, &["use", "staging"]);
    let before = device_state(&m);

    ok(&m, &["restore", arg(&path), "--yes"]);

    // Everything but the audit log, which records the restore (F08 3).
    assert_eq!(device_state(&m), before);
    let run = ok(&m, &["use", "--json"]);
    assert_eq!(json(&run.stdout)["environment"], "staging");
    let run = ok(&m, &["audit", "--json", "--limit", "1"]);
    assert_eq!(json(&run.stdout)["entries"][0]["command"], "restore");
}

/// Every row of every table of `state.db` except `audit`, in a stable order.
fn device_state(m: &Machine) -> Vec<(String, Vec<String>)> {
    let db = rusqlite::Connection::open(m.state_db()).unwrap();
    let tables: Vec<String> = db
        .prepare(
            "SELECT name FROM sqlite_master
              WHERE type = 'table' AND name <> 'audit' ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    tables
        .into_iter()
        .map(|table| {
            let mut statement = db
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
                .unwrap();
            let columns = statement.column_count();
            let rows: Vec<String> = statement
                .query_map([], |row| {
                    let values: Vec<rusqlite::types::Value> =
                        (0..columns).map(|i| row.get(i)).collect::<Result<_, _>>()?;
                    Ok(format!("{values:?}"))
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            (table, rows)
        })
        .collect()
}

#[test]
fn restore_without_a_vault_points_at_recover() {
    let (a, _) = project();
    let path = backup(&a);
    let m = Machine::new();
    let copy = copy_to(&m, &path);

    let run = failed(&m, &["restore", arg(&copy), "--yes"]);

    assert_eq!(error_code(&run), "not_set_up");
    let hint = json(&run.stdout)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("smart-env recover"), "{hint}");
    assert!(!m.vault_db().exists());
}

// --- recover ---

#[test]
fn recover_brings_back_every_environment_on_a_clean_machine() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);
    let mut terminal = recovering(&[&key]);

    let run = b.run(&["recover", arg(&copy)], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.secret_questions, 1);
    for expected in [
        "✓ Recovery key accepted",
        "✓ Device key saved in the system keychain",
        "(1 project, 3 environments, 4 variables)",
        "✓ This device (laptop-2) can open every environment",
        "Add the shell hook: smart-env setup",
        "Next, in each project directory: smart-env allow",
    ] {
        assert!(run.stdout.contains(expected), "{expected}: {}", run.stdout);
    }
    assert_eq!(
        value(&b, "payments/dev", "A").as_deref(),
        Some("dev-a-9c1f")
    );
    assert_eq!(
        value(&b, "payments/dev", "B").as_deref(),
        Some("dev-b-9c1f")
    );
    assert_eq!(
        value(&b, "payments/prod", "A").as_deref(),
        Some("prod-a-9c1f")
    );
}

#[test]
fn recover_adds_this_device_and_keeps_the_old_one() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);

    let run = b.run(&["recover", arg(&copy)], Some(&mut recovering(&[&key])));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let devices: Vec<String> = b
        .vault()
        .recipients()
        .unwrap()
        .into_iter()
        .filter(|r| r.kind == RecipientKind::Device)
        .map(|r| r.label)
        .collect();
    assert_eq!(devices, ["laptop", "laptop-2"]);
    assert_eq!(b.vault().id(), a.vault().id());
    assert!(b.stored_key().is_some());
    assert!(b.state_db().exists());
    // The new device is a recipient of every DEK: a backup made on this
    // machine verifies with its key.
    let fresh = backup(&b);
    ok(&b, &["backup", "verify", arg(&fresh)]);
}

#[test]
fn recover_json() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);

    let run = b.run(
        &["recover", arg(&copy), "--json"],
        Some(&mut recovering(&[&key])),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let out = json(&run.stdout);
    assert_eq!(out["status"], "recovered");
    assert_eq!(out["device"], "laptop-2");
    assert_eq!(out["projects"], 1);
    assert_eq!(out["environments"], 3);
    assert_eq!(out["variables"], 4);
    assert_eq!(out["data_dir"], b.data.display().to_string());
}

#[test]
fn recover_asks_again_after_a_typo() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);
    let mut terminal = recovering(&[&typo(&key), &key]);

    let run = b.run(&["recover", arg(&copy)], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.secret_questions, 2);
    assert!(
        terminal
            .transcript
            .contains("✗ That is not a valid recovery key. Check it for typos."),
        "{}",
        terminal.transcript
    );
}

#[test]
fn recover_gives_up_after_three_typos_and_writes_nothing() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);
    let wrong = typo(&key);
    let mut terminal = recovering(&[&wrong, &wrong, &wrong]);

    let run = b.run(&["recover", arg(&copy), "--json"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "invalid_recovery_key");
    assert_eq!(terminal.secret_questions, 3);
    b.assert_nothing_written();
}

#[test]
fn recover_with_another_vaults_recovery_key_writes_nothing() {
    let (a, _) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);
    let (_, other) = RecoveryKey::generate();

    let run = b.run(
        &["recover", arg(&copy), "--json"],
        Some(&mut recovering(&[other.expose_secret()])),
    );

    assert_eq!(run.exit, Exit::Access, "{}", printed(&run));
    assert_eq!(error_code(&run), "recovery_key_mismatch");
    b.assert_nothing_written();
}

#[test]
fn recover_refuses_when_a_vault_exists_before_asking_anything() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, _) = project();
    let copy = copy_to(&b, &path);
    let before = std::fs::read(b.vault_db()).unwrap();
    let mut terminal = recovering(&[&key]);

    let run = b.run(&["recover", arg(&copy), "--json"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Conflict, "{}", printed(&run));
    assert_eq!(error_code(&run), "already_set_up");
    let hint = json(&run.stdout)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("smart-env restore"), "{hint}");
    assert_eq!(terminal.questions + terminal.secret_questions, 0);
    assert_eq!(std::fs::read(b.vault_db()).unwrap(), before);
}

#[test]
fn recover_needs_a_terminal_even_with_yes() {
    let (a, _) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);

    for args in [
        vec!["recover", arg(&copy)],
        vec!["recover", arg(&copy), "--yes"],
    ] {
        let run = failed(&b, &args);
        assert_eq!(run.exit, Exit::Usage);
        assert_eq!(error_code(&run), "terminal_required");
    }
    b.assert_nothing_written();
}

#[test]
fn recover_refuses_a_damaged_backup_before_asking_for_the_key() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);
    truncate(&copy);
    let mut terminal = recovering(&[&key]);

    let run = b.run(&["recover", arg(&copy), "--json"], Some(&mut terminal));

    assert_eq!(error_code(&run), "backup_corrupted");
    assert_eq!(terminal.questions + terminal.secret_questions, 0);
    b.assert_nothing_written();
}

#[test]
fn recover_without_a_keychain_uses_a_passphrase_file() {
    let (a, key) = project();
    let path = backup(&a);
    let mut b = Machine::without_keychain();
    b.device_label = "laptop-2".to_owned();
    b.write("smart-env.toml", &a.read("smart-env.toml").unwrap());
    let copy = copy_to(&b, &path);

    let run = b.run(&["recover", arg(&copy)], Some(&mut recovering(&[&key])));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(b.key_file().exists());
    assert!(b.unlocked_key().is_some());
    assert_eq!(
        value(&b, "payments/dev", "A").as_deref(),
        Some("dev-a-9c1f")
    );
}

#[test]
fn recover_never_prints_the_recovery_key() {
    let (a, key) = project();
    let path = backup(&a);
    let (b, copy) = clean_machine(&a, &path);
    let mut terminal = recovering(&[&key]);

    let run = b.run(&["recover", arg(&copy)], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(!printed(&run).contains(&key));
    assert!(!terminal.transcript.contains(&key));
}

// --- no values anywhere (TDD 6) ---

#[test]
fn backup_commands_never_print_values() {
    let (a, key) = project();
    let path = backup_then_change(&a);
    let mut runs = vec![
        ok(&a, &["backup", "verify", arg(&path)]),
        ok(&a, &["restore", arg(&path), "--dry-run"]),
        ok(&a, &["restore", arg(&path), "--dry-run", "--json"]),
        ok(&a, &["restore", arg(&path), "--yes"]),
    ];
    let (b, copy) = clean_machine(&a, &path);
    runs.push(b.run(&["recover", arg(&copy)], Some(&mut recovering(&[&key]))));
    for run in &runs {
        assert_no_values(run);
    }
}

/// Backup of [`project`] followed by a change of `dev` `A`.
fn backup_then_change(m: &Machine) -> PathBuf {
    let path = backup(m);
    set(m, "A", "changed-9c1f");
    path
}

#[test]
fn backup_file_holds_no_values_and_nothing_from_state_db() {
    let (m, _) = project();
    ok(&m, &["allow"]);
    let path = backup(&m);

    let bytes = std::fs::read(&path).unwrap();
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    for value in VALUES {
        assert!(!contains(value.as_bytes()), "{value} in the backup");
    }
    // The trusted project directory lives only in state.db.
    let dir = std::fs::canonicalize(&m.project).unwrap();
    assert!(
        !contains(dir.to_str().unwrap().as_bytes()),
        "state.db data in the backup"
    );
}
