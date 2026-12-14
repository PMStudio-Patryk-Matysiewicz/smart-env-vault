//! `smart-env doctor` ([[Plany/doctor - Plan wdrożenia]], F06 9): data and
//! permissions, device key, recovery key, shell hook, project, plaintext.

mod common;

use common::{Machine, Run, json, printed};
use serde_json::Value;
use smart_env_cli::Exit;
use smart_env_vault::RecipientKind;
use std::path::Path;

const PASSPHRASE: &str = "correct horse battery";

// --- helpers ---

/// A healthy machine: bash with the hook installed and loaded in this
/// shell, project `payments` initialized (`dev`, `prod`), allowed, no
/// plaintext left.
fn healthy() -> Machine {
    let mut m = Machine::new();
    m.shell = Some("/bin/bash".to_owned());
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    ok(&m, &["setup", "--yes"]); // adds the hook to ~/.bashrc
    m.write(".env", "A=dev-a-9c1f\n");
    m.write(".env.production", "A=prod-a-9c1f\n");
    ok(&m, &["init", "--yes"]);
    assert!(!m.exists(".env"), "init --yes leaves no plaintext");
    m.hook_state = Some(String::new());
    m
}

fn ok(m: &Machine, args: &[&str]) -> Run {
    let run = m.run(args, None);
    assert_eq!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

/// `doctor --json`.
fn report(m: &Machine) -> (Run, Value) {
    let run = m.run(&["doctor", "--json"], None);
    let value = json(&run.stdout);
    (run, value)
}

/// The check with this id in a `--json` report.
fn check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("no check {id} in {report}"))
}

fn has_check(report: &Value, id: &str) -> bool {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == id)
}

fn hint(check: &Value) -> String {
    check["hint"].as_str().unwrap_or_default().to_owned()
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

// --- overall ---

#[test]
fn doctor_without_setup_says_so_and_fails() {
    let m = Machine::new();

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Failure, "{}", printed(&run));
    assert_eq!(report["status"], "problems");
    let checks = report["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 1, "{report}");
    assert_eq!(checks[0]["id"], "setup");
    assert_eq!(checks[0]["status"], "fail");
    assert!(hint(&checks[0]).contains("smart-env setup"), "{report}");
}

#[test]
fn doctor_on_a_healthy_machine_finds_nothing() {
    let m = healthy();

    let run = m.run(&["doctor"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        run.stdout.trim_end().ends_with("✓ No problems found"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains('✗'), "{}", run.stdout);
    assert!(!run.stdout.contains("\n!"), "{}", run.stdout);
}

#[test]
fn doctor_json_lists_every_check_in_order() {
    let m = healthy();

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(report["status"], "ok");
    let ids: Vec<&str> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "permissions",
            "device_key",
            "recovery_key",
            "hook",
            "project",
            "plaintext"
        ]
    );
    for check in report["checks"].as_array().unwrap() {
        assert_eq!(check["status"], "ok", "{check}");
        assert!(check["hint"].is_null(), "{check}");
        assert!(check["message"].is_string(), "{check}");
    }
}

#[test]
fn warnings_alone_keep_exit_zero() {
    let m = healthy();
    m.write(".env", "LEFT=over-9c1f\n");

    let run = m.run(&["doctor"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(run.stdout.contains("1 warning"), "{}", run.stdout);
    assert_eq!(report(&m).1["status"], "warnings");
}

#[test]
fn doctor_never_prints_values() {
    let m = healthy();
    m.write(".env", "LEFT=over-9c1f\n");

    for args in [vec!["doctor"], vec!["doctor", "--json"]] {
        let run = m.run(&args, None);
        let all = printed(&run);
        for value in ["dev-a-9c1f", "prod-a-9c1f", "over-9c1f"] {
            assert!(!all.contains(value), "{all}");
        }
    }
}

// --- permissions ---

#[test]
fn vault_file_readable_by_others_is_a_problem() {
    let m = healthy();
    chmod(&m.vault_db(), 0o644);

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Failure);
    let check = check(&report, "permissions");
    assert_eq!(check["status"], "fail");
    let message = check["message"].as_str().unwrap();
    assert!(message.contains("vault.db"), "{message}");
    assert!(message.contains("0644"), "{message}");
    assert_eq!(hint(check), format!("chmod 600 {}", m.vault_db().display()));
}

#[test]
fn data_directory_open_to_others_is_a_problem() {
    let m = healthy();
    chmod(&m.data, 0o755);

    let (_, report) = report(&m);

    let check = check(&report, "permissions");
    assert_eq!(check["status"], "fail");
    assert_eq!(hint(check), format!("chmod 700 {}", m.data.display()));
}

// --- device key ---

#[test]
fn missing_device_key_points_at_recover() {
    let m = healthy();
    m.keys.delete().unwrap();

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Failure);
    let check = check(&report, "device_key");
    assert_eq!(check["status"], "fail");
    assert!(hint(check).contains("smart-env recover"), "{check}");
}

#[test]
fn locked_passphrase_key_is_a_warning() {
    let m = Machine::without_keychain();
    let (run, _) = m.setup_with_passphrase(PASSPHRASE);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    ok(&m, &["lock"]);

    let (_, report) = report(&m);

    let check = check(&report, "device_key");
    assert_eq!(check["status"], "warn");
    assert_eq!(hint(check), "smart-env unlock");
}

#[test]
fn unlocked_passphrase_key_is_ok() {
    let m = Machine::without_keychain();
    let (run, _) = m.setup_with_passphrase(PASSPHRASE);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let (_, report) = report(&m);

    assert_eq!(check(&report, "device_key")["status"], "ok");
}

// --- recovery key ---

#[test]
fn revoked_recovery_key_is_a_problem() {
    let m = healthy();
    let mut vault = m.vault();
    let recovery = vault
        .recipients()
        .unwrap()
        .into_iter()
        .find(|r| r.kind == RecipientKind::Recovery)
        .unwrap();
    vault.revoke_recipient(recovery.id).unwrap();

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Failure);
    assert_eq!(check(&report, "recovery_key")["status"], "fail");
}

#[test]
fn environment_without_a_recovery_envelope_is_named() {
    let m = healthy();
    rusqlite::Connection::open(m.vault_db())
        .unwrap()
        .execute_batch(
            "DELETE FROM dek_wraps
              WHERE recipient_id IN (SELECT id FROM recipients WHERE kind = 'recovery')
                AND environment_id IN (SELECT id FROM environments WHERE name = 'prod')",
        )
        .unwrap();

    let (_, report) = report(&m);

    let check = check(&report, "recovery_key");
    assert_eq!(check["status"], "fail");
    let message = check["message"].as_str().unwrap();
    assert!(message.contains("payments/prod"), "{message}");
    assert!(!message.contains("payments/dev"), "{message}");
}

// --- hook ---

#[test]
fn hook_not_installed_is_a_warning_pointing_at_setup() {
    let mut m = healthy();
    std::fs::remove_file(m.home.join(".bashrc")).unwrap();
    m.hook_state = None;

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let check = check(&report, "hook");
    assert_eq!(check["status"], "warn");
    assert!(
        check["message"].as_str().unwrap().contains("~/.bashrc"),
        "{check}"
    );
    assert_eq!(hint(check), "smart-env setup");
}

#[test]
fn hook_installed_but_not_loaded_asks_for_a_new_terminal() {
    let mut m = healthy();
    m.hook_state = None;

    let (_, report) = report(&m);

    let check = check(&report, "hook");
    assert_eq!(check["status"], "warn");
    assert!(hint(check).contains("open a new terminal"), "{check}");
}

#[test]
fn unknown_shell_is_a_warning_pointing_at_run() {
    let mut m = healthy();
    m.shell = None;

    let (_, report) = report(&m);

    let check = check(&report, "hook");
    assert_eq!(check["status"], "warn");
    assert!(hint(check).contains("smart-env run"), "{check}");
}

// --- project ---

#[test]
fn project_not_allowed_for_the_hook_is_a_warning() {
    let m = healthy();
    ok(&m, &["deny"]);

    let (_, report) = report(&m);

    let check = check(&report, "project");
    assert_eq!(check["status"], "warn");
    assert_eq!(hint(check), "smart-env allow");
}

#[test]
fn project_file_naming_a_missing_environment_is_a_problem() {
    let m = healthy();
    let file = m.read("smart-env.toml").unwrap();
    assert!(file.contains("environment = \"dev\""), "{file}");
    m.write(
        "smart-env.toml",
        &file.replace("environment = \"dev\"", "environment = \"gone\""),
    );

    let (run, report) = report(&m);

    assert_eq!(run.exit, Exit::Failure);
    assert_eq!(check(&report, "project")["status"], "fail");
}

#[test]
fn outside_a_project_there_is_no_project_check() {
    let mut m = healthy();
    m.use_project_dir("elsewhere");

    let (_, report) = report(&m);

    assert!(!has_check(&report, "project"), "{report}");
    assert_eq!(check(&report, "plaintext")["status"], "ok");
}

// --- plaintext ---

#[test]
fn plaintext_env_files_left_are_listed() {
    let m = healthy();
    m.write(".env", "LEFT=over-9c1f\n");
    m.write(".env.production", "LEFT=over-9c1f\n");
    m.write(".env.example", "LEFT=\n");

    let (_, report) = report(&m);

    let check = check(&report, "plaintext");
    assert_eq!(check["status"], "warn");
    let message = check["message"].as_str().unwrap();
    assert!(message.contains(".env, .env.production"), "{message}");
    assert!(!message.contains(".env.example"), "{message}");
}

#[test]
fn plaintext_is_found_in_the_project_root_from_a_subdirectory() {
    let mut m = healthy();
    m.write(".env", "LEFT=over-9c1f\n");
    let root = m.project.clone();
    m.project = root.join("src");
    std::fs::create_dir_all(&m.project).unwrap();

    let (_, report) = report(&m);

    assert_eq!(check(&report, "plaintext")["status"], "warn");
}
