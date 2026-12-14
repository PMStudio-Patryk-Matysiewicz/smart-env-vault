//! `smart-env copy NAME` and the hidden `clipboard-clear`
//! ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]): the value
//! goes to the clipboard, never to the output, and is cleared after 30 s if
//! it is still there.

mod common;

use common::{Machine, ScriptedTerminal, error_code, json, printed};
use sha2::{Digest, Sha256};
use smart_env_cli::Exit;
use std::time::Duration;

// --- helpers ---

/// `payments`: `dev` (`A`) and `prod` (`A`, protected).
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a-9c1f\n");
    m.write(".env.production", "A=prod-a-9c1f\n");
    let run = m.run(&["init", "--yes"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m
}

fn sha256(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn on_clipboard(m: &Machine) -> Option<String> {
    m.clipboard.content.borrow().clone()
}

fn answering(answer: &'static str) -> ScriptedTerminal {
    ScriptedTerminal::new(move |_, _| answer.to_owned())
}

// --- copy ---

#[test]
fn copy_puts_the_value_on_the_clipboard_without_printing_it() {
    let m = project();

    let run = m.run(&["copy", "A"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(on_clipboard(&m).as_deref(), Some("dev-a-9c1f"));
    assert_eq!(
        run.stdout,
        "✓ A copied to the clipboard; it is cleared in 30 s\n"
    );
    assert!(!printed(&run).contains("9c1f"), "{}", printed(&run));
}

#[test]
fn copy_asks_to_clear_the_same_value_after_30_seconds() {
    let m = project();

    m.run(&["copy", "A"], None);

    assert_eq!(
        *m.clipboard.clear_requests.borrow(),
        [(sha256("dev-a-9c1f"), Duration::from_secs(30))]
    );
}

#[test]
fn copy_json_reports_the_name_and_the_delay() {
    let m = project();

    let run = m.run(&["copy", "A", "--json"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(
        json(&run.stdout),
        serde_json::json!({"status": "copied", "name": "A", "clear_after": 30})
    );
    assert!(!run.stdout.contains("9c1f"));
}

#[test]
fn copy_uses_the_chosen_environment() {
    let m = project();

    let run = m.run(&["copy", "A", "--env", "prod", "--yes"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(on_clipboard(&m).as_deref(), Some("prod-a-9c1f"));
}

#[test]
fn copy_from_a_protected_environment_needs_confirmation() {
    let m = project();

    let run = m.run(
        &["copy", "A", "--env", "prod", "--json"],
        Some(&mut answering("n")),
    );
    assert_eq!(error_code(&run), "not_confirmed");
    assert_eq!(on_clipboard(&m), None);

    let run = m.run(&["copy", "A", "--env", "prod"], Some(&mut answering("y")));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(on_clipboard(&m).as_deref(), Some("prod-a-9c1f"));
}

#[test]
fn copy_of_an_unknown_variable_is_not_found() {
    let m = project();

    let run = m.run(&["copy", "MISSING", "--json"], None);

    assert_eq!(run.exit, Exit::NotFound, "{}", printed(&run));
    assert_eq!(error_code(&run), "secret_not_found");
    assert_eq!(on_clipboard(&m), None);
    assert!(m.clipboard.clear_requests.borrow().is_empty());
}

#[test]
fn copy_from_a_proxied_environment_is_refused() {
    let m = project();
    rusqlite::Connection::open(m.vault_db())
        .unwrap()
        .execute(
            "UPDATE environments SET access = 'proxied' WHERE name = 'dev'",
            [],
        )
        .unwrap();

    let run = m.run(&["copy", "A", "--json"], None);

    assert_eq!(run.exit, Exit::Access, "{}", printed(&run));
    assert_eq!(error_code(&run), "environment_proxied");
    assert_eq!(on_clipboard(&m), None);
}

#[test]
fn copy_without_a_clipboard_tool_fails_clearly() {
    let m = project();
    m.clipboard.unavailable.set(true);

    let run = m.run(&["copy", "A", "--json"], None);

    assert_eq!(run.exit, Exit::Failure, "{}", printed(&run));
    assert_eq!(error_code(&run), "clipboard_unavailable");
    assert!(!run.stdout.contains("9c1f"), "{}", run.stdout);
}

// --- clipboard-clear ---

#[test]
fn clipboard_clear_removes_the_value_it_was_given() {
    let m = project();
    *m.clipboard.content.borrow_mut() = Some("dev-a-9c1f".to_owned());

    let digest = hex(&sha256("dev-a-9c1f"));
    let run = m.run_with_stdin(
        &["clipboard-clear", "--after", "0"],
        None,
        format!("{digest}\n").as_bytes(),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(on_clipboard(&m), None);
}

#[test]
fn clipboard_clear_leaves_something_copied_since() {
    let m = project();
    *m.clipboard.content.borrow_mut() = Some("copied later by the user".to_owned());

    let digest = hex(&sha256("dev-a-9c1f"));
    let run = m.run_with_stdin(
        &["clipboard-clear", "--after", "0"],
        None,
        digest.as_bytes(),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(
        on_clipboard(&m).as_deref(),
        Some("copied later by the user")
    );
}

#[test]
fn clipboard_clear_ignores_input_that_is_not_a_digest() {
    let m = project();
    *m.clipboard.content.borrow_mut() = Some("dev-a-9c1f".to_owned());

    let run = m.run_with_stdin(&["clipboard-clear", "--after", "0"], None, b"nonsense");

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(on_clipboard(&m).as_deref(), Some("dev-a-9c1f"));
}

#[test]
fn clipboard_clear_is_hidden_from_help() {
    let m = Machine::new();

    let run = m.run(&["--help"], None);

    assert!(run.stdout.contains("copy"), "{}", run.stdout);
    assert!(!run.stdout.contains("clipboard-clear"), "{}", run.stdout);
}
