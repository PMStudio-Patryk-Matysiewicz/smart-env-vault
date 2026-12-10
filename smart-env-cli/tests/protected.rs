//! Protected environments (F03 TDD 4, F06 8, [[Plany/F03 - Plan wdrożenia]],
//! owner decision 2026-12-10): never loaded by the hook or `activate`;
//! `run` and changes ask first (`--yes` without a terminal); reading names
//! does not ask.

mod common;

use common::session::{Session, each_shell};
use common::{Machine, Run, ScriptedTerminal, error_code, printed};
use smart_env_cli::Exit;

// --- helpers ---

const QUESTION: &str = "? payments/prod is protected. Continue? [y/N]";

/// `payments` with `dev` (`A=dev-a`) and protected `prod` (`A=prod-a`,
/// version 1), initialized (so allowed) here.
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a\n");
    m.write(".env.production", "A=prod-a\n");
    let run = m.run(&["init", "--yes"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m
}

fn ok(m: &Machine, args: &[&str]) -> Run {
    let run = m.run(args, None);
    assert_eq!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

/// Without a terminal and without `--yes`: refused before anything happens.
fn needs_confirmation(m: &Machine, args: &[&str], stdin: &[u8]) {
    // Before the command: after `--` it would belong to the command of `run`.
    let mut argv = vec!["--json"];
    argv.extend_from_slice(args);
    let run = m.run_with_stdin(&argv, None, stdin);
    assert_eq!(run.exit, Exit::Usage, "{args:?}: {}", printed(&run));
    assert_eq!(error_code(&run), "confirmation_required", "{args:?}");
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

/// `A` in `prod` as `run` passes it.
fn prod_value(m: &Machine) -> String {
    let run = m.run(&["run", "--env", "prod", "--yes", "--", "true"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.launched.borrow().last().unwrap().env["A"].clone()
}

fn prod_names(m: &Machine) -> Vec<String> {
    let vault = m.vault();
    let project = vault.find_project("payments").unwrap().unwrap();
    let env = vault
        .environments(project)
        .unwrap()
        .into_iter()
        .find(|info| info.name == "prod")
        .unwrap()
        .id;
    vault
        .list(env)
        .unwrap()
        .into_iter()
        .map(|meta| meta.name.as_str().to_owned())
        .collect()
}

// --- run ---

#[test]
fn run_on_a_protected_environment_asks_first() {
    let m = project();
    let mut terminal = protected_answer("y");

    let run = m.run(
        &["run", "--env", "prod", "--", "./script.sh"],
        Some(&mut terminal),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.questions, 1);
    let launched = m.launched.borrow();
    assert_eq!(launched.len(), 1);
    assert_eq!(launched[0].env["A"], "prod-a");
}

#[test]
fn run_declined_starts_nothing() {
    let m = project();
    for answer in ["", "n", "no", "maybe"] {
        let mut terminal = protected_answer(answer);
        let run = m.run(
            &["run", "--env", "prod", "--json", "--", "./script.sh"],
            Some(&mut terminal),
        );
        assert_eq!(run.exit, Exit::Usage, "{answer:?}: {}", printed(&run));
        assert_eq!(error_code(&run), "not_confirmed");
    }
    assert!(m.launched.borrow().is_empty());
}

#[test]
fn run_without_a_terminal_needs_yes() {
    let m = project();

    needs_confirmation(&m, &["run", "--env", "prod", "--", "./script.sh"], b"");
    assert!(m.launched.borrow().is_empty());

    ok(&m, &["run", "--env", "prod", "--yes", "--", "./script.sh"]);
    assert_eq!(m.launched.borrow().len(), 1);
}

#[test]
fn an_unprotected_environment_does_not_ask() {
    let m = project();
    let mut terminal = ScriptedTerminal::new(|_, q| panic!("unexpected question: {q}"));
    let run = m.run(&["run", "--", "./script.sh"], Some(&mut terminal));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(m.launched.borrow()[0].env["A"], "dev-a");
}

// --- changes ---

#[test]
fn set_asks_first() {
    let m = project();
    needs_confirmation(&m, &["set", "B", "--stdin", "--env", "prod"], b"b\n");
    assert_eq!(prod_names(&m), ["A"]);

    let mut terminal = protected_answer("y");
    let run = m.run_with_stdin(
        &["set", "B", "--stdin", "--env", "prod"],
        Some(&mut terminal),
        b"b\n",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.questions, 1);
    assert_eq!(prod_names(&m), ["A", "B"]);
}

#[test]
fn set_declined_changes_nothing() {
    let m = project();
    let mut terminal = protected_answer("n");
    let run = m.run_with_stdin(
        &["set", "A", "--stdin", "--env", "prod"],
        Some(&mut terminal),
        b"changed\n",
    );
    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(prod_value(&m), "prod-a");
}

#[test]
fn rm_rename_and_undo_ask_first() {
    let m = project();
    let run = m.run_with_stdin(
        &["set", "A", "--stdin", "--env", "prod", "--yes"],
        None,
        b"prod-b\n",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    needs_confirmation(&m, &["rm", "A", "--env", "prod"], b"");
    needs_confirmation(&m, &["rename", "A", "C", "--env", "prod"], b"");
    needs_confirmation(&m, &["undo", "A", "--env", "prod"], b"");
    assert_eq!(prod_names(&m), ["A"]);
    assert_eq!(prod_value(&m), "prod-b");

    ok(&m, &["undo", "A", "--env", "prod", "--yes"]);
    assert_eq!(prod_value(&m), "prod-a");
    ok(&m, &["rename", "A", "C", "--env", "prod", "--yes"]);
    assert_eq!(prod_names(&m), ["C"]);
    ok(&m, &["rm", "C", "--env", "prod", "--yes"]);
    assert!(prod_names(&m).is_empty());
}

#[test]
fn import_asks_first() {
    let m = project();
    m.write(".env.production", "A=prod-a\nNEW=1\n");
    let mut terminal = ScriptedTerminal::new(|_, question| {
        if question.starts_with(QUESTION) {
            "y".to_owned()
        } else if question.contains("Delete plaintext file") {
            "n".to_owned()
        } else {
            panic!("unexpected question: {question}")
        }
    });

    let run = m.run(&["import", ".env.production"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        terminal.transcript.contains(QUESTION),
        "{}",
        terminal.transcript
    );
    assert_eq!(prod_names(&m), ["A", "NEW"]);
}

#[test]
fn protection_follows_the_flag_not_the_name() {
    let m = project();
    ok(&m, &["environment", "protect", "dev"]);
    needs_confirmation(&m, &["run", "--", "./script.sh"], b"");

    ok(&m, &["environment", "unprotect", "prod", "--yes"]);
    ok(&m, &["run", "--env", "prod", "--", "./script.sh"]);
    assert_eq!(m.launched.borrow()[0].env["A"], "prod-a");
}

// --- reading names does not ask ---

#[test]
fn ls_history_and_status_do_not_ask() {
    let m = project();
    ok(&m, &["ls", "--env", "prod"]);
    ok(&m, &["history", "A", "--env", "prod"]);
    ok(&m, &["status"]);
    ok(&m, &["environment", "ls"]);
}

// --- shell ---

#[test]
fn the_hook_never_loads_a_protected_environment() {
    each_shell(|shell| {
        let m = project();
        // A project whose smart-env.toml points at prod, allowed here.
        let toml = m.read("smart-env.toml").unwrap();
        m.write(
            "smart-env.toml",
            &toml.replace("environment = \"dev\"", "environment = \"prod\""),
        );
        ok(&m, &["allow"]);
        let mut s = Session::new(&m, shell, &[]);

        let prompt = s.prompt(&m.project);

        assert_eq!(
            prompt.stderr,
            "smart-env: payments/prod is protected and is not loaded by the hook. \
             Use: smart-env run --env prod -- <command>\n",
            "{}",
            shell.name()
        );
        assert_eq!(s.var("A"), None, "{}", shell.name());
        s.quiet(&m.project);
    });
}

#[test]
fn activate_refuses_a_protected_environment() {
    each_shell(|shell| {
        let m = project();
        let mut s = Session::new(&m, shell, &[]);

        let prompt = s.activate(&m.project, &["--env", "prod"]);

        assert_eq!(prompt.exit, Exit::Access, "{}", prompt.stderr);
        assert!(
            prompt.stderr.contains("payments/prod is protected"),
            "{}",
            prompt.stderr
        );
        assert!(
            prompt
                .stderr
                .contains("smart-env run --env prod -- <command>"),
            "{}",
            prompt.stderr
        );
        assert_eq!(s.var("A"), None, "{}", shell.name());
    });
}
