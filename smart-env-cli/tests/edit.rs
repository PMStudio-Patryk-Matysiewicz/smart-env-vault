//! `smart-env edit NAME` ([[Plany/edit+copy+completions+check+dump - Plan
//! wdrożenia]]): the value in the user's editor through an owner-only file
//! in a private directory, always removed.

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, printed};
use smart_env_cli::Exit;
use std::path::{Path, PathBuf};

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

/// What the fake editor saw: the file path, its mode (as in `ls -l`: `stat`
/// takes different options on Linux and macOS) and its content.
struct Seen {
    log: PathBuf,
}

impl Seen {
    fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.log.join(name)).ok()
    }

    fn path(&self) -> Option<PathBuf> {
        self.read("path").map(PathBuf::from)
    }

    fn ran(&self) -> bool {
        self.path().is_some()
    }
}

/// Installs a fake editor as `$EDITOR`: it logs the file (its last
/// argument), then writes `content` into it (`None`: leaves it as it is)
/// and exits with `code`. `args` are put in `$EDITOR` after the program.
fn editor(m: &mut Machine, content: Option<&str>, code: u8, args: &str) -> Seen {
    let log = m
        .home
        .join(format!("editor-{}", m.home.read_dir().unwrap().count()));
    std::fs::create_dir(&log).unwrap();
    let write = match content {
        Some(content) => format!("printf '%s' '{content}' > \"$file\""),
        None => String::new(),
    };
    let script = format!(
        "#!/bin/sh\nfor file; do :; done\nprintf '%s' \"$file\" > '{log}/path'\nls -l \"$file\" | cut -c1-10 > '{log}/mode'\ncat \"$file\" > '{log}/before'\nprintf '%s ' \"$@\" > '{log}/args'\n{write}\nexit {code}\n",
        log = log.display()
    );
    let program = log.join("editor.sh");
    std::fs::write(&program, script).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    m.editor = Some(
        format!("{} {args}", program.display())
            .trim_end()
            .to_owned(),
    );
    Seen { log }
}

/// A terminal that must not be asked anything.
fn silent() -> ScriptedTerminal {
    ScriptedTerminal::new(|_, question| panic!("unexpected question: {question}"))
}

fn answering(answer: &'static str) -> ScriptedTerminal {
    ScriptedTerminal::new(move |_, _| answer.to_owned())
}

fn edit(m: &Machine, args: &[&str]) -> Run {
    let mut argv = vec!["edit"];
    argv.extend_from_slice(args);
    m.run(&argv, Some(&mut silent()))
}

fn value(m: &Machine, env: &str, var: &str) -> Option<String> {
    let run = m.run(&["run", "--env", env, "--yes", "--", "true"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.launched.borrow().last().unwrap().env.get(var).cloned()
}

fn is_empty_dir(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().next().is_none()
}

// --- editing ---

#[test]
fn edit_saves_what_the_editor_wrote_as_a_new_version() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-value-9c1f\n"), 0, "");

    let run = edit(&m, &["A"]);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(seen.ran());
    assert_eq!(run.stdout, "✓ A saved in payments/dev (version 2)\n");
    // The editor's final newline is not part of the value.
    assert_eq!(value(&m, "dev", "A").as_deref(), Some("new-value-9c1f"));
    assert!(!printed(&run).contains("9c1f"), "{}", printed(&run));
}

#[test]
fn the_file_holds_the_current_value_without_a_newline() {
    let mut m = project();
    let seen = editor(&mut m, None, 0, "");

    edit(&m, &["A"]);

    assert_eq!(seen.read("before").as_deref(), Some("dev-a-9c1f"));
}

#[test]
fn the_file_is_private_and_removed_afterwards() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-value-9c1f"), 0, "");
    let runtime = m.private_temp_dir.clone().unwrap();

    edit(&m, &["A"]);

    let path = seen.path().unwrap();
    assert!(path.starts_with(&runtime), "{}", path.display());
    assert_eq!(seen.read("mode").unwrap().trim(), "-rw-------");
    assert!(!path.exists(), "file left behind: {}", path.display());
    assert!(is_empty_dir(&runtime));
}

#[test]
fn a_crlf_line_ending_is_dropped_too() {
    let mut m = project();
    editor(&mut m, Some("new-value-9c1f\r\n"), 0, "");

    edit(&m, &["A"]);

    assert_eq!(value(&m, "dev", "A").as_deref(), Some("new-value-9c1f"));
}

#[test]
fn edit_creates_a_new_variable() {
    let mut m = project();
    let seen = editor(&mut m, Some("fresh-9c1f"), 0, "");

    let run = edit(&m, &["NEW"]);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(seen.read("before").as_deref(), Some(""));
    assert_eq!(run.stdout, "✓ NEW saved in payments/dev (version 1)\n");
    assert_eq!(value(&m, "dev", "NEW").as_deref(), Some("fresh-9c1f"));
}

#[test]
fn unchanged_value_writes_no_version() {
    let mut m = project();
    editor(&mut m, None, 0, "");

    let run = edit(&m, &["A"]);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(run.stdout, "✓ A unchanged\n");
    let history = m.run(&["history", "A", "--json"], None);
    assert!(
        !history.stdout.contains("\"version\":2"),
        "{}",
        history.stdout
    );
}

#[test]
fn editor_arguments_from_the_variable_are_kept() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-value-9c1f"), 0, "--wait");

    let run = edit(&m, &["A"]);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        seen.read("args").unwrap().starts_with("--wait "),
        "{:?}",
        seen.read("args")
    );
    assert_eq!(value(&m, "dev", "A").as_deref(), Some("new-value-9c1f"));
}

// --- nothing saved ---

#[test]
fn an_emptied_file_saves_nothing() {
    let mut m = project();
    let seen = editor(&mut m, Some(""), 0, "");

    let mut argv = vec!["edit", "A", "--json"];
    argv.truncate(3);
    let run = m.run(&argv, Some(&mut silent()));

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "empty_value");
    assert_eq!(value(&m, "dev", "A").as_deref(), Some("dev-a-9c1f"));
    assert!(!seen.path().unwrap().exists());
}

#[test]
fn a_failing_editor_saves_nothing_and_removes_the_file() {
    let mut m = project();
    let seen = editor(&mut m, Some("half-typed-9c1f"), 1, "");

    let run = m.run(&["edit", "A", "--json"], Some(&mut silent()));

    assert_eq!(run.exit, Exit::Failure, "{}", printed(&run));
    assert_eq!(error_code(&run), "editor_failed");
    assert_eq!(value(&m, "dev", "A").as_deref(), Some("dev-a-9c1f"));
    assert!(!seen.path().unwrap().exists());
}

#[test]
fn edit_needs_a_terminal_even_with_yes() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-value-9c1f"), 0, "");

    for args in [
        vec!["edit", "A", "--json"],
        vec!["edit", "A", "--yes", "--json"],
    ] {
        let run = m.run(&args, None);
        assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
        assert_eq!(error_code(&run), "terminal_required");
    }
    assert!(!seen.ran());
}

#[test]
fn edit_without_a_private_directory_writes_no_file() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-value-9c1f"), 0, "");
    m.private_temp_dir = None;

    let run = m.run(&["edit", "A", "--json"], Some(&mut silent()));

    assert_eq!(run.exit, Exit::Failure, "{}", printed(&run));
    assert_eq!(error_code(&run), "no_private_temp_dir");
    assert!(!seen.ran());
}

// --- protected and proxied ---

#[test]
fn edit_of_a_protected_environment_asks_before_opening_the_editor() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-prod-9c1f"), 0, "");

    let run = m.run(
        &["edit", "A", "--env", "prod", "--json"],
        Some(&mut answering("n")),
    );
    assert_eq!(error_code(&run), "not_confirmed");
    assert!(!seen.ran());

    let run = m.run(&["edit", "A", "--env", "prod"], Some(&mut answering("y")));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(value(&m, "prod", "A").as_deref(), Some("new-prod-9c1f"));
}

#[test]
fn edit_of_a_proxied_environment_is_refused() {
    let mut m = project();
    let seen = editor(&mut m, Some("new-value-9c1f"), 0, "");
    rusqlite::Connection::open(m.vault_db())
        .unwrap()
        .execute(
            "UPDATE environments SET access = 'proxied' WHERE name = 'dev'",
            [],
        )
        .unwrap();

    let run = m.run(&["edit", "A", "--json"], Some(&mut silent()));

    assert_eq!(run.exit, Exit::Access, "{}", printed(&run));
    assert_eq!(error_code(&run), "environment_proxied");
    assert!(!seen.ran());
}
