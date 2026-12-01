//! `smart-env import FILE`: one `.env` file into an existing environment
//! ([[Plany/init dla drzewa katalogów - Plan wdrożenia]], owner decision
//! 2026-12-01: the environment comes from the file name).

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use smart_env_cli::Exit;
use smart_env_vault::Vault;

// --- helpers ---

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

/// A machine after `setup` and `init` of `payments` with `dev` (`A=1`) and
/// `prod` (`P=1`); the init files are gone.
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=1\n");
    m.write(".env.production", "P=1\n");
    let run = m.run(&["init", "--yes"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(!m.exists(".env"));
    m
}

fn import(m: &Machine, args: &[&str]) -> Run {
    let mut argv = vec!["import"];
    argv.extend_from_slice(args);
    m.run(&argv, None)
}

fn import_yes(m: &Machine, args: &[&str]) -> Run {
    let mut argv = args.to_vec();
    argv.push("--yes");
    let run = import(m, &argv);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

fn import_on_terminal(m: &Machine, file: &str, terminal: &mut ScriptedTerminal) -> Run {
    let run = m.run(&["import", file], Some(terminal));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

fn environment(vault: &Vault, name: &str) -> smart_env_vault::EnvironmentId {
    let project = vault.find_project("payments").unwrap().unwrap();
    vault
        .environments(project)
        .unwrap()
        .into_iter()
        .find(|info| info.name == name)
        .unwrap_or_else(|| panic!("environment payments/{name}"))
        .id
}

/// Decrypted variables of `payments/environment`, sorted by name.
fn values(m: &Machine, name: &str) -> Vec<(String, String)> {
    let vault = m.vault();
    let key = m.stored_key().expect("device key in the keychain");
    vault
        .read_all(environment(&vault, name), &key)
        .unwrap()
        .into_iter()
        .map(|(meta, value)| (meta.name.to_string(), value.expose().to_owned()))
        .collect()
}

/// Current version of `variable` in `payments/environment`.
fn version(m: &Machine, name: &str, variable: &str) -> u32 {
    let vault = m.vault();
    vault
        .list(environment(&vault, name))
        .unwrap()
        .into_iter()
        .find(|meta| meta.name.as_str() == variable)
        .unwrap_or_else(|| panic!("{variable} in payments/{name}"))
        .version
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn line_with<'a>(text: &'a str, parts: &[&str]) -> &'a str {
    text.lines()
        .find(|line| parts.iter().all(|part| line.contains(part)))
        .unwrap_or_else(|| panic!("no line with {parts:?} in:\n{text}"))
}

// --- environment from the file name ---

#[test]
fn file_name_picks_the_environment() {
    let m = project();
    m.write("config/.env.production", "Q=2\n");

    import_yes(&m, &["config/.env.production"]);

    assert_eq!(values(&m, "prod"), pairs(&[("P", "1"), ("Q", "2")]));
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
}

#[test]
fn plain_env_file_goes_to_dev() {
    let m = project();
    m.write("config/.env", "B=2\n");

    let out = import_yes(&m, &["config/.env"]).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    line_with(&out, &["payments/dev", "config/.env"]);
}

#[test]
fn unmapped_file_name_uses_the_project_file_environment() {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let run = m.run(&["init", "--yes", "--env", "staging"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write("secrets.env", "S=1\n");

    import_yes(&m, &["secrets.env"]);

    assert_eq!(values(&m, "staging"), pairs(&[("S", "1")]));
}

#[test]
fn env_flag_overrides_the_file_name() {
    let m = project();
    m.write("config/.env.production", "Q=2\n");

    import_yes(&m, &["config/.env.production", "--env", "dev"]);

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("Q", "2")]));
    assert_eq!(values(&m, "prod"), pairs(&[("P", "1")]));
}

#[test]
fn env_flag_with_a_project_needs_no_project_file() {
    let mut m = project();
    m.use_project_dir("elsewhere");
    m.write(".env", "E=1\n");

    import_yes(&m, &[".env", "--env", "payments/dev"]);

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("E", "1")]));
}

#[test]
fn missing_environment_is_not_created() {
    let m = project();
    m.write(".env.staging", "S=1\n");

    let run = import(&m, &[".env.staging", "--yes", "--json"]);

    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "environment_not_found");
    assert_eq!(m.read(".env.staging").as_deref(), Some("S=1\n"));
    let vault = m.vault();
    let project = vault.find_project("payments").unwrap().unwrap();
    assert_eq!(vault.environments(project).unwrap().len(), 2);
}

// --- existing variables ---

#[test]
fn same_value_stays_without_a_new_version() {
    let m = project();
    m.write("config/.env", "A=1\nB=2\n");

    import_yes(&m, &["config/.env"]);

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    assert_eq!(version(&m, "dev", "A"), 1);
}

#[test]
fn other_value_is_saved_as_a_new_version_after_one_question() {
    let m = project();
    m.write("config/.env", "A=2\nB=2\n");
    let mut terminal = answering(&[("new versions", "y"), ("Delete plaintext", "y")]);

    import_on_terminal(&m, "config/.env", &mut terminal);

    assert!(
        terminal.transcript.contains(
            "? Other values already in payments/dev: A. Save the values from config/.env as new versions? [Y/n]"
        ),
        "{}",
        terminal.transcript
    );
    assert_eq!(terminal.questions, 2);
    assert_eq!(values(&m, "dev"), pairs(&[("A", "2"), ("B", "2")]));
    assert_eq!(version(&m, "dev", "A"), 2);
    assert!(!m.exists("config/.env"));
}

#[test]
fn declining_new_versions_keeps_the_current_values_and_warns_before_deletion() {
    let m = project();
    m.write("config/.env", "A=2\nB=2\n");
    let mut terminal = answering(&[("new versions", "n"), ("Delete plaintext", "n")]);

    let out = import_on_terminal(&m, "config/.env", &mut terminal).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    line_with(&out, &["! Kept the current values of A"]);
    line_with(
        &out,
        &["! config/.env has other values of A; deleting it drops them"],
    );
    assert_eq!(m.read("config/.env").as_deref(), Some("A=2\nB=2\n"));
}

#[test]
fn yes_flag_saves_new_versions_and_deletes_the_file() {
    let m = project();
    m.write("config/.env", "A=2\n");

    import_yes(&m, &["config/.env"]);

    assert_eq!(values(&m, "dev"), pairs(&[("A", "2")]));
    assert!(!m.exists("config/.env"));
}

#[test]
fn undo_brings_back_the_value_from_before_the_import() {
    let m = project();
    m.write("config/.env", "A=2\n");
    import_yes(&m, &["config/.env"]);

    let run = m.run(&["undo", "A"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
}

// --- the plaintext file ---

#[test]
fn deletion_is_asked_with_the_path() {
    let m = project();
    m.write("config/.env", "B=2\n");
    let mut terminal = answering(&[("Delete plaintext", "n")]);

    let out = import_on_terminal(&m, "config/.env", &mut terminal).stdout;

    assert!(
        terminal
            .transcript
            .contains("? Delete plaintext file config/.env? [Y/n]"),
        "{}",
        terminal.transcript
    );
    assert_eq!(terminal.questions, 1);
    assert!(m.exists("config/.env"));
    line_with(&out, &["! Plaintext file kept: config/.env"]);
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
}

#[test]
fn without_terminal_and_without_yes_nothing_is_written() {
    let m = project();
    m.write("config/.env", "B=2\n");

    let run = import(&m, &["config/.env", "--json"]);

    assert_eq!(run.exit, Exit::Usage);
    assert_eq!(error_code(&run), "confirmation_required");
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    assert_eq!(m.read("config/.env").as_deref(), Some("B=2\n"));
}

// --- errors ---

#[test]
fn missing_file_is_not_found() {
    let m = project();
    let run = import(&m, &["config/.env", "--yes", "--json"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "env_file_not_found");
}

#[test]
fn invalid_file_writes_nothing_and_does_not_echo() {
    let m = project();
    m.write("config/.env", "B=2\nbad-name=hunter2\n");

    let run = import(&m, &["config/.env", "--yes", "--json"]);

    assert_eq!(run.exit, Exit::Failure);
    assert_eq!(error_code(&run), "env_file_invalid");
    assert!(!printed(&run).contains("hunter2"));
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    assert!(m.exists("config/.env"));
}

#[test]
fn without_a_project_file_or_project_name_there_is_nothing_to_import_into() {
    let mut m = project();
    m.use_project_dir("elsewhere");
    m.write(".env", "E=1\n");

    let run = import(&m, &[".env", "--yes", "--json"]);

    assert_eq!(error_code(&run), "project_file_not_found");
    assert!(m.exists(".env"));
}

#[test]
fn before_setup_nothing_is_created() {
    let m = Machine::new();
    m.write(".env", "A=1\n");

    let run = import(&m, &[".env", "--yes", "--json"]);

    assert_eq!(error_code(&run), "not_set_up");
    m.assert_nothing_written();
    assert!(m.exists(".env"));
}

// --- output ---

#[test]
fn json_lists_names_by_outcome_without_values() {
    let m = project();
    m.write("config/.env", "A=s3cr3t-a\nB=s3cr3t-b\nPATH=/s3cr3t\n");
    let run = import(&m, &["config/.env", "--yes", "--json"]);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let first = json(&run.stdout);
    assert_eq!(first["status"], "imported");
    assert_eq!(first["project"], "payments");
    assert_eq!(first["environment"], "dev");
    assert_eq!(first["file"], "config/.env");
    assert_eq!(first["added"], serde_json::json!(["B", "PATH"]));
    assert_eq!(first["updated"], serde_json::json!(["A"]));
    assert_eq!(first["unchanged"], serde_json::json!([]));
    assert_eq!(first["kept"], serde_json::json!([]));
    assert_eq!(first["reserved"], serde_json::json!(["PATH"]));
    assert_eq!(first["deleted"], true);
    assert!(!printed(&run).contains("s3cr3t"), "{}", printed(&run));

    m.write("config/.env", "A=s3cr3t-a\n");
    let run = import(&m, &["config/.env", "--yes", "--json"]);
    assert_eq!(json(&run.stdout)["unchanged"], serde_json::json!(["A"]));
}

#[test]
fn values_never_reach_the_terminal() {
    let m = project();
    m.write("config/.env", "A=s3cr3t-new\nB=s3cr3t-b\n");
    let mut terminal = answering(&[("new versions", "y"), ("Delete plaintext", "n")]);

    let run = import_on_terminal(&m, "config/.env", &mut terminal);

    assert!(!printed(&run).contains("s3cr3t"), "{}", printed(&run));
    assert!(
        !terminal.transcript.contains("s3cr3t"),
        "{}",
        terminal.transcript
    );
}
