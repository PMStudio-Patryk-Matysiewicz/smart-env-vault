//! `smart-env use` (F03 TDD 7, [[Plany/F03 - Plan wdrożenia]]): the
//! environment of a project directory on this device, kept in `state.db`;
//! `--env` > `use` > `smart-env.toml`; the file never changes.

mod common;

use common::session::{Session, each_shell};
use common::{Machine, Run, error_code, json, printed};
use smart_env_cli::Exit;

// --- helpers ---

/// `payments` with `dev` (`A=dev-a`), `staging` (`A=stg-a`) and protected
/// `prod` (`A=prod-a`), initialized (so allowed) here.
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a\n");
    m.write(".env.staging", "A=stg-a\n");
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

fn failed(m: &Machine, args: &[&str]) -> Run {
    let mut argv = args.to_vec();
    argv.push("--json");
    let run = m.run(&argv, None);
    assert_ne!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

/// `A` as `smart-env run ARGS -- true` passes it.
fn a(m: &Machine, args: &[&str]) -> String {
    let mut argv = vec!["run"];
    argv.extend_from_slice(args);
    argv.extend_from_slice(&["--", "true"]);
    ok(m, &argv);
    m.launched.borrow().last().unwrap().env["A"].clone()
}

// --- choosing ---

#[test]
fn use_switches_the_default_environment_of_this_project() {
    let m = project();

    let run = ok(&m, &["use", "staging"]);

    assert_eq!(
        run.stdout,
        "✓ Using payments/staging here (smart-env.toml says dev)\n"
    );
    assert_eq!(a(&m, &[]), "stg-a");
    let ls = ok(&m, &["ls"]);
    assert!(ls.stdout.starts_with("payments/staging"), "{}", ls.stdout);
}

#[test]
fn use_does_not_change_smart_env_toml() {
    let m = project();
    let toml = m.read("smart-env.toml").unwrap();
    ok(&m, &["use", "staging"]);
    assert_eq!(m.read("smart-env.toml").unwrap(), toml);
}

#[test]
fn use_applies_in_subdirectories_of_the_project() {
    let mut m = project();
    ok(&m, &["use", "staging"]);
    let sub = m.project.join("src/api");
    std::fs::create_dir_all(&sub).unwrap();
    m.project = sub;
    assert_eq!(a(&m, &[]), "stg-a");
}

#[test]
fn use_is_per_project_directory() {
    let mut m = project();
    ok(&m, &["use", "staging"]);
    let toml = m.read("smart-env.toml").unwrap();
    m.use_project_dir("checkout");
    m.write("smart-env.toml", &toml);

    assert_eq!(a(&m, &[]), "dev-a", "another directory of the same project");
}

#[test]
fn the_env_flag_wins_over_use() {
    let m = project();
    ok(&m, &["use", "staging"]);
    assert_eq!(a(&m, &["--env", "dev"]), "dev-a");
}

#[test]
fn use_without_an_argument_shows_where_the_environment_comes_from() {
    let m = project();

    let run = ok(&m, &["use"]);
    assert_eq!(run.stdout, "payments/dev (from smart-env.toml)\n");

    ok(&m, &["use", "staging"]);
    let run = ok(&m, &["use"]);
    assert_eq!(
        run.stdout,
        "payments/staging (chosen with smart-env use; smart-env.toml says dev)\n"
    );

    let out = json(&ok(&m, &["use", "--json"]).stdout);
    assert_eq!(out["project"], "payments");
    assert_eq!(out["environment"], "staging");
    assert_eq!(out["source"], "use");
    assert_eq!(out["file_environment"], "dev");
}

#[test]
fn use_reset_goes_back_to_smart_env_toml() {
    let m = project();
    ok(&m, &["use", "staging"]);

    let run = ok(&m, &["use", "--reset"]);

    assert_eq!(run.stdout, "✓ Back to payments/dev from smart-env.toml\n");
    assert_eq!(a(&m, &[]), "dev-a");
    let out = json(&ok(&m, &["use", "--json"]).stdout);
    assert_eq!(out["source"], "file");
}

#[test]
fn use_of_the_environment_of_smart_env_toml_clears_the_choice() {
    let m = project();
    ok(&m, &["use", "staging"]);
    ok(&m, &["use", "dev"]);
    let out = json(&ok(&m, &["use", "--json"]).stdout);
    assert_eq!(out["environment"], "dev");
    assert_eq!(out["source"], "file");
}

#[test]
fn use_json() {
    let m = project();
    let out = json(&ok(&m, &["use", "staging", "--json"]).stdout);
    assert_eq!(out["status"], "chosen");
    assert_eq!(out["project"], "payments");
    assert_eq!(out["environment"], "staging");
    assert_eq!(out["file_environment"], "dev");
}

// --- refusals ---

#[test]
fn use_outside_a_project_is_refused() {
    let mut m = project();
    m.use_project_dir("elsewhere");
    let run = failed(&m, &["use", "staging"]);
    assert_eq!(error_code(&run), "project_file_not_found");
}

#[test]
fn use_of_another_project_is_refused() {
    let m = project();
    let run = failed(&m, &["use", "billing/dev"]);
    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(a(&m, &[]), "dev-a");
}

#[test]
fn use_of_an_unknown_environment_lists_the_existing_ones() {
    let m = project();
    let run = failed(&m, &["use", "qa"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "environment_not_found");
    let hint = json(&run.stdout)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("dev, prod, staging"), "{hint}");
}

#[test]
fn use_of_a_protected_environment_is_refused() {
    let m = project();
    let run = failed(&m, &["use", "prod"]);
    assert_eq!(run.exit, Exit::Access);
    assert_eq!(error_code(&run), "environment_protected");
    let hint = json(&run.stdout)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("smart-env run --env prod"), "{hint}");
    assert_eq!(a(&m, &[]), "dev-a");
}

// --- the choice over time ---

#[test]
fn the_choice_survives_renaming_the_environment() {
    let m = project();
    ok(&m, &["use", "staging"]);
    ok(&m, &["environment", "rename", "staging", "qa"]);

    assert_eq!(a(&m, &[]), "stg-a");
    let out = json(&ok(&m, &["use", "--json"]).stdout);
    assert_eq!(out["environment"], "qa");
    assert_eq!(out["source"], "use");
}

#[test]
fn deleting_the_chosen_environment_goes_back_to_smart_env_toml() {
    let m = project();
    ok(&m, &["use", "staging"]);
    ok(&m, &["environment", "rm", "staging", "--yes"]);
    ok(&m, &["environment", "create", "staging"]);

    assert_eq!(a(&m, &[]), "dev-a", "the new staging is not the chosen one");
    let out = json(&ok(&m, &["use", "--json"]).stdout);
    assert_eq!(out["source"], "file");
}

// --- shell ---

#[test]
fn the_hook_switches_at_the_next_prompt() {
    each_shell(|shell| {
        let m = project();
        let mut s = Session::new(&m, shell, &[]);
        s.prompt(&m.project);
        assert_eq!(s.var("A").as_deref(), Some("dev-a"));

        ok(&m, &["use", "staging"]);
        let prompt = s.prompt(&m.project);

        assert_eq!(
            prompt.stderr,
            "smart-env: active payments/staging (1 variable)\n",
            "{}",
            shell.name()
        );
        assert_eq!(s.var("A").as_deref(), Some("stg-a"), "{}", shell.name());
        s.quiet(&m.project);

        ok(&m, &["use", "--reset"]);
        s.prompt(&m.project);
        assert_eq!(s.var("A").as_deref(), Some("dev-a"), "{}", shell.name());
    });
}

#[test]
fn status_says_the_environment_was_chosen_with_use() {
    let m = project();
    ok(&m, &["use", "staging"]);
    let run = ok(&m, &["status"]);
    assert!(run.stdout.contains("payments/staging"), "{}", run.stdout);
    assert!(run.stdout.contains("smart-env use"), "{}", run.stdout);
}
