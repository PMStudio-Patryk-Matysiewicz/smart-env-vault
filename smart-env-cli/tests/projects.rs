//! `smart-env project ...` and `smart-env environment ...` (F03,
//! [[Plany/F03 - Plan wdrożenia]]): create, list, rename, delete with the
//! name typed as confirmation, protect; `init` protects `prod`.

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use smart_env_cli::Exit;
use smart_env_vault::{EnvKind, EnvironmentInfo, Vault};

// --- helpers ---

/// A machine after `setup` and `init` of `payments`: `dev` (`A=dev-a`,
/// `B=dev-b`), `staging` (`A=stg-a`) and `prod` (`A=prod-a`).
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a\nB=dev-b\n");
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

fn environments(m: &Machine, project: &str) -> Vec<EnvironmentInfo> {
    let vault = m.vault();
    let id = vault
        .find_project(project)
        .unwrap()
        .expect("project exists");
    vault.environments(id).unwrap()
}

fn environment(m: &Machine, project: &str, name: &str) -> Option<EnvironmentInfo> {
    environments(m, project)
        .into_iter()
        .find(|info| info.name == name)
}

fn names(m: &Machine, project: &str) -> Vec<String> {
    environments(m, project)
        .into_iter()
        .map(|info| info.name)
        .collect()
}

fn value(m: &Machine, env: &str, var: &str) -> Option<String> {
    let run = m.run(&["run", "--env", env, "--yes", "--", "true"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.launched.borrow().last().unwrap().env.get(var).cloned()
}

fn project_exists(vault: &Vault, name: &str) -> bool {
    vault.find_project(name).unwrap().is_some()
}

// --- init protects prod ---

#[test]
fn init_marks_prod_as_protected() {
    let m = Machine::new();
    m.setup();
    m.write(".env", "A=1\n");
    m.write(".env.production", "A=2\n");

    let run = m.run(&["init", "--yes"], None);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        run.stdout.contains("payments/prod (1 variable, protected)"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("payments/dev (1 variable, protected)"));
    assert!(environment(&m, "payments", "prod").unwrap().protected);
    assert!(!environment(&m, "payments", "dev").unwrap().protected);
}

// --- project create / ls ---

#[test]
fn project_create_makes_an_empty_project() {
    let m = project();

    let run = ok(&m, &["project", "create", "billing"]);

    assert!(
        run.stdout.contains("✓ Created project billing"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("Add an environment: smart-env environment create billing/dev"),
        "{}",
        run.stdout
    );
    assert_eq!(environments(&m, "billing"), vec![]);
}

#[test]
fn project_create_json() {
    let m = project();
    let run = ok(&m, &["project", "create", "billing", "--json"]);
    let out = json(&run.stdout);
    assert_eq!(out["status"], "created");
    assert_eq!(out["project"], "billing");
    let id = m.vault().find_project("billing").unwrap().unwrap();
    assert_eq!(out["id"], id.to_string());
}

#[test]
fn project_create_checks_the_name() {
    let m = project();

    let run = failed(&m, &["project", "create", "my*shop"]);
    assert_eq!(run.exit, Exit::Usage);
    assert_eq!(error_code(&run), "invalid_name");

    let run = failed(&m, &["project", "create", "Payments"]);
    assert_eq!(run.exit, Exit::Conflict);
    assert_eq!(error_code(&run), "project_name_taken");

    assert!(!project_exists(&m.vault(), "my*shop"));
}

#[test]
fn project_ls_lists_projects_with_their_environments() {
    let m = project();
    ok(&m, &["project", "create", "billing"]);

    let run = ok(&m, &["project", "ls"]);

    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", run.stdout);
    assert!(lines[0].starts_with("billing"), "{}", run.stdout);
    assert!(lines[0].contains("no environments"), "{}", run.stdout);
    assert!(lines[1].starts_with("payments"), "{}", run.stdout);
    assert!(lines[1].contains("3 environments"), "{}", run.stdout);

    let out = json(&ok(&m, &["project", "ls", "--json"]).stdout);
    assert_eq!(out["projects"][0]["name"], "billing");
    assert_eq!(out["projects"][0]["environments"], 0);
    assert_eq!(out["projects"][1]["name"], "payments");
    assert_eq!(out["projects"][1]["environments"], 3);
}

#[test]
fn project_ls_of_an_empty_vault_says_how_to_start() {
    let m = Machine::new();
    m.setup();
    let run = ok(&m, &["project", "ls"]);
    assert!(run.stdout.contains("No projects"), "{}", run.stdout);
    assert!(run.stdout.contains("smart-env init"), "{}", run.stdout);
}

// --- project rename ---

#[test]
fn project_rename_keeps_values_and_smart_env_toml_working() {
    let m = project();
    let toml = m.read("smart-env.toml").unwrap();

    let run = ok(&m, &["project", "rename", "payments", "shop"]);

    assert!(
        run.stdout.contains("✓ Renamed project payments to shop"),
        "{}",
        run.stdout
    );
    let vault = m.vault();
    assert!(project_exists(&vault, "shop"));
    assert!(!project_exists(&vault, "payments"));
    assert_eq!(m.read("smart-env.toml").unwrap(), toml, "file untouched");
    let ls = ok(&m, &["ls"]);
    assert!(ls.stdout.contains("shop/dev"), "{}", ls.stdout);
    assert_eq!(value(&m, "shop/dev", "A").as_deref(), Some("dev-a"));
}

#[test]
fn project_rename_errors() {
    let m = project();
    ok(&m, &["project", "create", "billing"]);

    let run = failed(&m, &["project", "rename", "nope", "shop"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "project_not_found");

    let run = failed(&m, &["project", "rename", "payments", "BILLING"]);
    assert_eq!(error_code(&run), "project_name_taken");

    let run = failed(&m, &["project", "rename", "payments", "my*shop"]);
    assert_eq!(error_code(&run), "invalid_name");

    assert!(project_exists(&m.vault(), "payments"));
}

// --- project rm ---

#[test]
fn project_rm_asks_for_the_name_and_deletes_everything() {
    let m = project();
    let mut terminal = answering(&[("Type payments to confirm", "payments")]);

    let run = m.run(&["project", "rm", "payments"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let question = &terminal.transcript;
    assert!(question.contains("project payments"), "{question}");
    assert!(question.contains("dev (2 variables)"), "{question}");
    assert!(question.contains("staging (1 variable)"), "{question}");
    assert!(question.contains("prod (1 variable)"), "{question}");
    assert!(question.contains("cannot be undone"), "{question}");
    assert!(
        run.stdout.contains("✓ Deleted project payments"),
        "{}",
        run.stdout
    );
    assert!(!project_exists(&m.vault(), "payments"));
}

#[test]
fn project_rm_with_another_name_typed_deletes_nothing() {
    let m = project();
    for answer in ["payment", "Payments", "", "y"] {
        let mut terminal = answering(&[("Type payments to confirm", answer)]);
        let run = m.run(
            &["project", "rm", "payments", "--json"],
            Some(&mut terminal),
        );
        assert_eq!(run.exit, Exit::Usage, "{answer:?}: {}", printed(&run));
        assert_eq!(error_code(&run), "not_confirmed", "{answer:?}");
    }
    assert!(project_exists(&m.vault(), "payments"));
}

#[test]
fn project_rm_without_a_terminal_needs_yes() {
    let m = project();

    let run = failed(&m, &["project", "rm", "payments"]);
    assert_eq!(run.exit, Exit::Usage);
    assert_eq!(error_code(&run), "confirmation_required");
    assert!(project_exists(&m.vault(), "payments"));

    let run = ok(&m, &["project", "rm", "payments", "--yes", "--json"]);
    let out = json(&run.stdout);
    assert_eq!(out["status"], "deleted");
    assert_eq!(out["project"], "payments");
    assert!(!project_exists(&m.vault(), "payments"));
}

#[test]
fn project_rm_of_an_unknown_project_is_not_found() {
    let m = project();
    let run = failed(&m, &["project", "rm", "nope", "--yes"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "project_not_found");
}

// --- environment create ---

#[test]
fn environment_create_takes_the_kind_from_the_name() {
    let m = project();

    let run = ok(&m, &["environment", "create", "qa"]);
    assert!(
        run.stdout.contains("✓ Created payments/qa"),
        "{}",
        run.stdout
    );
    let qa = environment(&m, "payments", "qa").unwrap();
    assert_eq!(qa.kind, EnvKind::Custom);
    assert!(!qa.protected);

    ok(&m, &["project", "create", "billing"]);
    ok(&m, &["environment", "create", "billing/staging"]);
    let staging = environment(&m, "billing", "staging").unwrap();
    assert_eq!(staging.kind, EnvKind::Staging);
    ok(&m, &["environment", "create", "billing/prod"]);
    let prod = environment(&m, "billing", "prod").unwrap();
    assert_eq!(prod.kind, EnvKind::Prod);
    assert!(prod.protected, "prod starts protected");
}

#[test]
fn environment_create_with_kind_and_protected() {
    let m = project();

    let run = ok(
        &m,
        &["environment", "create", "production", "--kind", "prod"],
    );
    assert!(
        run.stdout
            .contains("✓ Created payments/production (protected)"),
        "{}",
        run.stdout
    );
    let production = environment(&m, "payments", "production").unwrap();
    assert_eq!(production.kind, EnvKind::Prod);
    assert!(production.protected);

    ok(&m, &["environment", "create", "preview", "--protected"]);
    let preview = environment(&m, "payments", "preview").unwrap();
    assert_eq!(preview.kind, EnvKind::Custom);
    assert!(preview.protected);

    let out = json(
        &ok(
            &m,
            &["environment", "create", "qa", "--kind", "staging", "--json"],
        )
        .stdout,
    );
    assert_eq!(out["status"], "created");
    assert_eq!(out["project"], "payments");
    assert_eq!(out["environment"], "qa");
    assert_eq!(out["kind"], "staging");
    assert_eq!(out["protected"], false);
}

#[test]
fn environment_create_errors() {
    let m = project();

    let run = failed(&m, &["environment", "create", "DEV"]);
    assert_eq!(run.exit, Exit::Conflict);
    assert_eq!(error_code(&run), "environment_name_taken");

    let run = failed(&m, &["environment", "create", "pre*prod"]);
    assert_eq!(error_code(&run), "invalid_name");

    let run = failed(&m, &["environment", "create", "nope/dev"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "project_not_found");

    assert_eq!(names(&m, "payments"), ["dev", "prod", "staging"]);
}

#[test]
fn environment_create_outside_a_project_needs_the_project_name() {
    let mut m = project();
    m.use_project_dir("elsewhere");
    let run = failed(&m, &["environment", "create", "qa"]);
    assert_eq!(error_code(&run), "project_file_not_found");
    ok(&m, &["environment", "create", "payments/qa"]);
}

// --- environment ls ---

#[test]
fn environment_ls_shows_the_current_one_protection_and_counts() {
    let m = project();

    let run = ok(&m, &["environment", "ls"]);

    let lines: Vec<&str> = run.stdout.lines().collect();
    assert!(lines[0].contains("payments"), "{}", run.stdout);
    let line = |name: &str| {
        lines
            .iter()
            .find(|line| line[2..].starts_with(name))
            .unwrap_or_else(|| panic!("{name} listed: {}", run.stdout))
            .to_owned()
    };
    assert!(line("dev").starts_with("* "), "current: {}", run.stdout);
    assert!(line("dev").contains("2 variables"), "{}", run.stdout);
    assert!(line("prod").starts_with("  "), "{}", run.stdout);
    assert!(line("prod").contains("1 variable"), "{}", run.stdout);
    assert!(line("prod").contains("protected"), "{}", run.stdout);
    assert!(!line("staging").contains("protected"), "{}", run.stdout);
}

#[test]
fn environment_ls_json_and_another_project() {
    let mut m = project();
    m.use_project_dir("elsewhere");

    let out = json(&ok(&m, &["environment", "ls", "payments", "--json"]).stdout);

    assert_eq!(out["project"], "payments");
    let envs = out["environments"].as_array().unwrap();
    let names: Vec<&str> = envs.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["dev", "prod", "staging"]);
    assert_eq!(envs[0]["kind"], "dev");
    assert_eq!(envs[0]["variables"], 2);
    assert_eq!(envs[0]["protected"], false);
    assert_eq!(envs[1]["kind"], "prod");
    assert_eq!(envs[1]["protected"], true);
    assert_eq!(envs[0]["current"], false, "no smart-env.toml here");
}

// --- environment rename ---

#[test]
fn environment_rename_keeps_the_variables() {
    let m = project();

    let run = ok(&m, &["environment", "rename", "staging", "qa"]);

    assert!(
        run.stdout
            .contains("✓ Renamed payments/staging to payments/qa"),
        "{}",
        run.stdout
    );
    assert_eq!(names(&m, "payments"), ["dev", "prod", "qa"]);
    assert_eq!(value(&m, "qa", "A").as_deref(), Some("stg-a"));
    let history = ok(&m, &["history", "A", "--env", "qa"]);
    assert!(
        history.stdout.contains("A in payments/qa"),
        "{}",
        history.stdout
    );
}

#[test]
fn renaming_the_environment_of_smart_env_toml_warns_and_leaves_the_file() {
    let m = project();
    let toml = m.read("smart-env.toml").unwrap();

    let run = ok(&m, &["environment", "rename", "dev", "development"]);

    assert!(
        run.stdout
            .contains("! smart-env.toml names dev; set environment = \"development\""),
        "{}",
        run.stdout
    );
    assert_eq!(m.read("smart-env.toml").unwrap(), toml, "file untouched");
}

#[test]
fn environment_rename_errors() {
    let m = project();

    let run = failed(&m, &["environment", "rename", "qa", "test"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "environment_not_found");

    let run = failed(&m, &["environment", "rename", "staging", "Prod"]);
    assert_eq!(error_code(&run), "environment_name_taken");

    let run = failed(&m, &["environment", "rename", "staging", "pre*prod"]);
    assert_eq!(error_code(&run), "invalid_name");

    assert_eq!(names(&m, "payments"), ["dev", "prod", "staging"]);
}

// --- environment rm ---

#[test]
fn environment_rm_asks_for_the_name() {
    let m = project();
    let mut terminal = answering(&[("Type staging to confirm", "staging")]);

    let run = m.run(&["environment", "rm", "staging"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let question = &terminal.transcript;
    assert!(
        question.contains("payments/staging with 1 variable"),
        "{question}"
    );
    assert!(question.contains("cannot be undone"), "{question}");
    assert!(
        run.stdout.contains("✓ Deleted payments/staging"),
        "{}",
        run.stdout
    );
    assert_eq!(names(&m, "payments"), ["dev", "prod"]);
}

#[test]
fn environment_rm_with_another_name_typed_deletes_nothing() {
    let m = project();
    let mut terminal = answering(&[("Type staging to confirm", "stagin")]);

    let run = m.run(
        &["environment", "rm", "staging", "--json"],
        Some(&mut terminal),
    );

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_confirmed");
    assert_eq!(names(&m, "payments"), ["dev", "prod", "staging"]);
}

#[test]
fn environment_rm_without_a_terminal_needs_yes() {
    let m = project();

    let run = failed(&m, &["environment", "rm", "staging"]);
    assert_eq!(error_code(&run), "confirmation_required");
    assert_eq!(names(&m, "payments"), ["dev", "prod", "staging"]);

    let out = json(&ok(&m, &["environment", "rm", "staging", "--yes", "--json"]).stdout);
    assert_eq!(out["status"], "deleted");
    assert_eq!(out["project"], "payments");
    assert_eq!(out["environment"], "staging");
    assert_eq!(names(&m, "payments"), ["dev", "prod"]);
}

#[test]
fn deleting_the_environment_of_smart_env_toml_warns() {
    let m = project();

    let run = ok(&m, &["environment", "rm", "dev", "--yes"]);

    assert!(
        run.stdout.contains(
            "! smart-env.toml names dev, which no longer exists. Choose another: smart-env use <environment>"
        ),
        "{}",
        run.stdout
    );
}

#[test]
fn a_deleted_environment_name_can_be_created_again_empty() {
    let m = project();
    ok(&m, &["environment", "rm", "staging", "--yes"]);
    ok(&m, &["environment", "create", "staging"]);
    let ls = ok(&m, &["ls", "--env", "staging"]);
    assert!(ls.stdout.contains("no variables"), "{}", ls.stdout);
}

// --- environment protect / unprotect ---

#[test]
fn protect_marks_an_environment_without_asking() {
    let m = project();

    let run = ok(&m, &["environment", "protect", "staging"]);

    assert!(
        run.stdout.contains("✓ payments/staging is protected"),
        "{}",
        run.stdout
    );
    assert!(environment(&m, "payments", "staging").unwrap().protected);
}

#[test]
fn unprotect_asks_first() {
    let m = project();
    let mut terminal = answering(&[("Stop protecting payments/prod?", "y")]);

    let run = m.run(&["environment", "unprotect", "prod"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        terminal.transcript.contains("[y/N]"),
        "{}",
        terminal.transcript
    );
    assert!(
        run.stdout
            .contains("✓ payments/prod is no longer protected"),
        "{}",
        run.stdout
    );
    assert!(!environment(&m, "payments", "prod").unwrap().protected);
}

#[test]
fn unprotect_declined_or_without_a_terminal_keeps_protection() {
    let m = project();
    let mut terminal = answering(&[("Stop protecting payments/prod?", "")]);
    let run = m.run(
        &["environment", "unprotect", "prod", "--json"],
        Some(&mut terminal),
    );
    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_confirmed");

    let run = failed(&m, &["environment", "unprotect", "prod"]);
    assert_eq!(error_code(&run), "confirmation_required");
    assert!(environment(&m, "payments", "prod").unwrap().protected);

    ok(&m, &["environment", "unprotect", "prod", "--yes"]);
    assert!(!environment(&m, "payments", "prod").unwrap().protected);
}

#[test]
fn protect_of_an_unknown_environment_is_not_found() {
    let m = project();
    let run = failed(&m, &["environment", "protect", "qa"]);
    assert_eq!(error_code(&run), "environment_not_found");
}
