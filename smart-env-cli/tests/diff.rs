//! `smart-env diff A B` (F03 TDD 8, [[Plany/F03 - Plan wdrożenia]]):
//! missing names on either side and names with different values; values
//! are compared locally and never printed.

mod common;

use common::{Machine, Run, error_code, json, printed};
use smart_env_cli::Exit;

// --- helpers ---

/// Every value of [`project`]; none may ever be printed.
const VALUES: &[&str] = &[
    "same-secret-1",
    "dev-only-secret",
    "stg-only-secret",
    "dev-b-secret",
    "stg-b-secret",
    "shared-secret-2",
    "prod-secret",
];

/// `payments`: `dev` and `staging` share `A` and `SHARED`, differ in `B`,
/// `ONLY_DEV` / `ONLY_STG` are on one side only; protected `prod` has `A`.
fn project() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(
        ".env",
        "A=same-secret-1\nB=dev-b-secret\nONLY_DEV=dev-only-secret\nSHARED=shared-secret-2\n",
    );
    m.write(
        ".env.staging",
        "A=same-secret-1\nB=stg-b-secret\nONLY_STG=stg-only-secret\nSHARED=shared-secret-2\n",
    );
    m.write(".env.production", "A=prod-secret\n");
    let run = m.run(&["init", "--yes"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m
}

fn ok(m: &Machine, args: &[&str]) -> Run {
    let run = m.run(args, None);
    assert_eq!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    assert_no_values(&run);
    run
}

fn assert_no_values(run: &Run) {
    let all = printed(run);
    for value in VALUES {
        assert!(!all.contains(value), "{value} printed:\n{all}");
    }
}

fn failed(m: &Machine, args: &[&str]) -> Run {
    let mut argv = args.to_vec();
    argv.push("--json");
    let run = m.run(&argv, None);
    assert_ne!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

// --- differences ---

#[test]
fn diff_lists_what_is_missing_and_what_differs() {
    let m = project();

    let run = ok(&m, &["diff", "dev", "staging"]);

    assert_eq!(
        run.stdout,
        "payments/dev → payments/staging\n\
         \x20 - ONLY_DEV  missing in staging\n\
         \x20 + ONLY_STG  missing in dev\n\
         \x20 ~ B         different values\n\
         \x20 = 2 same\n"
    );
}

#[test]
fn diff_json_lists_names_only() {
    let m = project();

    let out = json(&ok(&m, &["diff", "dev", "staging", "--json"]).stdout);

    assert_eq!(out["left"], "payments/dev");
    assert_eq!(out["right"], "payments/staging");
    assert_eq!(out["missing_in_right"], serde_json::json!(["ONLY_DEV"]));
    assert_eq!(out["missing_in_left"], serde_json::json!(["ONLY_STG"]));
    assert_eq!(out["different"], serde_json::json!(["B"]));
    assert_eq!(out["same"], serde_json::json!(["A", "SHARED"]));
}

#[test]
fn identical_environments_only_count_the_same_names() {
    let m = project();
    let run = ok(&m, &["diff", "dev", "dev"]);
    assert_eq!(run.stdout, "payments/dev → payments/dev\n  = 4 same\n");
}

#[test]
fn differences_still_exit_with_zero() {
    let m = project();
    let run = ok(&m, &["diff", "staging", "prod"]);
    assert_eq!(run.exit, Exit::Success);
}

#[test]
fn removed_variables_do_not_count() {
    let m = project();
    let run = m.run(&["rm", "ONLY_DEV"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let out = json(&ok(&m, &["diff", "dev", "staging", "--json"]).stdout);
    assert_eq!(out["missing_in_right"], serde_json::json!([]));
}

#[test]
fn where_a_variable_is_injected_is_not_compared() {
    let m = project();
    let run = m.run_with_stdin(
        &["set", "A", "--stdin", "--inject", "run"],
        None,
        b"same-secret-1\n",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let out = json(&ok(&m, &["diff", "dev", "staging", "--json"]).stdout);
    assert_eq!(out["same"], serde_json::json!(["A", "SHARED"]));
}

#[test]
fn diff_across_projects() {
    let mut m = project();
    m.use_project_dir("billing");
    m.write(".env", "A=same-secret-1\nB=dev-b-secret\n");
    let run = m.run(&["init", "--yes"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    let run = ok(&m, &["diff", "payments/dev", "dev"]);

    assert!(
        run.stdout.starts_with("payments/dev → billing/dev\n"),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("- ONLY_DEV"), "{}", run.stdout);
    assert!(run.stdout.contains("- SHARED"), "{}", run.stdout);
    assert!(run.stdout.contains("= 2 same"), "{}", run.stdout);
}

#[test]
fn a_protected_environment_is_compared_without_asking() {
    let m = project();
    let out = json(&ok(&m, &["diff", "dev", "prod", "--json"]).stdout);
    assert_eq!(out["different"], serde_json::json!(["A"]));
}

// --- errors ---

#[test]
fn diff_errors() {
    let mut m = project();

    let run = failed(&m, &["diff", "dev", "qa"]);
    assert_eq!(run.exit, Exit::NotFound);
    assert_eq!(error_code(&run), "environment_not_found");

    let run = failed(&m, &["diff", "nope/dev", "dev"]);
    assert_eq!(error_code(&run), "project_not_found");

    let run = failed(&m, &["diff", "dev"]);
    assert_eq!(run.exit, Exit::Usage);

    m.use_project_dir("elsewhere");
    let run = failed(&m, &["diff", "dev", "staging"]);
    assert_eq!(error_code(&run), "project_file_not_found");
    let run = m.run(&["diff", "payments/dev", "payments/staging"], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
}
