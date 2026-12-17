//! `smart-env sync github` (F12 1-6, ADR-011, [[Plany/sync github - Plan
//! wdrożenia]]): what is sent where, `--dry-run`, `--prune`, confirmations,
//! refusals, failures halfway, no value printed or stored, and what
//! `status` says about unsent changes.

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use serde_json::json as object;
use smart_env_cli::{Exit, SyncError};

const PASSPHRASE: &str = "correct horse battery staple";

/// Part of every value; must never be printed or stored in plaintext. Not
/// hexadecimal, so it cannot appear in an id by chance.
const CANARY: &str = "qz7x";

const STAGING: &str = "firma/payments:staging";
const PRODUCTION: &str = "firma/payments:production";
const REPOSITORY: &str = "firma/payments";

const CONFIG: &str = "
[sync.github]
repository = \"firma/payments\"
environments = { staging = \"staging\", prod = \"production\" }
";

// --- helpers ---

/// `payments` with `dev` (`A`), `staging` (`API_KEY`, `DATABASE_URL`) and
/// protected `prod` (`DATABASE_URL`); [`CONFIG`] in an allowed
/// `smart-env.toml`.
fn project() -> Machine {
    project_on(Machine::new())
}

fn project_on(m: Machine) -> Machine {
    let (run, _) = m.setup_with_passphrase(PASSPHRASE);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m.write(".env", "A=dev-a-qz7x\n");
    m.write(
        ".env.staging",
        "API_KEY=stg-key-qz7x\nDATABASE_URL=stg-db-qz7x\n",
    );
    m.write(".env.production", "DATABASE_URL=prod-db-qz7x\n");
    ok(&m, &["init", "--yes"]);
    configure(&m, CONFIG);
    m
}

/// Replaces everything from `[sync` on in `smart-env.toml` and allows it.
fn configure(m: &Machine, section: &str) {
    edit_config(m, section);
    ok(m, &["allow"]);
}

/// Like [`configure`] without `smart-env allow`.
fn edit_config(m: &Machine, section: &str) {
    let text = m.read("smart-env.toml").unwrap();
    let base = text.split("\n[sync").next().unwrap().trim_end();
    m.write("smart-env.toml", &format!("{base}\n{section}"));
}

fn ok(m: &Machine, args: &[&str]) -> Run {
    let run = m.run(args, None);
    assert_eq!(run.exit, Exit::Success, "{args:?}: {}", printed(&run));
    run
}

/// Runs `args` with `--json`; it must fail with `code` and `exit`.
fn refused(m: &Machine, args: &[&str], code: &str, exit: Exit) -> Run {
    let mut argv = args.to_vec();
    argv.push("--json");
    let run = m.run(&argv, None);
    assert_eq!(run.exit, exit, "{args:?}: {}", printed(&run));
    assert_eq!(error_code(&run), code, "{args:?}");
    run
}

/// `smart-env sync github --env ENV --yes ARGS`.
fn sync(m: &Machine, env: &str, args: &[&str]) -> Run {
    let mut argv = vec!["sync", "github", "--env", env, "--yes"];
    argv.extend_from_slice(args);
    ok(m, &argv)
}

fn set(m: &Machine, env: &str, name: &str, value: &str) {
    let run = m.run_with_stdin(
        &["set", name, "--stdin", "--env", env, "--yes"],
        None,
        value.as_bytes(),
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
}

fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// Answers every question with `answer`.
fn answering(answer: &'static str) -> ScriptedTerminal {
    ScriptedTerminal::new(move |_, _| answer.to_owned())
}

fn no_questions() -> ScriptedTerminal {
    ScriptedTerminal::new(|_, question| panic!("unexpected question: {question}"))
}

/// The line of `smart-env status` about unsent changes.
fn status_line(m: &Machine) -> Option<String> {
    ok(m, &["status"])
        .stdout
        .lines()
        .find(|line| line.starts_with("Sync:"))
        .map(str::to_owned)
}

/// Makes `environment` of `payments` proxied, as stage 2.5 will.
fn make_proxied(m: &Machine, environment: &str) {
    let changed = rusqlite::Connection::open(m.vault_db())
        .unwrap()
        .execute(
            "UPDATE environments SET access = 'proxied' WHERE name = ?1",
            [environment],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

// --- what is sent where ---

#[test]
fn the_first_sync_sends_every_variable_to_the_mapped_environment() {
    let m = project();

    let run = sync(&m, "staging", &[]);

    assert_eq!(
        m.github.at(STAGING),
        pairs(&[("API_KEY", "stg-key-qz7x"), ("DATABASE_URL", "stg-db-qz7x")])
    );
    assert_eq!(m.github.at(PRODUCTION), []);
    assert_eq!(m.github.at(REPOSITORY), []);
    assert!(
        run.stdout
            .contains("✓ Sent 2 variables to firma/payments (staging)"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_second_sync_has_nothing_to_send_and_does_not_ask() {
    let m = project();
    sync(&m, "staging", &[]);
    m.github.take_writes();

    let run = m.run(
        &["sync", "github", "--env", "staging"],
        Some(&mut no_questions()),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(m.github.take_writes(), Vec::<String>::new());
    assert!(
        run.stdout
            .contains("✓ Nothing to send: firma/payments (staging) is up to date"),
        "{}",
        run.stdout
    );
}

#[test]
fn after_a_change_only_the_changed_variable_is_sent() {
    let m = project();
    sync(&m, "staging", &[]);
    m.github.take_writes();
    set(&m, "staging", "DATABASE_URL", "stg-db2-qz7x");

    sync(&m, "staging", &[]);

    assert_eq!(
        m.github.take_writes(),
        ["put firma/payments:staging DATABASE_URL"]
    );
    assert_eq!(
        m.github.at(STAGING),
        pairs(&[
            ("API_KEY", "stg-key-qz7x"),
            ("DATABASE_URL", "stg-db2-qz7x")
        ])
    );
}

#[test]
fn a_secret_deleted_on_github_is_sent_again() {
    let m = project();
    sync(&m, "staging", &[]);
    m.github.take_writes();
    m.github.delete_by_hand(STAGING, "API_KEY");

    sync(&m, "staging", &[]);

    assert_eq!(
        m.github.take_writes(),
        ["put firma/payments:staging API_KEY"]
    );
}

#[test]
fn another_variable_under_a_sent_name_is_sent_even_at_the_same_version() {
    let m = project();
    sync(&m, "staging", &[]);
    ok(
        &m,
        &["rename", "DATABASE_URL", "OLD_URL", "--env", "staging"],
    );
    ok(
        &m,
        &["rename", "API_KEY", "DATABASE_URL", "--env", "staging"],
    );

    sync(&m, "staging", &["--prune"]);

    assert_eq!(
        m.github.at(STAGING),
        pairs(&[("DATABASE_URL", "stg-key-qz7x"), ("OLD_URL", "stg-db-qz7x")])
    );
}

#[test]
fn each_environment_is_tracked_on_its_own() {
    let m = project();
    sync(&m, "staging", &[]);

    sync(&m, "prod", &[]);

    assert_eq!(
        m.github.at(PRODUCTION),
        pairs(&[("DATABASE_URL", "prod-db-qz7x")])
    );
}

#[test]
fn one_environment_can_become_secrets_of_the_whole_repository() {
    let m = project();
    configure(
        &m,
        "[sync.github]\nrepository = \"firma/payments\"\nrepository_secrets = \"dev\"\n",
    );

    let run = sync(&m, "dev", &[]);

    assert_eq!(m.github.at(REPOSITORY), pairs(&[("A", "dev-a-qz7x")]));
    assert!(
        run.stdout
            .contains("✓ Sent 1 variable to firma/payments (repository secrets)"),
        "{}",
        run.stdout
    );
}

#[test]
fn values_arrive_unchanged() {
    let m = project();
    let pem = "-----BEGIN KEY-----\nzażółć \"qz7x\" $(id) \\n\n-----END KEY-----";
    set(&m, "staging", "PEM", pem);

    sync(&m, "staging", &[]);

    assert!(
        m.github
            .at(STAGING)
            .contains(&("PEM".to_owned(), pem.to_owned()))
    );
}

#[test]
fn run_only_and_reserved_names_are_sent_too() {
    // They are dangerous in a shell, not in a secret store: a workflow picks
    // the secrets it uses by name.
    let m = project();
    set(&m, "staging", "NODE_OPTIONS", "--inspect-qz7x");
    let run = m.run_with_stdin(
        &[
            "set",
            "DEPLOY_TOKEN",
            "--stdin",
            "--inject",
            "run",
            "--env",
            "staging",
        ],
        None,
        b"deploy-qz7x",
    );
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));

    sync(&m, "staging", &[]);

    let names: Vec<String> = m
        .github
        .at(STAGING)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        names,
        ["API_KEY", "DATABASE_URL", "DEPLOY_TOKEN", "NODE_OPTIONS"]
    );
}

// --- names on GitHub ---

#[test]
fn lower_case_names_match_what_github_stores() {
    let m = project();
    set(&m, "staging", "db_url", "lower-qz7x");
    sync(&m, "staging", &[]);
    m.github.take_writes();

    sync(&m, "staging", &["--prune"]);

    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn names_that_differ_only_in_case_are_refused_before_anything_is_sent() {
    let m = project();
    set(&m, "staging", "Api_Key", "other-qz7x");

    let run = refused(
        &m,
        &["sync", "github", "--env", "staging", "--yes"],
        "sync_name_conflict",
        Exit::Conflict,
    );

    let message = json(&run.stdout)["error"]["message"].to_string();
    assert!(
        message.contains("API_KEY") && message.contains("Api_Key"),
        "{message}"
    );
    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn names_github_reserves_are_skipped_and_the_rest_is_sent() {
    let m = project();
    set(&m, "staging", "GITHUB_TOKEN", "ghp-qz7x");
    set(&m, "staging", "github_app", "app-qz7x");

    let run = sync(&m, "staging", &[]);

    assert_eq!(
        m.github.take_writes(),
        [
            "put firma/payments:staging API_KEY",
            "put firma/payments:staging DATABASE_URL"
        ]
    );
    for name in ["GITHUB_TOKEN", "github_app"] {
        let line = format!("  ! {name} (not sent: GitHub reserves names starting with GITHUB_)");
        assert!(run.stdout.contains(&line), "{}", run.stdout);
    }
}

#[test]
fn a_value_over_the_github_limit_is_refused_before_anything_is_sent() {
    // GitHub takes 48 KB, the vault 64 KiB.
    let m = project();
    set(&m, "staging", "Z_CERTS", &"qz7x".repeat(15 * 1024));

    let run = refused(
        &m,
        &["sync", "github", "--env", "staging", "--yes"],
        "sync_value_too_large",
        Exit::Usage,
    );

    assert!(run.stdout.contains("Z_CERTS"), "{}", run.stdout);
    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

// --- --dry-run ---

/// One variable in every state: `NEW` added, `API_KEY` changed, `MANUAL` set
/// on GitHub by hand, `OLD` removed, `GITHUB_TOKEN` skipped, `DATABASE_URL`
/// unchanged.
fn every_change() -> Machine {
    let m = project();
    set(&m, "staging", "OLD", "old-qz7x");
    sync(&m, "staging", &[]);
    m.github.take_writes();
    set(&m, "staging", "NEW", "new-qz7x");
    set(&m, "staging", "API_KEY", "stg-key2-qz7x");
    m.github.set_by_hand(STAGING, "MANUAL", "theirs-qz7x");
    set(&m, "staging", "MANUAL", "ours-qz7x");
    ok(&m, &["rm", "OLD", "--env", "staging"]);
    set(&m, "staging", "GITHUB_TOKEN", "ghp-qz7x");
    m
}

#[test]
fn dry_run_shows_what_would_change_by_name_and_version() {
    let m = every_change();

    let run = ok(&m, &["sync", "github", "--env", "staging", "--dry-run"]);

    assert_eq!(
        run.stdout,
        "\
payments/staging to GitHub Actions: firma/payments (staging)
  + NEW
  ~ API_KEY (version 1 → 2)
  ~ MANUAL (already on GitHub, not sent from this device; will be overwritten)
  - OLD (sent earlier, no longer in payments/staging; delete it with --prune)
  ! GITHUB_TOKEN (not sent: GitHub reserves names starting with GITHUB_)
  = 1 unchanged
"
    );
}

#[test]
fn dry_run_with_prune_shows_what_would_be_deleted() {
    let m = every_change();

    let run = ok(
        &m,
        &["sync", "github", "--env", "staging", "--dry-run", "--prune"],
    );

    assert!(
        run.stdout.contains("  - OLD (will be deleted)\n"),
        "{}",
        run.stdout
    );
}

#[test]
fn dry_run_changes_nothing_on_github_or_in_the_records() {
    let m = every_change();
    let before = m.github.at(STAGING);
    let args = &["sync", "github", "--env", "staging", "--prune", "--dry-run"];

    let first = ok(&m, args);
    let second = ok(&m, args);

    assert_eq!(m.github.take_writes(), Vec::<String>::new());
    assert_eq!(m.github.at(STAGING), before);
    assert_eq!(first.stdout, second.stdout);
}

#[test]
fn dry_run_asks_nothing_even_for_a_protected_environment() {
    let m = project();

    let run = m.run(
        &["sync", "github", "--env", "prod", "--dry-run"],
        Some(&mut no_questions()),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(run.stdout.contains("  + DATABASE_URL\n"), "{}", run.stdout);
}

#[test]
fn dry_run_needs_no_key() {
    let m = project_on(Machine::without_keychain());
    ok(&m, &["lock"]);

    let run = ok(&m, &["sync", "github", "--env", "staging", "--dry-run"]);

    assert!(run.stdout.contains("  + API_KEY\n"), "{}", run.stdout);
}

// --- --prune ---

#[test]
fn a_removed_variable_stays_on_github_without_prune() {
    let m = project();
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);

    let run = sync(&m, "staging", &[]);

    assert_eq!(m.github.at(STAGING).len(), 2);
    assert!(run.stdout.contains("  - API_KEY ("), "{}", run.stdout);
}

#[test]
fn prune_deletes_a_removed_variable_once() {
    let m = project();
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);
    m.github.take_writes();

    let run = sync(&m, "staging", &["--prune"]);

    assert_eq!(
        m.github.take_writes(),
        ["delete firma/payments:staging API_KEY"]
    );
    assert!(
        run.stdout
            .contains("✓ Deleted 1 variable from firma/payments (staging)"),
        "{}",
        run.stdout
    );
    sync(&m, "staging", &["--prune"]);
    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn prune_never_deletes_what_smart_env_did_not_send() {
    let m = project();
    m.github.set_by_hand(STAGING, "THEIRS", "theirs-qz7x");
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);

    let run = sync(&m, "staging", &["--prune"]);

    assert_eq!(
        m.github.at(STAGING),
        pairs(&[("DATABASE_URL", "stg-db-qz7x"), ("THEIRS", "theirs-qz7x")])
    );
    assert!(!run.stdout.contains("THEIRS"), "{}", run.stdout);
}

#[test]
fn prune_does_not_own_a_secret_recreated_by_hand() {
    // Sent, removed here, pruned there; then someone creates it by hand.
    let m = project();
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);
    sync(&m, "staging", &["--prune"]);
    m.github.set_by_hand(STAGING, "API_KEY", "theirs-qz7x");
    m.github.take_writes();

    sync(&m, "staging", &["--prune"]);

    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn a_removed_variable_already_gone_from_github_is_not_deleted_again() {
    let m = project();
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);
    m.github.delete_by_hand(STAGING, "API_KEY");
    m.github.take_writes();

    let run = sync(&m, "staging", &["--prune"]);

    assert_eq!(m.github.take_writes(), Vec::<String>::new());
    assert!(!run.stdout.contains("API_KEY"), "{}", run.stdout);
}

// --- confirmation ---

#[test]
fn sync_asks_once_and_names_the_destination() {
    let m = project();
    let mut terminal = answering("y");

    let run = m.run(&["sync", "github", "--env", "staging"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.questions, 1);
    assert!(
        terminal
            .transcript
            .contains("? Send 2 variables to firma/payments (staging)? [y/N] "),
        "{}",
        terminal.transcript
    );
    assert_eq!(m.github.at(STAGING).len(), 2);
}

#[test]
fn the_question_says_how_many_are_deleted() {
    let m = project();
    sync(&m, "staging", &[]);
    set(&m, "staging", "NEW", "new-qz7x");
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);
    let mut terminal = answering("y");

    let run = m.run(
        &["sync", "github", "--env", "staging", "--prune"],
        Some(&mut terminal),
    );

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert!(
        terminal
            .transcript
            .contains("? Send 1 variable to firma/payments (staging) and delete 1? [y/N] "),
        "{}",
        terminal.transcript
    );
}

#[test]
fn any_answer_but_yes_sends_nothing() {
    let m = project();
    for answer in ["", "n", "no", "staging"] {
        let run = m.run(
            &["sync", "github", "--env", "staging", "--json"],
            Some(&mut answering(answer)),
        );
        assert_eq!(run.exit, Exit::Usage, "{answer:?}: {}", printed(&run));
        assert_eq!(error_code(&run), "not_confirmed", "{answer:?}");
    }
    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn without_a_terminal_sync_needs_yes() {
    let m = project();

    refused(
        &m,
        &["sync", "github", "--env", "staging"],
        "confirmation_required",
        Exit::Usage,
    );

    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn a_protected_environment_is_confirmed_by_typing_its_name() {
    let m = project();
    for answer in ["y", "yes", "", "production"] {
        let run = m.run(
            &["sync", "github", "--env", "prod", "--json"],
            Some(&mut answering(answer)),
        );
        assert_eq!(error_code(&run), "not_confirmed", "{answer:?}");
    }
    assert_eq!(m.github.take_writes(), Vec::<String>::new());

    let mut terminal = answering("prod");
    let run = m.run(&["sync", "github", "--env", "prod"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(terminal.questions, 1);
    assert!(
        terminal.transcript.contains(
            "? payments/prod is protected. Type prod to send 1 variable to firma/payments (production): "
        ),
        "{}",
        terminal.transcript
    );
    assert_eq!(m.github.at(PRODUCTION).len(), 1);
}

// --- refusals: no request is made ---

#[test]
fn a_proxied_environment_is_never_sent() {
    let m = project();
    make_proxied(&m, "staging");

    for flag in ["--yes", "--dry-run"] {
        refused(
            &m,
            &["sync", "github", "--env", "staging", flag],
            "environment_proxied",
            Exit::Access,
        );
    }

    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());
}

#[test]
fn a_changed_smart_env_toml_is_not_used_until_allowed() {
    // A pull request can point `repository` at someone else's repository.
    let m = project();
    sync(&m, "staging", &[]);
    m.github.requests.borrow_mut().clear();
    edit_config(&m, &CONFIG.replace("firma/payments", "evil/payments"));

    for flag in ["--yes", "--dry-run"] {
        let run = refused(
            &m,
            &["sync", "github", "--env", "staging", flag],
            "project_not_allowed",
            Exit::Access,
        );
        let hint = json(&run.stdout)["error"]["hint"].to_string();
        assert!(hint.contains("smart-env allow"), "{hint}");
    }
    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());

    ok(&m, &["allow"]);
    sync(&m, "staging", &[]);
    assert_eq!(m.github.at("evil/payments:staging").len(), 2);
}

#[test]
fn a_denied_directory_is_not_used() {
    let m = project();
    ok(&m, &["deny"]);

    refused(
        &m,
        &["sync", "github", "--env", "staging", "--yes"],
        "project_not_allowed",
        Exit::Access,
    );

    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());
}

#[test]
fn another_projects_environment_is_not_sent_to_this_repository() {
    let mut m = project();
    let here = m.project.clone();
    m.use_project_dir("billing");
    m.write(".env.staging", "SECRET=billing-qz7x\n");
    ok(&m, &["init", "--yes"]);
    m.project = here;

    refused(
        &m,
        &["sync", "github", "--env", "billing/staging", "--yes"],
        "sync_project_mismatch",
        Exit::Usage,
    );

    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());
}

#[test]
fn the_destination_is_never_guessed() {
    let mut m = project();
    let yes = |env| ["sync", "github", "--env", env, "--yes"];

    let run = refused(
        &m,
        &yes("dev"),
        "sync_environment_not_mapped",
        Exit::Failure,
    );
    let hint = json(&run.stdout)["error"]["hint"].to_string();
    assert!(hint.contains("[sync.github]"), "{hint}");

    configure(&m, "");
    refused(&m, &yes("staging"), "sync_not_configured", Exit::Failure);

    m.use_project_dir("elsewhere");
    refused(
        &m,
        &yes("payments/staging"),
        "project_file_not_found",
        Exit::NotFound,
    );
    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());
}

#[test]
fn an_invalid_section_is_reported_without_quoting_it() {
    let m = project();
    configure(
        &m,
        "[sync.github]\nrepository = \"firma/payments\"\ntoken = \"ghp_qz7x\"\n",
    );

    let run = refused(
        &m,
        &["sync", "github", "--env", "staging", "--yes"],
        "sync_config_invalid",
        Exit::Failure,
    );

    assert!(run.stdout.contains("token"), "{}", run.stdout);
    assert!(!run.stdout.contains(CANARY), "{}", run.stdout);
    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());
}

#[test]
fn a_locked_key_sends_nothing() {
    let m = project_on(Machine::without_keychain());
    ok(&m, &["lock"]);

    refused(
        &m,
        &["sync", "github", "--env", "staging", "--yes"],
        "key_locked",
        Exit::Access,
    );

    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

// --- GitHub says no ---

#[test]
fn errors_of_github_have_their_own_codes() {
    let m = project();
    for (error, code, exit) in [
        (SyncError::NoToken, "github_token_missing", Exit::Access),
        (SyncError::Unauthorized, "github_unauthorized", Exit::Access),
        (SyncError::Forbidden, "github_forbidden", Exit::Access),
        (SyncError::NotFound, "github_not_found", Exit::NotFound),
        (SyncError::Moved, "github_repository_moved", Exit::Conflict),
        (SyncError::Network, "github_unreachable", Exit::Failure),
        (SyncError::InvalidResponse, "github_error", Exit::Failure),
        (SyncError::Status(500), "github_error", Exit::Failure),
    ] {
        m.github
            .failures
            .borrow_mut()
            .insert(format!("list {STAGING}"), error);
        refused(
            &m,
            &["sync", "github", "--env", "staging", "--yes"],
            code,
            exit,
        );
    }
    assert_eq!(m.github.take_writes(), Vec::<String>::new());
}

#[test]
fn after_a_failure_halfway_the_next_sync_sends_only_the_rest() {
    let m = project();
    m.github
        .failures
        .borrow_mut()
        .insert(format!("put {STAGING} DATABASE_URL"), SyncError::Forbidden);

    let run = refused(
        &m,
        &["sync", "github", "--env", "staging", "--yes"],
        "github_forbidden",
        Exit::Access,
    );

    let message = json(&run.stdout)["error"]["message"].to_string();
    assert!(message.contains("1 of 2"), "{message}");
    assert!(message.contains("DATABASE_URL"), "{message}");
    m.github.failures.borrow_mut().clear();
    m.github.take_writes();
    sync(&m, "staging", &[]);
    assert_eq!(
        m.github.take_writes(),
        ["put firma/payments:staging DATABASE_URL"]
    );
}

#[test]
fn a_failed_delete_is_tried_again_by_the_next_prune() {
    let m = project();
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);
    m.github
        .failures
        .borrow_mut()
        .insert(format!("delete {STAGING} API_KEY"), SyncError::Network);
    refused(
        &m,
        &["sync", "github", "--env", "staging", "--prune", "--yes"],
        "github_unreachable",
        Exit::Failure,
    );
    m.github.failures.borrow_mut().clear();

    sync(&m, "staging", &["--prune"]);

    assert_eq!(
        m.github.at(STAGING),
        pairs(&[("DATABASE_URL", "stg-db-qz7x")])
    );
}

// --- no values ---

#[test]
fn values_are_never_printed_or_stored_in_plaintext() {
    for json in [false, true] {
        let m = every_change();
        let run_sync = |args: &[&str], terminal: &mut ScriptedTerminal| {
            let mut argv = vec!["sync", "github", "--env", "staging", "--prune"];
            argv.extend_from_slice(args);
            if json {
                argv.push("--json");
            }
            let run = m.run(&argv, Some(terminal));
            assert!(!printed(&run).contains(CANARY), "{}", printed(&run));
            assert!(
                !terminal.transcript.contains(CANARY),
                "{}",
                terminal.transcript
            );
            run.exit
        };

        assert_eq!(run_sync(&["--dry-run"], &mut no_questions()), Exit::Success);
        let failing = format!("put {STAGING} NEW");
        m.github
            .failures
            .borrow_mut()
            .insert(failing, SyncError::Status(422));
        assert_eq!(run_sync(&[], &mut answering("y")), Exit::Failure);
        m.github.failures.borrow_mut().clear();
        assert_eq!(run_sync(&[], &mut answering("y")), Exit::Success);

        let state = std::fs::read(m.state_db()).unwrap();
        assert!(
            !state
                .windows(CANARY.len())
                .any(|bytes| bytes == CANARY.as_bytes()),
            "a value in state.db"
        );
    }
}

// --- --json ---

#[test]
fn json_lists_every_variable_with_its_change() {
    let m = every_change();
    let variables = object!([
        { "name": "API_KEY", "change": "changed", "from": 1, "to": 2 },
        { "name": "DATABASE_URL", "change": "unchanged", "from": 1, "to": 1 },
        { "name": "GITHUB_TOKEN", "change": "skipped", "from": null, "to": 1 },
        { "name": "MANUAL", "change": "overwritten", "from": null, "to": 1 },
        { "name": "NEW", "change": "added", "from": null, "to": 1 },
        { "name": "OLD", "change": "removed", "from": 1, "to": null },
    ]);

    let run = ok(
        &m,
        &["sync", "github", "--env", "staging", "--dry-run", "--json"],
    );
    assert_eq!(
        json(&run.stdout),
        object!({
            "status": "dry_run",
            "environment": "payments/staging",
            "provider": "github",
            "repository": "firma/payments",
            "github_environment": "staging",
            "variables": variables,
            "sent": 0,
            "deleted": 0,
        })
    );

    let run = sync(&m, "staging", &["--prune", "--json"]);
    let report = json(&run.stdout);
    assert_eq!(report["status"], "synced");
    assert_eq!(report["variables"], variables);
    assert_eq!(report["sent"], 3);
    assert_eq!(report["deleted"], 1);

    let run = sync(&m, "staging", &["--json"]);
    let report = json(&run.stdout);
    assert_eq!(report["status"], "unchanged");
    assert_eq!(report["sent"], 0);
}

#[test]
fn json_of_repository_secrets_has_no_github_environment() {
    let m = project();
    configure(
        &m,
        "[sync.github]\nrepository = \"firma/payments\"\nrepository_secrets = \"dev\"\n",
    );

    let run = sync(&m, "dev", &["--json"]);

    let report = json(&run.stdout);
    assert_eq!(report["repository"], "firma/payments");
    assert_eq!(
        report.get("github_environment"),
        Some(&serde_json::Value::Null)
    );
}

// --- status ---

#[test]
fn status_shows_changes_made_since_the_last_sync_without_asking_github() {
    let m = project();
    sync(&m, "staging", &[]);
    m.github.requests.borrow_mut().clear();
    assert_eq!(status_line(&m), None);

    set(&m, "staging", "API_KEY", "stg-key2-qz7x");
    assert_eq!(
        status_line(&m).as_deref(),
        Some(
            "Sync:      payments/staging has 1 change not sent to GitHub (smart-env sync github --env staging)"
        )
    );

    set(&m, "staging", "NEW", "new-qz7x");
    let line = status_line(&m).unwrap();
    assert!(line.contains("has 2 changes not sent"), "{line}");
    assert_eq!(*m.github.requests.borrow(), Vec::<String>::new());

    sync(&m, "staging", &[]);
    assert_eq!(status_line(&m), None);
}

#[test]
fn status_counts_a_removed_variable_and_suggests_prune() {
    let m = project();
    sync(&m, "staging", &[]);
    ok(&m, &["rm", "API_KEY", "--env", "staging"]);

    assert_eq!(
        status_line(&m).as_deref(),
        Some(
            "Sync:      payments/staging has 1 change not sent to GitHub (smart-env sync github --env staging --prune)"
        )
    );

    sync(&m, "staging", &["--prune"]);
    assert_eq!(status_line(&m), None);
}

#[test]
fn status_does_not_count_names_github_never_takes() {
    let m = project();
    set(&m, "staging", "GITHUB_TOKEN", "ghp-qz7x");
    sync(&m, "staging", &[]);

    assert_eq!(status_line(&m), None);

    set(&m, "staging", "API_KEY", "stg-key2-qz7x");
    let line = status_line(&m).unwrap();
    assert!(line.contains("has 1 change not sent"), "{line}");
}

#[test]
fn status_names_every_environment_with_unsent_changes() {
    let m = project();
    sync(&m, "staging", &[]);
    sync(&m, "prod", &[]);
    set(&m, "staging", "API_KEY", "stg-key2-qz7x");
    set(&m, "prod", "DATABASE_URL", "prod-db2-qz7x");

    let run = ok(&m, &["status"]);
    let lines: Vec<&str> = run
        .stdout
        .lines()
        .filter(|line| line.starts_with("Sync:"))
        .collect();
    assert_eq!(lines.len(), 2, "{}", run.stdout);

    let run = ok(&m, &["status", "--json"]);
    assert_eq!(
        json(&run.stdout)["unsent"],
        object!([
            { "environment": "payments/prod", "provider": "github", "changes": 1 },
            { "environment": "payments/staging", "provider": "github", "changes": 1 },
        ])
    );
}

#[test]
fn status_still_works_with_an_invalid_section() {
    let m = project();
    configure(&m, "[sync.github]\nrepository = \"nonsense-qz7x\"\n");

    let run = ok(&m, &["status"]);

    assert_eq!(
        run.stdout.lines().find(|line| line.starts_with("Sync:")),
        Some(
            "Sync:      [sync.github] in smart-env.toml is invalid (smart-env sync github --dry-run)"
        ),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains(CANARY), "{}", run.stdout);
}
