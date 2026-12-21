//! `smart-env scan` through `execute` (F06 10, [[Plany/scan - Plan
//! wdrożenia]]): `.env` files, known key formats and exact values from the
//! vault in the work tree, the index (`--staged`) and git history
//! (`--history`). Reports place and name, never a value or the matched line.

mod common;

use common::{Machine, Run, error_code, json, printed};
use serde_json::Value;
use smart_env_cli::Exit;

/// Part of every value; must never be printed.
const CANARY: &str = "qz7x";

const DATABASE_URL: &str = "postgres://app:s3cret-qz7x@db:5432/app";
const API_KEY: &str = "dev-key-qz7x-0123";
const SHARED: &str = "shared-qz7x-value";
const PROD_API_KEY: &str = "prod-key-qz7x-4567";
/// Shorter than 8 characters: never checked.
const SHORT: &str = "qz7x1";

const GITIGNORE: &str = ".env\n.env.*\n!.env.example\nlogs/\n";

// --- helpers ---

fn ok(run: Run) -> Run {
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

/// Something was found: exit 1, the report on stdout.
fn found(run: Run) -> Run {
    assert_eq!(run.exit, Exit::Failure, "{}", printed(&run));
    run
}

/// `payments` after `setup` and `init`, `.env` files gone:
/// - `dev`: `DATABASE_URL`, `API_KEY`, `SHARED`, `SHORT`, `PEM` (two lines);
/// - `prod` (protected): `API_KEY`, `SHARED`.
fn imported(m: &Machine) {
    ok(m.setup().0);
    m.write(
        ".env",
        &format!(
            "DATABASE_URL={DATABASE_URL}\nAPI_KEY={API_KEY}\nSHARED={SHARED}\nSHORT={SHORT}\nPEM=\"cert-qz7x-line-one\ncert-qz7x-line-two\"\n"
        ),
    );
    m.write(
        ".env.production",
        &format!("API_KEY={PROD_API_KEY}\nSHARED={SHARED}\n"),
    );
    ok(m.run(&["init", "--yes"], None));
    for file in [".env", ".env.production"] {
        let _ = std::fs::remove_file(m.project.join(file));
    }
    m.write(".gitignore", GITIGNORE);
}

/// [`imported`] in a git repository with one commit (`smart-env.toml`,
/// `.gitignore`, `README.md`).
fn repository() -> Machine {
    let m = Machine::new();
    imported(&m);
    m.write("README.md", "# payments\n");
    m.git(&["init", "-q"]);
    commit_all(&m, "init");
    m
}

/// [`imported`] without git.
fn plain_directory() -> Machine {
    let m = Machine::new();
    imported(&m);
    m
}

fn commit_all(m: &Machine, message: &str) {
    m.git(&["add", "-A"]);
    m.git(&["commit", "-q", "-m", message]);
}

fn head(m: &Machine) -> String {
    m.git(&["rev-parse", "HEAD"]).trim().to_owned()
}

fn scan(m: &Machine, args: &[&str]) -> Run {
    let mut argv = vec!["scan"];
    argv.extend_from_slice(args);
    m.run(&argv, None)
}

/// `scan --json` plus `args`: the whole reply.
fn report(m: &Machine, args: &[&str]) -> Value {
    let mut argv = vec!["--json"];
    argv.extend_from_slice(args);
    json(&scan(m, &argv).stdout)
}

fn findings(m: &Machine, args: &[&str]) -> Vec<Value> {
    report(m, args)["findings"].as_array().unwrap().clone()
}

/// Lines around `value`: it is on line `line` (1-based) of the content.
fn with_value_on_line(value: &str, line: usize) -> String {
    let mut text = String::new();
    for i in 1..line {
        text.push_str(&format!("setting_{i} = plain\n"));
    }
    text.push_str(&format!("secret = \"{value}\"  # line-marker-zz\n"));
    text.push_str("last = plain\n");
    text
}

fn assert_never_printed(run: &Run) {
    let printed = printed(run);
    assert!(!printed.contains(CANARY), "{printed}");
    assert!(!printed.contains("line-marker-zz"), "{printed}");
}

// Key formats, built at run time so that secret scanners do not flag this
// file.
fn github_token() -> String {
    format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
}
fn aws_key() -> String {
    format!("{}{}", "AKIA", "Q3ZJ7X2M4N6P8R0T")
}
fn stripe_key() -> String {
    format!("sk_{}_{}", "live", "4eC39HqLyjWDarjtT1zdp7dc")
}
fn slack_token() -> String {
    format!("xox{}-{}", "b", "123456789012-abcdefghij")
}
fn google_key() -> String {
    format!("AIza{}", "B7d2Kf9Lm3Np5Qr8St1Uv4Wx6Yz0Ab_c-De")
}
fn private_key() -> String {
    format!(
        "-----BEGIN {kind} PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX\n-----END {kind} PRIVATE KEY-----\n",
        kind = "RSA"
    )
}

// --- work tree ---

#[test]
fn clean_repository_passes() {
    let m = repository();

    let run = ok(scan(&m, &[]));

    assert!(run.stdout.contains("No secrets found"), "{}", run.stdout);
    let reply = report(&m, &[]);
    assert_eq!(reply["status"], "clean");
    assert_eq!(reply["mode"], "tree");
    assert_eq!(reply["findings"], serde_json::json!([]));
}

#[test]
fn value_in_a_tracked_file_is_found_by_name_and_line() {
    let m = repository();
    m.write("config.py", &with_value_on_line(DATABASE_URL, 3));
    commit_all(&m, "config");

    let run = found(scan(&m, &[]));

    assert!(run.stdout.contains("config.py:3"), "{}", run.stdout);
    assert!(run.stdout.contains("DATABASE_URL"), "{}", run.stdout);
    assert!(run.stdout.contains("(dev)"), "{}", run.stdout);
    assert_never_printed(&run);
    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["kind"], "value");
    assert_eq!(findings[0]["path"], "config.py");
    assert_eq!(findings[0]["line"], 3);
    assert_eq!(findings[0]["name"], "DATABASE_URL");
    assert_eq!(findings[0]["environments"], serde_json::json!(["dev"]));
}

#[test]
fn value_in_an_untracked_file_is_found() {
    let m = repository();
    m.write("notes/todo.txt", &with_value_on_line(API_KEY, 1));

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    assert_eq!(findings[0]["path"], "notes/todo.txt");
    assert_eq!(findings[0]["name"], "API_KEY");
}

#[test]
fn ignored_files_are_not_searched_for_values() {
    let m = repository();
    m.write("logs/app.log", &with_value_on_line(API_KEY, 1));

    ok(scan(&m, &[]));
}

#[test]
fn value_of_several_environments_lists_them() {
    let m = repository();
    m.write("deploy.yml", &with_value_on_line(SHARED, 2));

    let run = found(scan(&m, &[]));

    assert!(run.stdout.contains("SHARED (dev, prod)"), "{}", run.stdout);
    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0]["environments"],
        serde_json::json!(["dev", "prod"])
    );
}

#[test]
fn env_limits_values_to_one_environment() {
    let m = repository();
    m.write("deploy.yml", &with_value_on_line(PROD_API_KEY, 1));

    ok(scan(&m, &["--env", "dev"]));
    found(scan(&m, &["--env", "prod"]));
    found(scan(&m, &[]));
}

#[test]
fn short_values_are_not_checked_and_are_counted() {
    let m = repository();
    m.write("ports.txt", &with_value_on_line(SHORT, 1));

    let run = ok(scan(&m, &[]));

    assert!(
        run.stdout
            .contains("1 value shorter than 8 characters was not checked"),
        "{}",
        run.stdout
    );
    assert_eq!(report(&m, &[])["short_values"], 1);
}

#[test]
fn old_versions_and_removed_values_are_not_checked() {
    let m = repository();
    ok(m.run_with_stdin(
        &["set", "API_KEY", "--stdin"],
        None,
        b"dev-key-qz7x-new-89\n",
    ));
    ok(m.run(&["rm", "DATABASE_URL"], None));
    m.write("old.txt", &with_value_on_line(API_KEY, 1));
    m.write("removed.txt", &with_value_on_line(DATABASE_URL, 1));

    ok(scan(&m, &[]));
}

#[test]
fn multi_line_value_is_found_at_its_first_line() {
    let m = repository();
    m.write(
        "tls/cert.pem",
        "# certificate\n\ncert-qz7x-line-one\ncert-qz7x-line-two\n",
    );

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["name"], "PEM");
    assert_eq!(findings[0]["line"], 3);
}

#[test]
fn env_file_left_in_the_tree_is_reported() {
    let m = repository();
    m.write(".env.local", "LOCAL_ONLY=x\n");

    let run = found(scan(&m, &[]));

    assert!(run.stdout.contains(".env.local"), "{}", run.stdout);
    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["kind"], "env_file");
    assert_eq!(findings[0]["path"], ".env.local");
    assert_eq!(findings[0]["ignored"], true);
    assert_eq!(findings[0]["tracked"], false);
}

#[test]
fn tracked_env_file_is_reported_as_tracked() {
    let m = repository();
    m.write(".env.staging", "STAGING_ONLY=x\n");
    m.git(&["add", "-f", ".env.staging"]);
    m.git(&["commit", "-q", "-m", "staging"]);

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    let file = findings
        .iter()
        .find(|finding| finding["kind"] == "env_file")
        .expect("env_file finding");
    assert_eq!(file["path"], ".env.staging");
    assert_eq!(file["tracked"], true);
}

#[test]
fn template_is_not_an_env_file_but_its_values_are_checked() {
    let m = repository();
    m.write(".env.example", &format!("API_KEY={API_KEY}\nOTHER=\n"));

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["kind"], "value");
    assert_eq!(findings[0]["path"], ".env.example");
    assert_eq!(findings[0]["name"], "API_KEY");
}

#[test]
fn known_key_formats_are_found_without_printing_them() {
    let m = repository();
    let keys = [
        ("aws.txt", aws_key(), "AWS access key"),
        ("github.txt", github_token(), "GitHub token"),
        ("stripe.txt", stripe_key(), "Stripe live key"),
        ("slack.txt", slack_token(), "Slack token"),
        ("google.txt", google_key(), "Google API key"),
    ];
    for (file, key, _) in &keys {
        m.write(file, &format!("token: {key}\n"));
    }
    m.write("id_rsa", &private_key());

    let run = found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    for (file, key, label) in &keys {
        let finding = findings
            .iter()
            .find(|finding| finding["path"] == *file)
            .unwrap_or_else(|| panic!("{label} in {file} not found: {findings:?}"));
        assert_eq!(finding["kind"], "pattern");
        assert_eq!(finding["pattern"], *label);
        assert_eq!(finding["line"], 1);
        assert!(!printed(&run).contains(key.as_str()), "{label} printed");
    }
    let finding = findings
        .iter()
        .find(|finding| finding["path"] == "id_rsa")
        .expect("private key found");
    assert_eq!(finding["pattern"], "Private key");
    assert!(!printed(&run).contains("MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX"));
}

#[test]
fn value_line_is_not_reported_again_as_a_pattern() {
    let m = repository();
    let token = github_token();
    ok(m.run_with_stdin(
        &["set", "GH_TOKEN", "--stdin"],
        None,
        format!("{token}\n").as_bytes(),
    ));
    m.write("ci.yml", &format!("token: {token}\n"));

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["kind"], "value");
    assert_eq!(findings[0]["name"], "GH_TOKEN");
}

#[test]
fn binary_files_are_skipped() {
    let m = repository();
    let mut bytes = vec![0u8, 1, 2, 0];
    bytes.extend_from_slice(API_KEY.as_bytes());
    std::fs::write(m.project.join("blob.bin"), bytes).unwrap();

    ok(scan(&m, &[]));
}

#[test]
fn outside_a_repository_the_project_directory_is_searched() {
    let m = plain_directory();
    m.write("src/conf.txt", &with_value_on_line(API_KEY, 2));
    m.write("node_modules/pkg/index.js", &with_value_on_line(API_KEY, 1));

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["path"], "src/conf.txt");
    assert_eq!(findings[0]["line"], 2);
}

#[test]
fn in_a_repository_the_work_tree_root_is_searched() {
    let mut m = Machine::new();
    m.use_project_dir("repo/services/api");
    imported(&m);
    let root = m.project.parent().unwrap().parent().unwrap().to_path_buf();
    common::git(&root, &["init", "-q"]);
    std::fs::create_dir_all(root.join("deploy")).unwrap();
    std::fs::write(
        root.join("deploy/compose.yml"),
        with_value_on_line(API_KEY, 4),
    )
    .unwrap();

    found(scan(&m, &[]));

    let findings = findings(&m, &[]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["path"], "deploy/compose.yml");
    assert_eq!(findings[0]["line"], 4);
}

// --- --staged ---

#[test]
fn staged_value_is_found() {
    let m = repository();
    m.write("app.cfg", &with_value_on_line(API_KEY, 2));
    m.git(&["add", "app.cfg"]);

    let run = found(scan(&m, &["--staged"]));

    assert!(run.stdout.contains("app.cfg:2"), "{}", run.stdout);
    assert_never_printed(&run);
    assert_eq!(report(&m, &["--staged"])["mode"], "staged");
}

#[test]
fn staged_scan_reads_the_index_not_the_working_file() {
    let m = repository();
    // Staged clean, the value only in the working file and in an untracked
    // file: nothing to commit.
    m.write("app.cfg", "plain = 1\n");
    m.git(&["add", "app.cfg"]);
    m.write("app.cfg", &with_value_on_line(API_KEY, 1));
    m.write("untracked.cfg", &with_value_on_line(API_KEY, 1));
    ok(scan(&m, &["--staged"]));

    // Staged with the value, the working file cleaned afterwards.
    m.git(&["add", "app.cfg"]);
    m.write("app.cfg", "plain = 1\n");
    found(scan(&m, &["--staged"]));
    let findings = findings(&m, &["--staged"]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["path"], "app.cfg");
}

#[test]
fn staged_env_file_is_reported() {
    let m = repository();
    m.write(".env.staging", "STAGING_ONLY=x\n");
    m.git(&["add", "-f", ".env.staging"]);

    found(scan(&m, &["--staged"]));

    let findings = findings(&m, &["--staged"]);
    assert_eq!(findings[0]["kind"], "env_file");
    assert_eq!(findings[0]["path"], ".env.staging");
}

#[test]
fn staged_outside_a_repository_is_refused() {
    let m = plain_directory();

    let run = scan(&m, &["--staged", "--json"]);

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_a_repository");
}

// --- --history ---

#[test]
fn value_in_an_old_commit_is_found_with_its_commit() {
    let m = repository();
    m.write("app.ini", &with_value_on_line(DATABASE_URL, 7));
    commit_all(&m, "add config");
    let leaked = head(&m);
    m.write("app.ini", "url = from-environment\n");
    commit_all(&m, "remove the value");
    ok(scan(&m, &[]));

    let run = found(scan(&m, &["--history"]));

    assert!(run.stdout.contains("app.ini:7"), "{}", run.stdout);
    assert_never_printed(&run);
    let reply = report(&m, &["--history"]);
    assert_eq!(reply["mode"], "history");
    let findings = reply["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    let commit = findings[0]["commit"].as_str().unwrap();
    assert!(commit.len() >= 7 && leaked.starts_with(commit), "{commit}");
    assert!(run.stdout.contains(commit), "{}", run.stdout);
    assert_eq!(findings[0]["path"], "app.ini");
    assert_eq!(findings[0]["line"], 7);
    assert_eq!(findings[0]["name"], "DATABASE_URL");
}

#[test]
fn env_file_in_history_is_reported_with_its_commits() {
    let m = repository();
    m.write(".env.staging", "STAGING_ONLY=x\n");
    m.git(&["add", "-f", ".env.staging"]);
    m.git(&["commit", "-q", "-m", "oops"]);
    m.git(&["rm", "-q", ".env.staging"]);
    m.git(&["commit", "-q", "-m", "remove"]);

    found(scan(&m, &["--history"]));

    let findings = findings(&m, &["--history"]);
    let file = findings
        .iter()
        .find(|finding| finding["kind"] == "env_file")
        .expect("env_file finding");
    assert_eq!(file["path"], ".env.staging");
    assert_eq!(file["commits"], 2);
}

#[test]
fn history_reports_a_blob_once_with_the_commit_that_added_it() {
    let m = repository();
    m.write("app.ini", &with_value_on_line(API_KEY, 1));
    commit_all(&m, "add config");
    let added = head(&m);
    m.write("README.md", "# payments\n\nMore text.\n");
    commit_all(&m, "docs");

    let findings = findings(&m, &["--history"]);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(added.starts_with(findings[0]["commit"].as_str().unwrap()));
}

#[test]
fn history_covers_every_branch() {
    let m = repository();
    m.git(&["checkout", "-q", "-b", "feature"]);
    m.write("feature.cfg", &with_value_on_line(API_KEY, 1));
    commit_all(&m, "feature");
    let on_feature = head(&m);
    m.git(&["checkout", "-q", "main"]);

    let findings = findings(&m, &["--history"]);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(on_feature.starts_with(findings[0]["commit"].as_str().unwrap()));
}

#[test]
fn history_outside_a_repository_is_refused() {
    let m = plain_directory();

    let run = scan(&m, &["--history", "--json"]);

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
    assert_eq!(error_code(&run), "not_a_repository");
}

#[test]
fn staged_and_history_together_are_a_usage_error() {
    let m = repository();

    let run = scan(&m, &["--staged", "--history"]);

    assert_eq!(run.exit, Exit::Usage, "{}", printed(&run));
}

// --- keys, project, output ---

#[test]
fn scan_needs_the_device_key() {
    let m = Machine::without_keychain();
    ok(m.setup_with_passphrase("correct horse battery").0);
    m.write(".env", &format!("API_KEY={API_KEY}\n"));
    ok(m.run(&["init", "--yes"], None));
    m.session.delete().unwrap();

    let run = scan(&m, &["--json"]);

    assert_eq!(run.exit, Exit::Access, "{}", printed(&run));
    assert_eq!(error_code(&run), "key_locked");
}

#[test]
fn scan_without_a_project_is_refused() {
    let m = Machine::new();
    ok(m.setup().0);

    let run = scan(&m, &["--json"]);

    assert_ne!(run.exit, Exit::Success);
    assert_eq!(error_code(&run), "project_file_not_found");
}

#[test]
fn json_report_lists_findings() {
    let m = repository();
    m.write("config.py", &with_value_on_line(DATABASE_URL, 3));

    let run = found(scan(&m, &["--json"]));

    let reply = json(&run.stdout);
    assert_eq!(reply["status"], "found");
    assert_eq!(reply["mode"], "tree");
    assert_eq!(reply["project"], "payments");
    let root = std::fs::canonicalize(&m.project).unwrap();
    assert_eq!(reply["root"], root.display().to_string());
    // dev: DATABASE_URL, API_KEY, SHARED, PEM; prod: API_KEY, SHARED.
    assert_eq!(reply["values"], 6);
    assert_eq!(reply["short_values"], 1);
    assert!(reply["files"].as_u64().unwrap() >= 4, "{reply}");
    assert_eq!(
        reply["findings"],
        serde_json::json!([{
            "kind": "value",
            "path": "config.py",
            "line": 3,
            "name": "DATABASE_URL",
            "environments": ["dev"],
            "pattern": null,
            "commit": null,
            "tracked": false,
            "ignored": false,
            "commits": null,
        }])
    );
}

#[test]
fn nothing_printed_contains_a_value_or_a_matched_line() {
    let m = repository();
    m.write("a.txt", &with_value_on_line(DATABASE_URL, 1));
    m.write("b.txt", &with_value_on_line(SHARED, 1));
    m.write("c.pem", "cert-qz7x-line-one\ncert-qz7x-line-two\n");
    m.write(
        "d.txt",
        &format!("token = {}  # line-marker-zz\n", github_token()),
    );
    m.write(
        ".env.local",
        &format!("API_KEY={API_KEY}  # line-marker-zz\n"),
    );
    commit_all(&m, "leaks");

    for args in [
        &[][..],
        &["--json"],
        &["--history"],
        &["--history", "--json"],
    ] {
        let run = found(scan(&m, args));
        assert_never_printed(&run);
        assert!(!printed(&run).contains(&github_token()));
    }
}

#[test]
fn scan_writes_nothing() {
    let m = repository();
    m.write("a.txt", &with_value_on_line(DATABASE_URL, 1));
    commit_all(&m, "leak");
    let vault = std::fs::read(m.vault_db()).unwrap();
    let state = std::fs::read(m.state_db()).unwrap();

    found(scan(&m, &[]));
    found(scan(&m, &["--history"]));

    assert_eq!(std::fs::read(m.vault_db()).unwrap(), vault);
    assert_eq!(std::fs::read(m.state_db()).unwrap(), state);
    assert_eq!(m.git(&["status", "--porcelain"]), "");
}
