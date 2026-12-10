//! `init` over a directory tree: `.env` files in subdirectories, one yes / no
//! question per subdirectory with a default from project markers, collisions
//! without data loss ([[Plany/init dla drzewa katalogów - Plan wdrożenia]]).

mod common;

use common::{Machine, Run, ScriptedTerminal, error_code, json, printed};
use smart_env_cli::{Exit, FILE_NAME};
use smart_env_vault::Vault;

// --- helpers ---

/// Answers with the first rule whose part the question contains. A question
/// without a rule fails the test, so every question asked is expected.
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

/// A machine after `setup`, with an empty project directory `payments`.
fn ready() -> Machine {
    let m = Machine::new();
    let (run, _) = m.setup();
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    m
}

fn init(m: &Machine, args: &[&str]) -> Run {
    let mut argv = vec!["init"];
    argv.extend_from_slice(args);
    m.run(&argv, None)
}

fn init_yes(m: &Machine) -> Run {
    let run = init(m, &["--yes"]);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

fn init_on_terminal(m: &Machine, terminal: &mut ScriptedTerminal) -> Run {
    let run = m.run(&["init"], Some(terminal));
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

fn project_id(vault: &Vault, name: &str) -> smart_env_vault::ProjectId {
    vault
        .find_project(name)
        .unwrap()
        .unwrap_or_else(|| panic!("project {name} in the vault"))
}

/// Decrypted variables of `payments/environment`, sorted by name.
fn values(m: &Machine, environment: &str) -> Vec<(String, String)> {
    let vault = m.vault();
    let env = vault
        .environments(project_id(&vault, "payments"))
        .unwrap()
        .into_iter()
        .find(|info| info.name == environment)
        .unwrap_or_else(|| panic!("environment payments/{environment}"))
        .id;
    let key = m.stored_key().expect("device key in the keychain");
    vault
        .read_all(env, &key)
        .unwrap()
        .into_iter()
        .map(|(meta, value)| (meta.name.to_string(), value.expose().to_owned()))
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn no_project(m: &Machine) -> bool {
    m.vault().find_project("payments").unwrap().is_none()
}

/// The line of `text` that contains every part.
fn line_with<'a>(text: &'a str, parts: &[&str]) -> &'a str {
    text.lines()
        .find(|line| parts.iter().all(|part| line.contains(part)))
        .unwrap_or_else(|| panic!("no line with {parts:?} in:\n{text}"))
}

fn has_line_with(text: &str, parts: &[&str]) -> bool {
    text.lines()
        .any(|line| parts.iter().all(|part| line.contains(part)))
}

fn position(text: &str, part: &str) -> usize {
    text.find(part)
        .unwrap_or_else(|| panic!("no {part:?} in:\n{text}"))
}

// --- discovery ---

#[test]
fn files_in_subdirectories_are_found_listed_and_imported() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    m.write("docker/dev/.env.production", "C=3\n");

    let out = init_yes(&m).stdout;

    line_with(&out, &["config/.env ", "→ payments/dev", "(1 variable)"]);
    line_with(
        &out,
        &[
            "docker/dev/.env.production",
            "→ payments/prod",
            "(1 variable, protected)",
        ],
    );
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    assert_eq!(values(&m, "prod"), pairs(&[("C", "3")]));
    assert!(!m.exists("config/.env") && !m.exists("docker/dev/.env.production"));
}

#[test]
fn package_and_build_directories_are_not_searched() {
    let m = ready();
    m.write(".env", "A=1\n");
    let excluded = [
        "node_modules/pkg",
        "vendor",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".venv",
        "venv",
        "lib/python3.12/site-packages/pkg",
        ".tox/py312",
    ];
    for dir in excluded {
        m.write(&format!("{dir}/.env"), "LEAK=1\n");
    }

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    for dir in excluded {
        let file = format!("{dir}/.env");
        assert!(m.exists(&file), "{file} touched");
        assert!(!out.contains(&file), "{file} mentioned:\n{out}");
    }
}

#[test]
fn directory_with_its_own_project_file_is_a_boundary() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("packages/api/smart-env.toml", "project = \"api\"\n");
    m.write("packages/api/.env", "API=1\n");
    m.write("packages/api/config/.env", "API_CONFIG=1\n");

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    line_with(
        &out,
        &["! packages/api has its own smart-env.toml, its .env files were not imported"],
    );
    assert!(!out.contains("packages/api/config"), "{out}");
    assert!(m.exists("packages/api/.env") && m.exists("packages/api/config/.env"));
}

#[test]
fn nested_repository_and_submodule_are_boundaries() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("libs/sdk/.git/HEAD", "ref: refs/heads/main\n");
    m.write("libs/sdk/.env", "SDK=1\n");
    m.write("libs/sub/.git", "gitdir: ../../.git/modules/sub\n");
    m.write("libs/sub/.env", "SUB=1\n");

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    for dir in ["libs/sdk", "libs/sub"] {
        line_with(
            &out,
            &[&format!(
                "! {dir} is a separate git repository. If it is a separate project: run smart-env init in {dir}"
            )],
        );
        assert!(m.exists(&format!("{dir}/.env")));
    }
}

#[test]
fn boundary_without_env_files_is_not_mentioned() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("tools/linter/.git", "gitdir: elsewhere\n");
    m.write("tools/linter/config/.env", "X=1\n");
    m.write("packages/lib/smart-env.toml", "project = \"lib\"\n");

    let out = init_yes(&m).stdout;

    assert!(!out.contains("tools/linter"), "{out}");
    assert!(!out.contains("packages/lib"), "{out}");
    assert!(m.exists("tools/linter/config/.env"));
}

#[test]
fn symlinked_directories_are_not_followed() {
    let m = ready();
    m.write(".env", "A=1\n");
    let outside = m.project.parent().unwrap().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join(".env"), "OUTSIDE=1\n").unwrap();
    std::os::unix::fs::symlink(&outside, m.project.join("linked")).unwrap();

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    assert!(!out.contains("linked"), "{out}");
    assert!(outside.join(".env").exists());
}

#[test]
fn subdirectory_templates_are_listed_as_skipped_and_kept() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env.example", "A=\n");

    let out = init_yes(&m).stdout;

    line_with(&out, &["config/.env.example", "skipped (template)"]);
    assert!(m.exists("config/.env.example"));
}

// --- yes / no per subdirectory ---

#[test]
fn yes_imports_subdirectory_files_into_the_project_environments() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    m.write("config/.env.production", "C=3\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("Delete plaintext", "y"),
    ]);

    init_on_terminal(&m, &mut terminal);

    assert!(
        terminal
            .transcript
            .contains("? Import config/.env, config/.env.production into payments? [Y/n]"),
        "{}",
        terminal.transcript
    );
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    assert_eq!(values(&m, "prod"), pairs(&[("C", "3")]));
    assert!(!m.exists("config/.env") && !m.exists("config/.env.production"));
}

#[test]
fn no_leaves_the_subdirectory_untouched_with_a_hint() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "n"),
        ("Delete plaintext", "y"),
    ]);

    let out = init_on_terminal(&m, &mut terminal).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    assert_eq!(m.read("config/.env").as_deref(), Some("B=2\n"));
    line_with(
        &out,
        &["! config was not imported. If it is a separate project: run smart-env init in config"],
    );
    assert!(
        terminal
            .transcript
            .contains("? Delete plaintext files .env? [Y/n]"),
        "{}",
        terminal.transcript
    );
    assert!(!m.read(".gitignore").unwrap().contains("config"));
}

#[test]
fn declining_the_top_level_import_asks_nothing_else() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    let mut terminal = answering(&[("Import?", "n")]);

    init_on_terminal(&m, &mut terminal);

    assert_eq!(terminal.questions, 1);
    assert!(no_project(&m));
    assert!(!m.exists(FILE_NAME));
    assert!(m.exists(".env") && m.exists("config/.env"));
}

#[test]
fn without_top_level_files_only_subdirectories_are_asked() {
    let m = ready();
    m.write("config/.env", "B=2\n");
    let mut terminal = answering(&[("Import config", "y"), ("Delete plaintext", "y")]);

    init_on_terminal(&m, &mut terminal);

    assert!(!terminal.transcript.contains("? Import? "));
    assert_eq!(values(&m, "dev"), pairs(&[("B", "2")]));
}

#[test]
fn all_subdirectories_declined_creates_an_empty_project() {
    let m = ready();
    m.write("config/.env", "B=2\n");
    let mut terminal = answering(&[("Import config", "n")]);

    let out = init_on_terminal(&m, &mut terminal).stdout;

    line_with(&out, &["✓ Created payments/dev (no .env files imported)"]);
    assert!(values(&m, "dev").is_empty());
    assert!(m.exists("config/.env"));
}

#[test]
fn subdirectories_are_asked_shallow_first_then_by_path() {
    let m = ready();
    m.write("c/.env", "C=1\n");
    m.write("a/x/.env", "AX=1\n");
    m.write("b/.env", "B=1\n");
    let mut terminal = answering(&[("? Import", "y"), ("Delete plaintext", "n")]);

    init_on_terminal(&m, &mut terminal);

    let t = &terminal.transcript;
    let b = position(t, "? Import b/.env");
    let c = position(t, "? Import c/.env");
    let ax = position(t, "? Import a/x/.env");
    assert!(b < c && c < ax, "{t}");
}

#[test]
fn without_terminal_and_without_yes_subdirectories_need_confirmation() {
    let m = ready();
    m.write("config/.env", "B=2\n");

    let run = init(&m, &["--json"]);

    assert_eq!(run.exit, Exit::Usage);
    assert_eq!(error_code(&run), "confirmation_required");
    assert!(no_project(&m));
    assert!(!m.exists(FILE_NAME));
    assert_eq!(m.read("config/.env").as_deref(), Some("B=2\n"));
}

// --- heuristic ---

#[test]
fn project_marker_makes_no_the_default() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    m.write("apps/web/package.json", "{}\n");
    m.write("apps/web/.env", "WEB=1\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", ""),
        ("Import apps/web", ""),
        ("Delete plaintext", "n"),
    ]);

    let out = init_on_terminal(&m, &mut terminal).stdout;

    let t = &terminal.transcript;
    assert!(
        t.contains("? Import config/.env into payments? [Y/n]"),
        "{t}"
    );
    assert!(
        t.contains("? Import apps/web/.env into payments? [y/N]"),
        "{t}"
    );
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    line_with(
        &out,
        &[
            "! apps/web was not imported. It looks like a separate project: run smart-env init in apps/web",
        ],
    );
    assert!(m.exists("apps/web/.env"));
}

#[test]
fn every_project_marker_counts() {
    let m = ready();
    m.write(".env", "A=1\n");
    let markers = [
        "package.json",
        "pyproject.toml",
        "setup.py",
        "go.mod",
        "Cargo.toml",
        "manage.py",
        "composer.json",
        "Gemfile",
    ];
    for (i, marker) in markers.iter().enumerate() {
        m.write(&format!("p{i}/{marker}"), "\n");
        m.write(&format!("p{i}/.env"), &format!("P{i}=1\n"));
    }

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    for (i, marker) in markers.iter().enumerate() {
        let dir = format!("p{i}");
        assert!(
            has_line_with(
                &out,
                &[&format!(
                    "! {dir} was not imported. It looks like a separate project: run smart-env init in {dir}"
                )]
            ),
            "{marker} not treated as a project marker:\n{out}"
        );
        assert!(m.exists(&format!("{dir}/.env")));
    }
}

#[test]
fn marker_in_a_parent_directory_counts() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("apps/web/package.json", "{}\n");
    m.write("apps/web/config/.env", "WEB=1\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import apps/web/config", ""),
        ("Delete plaintext", "n"),
    ]);

    let out = init_on_terminal(&m, &mut terminal).stdout;

    assert!(
        terminal
            .transcript
            .contains("? Import apps/web/config/.env into payments? [y/N]"),
        "{}",
        terminal.transcript
    );
    line_with(
        &out,
        &[
            "! apps/web/config was not imported. It looks like a separate project: run smart-env init in apps/web",
        ],
    );
}

#[test]
fn yes_flag_imports_unmarked_and_skips_marked_directories_without_deleting() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    m.write("services/api/go.mod", "module api\n");
    m.write("services/api/.env", "API=1\n");

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
    assert!(!m.exists("config/.env"));
    assert_eq!(m.read("services/api/.env").as_deref(), Some("API=1\n"));
    assert!(m.exists("services/api/go.mod"));
    line_with(
        &out,
        &[
            "! services/api was not imported. It looks like a separate project: run smart-env init in services/api",
        ],
    );
}

#[test]
fn marker_at_the_top_level_does_not_matter() {
    let m = ready();
    m.write("package.json", "{}\n");
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", ""),
        ("Delete plaintext", "n"),
    ]);

    init_on_terminal(&m, &mut terminal);

    assert!(
        terminal
            .transcript
            .contains("? Import config/.env into payments? [Y/n]")
    );
    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("B", "2")]));
}

// --- collisions ---

/// `.env` and `config/.env` with different `DATABASE_URL`; `config/.env`
/// also has `OTHER`.
fn colliding() -> Machine {
    let m = ready();
    m.write(".env", "DATABASE_URL=one\n");
    m.write("config/.env", "DATABASE_URL=two\nOTHER=x\n");
    m
}

fn collision_answered(m: &Machine, choice: &'static str) -> (Run, ScriptedTerminal) {
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("differs in", choice),
        ("Delete plaintext", "n"),
    ]);
    let run = init_on_terminal(m, &mut terminal);
    (run, terminal)
}

#[test]
fn same_value_in_two_files_is_imported_once_without_asking() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "A=1\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("Delete plaintext", "n"),
    ]);

    let out = init_on_terminal(&m, &mut terminal).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1")]));
    assert!(!out.contains("saved as"), "{out}");
}

#[test]
fn collision_question_names_both_files() {
    let m = colliding();
    let (run, terminal) = collision_answered(&m, "1");
    let t = &terminal.transcript;
    assert!(
        t.contains("DATABASE_URL differs in .env and config/.env"),
        "{t}"
    );
    assert!(
        t.contains("Keep [1] .env, [2] config/.env, [b] both"),
        "{t}"
    );
    line_with(
        &run.stdout,
        &["! Keeping one value drops the others from the import"],
    );
}

#[test]
fn keeping_the_first_value_drops_the_second() {
    let m = colliding();
    collision_answered(&m, "1");
    assert_eq!(
        values(&m, "dev"),
        pairs(&[("DATABASE_URL", "one"), ("OTHER", "x")])
    );
}

#[test]
fn keeping_the_second_value_drops_the_first() {
    let m = colliding();
    collision_answered(&m, "2");
    assert_eq!(
        values(&m, "dev"),
        pairs(&[("DATABASE_URL", "two"), ("OTHER", "x")])
    );
}

#[test]
fn keeping_both_prefixes_the_farther_value() {
    let m = colliding();
    let (run, _) = collision_answered(&m, "b");
    assert_eq!(
        values(&m, "dev"),
        pairs(&[
            ("CONFIG_DATABASE_URL", "two"),
            ("DATABASE_URL", "one"),
            ("OTHER", "x")
        ])
    );
    line_with(
        &run.stdout,
        &[
            "! config/.env: DATABASE_URL saved as CONFIG_DATABASE_URL (same name, other value in .env)",
        ],
    );
}

#[test]
fn empty_or_unknown_answer_keeps_both() {
    for answer in ["", "maybe"] {
        let m = colliding();
        collision_answered(&m, answer);
        assert_eq!(
            values(&m, "dev"),
            pairs(&[
                ("CONFIG_DATABASE_URL", "two"),
                ("DATABASE_URL", "one"),
                ("OTHER", "x")
            ]),
            "answer {answer:?}"
        );
    }
}

#[test]
fn yes_flag_keeps_the_nearest_name_and_prefixes_the_path_of_the_rest() {
    let m = ready();
    m.write(".env", "DATABASE_URL=one\n");
    m.write("docker/dev/.env", "DATABASE_URL=two\n");

    let out = init_yes(&m).stdout;

    assert_eq!(
        values(&m, "dev"),
        pairs(&[("DATABASE_URL", "one"), ("DOCKER_DEV_DATABASE_URL", "two")])
    );
    line_with(
        &out,
        &[
            "! docker/dev/.env: DATABASE_URL saved as DOCKER_DEV_DATABASE_URL (same name, other value in .env)",
        ],
    );
}

#[test]
fn prefix_replaces_other_characters_and_guards_a_leading_digit() {
    let m = ready();
    m.write(".env", "X=0\n");
    m.write("my-app.v2/.env", "X=1\n");
    m.write("2fa/.env", "X=2\n");
    m.write("web app/.env", "X=3\n");

    init_yes(&m);

    assert_eq!(
        values(&m, "dev"),
        pairs(&[
            ("MY_APP_V2_X", "1"),
            ("WEB_APP_X", "3"),
            ("X", "0"),
            ("_2FA_X", "2"),
        ])
    );
}

#[test]
fn taken_prefixed_name_gets_a_number() {
    let m = ready();
    m.write(".env", "X=1\nCONFIG_X=c\n");
    m.write("config/.env", "X=2\n");

    let out = init_yes(&m).stdout;

    assert_eq!(
        values(&m, "dev"),
        pairs(&[("CONFIG_X", "c"), ("CONFIG_X_2", "2"), ("X", "1")])
    );
    line_with(&out, &["! config/.env: X saved as CONFIG_X_2"]);
}

#[test]
fn collisions_are_per_environment() {
    let m = ready();
    m.write(".env.production", "A=1\n");
    m.write("config/.env", "A=2\n");

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "prod"), pairs(&[("A", "1")]));
    assert_eq!(values(&m, "dev"), pairs(&[("A", "2")]));
    assert!(!out.contains("saved as"), "{out}");
}

#[test]
fn tie_at_the_same_depth_keeps_the_alphabetically_first_name() {
    let m = ready();
    m.write("config/.env", "A=1\n");
    m.write("docker/.env", "A=2\n");

    let out = init_yes(&m).stdout;

    assert_eq!(values(&m, "dev"), pairs(&[("A", "1"), ("DOCKER_A", "2")]));
    line_with(
        &out,
        &["! docker/.env: A saved as DOCKER_A (same name, other value in config/.env)"],
    );
}

#[test]
fn three_directories_offer_all() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "A=2\n");
    m.write("docker/.env", "A=3\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("Import docker", "y"),
        ("differs in", "a"),
        ("Delete plaintext", "n"),
    ]);

    init_on_terminal(&m, &mut terminal);

    assert!(
        terminal
            .transcript
            .contains("Keep [1] .env, [2] config/.env, [3] docker/.env, [a] all"),
        "{}",
        terminal.transcript
    );
    assert_eq!(
        values(&m, "dev"),
        pairs(&[("A", "1"), ("CONFIG_A", "2"), ("DOCKER_A", "3")])
    );
}

#[test]
fn collision_label_names_the_layer_that_won_in_its_directory() {
    let m = ready();
    m.write(".env", "A=root\n");
    m.write("config/.env", "A=base\n");
    m.write("config/.env.local", "A=local\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("differs in", "2"),
        ("Delete plaintext", "n"),
    ]);

    init_on_terminal(&m, &mut terminal);

    assert!(
        terminal
            .transcript
            .contains("A differs in .env and config/.env.local"),
        "{}",
        terminal.transcript
    );
    assert_eq!(values(&m, "dev"), pairs(&[("A", "local")]));
}

#[test]
fn layers_in_one_directory_are_not_collisions() {
    let m = ready();
    m.write(".env", "A=base\n");
    m.write(".env.local", "A=local\n");
    let mut terminal = answering(&[("Import?", "y"), ("Delete plaintext", "n")]);

    init_on_terminal(&m, &mut terminal);

    assert_eq!(values(&m, "dev"), pairs(&[("A", "local")]));
}

#[test]
fn collision_questions_and_messages_never_show_values() {
    let m = ready();
    m.write(".env", "TOKEN=s3cr3t-root\n");
    m.write("config/.env", "TOKEN=s3cr3t-config\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("differs in", "b"),
        ("Delete plaintext", "n"),
    ]);

    let run = init_on_terminal(&m, &mut terminal);

    for secret in ["s3cr3t-root", "s3cr3t-config"] {
        assert!(!printed(&run).contains(secret), "{}", printed(&run));
        assert!(
            !terminal.transcript.contains(secret),
            "{}",
            terminal.transcript
        );
    }
}

// --- after the import ---

#[test]
fn only_imported_files_are_offered_for_deletion_and_ignored() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    m.write("apps/web/package.json", "{}\n");
    m.write("apps/web/.env", "WEB=1\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "y"),
        ("Import apps/web", "n"),
        ("Delete plaintext", "y"),
    ]);

    let out = init_on_terminal(&m, &mut terminal).stdout;

    assert!(
        terminal
            .transcript
            .contains("? Delete plaintext files .env, config/.env? [Y/n]"),
        "{}",
        terminal.transcript
    );
    assert!(!m.exists(".env") && !m.exists("config/.env"));
    assert!(m.exists("apps/web/.env"));
    line_with(&out, &["✓ Added .env, config/.env to .gitignore"]);
    let gitignore = m.read(".gitignore").unwrap();
    assert!(
        gitignore.lines().any(|line| line == "/config/.env"),
        "{gitignore}"
    );
    assert!(!gitignore.contains("apps/web"), "{gitignore}");
}

#[test]
fn git_history_warning_covers_subdirectory_files() {
    let m = ready();
    m.git(&["init", "-q"]);
    m.write("config/.env", "B=2\n");
    m.git(&["add", "config/.env"]);
    m.git(&["commit", "-q", "-m", "first"]);

    let out = init_yes(&m).stdout;

    line_with(
        &out,
        &[
            "! config/.env was in git history (1 commit)",
            "smart-env scan --history",
        ],
    );
    line_with(&out, &["git rm --cached config/.env"]);
}

#[test]
fn json_reports_files_renames_and_skipped_directories() {
    let m = ready();
    m.write(".env", "A=1\nDATABASE_URL=s3cr3t-one\n");
    m.write("config/.env", "DATABASE_URL=s3cr3t-two\n");
    m.write("apps/web/package.json", "{}\n");
    m.write("apps/web/.env", "WEB=1\n");

    let run = init(&m, &["--yes", "--json"]);

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    let report = json(&run.stdout);
    assert_eq!(
        report["environments"],
        serde_json::json!([
            {"name": "dev", "files": [".env", "config/.env"], "variables": 3, "protected": false},
        ])
    );
    assert_eq!(
        report["renamed"],
        serde_json::json!([{
            "file": "config/.env",
            "environment": "dev",
            "from": "DATABASE_URL",
            "to": "CONFIG_DATABASE_URL",
        }])
    );
    assert_eq!(
        report["not_imported"],
        serde_json::json!([{"directory": "apps/web", "reason": "separate_project"}])
    );
    assert_eq!(
        report["gitignore"],
        serde_json::json!([".env", "config/.env"])
    );
    assert_eq!(
        report["deleted"],
        serde_json::json!([".env", "config/.env"])
    );
    assert!(!printed(&run).contains("s3cr3t"), "{}", printed(&run));
}

#[test]
fn json_reports_declined_directories_and_boundaries_sorted() {
    let m = ready();
    m.write(".env", "A=1\n");
    m.write("config/.env", "B=2\n");
    m.write("packages/api/smart-env.toml", "project = \"api\"\n");
    m.write("packages/api/.env", "API=1\n");
    m.write("libs/sdk/.git/HEAD", "ref: refs/heads/main\n");
    m.write("libs/sdk/.env", "SDK=1\n");
    let mut terminal = answering(&[
        ("Import?", "y"),
        ("Import config", "n"),
        ("Delete plaintext", "n"),
    ]);

    let run = m.run(&["init", "--json"], Some(&mut terminal));

    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    assert_eq!(
        json(&run.stdout)["not_imported"],
        serde_json::json!([
            {"directory": "config", "reason": "declined"},
            {"directory": "libs/sdk", "reason": "repository"},
            {"directory": "packages/api", "reason": "project_file"},
        ])
    );
}
