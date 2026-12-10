//! Projects and environments (F03, [[Plany/F03 - Plan wdrożenia]]):
//! isolation, name rules, renaming without touching the AAD, cascade
//! delete and protected environments.

use rusqlite::{Connection, params};
use smart_env_vault::{
    DeviceKey, EnvKind, EnvironmentId, KeyId, NewEnvironment, ProjectId, ProjectInfo,
    RecipientKind, RecoveryKey, Role, SecretError, SecretValue, VarName, Vault, VaultError,
};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

// --- helpers ---

struct Fixture {
    _dir: TempDir,
    path: PathBuf,
    vault: Vault,
    device: DeviceKey,
    project: ProjectId,
    env: EnvironmentId,
}

/// Owner "trawers" with device "laptop", the recovery key, project
/// "payments" with environment "dev".
fn setup() -> Fixture {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let device = DeviceKey::generate();
    let (recovery, _) = RecoveryKey::generate();
    let mut vault = Vault::create(&path).unwrap();
    let account = vault.create_account("trawers").unwrap();
    vault.add_member(account, Role::Owner).unwrap();
    vault
        .add_device(account, "laptop", &device.public(), &device)
        .unwrap();
    vault
        .add_recipient(
            RecipientKind::Recovery,
            "recovery",
            &recovery.public(),
            &device,
        )
        .unwrap();
    let project = vault.create_project("payments").unwrap();
    let env = vault
        .create_environment(project, "dev", EnvKind::Dev)
        .unwrap();
    Fixture {
        _dir: dir,
        path,
        vault,
        device,
        project,
        env,
    }
}

fn name(text: &str) -> VarName {
    VarName::parse(text).unwrap()
}

fn value(text: &str) -> SecretValue {
    SecretValue::new(text.to_owned()).unwrap()
}

fn err<T>(result: Result<T, VaultError>) -> VaultError {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(error) => error,
    }
}

impl Fixture {
    fn set(&mut self, env: EnvironmentId, var: &str, text: &str) {
        self.vault
            .set(env, &name(var), &value(text), &self.device)
            .unwrap();
    }

    fn get(&self, env: EnvironmentId, var: &str) -> Option<String> {
        self.vault
            .get(env, &name(var), &self.device)
            .unwrap()
            .map(|value| value.expose().to_owned())
    }

    fn names(&self, env: EnvironmentId) -> Vec<String> {
        self.vault
            .list(env)
            .unwrap()
            .into_iter()
            .map(|meta| meta.name.as_str().to_owned())
            .collect()
    }

    fn environment(
        &self,
        project: ProjectId,
        env: EnvironmentId,
    ) -> smart_env_vault::EnvironmentInfo {
        self.vault
            .environments(project)
            .unwrap()
            .into_iter()
            .find(|info| info.id == env)
            .expect("environment listed")
    }
}

fn raw(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

/// Every stored ciphertext with what binds it: (table, key_id, version,
/// environment_id or empty, nonce, ciphertext), in a stable order.
/// (table, key_id, version, environment_id or empty, nonce, ciphertext).
type Stored = (String, Vec<u8>, i64, Vec<u8>, Vec<u8>, Vec<u8>);

fn ciphertexts(path: &Path) -> Vec<Stored> {
    let db = raw(path);
    let mut rows = Vec::new();
    let mut statement = db
        .prepare(
            "SELECT key_id, version, environment_id, nonce, ciphertext FROM secrets
              ORDER BY key_id",
        )
        .unwrap();
    rows.extend(
        statement
            .query_map([], |row| {
                Ok((
                    "secrets".to_owned(),
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap),
    );
    let mut statement = db
        .prepare(
            "SELECT key_id, version, nonce, ciphertext FROM secret_versions
              ORDER BY key_id, version",
        )
        .unwrap();
    rows.extend(
        statement
            .query_map([], |row| {
                Ok((
                    "secret_versions".to_owned(),
                    row.get(0)?,
                    row.get(1)?,
                    Vec::new(),
                    row.get(2)?,
                    row.get(3)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap),
    );
    rows
}

/// Rows that belong to `env` in every table that depends on it.
fn rows_of(path: &Path, env: EnvironmentId, keys: &[KeyId]) -> Vec<(&'static str, i64)> {
    let db = raw(path);
    let by_env = |table: &'static str, column: &str| {
        let count: i64 = db
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE {column} = ?1"),
                [env],
                |row| row.get(0),
            )
            .unwrap();
        (table, count)
    };
    let mut counts = vec![
        by_env("environments", "id"),
        by_env("environment_deks", "environment_id"),
        by_env("dek_wraps", "environment_id"),
        by_env("secrets", "environment_id"),
    ];
    for table in ["secret_versions", "secret_events"] {
        let mut total = 0;
        for key in keys {
            let count: i64 = db
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE key_id = ?1"),
                    [key],
                    |row| row.get(0),
                )
                .unwrap();
            total += count;
        }
        counts.push((table, total));
    }
    counts
}

fn nothing(counts: &[(&'static str, i64)]) -> bool {
    counts.iter().all(|(_, count)| *count == 0)
}

fn key_ids(path: &Path, env: EnvironmentId) -> Vec<KeyId> {
    let db = raw(path);
    let mut statement = db
        .prepare("SELECT key_id FROM secrets WHERE environment_id = ?1")
        .unwrap();
    statement
        .query_map([env], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn project_count(path: &Path) -> i64 {
    raw(path)
        .query_row("SELECT count(*) FROM projects", [], |row| row.get(0))
        .unwrap()
}

fn environment_count(path: &Path) -> i64 {
    raw(path)
        .query_row("SELECT count(*) FROM environments", [], |row| row.get(0))
        .unwrap()
}

/// Names that break the rules: 1 to 64 characters `[A-Za-z0-9._-]`,
/// starting with a letter or a digit.
fn invalid_names() -> Vec<String> {
    vec![
        String::new(),
        "x".repeat(65),
        "a/b".into(),
        "a b".into(),
        " a".into(),
        "a\tb".into(),
        "a\u{1b}[31m".into(),
        "-x".into(),
        ".x".into(),
        "_x".into(),
        "a:b".into(),
        "a*b".into(),
        "zażółć".into(),
        "..".into(),
    ]
}

// --- isolation (TDD 1) ---

#[test]
fn two_projects_keep_separate_values_under_the_same_names() {
    let mut f = setup();
    let billing = f.vault.create_project("billing").unwrap();
    let billing_dev = f
        .vault
        .create_environment(billing, "dev", EnvKind::Dev)
        .unwrap();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(billing_dev, "API_KEY", "bill-1");
    f.set(billing_dev, "BILLING_TOKEN", "tok-1");

    assert_eq!(f.get(f.env, "API_KEY").as_deref(), Some("pay-1"));
    assert_eq!(f.get(billing_dev, "API_KEY").as_deref(), Some("bill-1"));
    assert_eq!(f.get(f.env, "BILLING_TOKEN"), None);
    assert_eq!(f.names(f.env), ["API_KEY"]);
    assert_eq!(f.names(billing_dev), ["API_KEY", "BILLING_TOKEN"]);
    let all: Vec<_> = f
        .vault
        .read_all(f.env, &f.device)
        .unwrap()
        .into_iter()
        .map(|(meta, value)| (meta.name.as_str().to_owned(), value.expose().to_owned()))
        .collect();
    assert_eq!(all, [("API_KEY".to_owned(), "pay-1".to_owned())]);
}

#[test]
fn changes_in_one_project_do_not_touch_the_other() {
    let mut f = setup();
    let billing = f.vault.create_project("billing").unwrap();
    let billing_dev = f
        .vault
        .create_environment(billing, "dev", EnvKind::Dev)
        .unwrap();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(billing_dev, "API_KEY", "bill-1");
    let revision = f.vault.revision(billing_dev).unwrap();

    f.set(f.env, "API_KEY", "pay-2");
    f.vault.remove(f.env, &name("API_KEY")).unwrap();

    assert_eq!(f.get(billing_dev, "API_KEY").as_deref(), Some("bill-1"));
    assert_eq!(f.vault.revision(billing_dev).unwrap(), revision);
    assert_eq!(
        f.vault
            .history(billing_dev, &name("API_KEY"))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn ciphertext_of_one_project_does_not_open_in_another() {
    let mut f = setup();
    let billing = f.vault.create_project("billing").unwrap();
    let billing_dev = f
        .vault
        .create_environment(billing, "dev", EnvKind::Dev)
        .unwrap();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(billing_dev, "API_KEY", "bill-1");

    let db = raw(&f.path);
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT nonce, ciphertext FROM secrets WHERE environment_id = ?1",
            [f.env],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    db.execute(
        "UPDATE secrets SET nonce = ?1, ciphertext = ?2 WHERE environment_id = ?3",
        params![nonce, ciphertext, billing_dev],
    )
    .unwrap();

    let error = err(f.vault.get(billing_dev, &name("API_KEY"), &f.device));
    assert!(
        matches!(error, VaultError::Secret(SecretError::Decrypt)),
        "{error:?}"
    );
}

// --- names (TDD 2) ---

#[test]
fn valid_names_are_accepted() {
    let mut f = setup();
    let long = "a".repeat(64);
    for project in [
        "billing",
        "Shop-2",
        "my_app.v2",
        "9lives",
        "x",
        long.as_str(),
    ] {
        f.vault.create_project(project).unwrap();
    }
    for env in ["staging-eu", "qa_1", "v1.2", "Preview", "7", long.as_str()] {
        f.vault
            .create_environment(f.project, env, EnvKind::Custom)
            .unwrap();
    }
}

#[test]
fn invalid_project_names_are_rejected() {
    let mut f = setup();
    for bad in invalid_names() {
        let error = err(f.vault.create_project(&bad));
        assert!(
            matches!(error, VaultError::InvalidName),
            "{bad:?}: {error:?}"
        );
    }
    assert_eq!(project_count(&f.path), 1, "nothing written");
}

#[test]
fn invalid_environment_names_are_rejected() {
    let mut f = setup();
    for bad in invalid_names() {
        let error = err(f.vault.create_environment(f.project, &bad, EnvKind::Custom));
        assert!(
            matches!(error, VaultError::InvalidName),
            "{bad:?}: {error:?}"
        );
    }
    assert_eq!(environment_count(&f.path), 1, "nothing written");
}

#[test]
fn import_project_checks_both_names() {
    let mut f = setup();
    let error = err(f.vault.import_project(
        "my shop",
        &[NewEnvironment {
            name: "dev",
            kind: EnvKind::Dev,
            entries: &[],
        }],
    ));
    assert!(matches!(error, VaultError::InvalidName), "{error:?}");

    let error = err(f.vault.import_project(
        "shop",
        &[
            NewEnvironment {
                name: "dev",
                kind: EnvKind::Dev,
                entries: &[(name("A"), value("a"))],
            },
            NewEnvironment {
                name: "pre/prod",
                kind: EnvKind::Custom,
                entries: &[],
            },
        ],
    ));
    assert!(matches!(error, VaultError::InvalidName), "{error:?}");
    assert_eq!(project_count(&f.path), 1, "nothing written");
    assert_eq!(environment_count(&f.path), 1, "nothing written");
}

#[test]
fn project_names_are_unique_ignoring_case() {
    let mut f = setup();
    for taken in ["Payments", "PAYMENTS"] {
        let error = err(f.vault.create_project(taken));
        assert!(
            matches!(error, VaultError::ProjectNameTaken),
            "{taken}: {error:?}"
        );
    }
    let error = err(f.vault.import_project("payMents", &[]));
    assert!(matches!(error, VaultError::ProjectNameTaken), "{error:?}");
    assert_eq!(project_count(&f.path), 1);
}

#[test]
fn environment_names_are_unique_ignoring_case() {
    let mut f = setup();
    let error = err(f.vault.create_environment(f.project, "DEV", EnvKind::Dev));
    assert!(
        matches!(error, VaultError::EnvironmentNameTaken),
        "{error:?}"
    );

    let error = err(f.vault.import_project(
        "shop",
        &[
            NewEnvironment {
                name: "dev",
                kind: EnvKind::Dev,
                entries: &[],
            },
            NewEnvironment {
                name: "Dev",
                kind: EnvKind::Dev,
                entries: &[],
            },
        ],
    ));
    assert!(
        matches!(error, VaultError::EnvironmentNameTaken),
        "{error:?}"
    );
    assert_eq!(environment_count(&f.path), 1);
}

#[test]
fn the_same_environment_name_in_two_projects_is_fine() {
    let mut f = setup();
    let billing = f.vault.create_project("billing").unwrap();
    f.vault
        .create_environment(billing, "DEV", EnvKind::Dev)
        .unwrap();
}

// --- renaming (TDD 5) ---

#[test]
fn renaming_a_project_keeps_ids_ciphertexts_and_values() {
    let mut f = setup();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(f.env, "API_KEY", "pay-2");
    let before = ciphertexts(&f.path);
    let environments = f.vault.environments(f.project).unwrap();

    f.vault.rename_project(f.project, "shop").unwrap();

    assert_eq!(f.vault.project_name(f.project).unwrap(), "shop");
    assert_eq!(f.vault.find_project("shop").unwrap(), Some(f.project));
    assert_eq!(f.vault.find_project("payments").unwrap(), None);
    assert_eq!(f.vault.environments(f.project).unwrap(), environments);
    assert_eq!(ciphertexts(&f.path), before, "nothing re-encrypted");
    assert_eq!(f.get(f.env, "API_KEY").as_deref(), Some("pay-2"));
    let history = f.vault.history(f.env, &name("API_KEY")).unwrap();
    assert_eq!(history.len(), 2);
}

#[test]
fn renaming_an_environment_keeps_ids_ciphertexts_history_and_revision() {
    let mut f = setup();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(f.env, "API_KEY", "pay-2");
    f.vault
        .rename(f.env, &name("API_KEY"), &name("STRIPE_KEY"))
        .unwrap();
    let before = ciphertexts(&f.path);
    let revision = f.vault.revision(f.env).unwrap();
    let timeline = f.vault.timeline(f.env, &name("STRIPE_KEY")).unwrap();

    f.vault.rename_environment(f.env, "development").unwrap();

    let info = f.environment(f.project, f.env);
    assert_eq!(info.name, "development");
    assert_eq!(info.kind, EnvKind::Dev, "classification stays");
    assert_eq!(ciphertexts(&f.path), before, "nothing re-encrypted");
    assert_eq!(f.vault.revision(f.env).unwrap(), revision);
    assert_eq!(
        f.vault.timeline(f.env, &name("STRIPE_KEY")).unwrap(),
        timeline
    );
    assert_eq!(f.get(f.env, "STRIPE_KEY").as_deref(), Some("pay-2"));
}

#[test]
fn an_old_environment_name_can_be_used_again() {
    let mut f = setup();
    f.vault.rename_environment(f.env, "development").unwrap();
    let dev = f
        .vault
        .create_environment(f.project, "dev", EnvKind::Dev)
        .unwrap();
    assert_ne!(dev, f.env);
}

#[test]
fn renaming_checks_rules_and_collisions() {
    let mut f = setup();
    f.vault.create_project("billing").unwrap();
    f.vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();

    let error = err(f.vault.rename_project(f.project, "my shop"));
    assert!(matches!(error, VaultError::InvalidName), "{error:?}");
    let error = err(f.vault.rename_project(f.project, "Billing"));
    assert!(matches!(error, VaultError::ProjectNameTaken), "{error:?}");
    let error = err(f.vault.rename_environment(f.env, "pre/prod"));
    assert!(matches!(error, VaultError::InvalidName), "{error:?}");
    let error = err(f.vault.rename_environment(f.env, "STAGING"));
    assert!(
        matches!(error, VaultError::EnvironmentNameTaken),
        "{error:?}"
    );

    assert_eq!(f.vault.project_name(f.project).unwrap(), "payments");
    assert_eq!(f.environment(f.project, f.env).name, "dev");
}

#[test]
fn renaming_to_another_case_of_its_own_name_is_allowed() {
    let mut f = setup();
    f.vault.rename_project(f.project, "Payments").unwrap();
    f.vault.rename_environment(f.env, "Dev").unwrap();
    assert_eq!(f.vault.project_name(f.project).unwrap(), "Payments");
    assert_eq!(f.environment(f.project, f.env).name, "Dev");
}

#[test]
fn renaming_unknown_objects_is_not_found() {
    let mut f = setup();
    let error = err(f.vault.rename_project(ProjectId::new(), "shop"));
    assert!(matches!(error, VaultError::ProjectNotFound), "{error:?}");
    let error = err(f.vault.rename_environment(EnvironmentId::new(), "qa"));
    assert!(
        matches!(error, VaultError::EnvironmentNotFound),
        "{error:?}"
    );
}

// --- cascade delete (TDD 3) ---

#[test]
fn removing_an_environment_deletes_everything_it_owned() {
    let mut f = setup();
    let staging = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(f.env, "API_KEY", "pay-2");
    f.vault
        .rename(f.env, &name("API_KEY"), &name("STRIPE_KEY"))
        .unwrap();
    f.set(f.env, "OLD", "x");
    f.vault.remove(f.env, &name("OLD")).unwrap();
    f.set(staging, "API_KEY", "stg-1");
    let keys = key_ids(&f.path, f.env);
    assert_eq!(keys.len(), 2);
    assert!(!nothing(&rows_of(&f.path, f.env, &keys)));

    f.vault.remove_environment(f.env).unwrap();

    let left = rows_of(&f.path, f.env, &keys);
    assert!(nothing(&left), "{left:?}");
    let error = err(f.vault.get(f.env, &name("STRIPE_KEY"), &f.device));
    assert!(
        matches!(error, VaultError::EnvironmentNotFound),
        "{error:?}"
    );
    let names: Vec<_> = f
        .vault
        .environments(f.project)
        .unwrap()
        .into_iter()
        .map(|info| info.name)
        .collect();
    assert_eq!(names, ["staging"]);
    assert_eq!(f.get(staging, "API_KEY").as_deref(), Some("stg-1"));
}

#[test]
fn removing_a_project_deletes_its_environments_and_their_data() {
    let mut f = setup();
    let prod = f
        .vault
        .create_environment(f.project, "prod", EnvKind::Prod)
        .unwrap();
    let billing = f.vault.create_project("billing").unwrap();
    let billing_dev = f
        .vault
        .create_environment(billing, "dev", EnvKind::Dev)
        .unwrap();
    f.set(f.env, "API_KEY", "pay-1");
    f.set(f.env, "API_KEY", "pay-2");
    f.set(prod, "API_KEY", "prod-1");
    f.set(billing_dev, "API_KEY", "bill-1");
    let dev_keys = key_ids(&f.path, f.env);
    let prod_keys = key_ids(&f.path, prod);

    f.vault.remove_project(f.project).unwrap();

    let left = rows_of(&f.path, f.env, &dev_keys);
    assert!(nothing(&left), "{left:?}");
    let left = rows_of(&f.path, prod, &prod_keys);
    assert!(nothing(&left), "{left:?}");
    assert_eq!(project_count(&f.path), 1);
    assert_eq!(f.vault.find_project("payments").unwrap(), None);
    let error = err(f.vault.environments(f.project));
    assert!(matches!(error, VaultError::ProjectNotFound), "{error:?}");
    assert_eq!(f.get(billing_dev, "API_KEY").as_deref(), Some("bill-1"));
}

#[test]
fn a_removed_project_name_can_be_used_again() {
    let mut f = setup();
    f.set(f.env, "API_KEY", "pay-1");
    f.vault.remove_project(f.project).unwrap();

    let project = f.vault.create_project("payments").unwrap();
    let dev = f
        .vault
        .create_environment(project, "dev", EnvKind::Dev)
        .unwrap();
    f.set(dev, "API_KEY", "new");
    assert_eq!(f.get(dev, "API_KEY").as_deref(), Some("new"));
    assert_eq!(f.vault.members().unwrap().len(), 1, "members stay");
    assert_eq!(f.vault.recipients().unwrap().len(), 2, "recipients stay");
}

#[test]
fn removing_unknown_objects_is_not_found() {
    let mut f = setup();
    let error = err(f.vault.remove_project(ProjectId::new()));
    assert!(matches!(error, VaultError::ProjectNotFound), "{error:?}");
    let error = err(f.vault.remove_environment(EnvironmentId::new()));
    assert!(
        matches!(error, VaultError::EnvironmentNotFound),
        "{error:?}"
    );
    assert_eq!(project_count(&f.path), 1);
    assert_eq!(environment_count(&f.path), 1);
}

// --- protected environments (TDD 4) ---

#[test]
fn prod_environments_start_protected() {
    let mut f = setup();
    let staging = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();
    let prod = f
        .vault
        .create_environment(f.project, "prod", EnvKind::Prod)
        .unwrap();
    let qa = f
        .vault
        .create_environment(f.project, "qa", EnvKind::Custom)
        .unwrap();

    assert!(!f.environment(f.project, f.env).protected);
    assert!(!f.environment(f.project, staging).protected);
    assert!(f.environment(f.project, prod).protected);
    assert!(!f.environment(f.project, qa).protected);
}

#[test]
fn import_project_protects_prod_environments() {
    let mut f = setup();
    let (project, envs) = f
        .vault
        .import_project(
            "shop",
            &[
                NewEnvironment {
                    name: "dev",
                    kind: EnvKind::Dev,
                    entries: &[(name("A"), value("a"))],
                },
                NewEnvironment {
                    name: "prod",
                    kind: EnvKind::Prod,
                    entries: &[(name("A"), value("p"))],
                },
            ],
        )
        .unwrap();
    assert!(!f.environment(project, envs[0]).protected);
    assert!(f.environment(project, envs[1]).protected);
}

#[test]
fn protection_follows_the_kind_not_the_name() {
    let mut f = setup();
    let production = f
        .vault
        .create_environment(f.project, "production", EnvKind::Prod)
        .unwrap();
    let prod = f
        .vault
        .create_environment(f.project, "prod", EnvKind::Custom)
        .unwrap();
    assert!(f.environment(f.project, production).protected);
    assert!(!f.environment(f.project, prod).protected);
}

#[test]
fn set_protected_turns_protection_on_and_off() {
    let mut f = setup();
    f.set(f.env, "API_KEY", "pay-1");

    f.vault.set_protected(f.env, true).unwrap();
    assert!(f.environment(f.project, f.env).protected);
    f.vault.set_protected(f.env, true).unwrap();
    assert!(f.environment(f.project, f.env).protected, "idempotent");

    f.vault.set_protected(f.env, false).unwrap();
    assert!(!f.environment(f.project, f.env).protected);
    assert_eq!(f.get(f.env, "API_KEY").as_deref(), Some("pay-1"));
}

#[test]
fn set_protected_of_unknown_environment_is_not_found() {
    let mut f = setup();
    let error = err(f.vault.set_protected(EnvironmentId::new(), true));
    assert!(
        matches!(error, VaultError::EnvironmentNotFound),
        "{error:?}"
    );
}

// --- listing projects ---

#[test]
fn projects_are_listed_by_name() {
    let mut f = setup();
    let billing = f.vault.create_project("billing").unwrap();
    let ads = f.vault.create_project("ads").unwrap();
    assert_eq!(
        f.vault.projects().unwrap(),
        vec![
            ProjectInfo {
                id: ads,
                name: "ads".into()
            },
            ProjectInfo {
                id: billing,
                name: "billing".into()
            },
            ProjectInfo {
                id: f.project,
                name: "payments".into()
            },
        ]
    );
}

#[test]
fn an_empty_vault_has_no_projects() {
    let dir = TempDir::new().unwrap();
    let vault = Vault::create(&dir.path().join("vault.db")).unwrap();
    assert_eq!(vault.projects().unwrap(), vec![]);
}
