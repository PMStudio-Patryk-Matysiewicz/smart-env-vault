use smart_env_vault::DataPaths;
use tempfile::TempDir;

#[test]
fn initialize_should_create_directory_and_both_databases() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("data").join("smart-env");
    let paths = DataPaths::from_root(&root);

    let (_vault, _state) = paths.initialize().unwrap();

    assert!(paths.vault_db().exists());
    assert!(paths.state_db().exists());
}

#[test]
fn initialize_should_open_existing_databases_without_replacing_them() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let (vault, _state) = paths.initialize().unwrap();
    let vault_id = vault.id();

    let (reopened, _state) = paths.initialize().unwrap();

    assert_eq!(reopened.id(), vault_id);
}

#[test]
fn from_root_should_return_vault_and_state_paths_below_directory() {
    let root = std::env::temp_dir().join("smart-env-test");
    let paths = DataPaths::from_root(&root);

    assert_eq!(paths.directory(), root);
    assert_eq!(paths.vault_db(), root.join("vault.db"));
    assert_eq!(paths.state_db(), root.join("state.db"));
}

#[test]
fn key_file_should_be_below_directory() {
    let root = std::env::temp_dir().join("smart-env-test");
    let paths = DataPaths::from_root(&root);

    assert_eq!(paths.key_file(), root.join("device.key"));
}

#[cfg(unix)]
#[test]
fn initialize_should_set_directory_permissions_to_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let root = temp.path().join("data").join("smart-env");
    let paths = DataPaths::from_root(&root);

    let _ = paths.initialize().unwrap();
    let mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;

    assert_eq!(mode, 0o700);
}

// --- state: shell hook trust (allow / deny) ---

use smart_env_vault::{DataPathsError, ProjectId, TrustDecision};
use std::path::Path;

fn allowed(byte: u8) -> TrustDecision {
    TrustDecision::Allowed {
        file_hash: [byte; 32],
        project_id: "0b9e6d3c-5f1a-4c8e-9d2b-7a6e1f3c8b40"
            .parse::<ProjectId>()
            .unwrap(),
    }
}

/// A state database as `setup` wrote it before schema 2: version only.
fn state_v1(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
}

#[test]
fn state_creates_a_missing_state_database() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));

    let state = paths.state().unwrap();

    assert!(paths.state_db().exists());
    assert_eq!(state.trust(Path::new("/code/payments")).unwrap(), None);
}

#[test]
fn trust_decisions_are_stored_per_directory_and_replaced() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let state = paths.state().unwrap();
    let payments = Path::new("/code/payments");
    let billing = Path::new("/code/billing");

    state.set_trust(payments, &allowed(1)).unwrap();
    state.set_trust(billing, &TrustDecision::Denied).unwrap();
    assert_eq!(state.trust(payments).unwrap(), Some(allowed(1)));
    assert_eq!(state.trust(billing).unwrap(), Some(TrustDecision::Denied));

    state.set_trust(payments, &allowed(2)).unwrap();
    state.set_trust(billing, &allowed(3)).unwrap();
    let reopened = paths.state().unwrap();
    assert_eq!(reopened.trust(payments).unwrap(), Some(allowed(2)));
    assert_eq!(reopened.trust(billing).unwrap(), Some(allowed(3)));

    state.set_trust(payments, &TrustDecision::Denied).unwrap();
    assert_eq!(state.trust(payments).unwrap(), Some(TrustDecision::Denied));
    assert_eq!(state.trust(Path::new("/code")).unwrap(), None);
}

#[test]
fn paths_are_compared_exactly() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    state
        .set_trust(Path::new("/code/payments"), &allowed(1))
        .unwrap();

    for other in ["/code/payments/", "/code/Payments", "/code/payments/src"] {
        assert_eq!(state.trust(Path::new(other)).unwrap(), None, "{other}");
    }
}

#[test]
fn state_schema_1_is_upgraded_in_place() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    state_v1(paths.state_db());

    let state = paths.state().unwrap();
    state
        .set_trust(Path::new("/code/payments"), &allowed(1))
        .unwrap();

    assert_eq!(
        state.trust(Path::new("/code/payments")).unwrap(),
        Some(allowed(1))
    );
    // initialize (setup) opens the upgraded file too.
    paths.initialize().unwrap();
}

#[test]
fn state_from_a_newer_version_is_refused() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    state_v1(paths.state_db());
    rusqlite::Connection::open(paths.state_db())
        .unwrap()
        .pragma_update(None, "user_version", 99)
        .unwrap();

    assert!(matches!(
        paths.state(),
        Err(DataPathsError::UnsupportedState)
    ));
}

// --- state: consent for reserved names (allow --var) ---

use smart_env_vault::{EnvironmentId, KeyId, VarConsent, VarName};

fn var(name: &str) -> VarName {
    VarName::parse(name).unwrap()
}

#[test]
fn var_consent_is_stored_per_environment_and_name() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    let (dev, prod) = (EnvironmentId::new(), EnvironmentId::new());
    let consent = VarConsent {
        key_id: KeyId::new(),
        version: 3,
    };

    assert_eq!(state.var_consent(dev, &var("NODE_OPTIONS")).unwrap(), None);
    state
        .set_var_consent(dev, &var("NODE_OPTIONS"), &consent)
        .unwrap();

    assert_eq!(
        state.var_consent(dev, &var("NODE_OPTIONS")).unwrap(),
        Some(consent)
    );
    assert_eq!(state.var_consent(prod, &var("NODE_OPTIONS")).unwrap(), None);
    assert_eq!(state.var_consent(dev, &var("PATH")).unwrap(), None);
}

#[test]
fn var_consent_is_replaced_and_removed() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let state = paths.state().unwrap();
    let env = EnvironmentId::new();
    let name = var("NODE_OPTIONS");
    let key_id = KeyId::new();

    state
        .set_var_consent(env, &name, &VarConsent { key_id, version: 1 })
        .unwrap();
    state
        .set_var_consent(env, &name, &VarConsent { key_id, version: 2 })
        .unwrap();
    assert_eq!(
        paths.state().unwrap().var_consent(env, &name).unwrap(),
        Some(VarConsent { key_id, version: 2 })
    );

    assert!(state.remove_var_consent(env, &name).unwrap());
    assert_eq!(state.var_consent(env, &name).unwrap(), None);
    assert!(!state.remove_var_consent(env, &name).unwrap());
}

#[test]
fn state_schema_1_is_upgraded_to_hold_var_consent() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    state_v1(paths.state_db());

    let state = paths.state().unwrap();
    let env = EnvironmentId::new();
    let consent = VarConsent {
        key_id: KeyId::new(),
        version: 1,
    };
    state.set_var_consent(env, &var("PATH"), &consent).unwrap();
    assert_eq!(state.var_consent(env, &var("PATH")).unwrap(), Some(consent));
}

#[test]
fn state_schema_2_is_upgraded_keeping_directory_decisions() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    std::fs::create_dir_all(paths.directory()).unwrap();
    {
        // Schema 2 as the allow / deny item wrote it.
        let conn = rusqlite::Connection::open(paths.state_db()).unwrap();
        conn.execute_batch(
            "CREATE TABLE trust (
                path BLOB PRIMARY KEY,
                decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
                file_hash BLOB CHECK (file_hash IS NULL OR length(file_hash) = 32),
                project_id TEXT,
                decided_at INTEGER NOT NULL,
                CHECK ((decision = 'allow') = (file_hash IS NOT NULL AND project_id IS NOT NULL))
            ) STRICT;
            INSERT INTO trust (path, decision, decided_at) VALUES (CAST('/code/x' AS BLOB), 'deny', 0);
            PRAGMA user_version = 2;",
        )
        .unwrap();
    }

    let state = paths.state().unwrap();

    assert_eq!(
        state.trust(Path::new("/code/x")).unwrap(),
        Some(TrustDecision::Denied)
    );
    let env = EnvironmentId::new();
    assert_eq!(state.var_consent(env, &var("PATH")).unwrap(), None);
}

// --- state: settings ---

#[test]
fn auto_activate_is_on_by_default_and_can_be_turned_off() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let state = paths.state().unwrap();

    assert!(state.auto_activate().unwrap());
    state.set_auto_activate(false).unwrap();
    assert!(!paths.state().unwrap().auto_activate().unwrap());
    state.set_auto_activate(true).unwrap();
    assert!(state.auto_activate().unwrap());
}

#[test]
fn state_schema_3_is_upgraded_keeping_var_consent() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let env = EnvironmentId::new();
    let key_id = KeyId::new();
    {
        // Schema 3 as the allow --var item wrote it.
        state_v1(paths.state_db());
        let state = paths.state().unwrap();
        state
            .set_var_consent(env, &var("PATH"), &VarConsent { key_id, version: 2 })
            .unwrap();
        drop(state);
        let conn = rusqlite::Connection::open(paths.state_db()).unwrap();
        conn.execute_batch(
            "DROP TABLE IF EXISTS settings; DROP TABLE IF EXISTS env_choice;
             DROP TABLE IF EXISTS sync_sent; DROP TABLE IF EXISTS audit;
             PRAGMA user_version = 3;",
        )
        .unwrap();
    }

    let state = paths.state().unwrap();

    assert_eq!(
        state.var_consent(env, &var("PATH")).unwrap(),
        Some(VarConsent { key_id, version: 2 })
    );
    assert!(state.auto_activate().unwrap());
    state.set_auto_activate(false).unwrap();
}

// --- state: environment chosen with `use` (F03) ---

#[test]
fn the_chosen_environment_is_stored_per_directory_and_project() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let state = paths.state().unwrap();
    let (payments, billing) = (ProjectId::new(), ProjectId::new());
    let (staging, billing_qa) = (EnvironmentId::new(), EnvironmentId::new());
    let here = Path::new("/code/payments");
    let there = Path::new("/code/billing");

    assert_eq!(state.chosen_environment(here, payments).unwrap(), None);
    state
        .set_chosen_environment(here, payments, staging)
        .unwrap();
    state
        .set_chosen_environment(there, billing, billing_qa)
        .unwrap();

    let state = paths.state().unwrap();
    assert_eq!(
        state.chosen_environment(here, payments).unwrap(),
        Some(staging)
    );
    assert_eq!(
        state.chosen_environment(there, billing).unwrap(),
        Some(billing_qa)
    );
    assert_eq!(
        state
            .chosen_environment(Path::new("/code/payments/src"), payments)
            .unwrap(),
        None,
        "keyed by the exact project directory"
    );
}

#[test]
fn a_choice_made_for_another_project_does_not_count() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    let here = Path::new("/code/payments");
    state
        .set_chosen_environment(here, ProjectId::new(), EnvironmentId::new())
        .unwrap();

    assert_eq!(
        state.chosen_environment(here, ProjectId::new()).unwrap(),
        None
    );
}

#[test]
fn the_chosen_environment_is_replaced_and_cleared() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    let project = ProjectId::new();
    let (staging, qa) = (EnvironmentId::new(), EnvironmentId::new());
    let here = Path::new("/code/payments");

    state
        .set_chosen_environment(here, project, staging)
        .unwrap();
    state.set_chosen_environment(here, project, qa).unwrap();
    assert_eq!(state.chosen_environment(here, project).unwrap(), Some(qa));

    assert!(state.clear_chosen_environment(here).unwrap());
    assert_eq!(state.chosen_environment(here, project).unwrap(), None);
    assert!(!state.clear_chosen_environment(here).unwrap());
}

#[test]
fn forgetting_an_environment_drops_its_choices_and_consents() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    let project = ProjectId::new();
    let (gone, kept) = (EnvironmentId::new(), EnvironmentId::new());
    let consent = VarConsent {
        key_id: KeyId::new(),
        version: 1,
    };
    let (a, b) = (Path::new("/code/a"), Path::new("/code/b"));
    state.set_chosen_environment(a, project, gone).unwrap();
    state.set_chosen_environment(b, project, kept).unwrap();
    state.set_var_consent(gone, &var("PATH"), &consent).unwrap();
    state.set_var_consent(kept, &var("PATH"), &consent).unwrap();

    state.forget_environment(gone).unwrap();

    assert_eq!(state.chosen_environment(a, project).unwrap(), None);
    assert_eq!(state.chosen_environment(b, project).unwrap(), Some(kept));
    assert_eq!(state.var_consent(gone, &var("PATH")).unwrap(), None);
    assert_eq!(
        state.var_consent(kept, &var("PATH")).unwrap(),
        Some(consent)
    );
}

#[test]
fn state_schema_4_is_upgraded_keeping_settings_and_trust() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let here = Path::new("/code/payments");
    {
        // Schema 4 as the auto-activate item wrote it.
        state_v1(paths.state_db());
        let state = paths.state().unwrap();
        state.set_auto_activate(false).unwrap();
        state.set_trust(here, &allowed(7)).unwrap();
        drop(state);
        let conn = rusqlite::Connection::open(paths.state_db()).unwrap();
        conn.execute_batch(
            "DROP TABLE IF EXISTS env_choice; DROP TABLE IF EXISTS sync_sent; DROP TABLE IF EXISTS audit;
             PRAGMA user_version = 4;",
        )
        .unwrap();
    }

    let state = paths.state().unwrap();

    assert!(!state.auto_activate().unwrap());
    assert_eq!(state.trust(here).unwrap(), Some(allowed(7)));
    let (project, env) = (ProjectId::new(), EnvironmentId::new());
    state.set_chosen_environment(here, project, env).unwrap();
    assert_eq!(state.chosen_environment(here, project).unwrap(), Some(env));
}

// --- state: what `sync` sent (F12) ---

use smart_env_vault::{SentSecret, SyncDestination};

fn github(repository: &str, environment: Option<&str>) -> SyncDestination {
    SyncDestination {
        provider: "github".to_owned(),
        repository: repository.to_owned(),
        environment: environment.map(str::to_owned),
    }
}

fn sent(name: &str, version: u32) -> SentSecret {
    SentSecret {
        name: var(name),
        key_id: KeyId::new(),
        version,
    }
}

#[test]
fn sent_secrets_are_kept_per_destination_sorted_by_name() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let state = paths.state().unwrap();
    let staging = github("firma/payments", Some("staging"));
    let others = [
        github("firma/payments", Some("production")),
        github("firma/payments", None),
        github("firma/billing", Some("staging")),
        SyncDestination {
            provider: "vercel".to_owned(),
            ..staging.clone()
        },
    ];
    let (b, a) = (sent("B", 1), sent("A", 3));

    assert_eq!(state.sent(&staging).unwrap(), []);
    state.record_sent(&staging, &b).unwrap();
    state.record_sent(&staging, &a).unwrap();

    assert_eq!(paths.state().unwrap().sent(&staging).unwrap(), [a, b]);
    for other in others {
        assert_eq!(state.sent(&other).unwrap(), [], "{other:?}");
    }
}

#[test]
fn secrets_of_the_whole_repository_are_kept_apart_and_replaced() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    let repository = github("firma/payments", None);
    let (first, second) = (sent("A", 1), sent("A", 2));

    state.record_sent(&repository, &first).unwrap();
    state.record_sent(&repository, &second).unwrap();

    assert_eq!(state.sent(&repository).unwrap(), [second]);
    assert_eq!(
        state
            .sent(&github("firma/payments", Some("staging")))
            .unwrap(),
        []
    );
}

#[test]
fn forgetting_a_sent_secret_touches_only_that_one() {
    let temp = TempDir::new().unwrap();
    let state = DataPaths::from_root(temp.path().join("smart-env"))
        .state()
        .unwrap();
    let staging = github("firma/payments", Some("staging"));
    let production = github("firma/payments", Some("production"));
    let (a, b) = (sent("A", 1), sent("B", 1));
    state.record_sent(&staging, &a).unwrap();
    state.record_sent(&staging, &b).unwrap();
    state.record_sent(&production, &a).unwrap();

    assert!(state.forget_sent(&staging, &var("A")).unwrap());
    assert!(!state.forget_sent(&staging, &var("A")).unwrap());

    assert_eq!(state.sent(&staging).unwrap(), [b]);
    assert_eq!(state.sent(&production).unwrap(), [a]);
}

#[test]
fn state_schema_5_is_upgraded_keeping_the_chosen_environment() {
    let temp = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temp.path().join("smart-env"));
    let (project, env) = (ProjectId::new(), EnvironmentId::new());
    let here = Path::new("/code/payments");
    {
        // Schema 5 as the `use` item wrote it.
        let state = paths.state().unwrap();
        state.set_chosen_environment(here, project, env).unwrap();
        drop(state);
        rusqlite::Connection::open(paths.state_db())
            .unwrap()
            .execute_batch(
                "DROP TABLE IF EXISTS sync_sent; DROP TABLE IF EXISTS audit;
             PRAGMA user_version = 5;",
            )
            .unwrap();
    }

    let state = paths.state().unwrap();

    let destination = github("firma/payments", None);
    let a = sent("A", 1);
    state.record_sent(&destination, &a).unwrap();
    assert_eq!(state.sent(&destination).unwrap(), [a]);
    assert_eq!(state.chosen_environment(here, project).unwrap(), Some(env));
}
