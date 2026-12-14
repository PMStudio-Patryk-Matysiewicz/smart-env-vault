use rusqlite::{Connection, params};
use smart_env_vault::{
    Access, AccountId, Dek, DeviceKey, EnvKind, EnvironmentId, EnvironmentInfo, Event,
    HISTORY_LIMIT, HistoryEntry, Inject, KeyError, Member, NewEnvironment, Operation, ProjectId,
    PublicKey, Recipient, RecipientId, RecipientKind, RecoveryKey, Role, SecretError, SecretMeta,
    SecretValue, SetOutcome, Timeline, Undone, Unwrapper, VarName, Vault, VaultError, WrappedDek,
};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    path: PathBuf,
    vault: Vault,
    project: ProjectId,
    env: EnvironmentId,
    device: DeviceKey,
    recovery: RecoveryKey,
    account: AccountId,
    device_id: RecipientId,
    recovery_id: RecipientId,
}

/// Vault with owner account "trawers", its device "laptop", recipient
/// "recovery", project "payments" and environment "dev".
fn setup() -> Fixture {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let device = DeviceKey::generate();
    let (recovery, _) = RecoveryKey::generate();
    let mut vault = Vault::create(&path).unwrap();
    let account = vault.create_account("trawers").unwrap();
    vault.add_member(account, Role::Owner).unwrap();
    let device_id = vault
        .add_device(account, "laptop", &device.public(), &device)
        .unwrap();
    let recovery_id = vault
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
        dir,
        path,
        vault,
        project,
        env,
        device,
        recovery,
        account,
        device_id,
        recovery_id,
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

/// Direct access to the database file, bypassing `Vault` (simulates an attacker with disk access).
fn raw(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

/// (key_id, nonce, ciphertext) of every secret, ordered by key_id.
fn rows(path: &Path) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let db = raw(path);
    let mut statement = db
        .prepare("SELECT key_id, nonce, ciphertext FROM secrets ORDER BY key_id")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// (nonce, ciphertext) of a secret identified by environment and name.
fn sealed(path: &Path, env: EnvironmentId, var: &str) -> (Vec<u8>, Vec<u8>) {
    raw(path)
        .query_row(
            "SELECT nonce, ciphertext FROM secrets WHERE environment_id = ?1 AND name = ?2",
            params![&env, var],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

fn reseal(path: &Path, env: EnvironmentId, var: &str, (nonce, ciphertext): &(Vec<u8>, Vec<u8>)) {
    raw(path)
        .execute(
            "UPDATE secrets SET nonce = ?3, ciphertext = ?4 WHERE environment_id = ?1 AND name = ?2",
            params![&env, var, nonce, ciphertext],
        )
        .unwrap();
}

// --- Vault lifecycle -------------------------------------------------------

#[cfg(unix)]
#[test]
fn create_makes_file_readable_only_by_owner() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = setup();
    let mode = std::fs::metadata(&fixture.path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn create_refuses_existing_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    std::fs::write(&path, "keep").unwrap();
    assert!(matches!(
        err(Vault::create(&path)),
        VaultError::AlreadyExists
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
}

#[test]
fn open_returns_same_vault_id() {
    let fixture = setup();
    let id = fixture.vault.id();
    drop(fixture.vault);
    assert_eq!(Vault::open(&fixture.path).unwrap().id(), id);
}

#[test]
fn open_missing_path_fails_without_creating_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("missing.db");
    assert!(Vault::open(&path).is_err());
    assert!(!path.exists());
}

#[test]
fn open_rejects_non_vault_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    std::fs::write(&path, "hello").unwrap();
    assert!(matches!(
        err(Vault::open(&path)),
        VaultError::UnsupportedSchema
    ));
}

#[test]
fn environment_in_unknown_project_is_not_found() {
    let mut fixture = setup();
    let result = fixture
        .vault
        .create_environment(ProjectId::new(), "dev", EnvKind::Dev);
    assert!(matches!(err(result), VaultError::ProjectNotFound));
}

#[test]
fn duplicate_environment_name_is_taken() {
    let mut fixture = setup();
    let result = fixture
        .vault
        .create_environment(fixture.project, "dev", EnvKind::Dev);
    assert!(matches!(err(result), VaultError::EnvironmentNameTaken));
}

// --- Secrets ---------------------------------------------------------------

#[test]
fn set_then_get_round_trips() {
    let mut f = setup();
    let big = "x".repeat(65_536);
    for (var, text) in [
        ("URL", "postgres://u:p@h/db"),
        ("UNICODE", "zażółć 🔑"),
        ("EMPTY", ""),
        ("BIG", big.as_str()),
    ] {
        f.vault
            .set(f.env, &name(var), &value(text), &f.device)
            .unwrap();
        let back = f.vault.get(f.env, &name(var), &f.device).unwrap().unwrap();
        assert_eq!(back.expose(), text, "{var}");
    }
}

#[test]
fn get_missing_returns_none() {
    let f = setup();
    assert!(
        f.vault
            .get(f.env, &name("NOPE"), &f.device)
            .unwrap()
            .is_none()
    );
}

#[test]
fn overwrite_keeps_key_id_and_changes_nonce() {
    let mut f = setup();
    let first = f
        .vault
        .set(f.env, &name("A"), &value("v"), &f.device)
        .unwrap();
    let before = sealed(&f.path, f.env, "A");
    let second = f
        .vault
        .set(f.env, &name("A"), &value("v"), &f.device)
        .unwrap();
    let after = sealed(&f.path, f.env, "A");
    assert_eq!(first.key_id, second.key_id);
    assert_ne!(before.0, after.0);
    assert_ne!(before.1, after.1);
}

#[test]
fn recovery_key_reads_what_device_wrote() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("A"), &value("v"), &f.device)
        .unwrap();
    let back = f
        .vault
        .get(f.env, &name("A"), &f.recovery)
        .unwrap()
        .unwrap();
    assert_eq!(back.expose(), "v");
}

#[test]
fn wrong_key_cannot_read() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("A"), &value("v"), &f.device)
        .unwrap();
    let result = f.vault.get(f.env, &name("A"), &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
}

#[test]
fn wrong_key_write_changes_nothing() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("A"), &value("v"), &f.device)
        .unwrap();
    let before = rows(&f.path);
    let intruder = DeviceKey::generate();

    for var in ["A", "NEW"] {
        let result = f.vault.set(f.env, &name(var), &value("evil"), &intruder);
        assert!(
            matches!(err(result), VaultError::Key(KeyError::Unwrap)),
            "{var}"
        );
    }
    assert_eq!(rows(&f.path), before);
}

#[test]
fn ciphertext_swapped_between_keys_fails() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("A"), &value("a"), &f.device)
        .unwrap();
    f.vault
        .set(f.env, &name("B"), &value("b"), &f.device)
        .unwrap();
    let (a, b) = (sealed(&f.path, f.env, "A"), sealed(&f.path, f.env, "B"));
    reseal(&f.path, f.env, "A", &b);
    reseal(&f.path, f.env, "B", &a);

    let result = f.vault.get(f.env, &name("A"), &f.device);
    assert!(matches!(
        err(result),
        VaultError::Secret(SecretError::Decrypt)
    ));
}

#[test]
fn ciphertext_moved_to_other_environment_fails() {
    let mut f = setup();
    let staging = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();
    f.vault
        .set(f.env, &name("A"), &value("dev"), &f.device)
        .unwrap();
    f.vault
        .set(staging, &name("A"), &value("staging"), &f.device)
        .unwrap();
    reseal(&f.path, staging, "A", &sealed(&f.path, f.env, "A"));

    let result = f.vault.get(staging, &name("A"), &f.device);
    assert!(matches!(
        err(result),
        VaultError::Secret(SecretError::Decrypt)
    ));
}

#[test]
fn plaintext_never_reaches_disk() {
    let marker = "PLAINTEXT-MARKER-7f3a";
    let Fixture {
        dir,
        mut vault,
        env,
        device,
        ..
    } = setup();
    vault.set(env, &name("A"), &value(marker), &device).unwrap();
    drop(vault);

    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "plaintext found in {}",
            path.display()
        );
    }
}

#[test]
fn list_returns_sorted_names_without_key() {
    let mut f = setup();
    for var in ["ZETA", "ALPHA", "MID"] {
        f.vault
            .set(f.env, &name(var), &value("v"), &f.device)
            .unwrap();
    }
    let names: Vec<String> = f
        .vault
        .list(f.env)
        .unwrap()
        .into_iter()
        .map(|meta| meta.name.to_string())
        .collect();
    assert_eq!(names, ["ALPHA", "MID", "ZETA"]);
}

#[test]
fn names_are_case_sensitive() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("DB_URL"), &value("upper"), &f.device)
        .unwrap();
    f.vault
        .set(f.env, &name("db_url"), &value("lower"), &f.device)
        .unwrap();
    let get = |var| f.vault.get(f.env, &name(var), &f.device).unwrap().unwrap();
    assert_eq!(get("DB_URL").expose(), "upper");
    assert_eq!(get("db_url").expose(), "lower");
}

#[test]
fn remove_reports_whether_secret_existed() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("A"), &value("v"), &f.device)
        .unwrap();
    assert!(f.vault.remove(f.env, &name("A")).unwrap());
    assert!(!f.vault.remove(f.env, &name("A")).unwrap());
    assert!(f.vault.get(f.env, &name("A"), &f.device).unwrap().is_none());
}

#[test]
fn rename_keeps_ciphertext_and_value() {
    let mut f = setup();
    let key_id = f
        .vault
        .set(f.env, &name("OLD"), &value("v"), &f.device)
        .unwrap()
        .key_id;
    let before = sealed(&f.path, f.env, "OLD");

    f.vault.rename(f.env, &name("OLD"), &name("NEW")).unwrap();

    assert_eq!(sealed(&f.path, f.env, "NEW"), before);
    assert_eq!(f.vault.list(f.env).unwrap()[0].key_id, key_id);
    let back = f
        .vault
        .get(f.env, &name("NEW"), &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(back.expose(), "v");
    assert!(
        f.vault
            .get(f.env, &name("OLD"), &f.device)
            .unwrap()
            .is_none()
    );
}

#[test]
fn rename_onto_existing_name_is_taken() {
    let mut f = setup();
    f.vault
        .set(f.env, &name("A"), &value("a"), &f.device)
        .unwrap();
    f.vault
        .set(f.env, &name("B"), &value("b"), &f.device)
        .unwrap();

    let result = f.vault.rename(f.env, &name("A"), &name("B"));
    assert!(matches!(err(result), VaultError::SecretNameTaken));

    let get = |var| f.vault.get(f.env, &name(var), &f.device).unwrap().unwrap();
    assert_eq!(get("A").expose(), "a");
    assert_eq!(get("B").expose(), "b");
}

#[test]
fn rename_missing_secret_is_not_found() {
    let mut f = setup();
    let result = f.vault.rename(f.env, &name("NOPE"), &name("OTHER"));
    assert!(matches!(err(result), VaultError::SecretNotFound));
}

fn put(f: &mut Fixture, var: &str, text: &str) -> SetOutcome {
    f.vault
        .set(f.env, &name(var), &value(text), &f.device)
        .unwrap()
}

fn read(f: &Fixture, var: &str) -> Option<String> {
    f.vault
        .get(f.env, &name(var), &f.device)
        .unwrap()
        .map(|v| v.expose().to_owned())
}

fn revision(f: &Fixture) -> u64 {
    f.vault.revision(f.env).unwrap()
}

fn versions(f: &Fixture, var: &str) -> Vec<u32> {
    f.vault
        .history(f.env, &name(var))
        .unwrap()
        .into_iter()
        .map(|meta| meta.version)
        .collect()
}

/// Number of rows in `secret_versions`, read directly from the file.
fn history_rows(path: &Path) -> i64 {
    raw(path)
        .query_row("SELECT count(*) FROM secret_versions", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn versions_grow_with_each_set() {
    let mut f = setup();
    let first = put(&mut f, "A", "a");
    let second = put(&mut f, "A", "b");
    let third = put(&mut f, "A", "b"); // same value → still a new version
    assert_eq!([first.version, second.version, third.version], [1, 2, 3]);
    assert_eq!(first.key_id, third.key_id);
    assert_eq!(read(&f, "A").as_deref(), Some("b"));
}

#[test]
fn every_change_bumps_revision_exactly_once() {
    let mut f = setup();
    assert_eq!(revision(&f), 0);
    put(&mut f, "A", "a");
    assert_eq!(revision(&f), 1);
    put(&mut f, "A", "b");
    assert_eq!(revision(&f), 2);
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    assert_eq!(revision(&f), 3);
    assert!(f.vault.remove(f.env, &name("B")).unwrap());
    assert_eq!(revision(&f), 4);
    assert!(!f.vault.remove(f.env, &name("NOPE")).unwrap());
    assert_eq!(revision(&f), 4);
}

#[test]
fn revision_is_per_environment() {
    let mut f = setup();
    let staging = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();
    put(&mut f, "A", "a");
    assert_eq!(f.vault.revision(staging).unwrap(), 0);
}

#[test]
fn wrong_key_set_does_not_bump_revision() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let result = f
        .vault
        .set(f.env, &name("A"), &value("evil"), &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(revision(&f), 1);
}

#[test]
fn rename_keeps_version_and_value() {
    let mut f = setup();
    put(&mut f, "OLD", "a");
    put(&mut f, "OLD", "b");
    f.vault.rename(f.env, &name("OLD"), &name("NEW")).unwrap();
    assert_eq!(read(&f, "NEW").as_deref(), Some("b"));
    assert_eq!(f.vault.list(f.env).unwrap()[0].version, 2);
}

#[test]
fn revision_of_unknown_environment_is_not_found() {
    let f = setup();
    assert!(matches!(
        err(f.vault.revision(EnvironmentId::new())),
        VaultError::EnvironmentNotFound
    ));
}

#[test]
fn history_lists_current_and_previous_versions_newest_first() {
    let mut f = setup();
    for text in ["v1", "v2", "v3"] {
        put(&mut f, "A", text);
    }
    assert_eq!(versions(&f, "A"), [3, 2, 1]);
}

#[test]
fn history_is_capped_at_limit() {
    let mut f = setup();
    for i in 1..=12 {
        put(&mut f, "A", &format!("v{i}"));
    }
    let expected: Vec<u32> = (2..=12).rev().collect();
    assert_eq!(expected.len(), HISTORY_LIMIT + 1);
    assert_eq!(versions(&f, "A"), expected);
    assert_eq!(history_rows(&f.path), HISTORY_LIMIT as i64);
}

#[test]
fn history_never_stores_plaintext() {
    let mut f = setup();
    let markers: Vec<String> = (1..=12)
        .map(|i| format!("PLAINTEXT-MARKER-{i:02}"))
        .collect();
    for marker in &markers {
        put(&mut f, "A", marker);
    }
    assert_eq!(versions(&f, "A").len(), HISTORY_LIMIT + 1);
    let Fixture { dir, vault, .. } = f;
    drop(vault);

    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        for marker in &markers {
            assert!(
                !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
                "{marker} found in {}",
                path.display()
            );
        }
    }
}

#[test]
fn old_version_swapped_in_as_current_is_rejected() {
    let mut f = setup();
    let outcome = put(&mut f, "A", "a");
    put(&mut f, "A", "b");
    // An attacker with disk access puts the version-1 ciphertext back as current.
    let old: (Vec<u8>, Vec<u8>) = raw(&f.path)
        .query_row(
            "SELECT nonce, ciphertext FROM secret_versions WHERE key_id = ?1 AND version = 1",
            [&outcome.key_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    reseal(&f.path, f.env, "A", &old);

    let result = f.vault.get(f.env, &name("A"), &f.device);
    assert!(matches!(
        err(result),
        VaultError::Secret(SecretError::Decrypt)
    ));
}

#[test]
fn history_of_missing_secret_is_not_found() {
    let f = setup();
    assert!(matches!(
        err(f.vault.history(f.env, &name("NOPE"))),
        VaultError::SecretNotFound
    ));
}

#[test]
fn undo_restores_previous_value_as_new_version() {
    let mut f = setup();
    put(&mut f, "A", "a");
    put(&mut f, "A", "b");
    assert_eq!(f.vault.undo(f.env, &name("A"), &f.device).unwrap(), 3);
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
    assert_eq!(versions(&f, "A"), [3, 2, 1]);
    assert_eq!(revision(&f), 3);
}

#[test]
fn second_undo_reverts_the_first() {
    let mut f = setup();
    put(&mut f, "A", "a");
    put(&mut f, "A", "b");
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(f.vault.undo(f.env, &name("A"), &f.device).unwrap(), 4);
    assert_eq!(read(&f, "A").as_deref(), Some("b"));
}

#[test]
fn removed_secret_is_hidden_but_kept() {
    let mut f = setup();
    put(&mut f, "A", "a");
    assert!(f.vault.remove(f.env, &name("A")).unwrap());
    assert_eq!(read(&f, "A"), None);
    assert!(f.vault.list(f.env).unwrap().is_empty());
    assert!(matches!(
        err(f.vault.history(f.env, &name("A"))),
        VaultError::SecretNotFound
    ));
    assert_eq!(rows(&f.path).len(), 1, "soft delete keeps the row");
}

#[test]
fn undo_after_remove_restores_secret() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.remove(f.env, &name("A")).unwrap();
    assert_eq!(f.vault.undo(f.env, &name("A"), &f.device).unwrap(), 1);
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
    assert_eq!(revision(&f), 3);
}

#[test]
fn undo_without_history_fails() {
    let mut f = setup();
    put(&mut f, "A", "a");
    assert!(matches!(
        err(f.vault.undo(f.env, &name("A"), &f.device)),
        VaultError::NothingToUndo
    ));
    assert_eq!(revision(&f), 1);
}

#[test]
fn undo_of_missing_secret_is_not_found() {
    let mut f = setup();
    assert!(matches!(
        err(f.vault.undo(f.env, &name("NOPE"), &f.device)),
        VaultError::SecretNotFound
    ));
}

#[test]
fn undo_after_purge_is_not_found() {
    let mut f = setup();
    put(&mut f, "A", "a");
    put(&mut f, "A", "b");
    assert!(f.vault.purge(f.env, &name("A")).unwrap());
    assert!(matches!(
        err(f.vault.undo(f.env, &name("A"), &f.device)),
        VaultError::SecretNotFound
    ));
}

#[test]
fn wrong_key_undo_changes_nothing() {
    let mut f = setup();
    put(&mut f, "A", "a");
    put(&mut f, "A", "b");
    let before = (rows(&f.path), history_rows(&f.path), revision(&f));

    let result = f.vault.undo(f.env, &name("A"), &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));

    assert_eq!((rows(&f.path), history_rows(&f.path), revision(&f)), before);
    assert_eq!(read(&f, "A").as_deref(), Some("b"));
}

#[test]
fn set_on_removed_name_resurrects_with_history() {
    let mut f = setup();
    let first = put(&mut f, "A", "a");
    f.vault.remove(f.env, &name("A")).unwrap();
    let second = put(&mut f, "A", "b");
    assert_eq!(second.key_id, first.key_id);
    assert_eq!(second.version, 2);
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
}

#[test]
fn rename_onto_removed_name_is_taken() {
    let mut f = setup();
    put(&mut f, "A", "a");
    put(&mut f, "B", "b");
    f.vault.remove(f.env, &name("B")).unwrap();

    let result = f.vault.rename(f.env, &name("A"), &name("B"));
    assert!(matches!(err(result), VaultError::SecretNameTaken));

    f.vault.undo(f.env, &name("B"), &f.device).unwrap();
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
    assert_eq!(read(&f, "B").as_deref(), Some("b"));
}

#[test]
fn rename_of_removed_secret_is_not_found() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.remove(f.env, &name("A")).unwrap();
    let result = f.vault.rename(f.env, &name("A"), &name("B"));
    assert!(matches!(err(result), VaultError::SecretNotFound));
}

#[test]
fn purge_removes_secret_and_history() {
    let mut f = setup();
    for text in ["a", "b", "c"] {
        put(&mut f, "A", text);
    }
    assert!(f.vault.purge(f.env, &name("A")).unwrap());
    assert!(matches!(
        err(f.vault.history(f.env, &name("A"))),
        VaultError::SecretNotFound
    ));
    assert!(rows(&f.path).is_empty());
    assert_eq!(history_rows(&f.path), 0);
    assert_eq!(revision(&f), 4);
    assert!(!f.vault.purge(f.env, &name("A")).unwrap());
    assert_eq!(revision(&f), 4);
}

#[test]
fn purge_works_on_removed_secret() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.remove(f.env, &name("A")).unwrap();
    assert!(f.vault.purge(f.env, &name("A")).unwrap());
    assert!(rows(&f.path).is_empty());
}

// --- A2: recipients and per-recipient wraps -----------------------------------

/// (kind, label, revoked) of every recipient, for compact assertions.
fn summary(recipients: Vec<Recipient>) -> Vec<(RecipientKind, String, bool)> {
    recipients
        .into_iter()
        .map(|r| (r.kind, r.label, r.revoked))
        .collect()
}

fn labels(recipients: Vec<Recipient>) -> Vec<String> {
    recipients.into_iter().map(|r| r.label).collect()
}

/// Number of rows in `dek_wraps`, read directly from the file.
fn wrap_rows(path: &Path) -> i64 {
    raw(path)
        .query_row("SELECT count(*) FROM dek_wraps", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn new_environment_is_wrapped_for_every_active_recipient() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let by_recovery = f.vault.get(f.env, &name("A"), &f.recovery).unwrap();
    assert_eq!(by_recovery.unwrap().expose(), "a");
    assert_eq!(
        labels(f.vault.environment_recipients(f.env).unwrap()),
        ["laptop", "recovery"]
    );
}

#[test]
fn each_wrap_opens_only_with_its_recipient_key() {
    let f = setup();
    assert_eq!(wrap_rows(&f.path), 2);
    let device_wrap: Vec<u8> = raw(&f.path)
        .query_row(
            "SELECT w.wrapped FROM dek_wraps w JOIN recipients r ON r.id = w.recipient_id
              WHERE r.label = 'laptop'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let envelope = WrappedDek::from_bytes(device_wrap);
    assert!(Dek::unwrap(&envelope, &f.device).is_ok());
    assert_eq!(
        Dek::unwrap(&envelope, &f.recovery).unwrap_err(),
        KeyError::Unwrap
    );
}

#[test]
fn revoked_recipient_gets_no_wrap_for_new_environment() {
    let mut f = setup();
    f.vault.revoke_recipient(f.recovery_id).unwrap();
    let staging = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();
    f.vault
        .set(staging, &name("A"), &value("s"), &f.device)
        .unwrap();

    let result = f.vault.get(staging, &name("A"), &f.recovery);
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(
        labels(f.vault.environment_recipients(staging).unwrap()),
        ["laptop"]
    );
}

#[test]
fn revoked_recipient_keeps_existing_wraps_until_rotation() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.revoke_recipient(f.recovery_id).unwrap();

    let back = f.vault.get(f.env, &name("A"), &f.recovery).unwrap();
    assert_eq!(back.unwrap().expose(), "a");
    let recovery = f
        .vault
        .environment_recipients(f.env)
        .unwrap()
        .into_iter()
        .find(|r| r.id == f.recovery_id)
        .unwrap();
    assert!(recovery.revoked);
}

#[test]
fn adding_recipient_wraps_existing_environments() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let machine = DeviceKey::generate();
    f.vault
        .add_recipient(RecipientKind::Machine, "ci", &machine.public(), &f.device)
        .unwrap();

    let back = f.vault.get(f.env, &name("A"), &machine).unwrap();
    assert_eq!(back.unwrap().expose(), "a");
    assert_eq!(
        labels(f.vault.environment_recipients(f.env).unwrap()),
        ["laptop", "recovery", "ci"]
    );
}

#[test]
fn add_recipient_with_foreign_key_changes_nothing() {
    let mut f = setup();
    let before = summary(f.vault.recipients().unwrap());
    let intruder = DeviceKey::generate();

    let result = f.vault.add_recipient(
        RecipientKind::Machine,
        "intruder",
        &intruder.public(),
        &intruder,
    );
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(summary(f.vault.recipients().unwrap()), before);
    assert_eq!(wrap_rows(&f.path), 2);
}

#[test]
fn environment_needs_an_active_recipient() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path).unwrap();
    let project = vault.create_project("payments").unwrap();
    let no_recipients = vault.create_environment(project, "dev", EnvKind::Dev);
    assert!(matches!(err(no_recipients), VaultError::NoRecipients));

    let device = DeviceKey::generate();
    let account = vault.create_account("trawers").unwrap();
    vault.add_member(account, Role::Owner).unwrap();
    let id = vault
        .add_device(account, "laptop", &device.public(), &device)
        .unwrap();
    vault.revoke_recipient(id).unwrap();
    let only_revoked = vault.create_environment(project, "dev", EnvKind::Dev);
    assert!(matches!(err(only_revoked), VaultError::NoRecipients));

    let environments: i64 = raw(&path)
        .query_row("SELECT count(*) FROM environments", [], |row| row.get(0))
        .unwrap();
    assert_eq!(environments, 0);
}

#[test]
fn duplicate_public_key_is_taken() {
    let mut f = setup();
    let result = f.vault.add_recipient(
        RecipientKind::Machine,
        "again",
        &f.device.public(),
        &f.device,
    );
    assert!(matches!(err(result), VaultError::RecipientKeyTaken));
    assert_eq!(f.vault.recipients().unwrap().len(), 2);
}

#[test]
fn revoke_unknown_recipient_is_not_found() {
    let mut f = setup();
    assert!(matches!(
        err(f.vault.revoke_recipient(RecipientId::new())),
        VaultError::RecipientNotFound
    ));
}

#[test]
fn recipients_lists_kind_label_and_state() {
    let mut f = setup();
    assert_eq!(
        summary(f.vault.recipients().unwrap()),
        [
            (RecipientKind::Device, "laptop".to_owned(), false),
            (RecipientKind::Recovery, "recovery".to_owned(), false),
        ]
    );
    f.vault.revoke_recipient(f.recovery_id).unwrap();
    f.vault.revoke_recipient(f.recovery_id).unwrap(); // second revoke is a no-op
    let recipients = f.vault.recipients().unwrap();
    assert_eq!(recipients[0].id, f.device_id);
    assert_eq!(recipients[0].public_key, f.device.public());
    assert!(recipients[1].revoked);
}

#[test]
fn secret_without_wrap_for_key_is_unwrap_error_not_none() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let result = f.vault.get(f.env, &name("A"), &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
}

// --- B3: inject ------------------------------------------------------------------

#[test]
fn new_secret_is_injected_into_shell() {
    let mut f = setup();
    put(&mut f, "A", "a");
    assert_eq!(f.vault.list(f.env).unwrap()[0].inject, Inject::Shell);
}

#[test]
fn set_inject_marks_secret_run_only() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.set_inject(f.env, &name("A"), Inject::Run).unwrap();
    let meta = &f.vault.list(f.env).unwrap()[0];
    assert_eq!(meta.inject, Inject::Run);
    assert_eq!(meta.version, 1, "inject is metadata, not a new value");
    assert_eq!(revision(&f), 2);
}

#[test]
fn set_keeps_inject_of_existing_secret() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.set_inject(f.env, &name("A"), Inject::Run).unwrap();
    put(&mut f, "A", "b");
    assert_eq!(f.vault.list(f.env).unwrap()[0].inject, Inject::Run);
}

#[test]
fn set_inject_on_missing_or_removed_secret_is_not_found() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.remove(f.env, &name("A")).unwrap();
    for var in ["A", "NOPE"] {
        let result = f.vault.set_inject(f.env, &name(var), Inject::Run);
        assert!(matches!(err(result), VaultError::SecretNotFound), "{var}");
    }
}

// --- set_with: value and inject in one transaction (set --inject) ----------------

fn put_with(f: &mut Fixture, var: &str, text: &str, inject: Option<Inject>) -> SetOutcome {
    f.vault
        .set_with(f.env, &name(var), &value(text), inject, &f.device)
        .unwrap()
}

fn inject_of(f: &Fixture, var: &str) -> Inject {
    f.vault
        .list(f.env)
        .unwrap()
        .into_iter()
        .find(|meta| meta.name.as_str() == var)
        .unwrap_or_else(|| panic!("{var} listed"))
        .inject
}

#[test]
fn set_with_run_creates_run_only_secret_in_one_revision() {
    let mut f = setup();
    let outcome = put_with(&mut f, "A", "a", Some(Inject::Run));
    assert_eq!(outcome.version, 1);
    assert_eq!(inject_of(&f, "A"), Inject::Run);
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
    assert_eq!(revision(&f), 1, "value and inject are one change");
}

#[test]
fn set_with_none_creates_shell_secret() {
    let mut f = setup();
    put_with(&mut f, "A", "a", None);
    assert_eq!(inject_of(&f, "A"), Inject::Shell);
}

#[test]
fn set_with_changes_inject_of_existing_secret_with_new_version() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let outcome = put_with(&mut f, "A", "b", Some(Inject::Run));
    assert_eq!(outcome.version, 2);
    assert_eq!(inject_of(&f, "A"), Inject::Run);
    assert_eq!(read(&f, "A").as_deref(), Some("b"));
    assert_eq!(revision(&f), 2);

    put_with(&mut f, "A", "c", Some(Inject::Shell));
    assert_eq!(inject_of(&f, "A"), Inject::Shell);
    assert_eq!(revision(&f), 3);
}

#[test]
fn set_with_none_keeps_inject_of_existing_secret() {
    let mut f = setup();
    put_with(&mut f, "A", "a", Some(Inject::Run));
    put_with(&mut f, "A", "b", None);
    assert_eq!(inject_of(&f, "A"), Inject::Run);
}

#[test]
fn set_with_resurrects_removed_secret_with_inject() {
    let mut f = setup();
    put(&mut f, "A", "a");
    f.vault.remove(f.env, &name("A")).unwrap();
    let outcome = put_with(&mut f, "A", "b", Some(Inject::Run));
    assert_eq!(outcome.version, 2);
    assert_eq!(inject_of(&f, "A"), Inject::Run);
    assert_eq!(versions(&f, "A"), [2, 1]);
}

#[test]
fn set_with_wrong_key_changes_nothing_inject_included() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let result = f.vault.set_with(
        f.env,
        &name("A"),
        &value("evil"),
        Some(Inject::Run),
        &DeviceKey::generate(),
    );
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(inject_of(&f, "A"), Inject::Shell);
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
    assert_eq!(revision(&f), 1);
}

#[test]
fn set_with_in_unknown_environment_is_not_found() {
    let mut f = setup();
    let result = f.vault.set_with(
        EnvironmentId::new(),
        &name("A"),
        &value("a"),
        Some(Inject::Run),
        &f.device,
    );
    assert!(matches!(err(result), VaultError::EnvironmentNotFound));
}

// --- C6: read_all and import -----------------------------------------------------

/// Unwrapper that counts how many envelopes it was asked to open.
struct Counting<'a> {
    key: &'a DeviceKey,
    calls: std::cell::Cell<usize>,
}

impl Unwrapper for Counting<'_> {
    fn identity(&self) -> &dyn age::Identity {
        self.calls.set(self.calls.get() + 1);
        Unwrapper::identity(self.key)
    }

    fn public(&self) -> PublicKey {
        self.key.public()
    }
}

fn read_all(f: &Fixture) -> Vec<(String, String, Inject)> {
    f.vault
        .read_all(f.env, &f.device)
        .unwrap()
        .into_iter()
        .map(|(meta, value)| {
            (
                meta.name.to_string(),
                value.expose().to_owned(),
                meta.inject,
            )
        })
        .collect()
}

#[test]
fn read_all_returns_every_live_secret_sorted() {
    let mut f = setup();
    put(&mut f, "B", "b");
    put(&mut f, "A", "a");
    put(&mut f, "C", "c");
    f.vault.set_inject(f.env, &name("B"), Inject::Run).unwrap();
    f.vault.remove(f.env, &name("C")).unwrap();
    assert_eq!(
        read_all(&f),
        [
            ("A".to_owned(), "a".to_owned(), Inject::Shell),
            ("B".to_owned(), "b".to_owned(), Inject::Run),
        ]
    );
}

#[test]
fn read_all_unwraps_dek_once() {
    let mut f = setup();
    for i in 0..5 {
        put(&mut f, &format!("V{i}"), "v");
    }
    let counting = Counting {
        key: &f.device,
        calls: std::cell::Cell::new(0),
    };
    assert_eq!(f.vault.read_all(f.env, &counting).unwrap().len(), 5);
    assert_eq!(counting.calls.get(), 1);
}

#[test]
fn read_all_checks_key_even_when_empty() {
    let f = setup();
    let result = f.vault.read_all(f.env, &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
}

fn entries(pairs: &[(&str, &str)]) -> Vec<(VarName, SecretValue)> {
    pairs.iter().map(|(n, v)| (name(n), value(v))).collect()
}

#[test]
fn import_writes_all_entries_in_one_revision() {
    let mut f = setup();
    let outcomes = f
        .vault
        .import(
            f.env,
            &entries(&[("A", "a"), ("B", "b"), ("C", "c")]),
            &f.device,
        )
        .unwrap();
    assert_eq!(
        outcomes.iter().map(|o| o.version).collect::<Vec<_>>(),
        [1, 1, 1]
    );
    assert_eq!(revision(&f), 1);
    assert_eq!(read(&f, "B").as_deref(), Some("b"));
}

#[test]
fn import_overwrites_existing_as_new_version() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let outcomes = f
        .vault
        .import(f.env, &entries(&[("A", "b")]), &f.device)
        .unwrap();
    assert_eq!(outcomes[0].version, 2);
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(read(&f, "A").as_deref(), Some("a"));
}

#[test]
fn import_with_duplicate_name_changes_nothing() {
    let mut f = setup();
    let result = f.vault.import(
        f.env,
        &entries(&[("A", "a"), ("B", "b"), ("A", "again")]),
        &f.device,
    );
    match err(result) {
        VaultError::DuplicateName(duplicate) => assert_eq!(duplicate, name("A")),
        other => panic!("expected DuplicateName, got {other:?}"),
    }
    assert_eq!(read(&f, "A"), None);
    assert_eq!(read(&f, "B"), None);
    assert_eq!(revision(&f), 0);
}

#[test]
fn import_with_wrong_key_changes_nothing() {
    let mut f = setup();
    let result = f
        .vault
        .import(f.env, &entries(&[("A", "a")]), &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert!(rows(&f.path).is_empty());
}

// --- C6: specific errors ---------------------------------------------------------

#[test]
fn project_name_returns_current_name() {
    let f = setup();
    assert_eq!(f.vault.project_name(f.project).unwrap(), "payments");
}

#[test]
fn project_name_of_unknown_id_is_not_found() {
    let f = setup();
    assert!(matches!(
        err(f.vault.project_name(ProjectId::new())),
        VaultError::ProjectNotFound
    ));
}

#[test]
fn find_project_by_name() {
    let mut f = setup();
    let other = f.vault.create_project("billing").unwrap();
    assert_eq!(f.vault.find_project("payments").unwrap(), Some(f.project));
    assert_eq!(f.vault.find_project("billing").unwrap(), Some(other));
}

#[test]
fn find_project_of_unknown_name_is_none() {
    let f = setup();
    assert_eq!(f.vault.find_project("billing").unwrap(), None);
}

#[test]
fn duplicate_project_name_is_taken() {
    let mut f = setup();
    assert!(matches!(
        err(f.vault.create_project("payments")),
        VaultError::ProjectNameTaken
    ));
}

#[test]
fn unknown_environment_is_reported_by_every_operation() {
    let mut f = setup();
    let unknown = EnvironmentId::new();
    let a = name("A");
    let is_env_not_found = |error: VaultError| matches!(error, VaultError::EnvironmentNotFound);

    assert!(is_env_not_found(err(f.vault.get(unknown, &a, &f.device))));
    assert!(is_env_not_found(err(f.vault.list(unknown))));
    assert!(is_env_not_found(err(f.vault.read_all(unknown, &f.device))));
    assert!(is_env_not_found(err(f
        .vault
        .environment_recipients(unknown))));
    assert!(is_env_not_found(err(f.vault.set(
        unknown,
        &a,
        &value("v"),
        &f.device
    ))));
    assert!(is_env_not_found(err(f.vault.import(
        unknown,
        &entries(&[("A", "a")]),
        &f.device
    ))));
}

// --- accounts and members (A7) ---

fn recipient_rows(path: &Path) -> i64 {
    raw(path)
        .query_row("SELECT count(*) FROM recipients", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn members_lists_owner_with_label_and_role() {
    let f = setup();
    assert_eq!(
        f.vault.members().unwrap(),
        [Member {
            account: f.account,
            label: "trawers".to_owned(),
            role: Role::Owner
        }]
    );
}

#[test]
fn members_are_listed_in_order_added() {
    let mut f = setup();
    let ola = f.vault.create_account("ola").unwrap();
    let jan = f.vault.create_account("jan").unwrap();
    f.vault.add_member(ola, Role::Admin).unwrap();
    f.vault.add_member(jan, Role::Member).unwrap();

    let members: Vec<(String, Role)> = f
        .vault
        .members()
        .unwrap()
        .into_iter()
        .map(|m| (m.label, m.role))
        .collect();
    assert_eq!(
        members,
        [
            ("trawers".to_owned(), Role::Owner),
            ("ola".to_owned(), Role::Admin),
            ("jan".to_owned(), Role::Member),
        ]
    );
}

#[test]
fn account_without_membership_is_not_listed() {
    let mut f = setup();
    f.vault.create_account("ola").unwrap();
    assert_eq!(f.vault.members().unwrap().len(), 1);
}

#[test]
fn adding_member_twice_is_already_member() {
    let mut f = setup();
    assert!(matches!(
        err(f.vault.add_member(f.account, Role::Admin)),
        VaultError::AlreadyMember
    ));
    assert_eq!(f.vault.members().unwrap()[0].role, Role::Owner);
}

#[test]
fn adding_unknown_account_as_member_is_not_found() {
    let mut f = setup();
    assert!(matches!(
        err(f.vault.add_member(AccountId::new(), Role::Member)),
        VaultError::AccountNotFound
    ));
}

#[test]
fn device_of_unknown_account_is_not_found() {
    let mut f = setup();
    let device = DeviceKey::generate();
    let result = f
        .vault
        .add_device(AccountId::new(), "phone", &device.public(), &f.device);
    assert!(matches!(err(result), VaultError::AccountNotFound));
}

#[test]
fn device_of_non_member_gets_nothing() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let stranger = f.vault.create_account("stranger").unwrap();
    let device = DeviceKey::generate();
    let (recipients, wraps) = (recipient_rows(&f.path), wrap_rows(&f.path));

    let result = f
        .vault
        .add_device(stranger, "laptop", &device.public(), &f.device);

    assert!(matches!(err(result), VaultError::NotAMember));
    assert_eq!(recipient_rows(&f.path), recipients);
    assert_eq!(wrap_rows(&f.path), wraps);
    assert!(matches!(
        err(f.vault.get(f.env, &name("A"), &device)),
        VaultError::Key(KeyError::Unwrap)
    ));
}

#[test]
fn add_recipient_refuses_device_kind() {
    let mut f = setup();
    let device = DeviceKey::generate();
    let result = f
        .vault
        .add_recipient(RecipientKind::Device, "phone", &device.public(), &f.device);
    assert!(matches!(err(result), VaultError::DeviceNeedsAccount));
    assert_eq!(f.vault.recipients().unwrap().len(), 2);
}

#[test]
fn recipients_report_device_account() {
    let f = setup();
    let accounts: Vec<(RecipientKind, Option<AccountId>)> = f
        .vault
        .recipients()
        .unwrap()
        .into_iter()
        .map(|r| (r.kind, r.account))
        .collect();
    assert_eq!(
        accounts,
        [
            (RecipientKind::Device, Some(f.account)),
            (RecipientKind::Recovery, None),
        ]
    );
}

#[test]
fn second_device_of_account_reads_existing_environment() {
    let mut f = setup();
    put(&mut f, "A", "a");
    let phone = DeviceKey::generate();

    f.vault
        .add_device(f.account, "phone", &phone.public(), &f.device)
        .unwrap();

    let back = f.vault.get(f.env, &name("A"), &phone).unwrap();
    assert_eq!(back.unwrap().expose(), "a");
}

#[test]
fn revoking_one_device_keeps_the_other() {
    let mut f = setup();
    let phone = DeviceKey::generate();
    let phone_id = f
        .vault
        .add_device(f.account, "phone", &phone.public(), &f.device)
        .unwrap();

    f.vault.revoke_recipient(phone_id).unwrap();
    let staging = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();

    assert_eq!(
        labels(f.vault.environment_recipients(staging).unwrap()),
        ["laptop", "recovery"]
    );
}

#[test]
fn add_device_with_foreign_key_changes_nothing() {
    let mut f = setup();
    let intruder = DeviceKey::generate();
    let (recipients, wraps) = (recipient_rows(&f.path), wrap_rows(&f.path));

    let result = f
        .vault
        .add_device(f.account, "intruder", &intruder.public(), &intruder);

    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(recipient_rows(&f.path), recipients);
    assert_eq!(wrap_rows(&f.path), wraps);
}

// --- import_project (init) ---

fn plain(secrets: Vec<(SecretMeta, SecretValue)>) -> Vec<(String, String)> {
    secrets
        .into_iter()
        .map(|(meta, value)| (meta.name.to_string(), value.expose().to_owned()))
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn import_project_creates_project_environments_and_values() {
    let mut f = setup();
    let dev = entries(&[("B", "2"), ("A", "1")]);
    let prod = entries(&[("A", "prod-1")]);
    let (project, envs) = f
        .vault
        .import_project(
            "shop",
            &[
                NewEnvironment {
                    name: "dev",
                    kind: EnvKind::Dev,
                    entries: &dev,
                },
                NewEnvironment {
                    name: "prod",
                    kind: EnvKind::Prod,
                    entries: &prod,
                },
            ],
        )
        .unwrap();

    assert_eq!(f.vault.find_project("shop").unwrap(), Some(project));
    assert_eq!(envs.len(), 2);
    assert_eq!(
        plain(f.vault.read_all(envs[0], &f.device).unwrap()),
        pairs(&[("A", "1"), ("B", "2")])
    );
    assert_eq!(
        plain(f.vault.read_all(envs[1], &f.recovery).unwrap()),
        pairs(&[("A", "prod-1")])
    );
    assert_eq!(f.vault.revision(envs[0]).unwrap(), 1);
    assert_eq!(f.vault.history(envs[0], &name("A")).unwrap().len(), 1);
}

#[test]
fn import_project_wraps_every_environment_for_all_active_recipients() {
    let mut f = setup();
    let dev = entries(&[("A", "1")]);
    let (_, envs) = f
        .vault
        .import_project(
            "shop",
            &[NewEnvironment {
                name: "dev",
                kind: EnvKind::Dev,
                entries: &dev,
            }],
        )
        .unwrap();
    let recipients: std::collections::HashSet<RecipientId> = f
        .vault
        .environment_recipients(envs[0])
        .unwrap()
        .into_iter()
        .map(|recipient| recipient.id)
        .collect();
    assert_eq!(recipients, [f.device_id, f.recovery_id].into());
}

#[test]
fn import_project_allows_empty_environments() {
    let mut f = setup();
    let (_, envs) = f
        .vault
        .import_project(
            "shop",
            &[NewEnvironment {
                name: "dev",
                kind: EnvKind::Dev,
                entries: &[],
            }],
        )
        .unwrap();
    assert!(f.vault.read_all(envs[0], &f.device).unwrap().is_empty());
    assert_eq!(f.vault.revision(envs[0]).unwrap(), 0);
}

#[test]
fn environments_lists_names_and_kinds_sorted_by_name() {
    let mut f = setup();
    let (project, envs) = f
        .vault
        .import_project(
            "shop",
            &[
                NewEnvironment {
                    name: "prod",
                    kind: EnvKind::Prod,
                    entries: &[],
                },
                NewEnvironment {
                    name: "dev",
                    kind: EnvKind::Dev,
                    entries: &[],
                },
                NewEnvironment {
                    name: "qa",
                    kind: EnvKind::Custom,
                    entries: &[],
                },
            ],
        )
        .unwrap();
    assert_eq!(
        f.vault.environments(project).unwrap(),
        vec![
            EnvironmentInfo {
                id: envs[1],
                name: "dev".into(),
                kind: EnvKind::Dev,
                protected: false,
                access: Access::Direct
            },
            EnvironmentInfo {
                id: envs[0],
                name: "prod".into(),
                kind: EnvKind::Prod,
                protected: true,
                access: Access::Direct
            },
            EnvironmentInfo {
                id: envs[2],
                name: "qa".into(),
                kind: EnvKind::Custom,
                protected: false,
                access: Access::Direct
            },
        ]
    );
}

#[test]
fn environments_of_unknown_project_is_not_found() {
    let f = setup();
    assert!(matches!(
        err(f.vault.environments(ProjectId::new())),
        VaultError::ProjectNotFound
    ));
}

#[test]
fn environments_report_proxied_access_from_the_database() {
    let f = setup();
    raw(&f.path)
        .execute(
            "UPDATE environments SET access = 'proxied' WHERE id = ?1",
            [&f.env],
        )
        .unwrap();

    let envs = f.vault.environments(f.project).unwrap();

    assert_eq!(envs[0].access, Access::Proxied);
}

#[test]
fn environments_lists_existing_project() {
    let f = setup();
    assert_eq!(
        f.vault.environments(f.project).unwrap(),
        vec![EnvironmentInfo {
            id: f.env,
            name: "dev".into(),
            kind: EnvKind::Dev,
            protected: false,
            access: Access::Direct
        }]
    );
}

#[test]
fn import_project_with_taken_name_writes_nothing() {
    let mut f = setup();
    let dev = entries(&[("A", "1")]);
    assert!(matches!(
        err(f.vault.import_project(
            "payments",
            &[NewEnvironment {
                name: "staging",
                kind: EnvKind::Staging,
                entries: &dev
            }],
        )),
        VaultError::ProjectNameTaken
    ));
    assert_eq!(f.vault.environments(f.project).unwrap().len(), 1);
}

#[test]
fn import_project_with_repeated_environment_writes_nothing() {
    let mut f = setup();
    let dev = entries(&[("A", "1")]);
    assert!(matches!(
        err(f.vault.import_project(
            "shop",
            &[
                NewEnvironment {
                    name: "dev",
                    kind: EnvKind::Dev,
                    entries: &dev
                },
                NewEnvironment {
                    name: "dev",
                    kind: EnvKind::Dev,
                    entries: &[]
                },
            ],
        )),
        VaultError::EnvironmentNameTaken
    ));
    assert_eq!(f.vault.find_project("shop").unwrap(), None);
}

#[test]
fn import_project_with_repeated_variable_writes_nothing() {
    let mut f = setup();
    let ok = entries(&[("A", "1")]);
    let repeated = entries(&[("A", "1"), ("A", "2")]);
    assert!(matches!(
        err(f.vault.import_project(
            "shop",
            &[
                NewEnvironment {
                    name: "dev",
                    kind: EnvKind::Dev,
                    entries: &ok
                },
                NewEnvironment {
                    name: "prod",
                    kind: EnvKind::Prod,
                    entries: &repeated
                },
            ],
        )),
        VaultError::DuplicateName(ref duplicate) if duplicate == &name("A")
    ));
    assert_eq!(f.vault.find_project("shop").unwrap(), None);
}

#[test]
fn import_project_without_recipients_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let mut vault = Vault::create(&dir.path().join("vault.db")).unwrap();
    assert!(matches!(
        err(vault.import_project(
            "shop",
            &[NewEnvironment {
                name: "dev",
                kind: EnvKind::Dev,
                entries: &[]
            }],
        )),
        VaultError::NoRecipients
    ));
    assert_eq!(vault.find_project("shop").unwrap(), None);
}

// --- operation of each version (history: what wrote it) -------------------------

fn ops_in(vault: &Vault, env: EnvironmentId, var: &str) -> Vec<(u32, Operation)> {
    vault
        .history(env, &name(var))
        .unwrap()
        .into_iter()
        .map(|meta| (meta.version, meta.operation))
        .collect()
}

fn ops(f: &Fixture, var: &str) -> Vec<(u32, Operation)> {
    ops_in(&f.vault, f.env, var)
}

#[test]
fn set_records_set_for_every_version() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put_with(&mut f, "A", "a2", Some(Inject::Run));
    assert_eq!(ops(&f, "A"), [(2, Operation::Set), (1, Operation::Set)]);
}

#[test]
fn import_project_records_import() {
    let mut f = setup();
    let dev = entries(&[("A", "1")]);
    let (_, envs) = f
        .vault
        .import_project(
            "shop",
            &[NewEnvironment {
                name: "dev",
                kind: EnvKind::Dev,
                entries: &dev,
            }],
        )
        .unwrap();
    assert_eq!(ops_in(&f.vault, envs[0], "A"), [(1, Operation::Import)]);
}

#[test]
fn import_records_import_also_over_an_existing_value() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault
        .import(f.env, &entries(&[("A", "a2"), ("B", "b1")]), &f.device)
        .unwrap();
    assert_eq!(ops(&f, "A"), [(2, Operation::Import), (1, Operation::Set)]);
    assert_eq!(ops(&f, "B"), [(1, Operation::Import)]);
}

#[test]
fn undo_records_the_restored_version() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(
        ops(&f, "A"),
        [
            (3, Operation::Undo { restored: 1 }),
            (2, Operation::Set),
            (1, Operation::Set),
        ]
    );

    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(ops(&f, "A")[0], (4, Operation::Undo { restored: 2 }));
}

#[test]
fn undo_of_a_removed_secret_adds_no_version() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    f.vault.remove(f.env, &name("A")).unwrap();
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(ops(&f, "A"), [(2, Operation::Set), (1, Operation::Set)]);
}

#[test]
fn operation_follows_a_renamed_secret() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    assert_eq!(ops(&f, "B")[0], (3, Operation::Undo { restored: 1 }));
}

// --- schema version 1 -> 2 (operations), upgraded on open ------------------------

/// Vault written by schema version 1 (before operations were recorded):
/// device key from seed `[7; 32]`, project `payments`, environment `dev`,
/// `A` at version 2 (`a1`, `a2`), `B` (`b1`) removed.
const VAULT_V1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vault-v1.db");

fn v1_copy() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    std::fs::copy(VAULT_V1, &path).unwrap();
    (dir, path)
}

fn user_version(path: &Path) -> i64 {
    raw(path)
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

fn v1_env(vault: &Vault) -> EnvironmentId {
    let project = vault.find_project("payments").unwrap().unwrap();
    vault.environments(project).unwrap()[0].id
}

#[test]
fn new_vault_has_schema_version_3() {
    let f = setup();
    assert_eq!(user_version(&f.path), 3);
}

#[test]
fn opening_a_v1_vault_upgrades_it_and_keeps_every_value() {
    let (_dir, path) = v1_copy();
    assert_eq!(user_version(&path), 1, "fixture is version 1");

    let mut vault = Vault::open(&path).unwrap();
    assert_eq!(user_version(&path), 3);

    let env = v1_env(&vault);
    let key = DeviceKey::from_seed([7; 32]);
    assert_eq!(
        ops_in(&vault, env, "A"),
        [(2, Operation::Unknown), (1, Operation::Unknown)]
    );
    let a = vault.get(env, &name("A"), &key).unwrap().unwrap();
    assert_eq!(a.expose(), "a2");

    vault.undo(env, &name("B"), &key).unwrap();
    let b = vault.get(env, &name("B"), &key).unwrap().unwrap();
    assert_eq!(b.expose(), "b1");
}

#[test]
fn upgraded_vault_records_operations_from_then_on() {
    let (_dir, path) = v1_copy();
    let mut vault = Vault::open(&path).unwrap();
    let env = v1_env(&vault);
    let key = DeviceKey::from_seed([7; 32]);

    vault.set(env, &name("A"), &value("a3"), &key).unwrap();
    vault.undo(env, &name("A"), &key).unwrap();
    assert_eq!(
        ops_in(&vault, env, "A"),
        [
            (4, Operation::Undo { restored: 2 }),
            (3, Operation::Set),
            (2, Operation::Unknown),
            (1, Operation::Unknown),
        ]
    );
    assert_eq!(
        vault.get(env, &name("A"), &key).unwrap().unwrap().expose(),
        "a2"
    );

    drop(vault);
    let reopened = Vault::open(&path).unwrap();
    assert_eq!(ops_in(&reopened, env, "A").len(), 4);
}

#[test]
fn undo_onto_an_unknown_version_records_the_restored_version() {
    let (_dir, path) = v1_copy();
    let mut vault = Vault::open(&path).unwrap();
    let env = v1_env(&vault);
    let key = DeviceKey::from_seed([7; 32]);

    vault.undo(env, &name("A"), &key).unwrap();
    assert_eq!(
        ops_in(&vault, env, "A")[0],
        (3, Operation::Undo { restored: 1 })
    );
}

#[test]
fn unknown_future_schema_version_is_still_refused() {
    let (_dir, path) = v1_copy();
    raw(&path).pragma_update(None, "user_version", 4).unwrap();
    assert!(matches!(
        err(Vault::open(&path)),
        VaultError::UnsupportedSchema
    ));
}

// --- restore: undo to a chosen version (undo --to) -------------------------------

#[test]
fn restore_writes_the_chosen_version_as_a_new_version() {
    let mut f = setup();
    for text in ["a1", "a2", "a3"] {
        put(&mut f, "A", text);
    }
    let before = revision(&f);

    assert_eq!(f.vault.restore(f.env, &name("A"), 1, &f.device).unwrap(), 4);
    assert_eq!(read(&f, "A").as_deref(), Some("a1"));
    assert_eq!(ops(&f, "A")[0], (4, Operation::Undo { restored: 1 }));
    assert_eq!(versions(&f, "A"), [4, 3, 2, 1]);
    assert_eq!(revision(&f), before + 1);
}

#[test]
fn restore_of_an_older_version_reads_it_with_its_own_aad() {
    let mut f = setup();
    for text in ["a1", "a2", "a3", "a4"] {
        put(&mut f, "A", text);
    }
    f.vault.restore(f.env, &name("A"), 2, &f.device).unwrap();
    assert_eq!(read(&f, "A").as_deref(), Some("a2"));
}

#[test]
fn undo_after_restore_brings_back_the_value_before_it() {
    let mut f = setup();
    for text in ["a1", "a2", "a3"] {
        put(&mut f, "A", text);
    }
    f.vault.restore(f.env, &name("A"), 1, &f.device).unwrap();
    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    assert_eq!(read(&f, "A").as_deref(), Some("a3"));
}

#[test]
fn restore_to_the_current_version_is_nothing_to_undo() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    let result = f.vault.restore(f.env, &name("A"), 2, &f.device);
    assert!(matches!(err(result), VaultError::NothingToUndo));
    assert_eq!(revision(&f), 2);
}

#[test]
fn restore_to_a_version_not_in_the_history_is_version_not_found() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    for version in [0, 3, 99] {
        let result = f.vault.restore(f.env, &name("A"), version, &f.device);
        assert!(
            matches!(err(result), VaultError::VersionNotFound),
            "{version}"
        );
    }
    assert_eq!(revision(&f), 2);
}

#[test]
fn restore_beyond_the_history_limit_is_version_not_found() {
    let mut f = setup();
    for i in 0..HISTORY_LIMIT + 2 {
        put(&mut f, "A", &format!("v{i}"));
    }
    let result = f.vault.restore(f.env, &name("A"), 1, &f.device);
    assert!(matches!(err(result), VaultError::VersionNotFound));
}

#[test]
fn restore_of_a_removed_or_missing_secret_is_not_found() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    f.vault.remove(f.env, &name("A")).unwrap();
    for var in ["A", "NOPE"] {
        let result = f.vault.restore(f.env, &name(var), 1, &f.device);
        assert!(matches!(err(result), VaultError::SecretNotFound), "{var}");
    }
}

#[test]
fn restore_with_a_wrong_key_changes_nothing() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    let result = f
        .vault
        .restore(f.env, &name("A"), 1, &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(read(&f, "A").as_deref(), Some("a2"));
    assert_eq!(versions(&f, "A"), [2, 1]);
    assert_eq!(revision(&f), 2);
}

#[test]
fn restore_keeps_inject() {
    let mut f = setup();
    put_with(&mut f, "A", "a1", Some(Inject::Run));
    put(&mut f, "A", "a2");
    f.vault.restore(f.env, &name("A"), 1, &f.device).unwrap();
    assert_eq!(inject_of(&f, "A"), Inject::Run);
}

#[test]
fn restore_in_an_unknown_environment_is_not_found() {
    let mut f = setup();
    let result = f
        .vault
        .restore(EnvironmentId::new(), &name("A"), 1, &f.device);
    assert!(matches!(err(result), VaultError::EnvironmentNotFound));
}

// --- timeline: versions and events (rename, remove, restore) ---------------------

fn timeline(f: &Fixture, var: &str) -> Timeline {
    f.vault.timeline(f.env, &name(var)).unwrap()
}

/// Entries without timestamps: `V(version, operation)` or `E(after, event)`.
#[derive(Debug, PartialEq)]
enum Line {
    V(u32, Operation),
    E(u32, Event),
}

fn lines(timeline: &Timeline) -> Vec<Line> {
    timeline
        .entries
        .iter()
        .map(|entry| match entry {
            HistoryEntry::Version(meta) => Line::V(meta.version, meta.operation),
            HistoryEntry::Event(meta) => Line::E(meta.after_version, meta.event.clone()),
        })
        .collect()
}

fn renamed(from: &str, to: &str) -> Event {
    Event::Rename {
        from: name(from),
        to: name(to),
    }
}

#[test]
fn timeline_without_events_lists_the_versions() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    let t = timeline(&f, "A");
    assert!(!t.removed);
    assert_eq!(
        lines(&t),
        [Line::V(2, Operation::Set), Line::V(1, Operation::Set)]
    );
}

#[test]
fn rename_is_recorded_between_the_versions() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    put(&mut f, "B", "b2");
    assert_eq!(
        lines(&timeline(&f, "B")),
        [
            Line::V(2, Operation::Set),
            Line::E(1, renamed("A", "B")),
            Line::V(1, Operation::Set),
        ]
    );
}

#[test]
fn several_renames_are_listed_newest_first() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    f.vault.rename(f.env, &name("B"), &name("C")).unwrap();
    assert_eq!(
        lines(&timeline(&f, "C")),
        [
            Line::E(1, renamed("B", "C")),
            Line::E(1, renamed("A", "B")),
            Line::V(1, Operation::Set),
        ]
    );
}

#[test]
fn remove_and_restore_are_recorded() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.remove(f.env, &name("A")).unwrap();

    let removed = timeline(&f, "A");
    assert!(removed.removed);
    assert_eq!(
        lines(&removed),
        [Line::E(1, Event::Remove), Line::V(1, Operation::Set)]
    );

    f.vault.undo(f.env, &name("A"), &f.device).unwrap();
    let restored = timeline(&f, "A");
    assert!(!restored.removed);
    assert_eq!(
        lines(&restored),
        [
            Line::E(1, Event::Restore),
            Line::E(1, Event::Remove),
            Line::V(1, Operation::Set),
        ]
    );
}

#[test]
fn set_on_a_removed_name_shows_the_removal_before_the_new_version() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.remove(f.env, &name("A")).unwrap();
    put(&mut f, "A", "a2");
    assert_eq!(
        lines(&timeline(&f, "A")),
        [
            Line::V(2, Operation::Set),
            Line::E(1, Event::Remove),
            Line::V(1, Operation::Set),
        ]
    );
}

#[test]
fn event_timestamps_are_utc_text() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.remove(f.env, &name("A")).unwrap();
    let HistoryEntry::Event(meta) = &timeline(&f, "A").entries[0] else {
        panic!("event first");
    };
    assert_eq!(meta.at.len(), 19, "{}", meta.at);
}

#[test]
fn failed_changes_record_no_event() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "B", "b1");
    assert!(f.vault.rename(f.env, &name("A"), &name("B")).is_err());
    assert!(f.vault.rename(f.env, &name("NOPE"), &name("C")).is_err());
    assert!(!f.vault.remove(f.env, &name("NOPE")).unwrap());
    assert_eq!(lines(&timeline(&f, "A")), [Line::V(1, Operation::Set)]);
    assert_eq!(event_rows(&f.path), 0);
}

#[test]
fn timeline_under_the_old_name_is_not_found() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    assert!(matches!(
        err(f.vault.timeline(f.env, &name("A"))),
        VaultError::SecretNotFound
    ));
}

#[test]
fn timeline_of_a_missing_secret_or_environment_is_not_found() {
    let f = setup();
    assert!(matches!(
        err(f.vault.timeline(f.env, &name("NOPE"))),
        VaultError::SecretNotFound
    ));
    assert!(matches!(
        err(f.vault.timeline(EnvironmentId::new(), &name("A"))),
        VaultError::EnvironmentNotFound
    ));
}

fn event_rows(path: &Path) -> i64 {
    raw(path)
        .query_row("SELECT count(*) FROM secret_events", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn purge_deletes_the_events_too() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    f.vault.remove(f.env, &name("B")).unwrap();
    assert_eq!(event_rows(&f.path), 2);
    assert!(f.vault.purge(f.env, &name("B")).unwrap());
    assert_eq!(event_rows(&f.path), 0);
}

#[test]
fn events_never_hold_values() {
    let mut f = setup();
    put(&mut f, "A", "hunter2-value");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    f.vault.remove(f.env, &name("B")).unwrap();
    let bytes = std::fs::read(&f.path).unwrap();
    assert!(
        !bytes
            .windows(b"hunter2-value".len())
            .any(|w| w == b"hunter2-value")
    );
}

// --- schema version 2 -> 3 (events) ----------------------------------------------

/// Vault written by schema version 2: device key from seed `[7; 32]`,
/// project `payments`, environment `dev`, `A` at version 3 (`a1` set, `a2`
/// set, undo to 1), `B` (`b1`) removed.
const VAULT_V2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vault-v2.db");

#[test]
fn opening_a_v2_vault_upgrades_it_keeping_operations() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    std::fs::copy(VAULT_V2, &path).unwrap();
    assert_eq!(user_version(&path), 2, "fixture is version 2");

    let mut vault = Vault::open(&path).unwrap();
    assert_eq!(user_version(&path), 3);
    let env = v1_env(&vault);
    let key = DeviceKey::from_seed([7; 32]);

    let a = vault.timeline(env, &name("A")).unwrap();
    assert_eq!(
        lines(&a),
        [
            Line::V(3, Operation::Undo { restored: 1 }),
            Line::V(2, Operation::Set),
            Line::V(1, Operation::Set),
        ]
    );
    let b = vault.timeline(env, &name("B")).unwrap();
    assert!(b.removed, "removed before events were recorded");
    assert_eq!(lines(&b), [Line::V(1, Operation::Set)]);

    vault.rename(env, &name("A"), &name("C")).unwrap();
    assert_eq!(
        lines(&vault.timeline(env, &name("C")).unwrap())[0],
        Line::E(3, renamed("A", "C"))
    );
    assert_eq!(
        vault.get(env, &name("C"), &key).unwrap().unwrap().expose(),
        "a1"
    );
}

#[test]
fn opening_a_v1_vault_upgrades_it_all_the_way_with_events() {
    let (_dir, path) = v1_copy();
    let mut vault = Vault::open(&path).unwrap();
    let env = v1_env(&vault);
    vault.remove(env, &name("A")).unwrap();
    assert_eq!(
        lines(&vault.timeline(env, &name("A")).unwrap()),
        [
            Line::E(2, Event::Remove),
            Line::V(2, Operation::Unknown),
            Line::V(1, Operation::Unknown),
        ]
    );
}

// --- undo_last: undo the newest change on the timeline ---------------------------

fn undo_last(f: &mut Fixture, var: &str) -> Undone {
    f.vault.undo_last(f.env, &name(var), &f.device).unwrap()
}

fn live_names(f: &Fixture) -> Vec<String> {
    f.vault
        .list(f.env)
        .unwrap()
        .into_iter()
        .map(|meta| meta.name.to_string())
        .collect()
}

#[test]
fn undo_last_of_a_value_change_restores_the_previous_value() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    assert_eq!(
        undo_last(&mut f, "A"),
        Undone::Value {
            version: 3,
            restored: 1
        }
    );
    assert_eq!(read(&f, "A").as_deref(), Some("a1"));
}

#[test]
fn undo_last_of_a_rename_renames_back_and_keeps_the_value() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    let before = revision(&f);

    assert_eq!(
        undo_last(&mut f, "B"),
        Undone::Rename {
            from: name("B"),
            to: name("A")
        }
    );
    assert_eq!(live_names(&f), ["A"]);
    assert_eq!(read(&f, "A").as_deref(), Some("a2"));
    assert_eq!(versions(&f, "A"), [2, 1], "no new version");
    assert_eq!(revision(&f), before + 1);
    assert_eq!(
        lines(&timeline(&f, "A"))[..2],
        [Line::E(2, renamed("B", "A")), Line::E(2, renamed("A", "B"))]
    );
}

#[test]
fn second_undo_last_redoes_the_rename() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    undo_last(&mut f, "B");
    assert_eq!(
        undo_last(&mut f, "A"),
        Undone::Rename {
            from: name("A"),
            to: name("B")
        }
    );
    assert_eq!(live_names(&f), ["B"]);
}

#[test]
fn undo_last_after_rename_and_set_undoes_the_value_and_keeps_the_name() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    put(&mut f, "B", "b2");
    assert_eq!(
        undo_last(&mut f, "B"),
        Undone::Value {
            version: 3,
            restored: 1
        }
    );
    assert_eq!(live_names(&f), ["B"]);
    assert_eq!(read(&f, "B").as_deref(), Some("a1"));
}

#[test]
fn undo_last_of_a_removal_brings_the_secret_back() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    put(&mut f, "A", "a2");
    f.vault.remove(f.env, &name("A")).unwrap();
    assert_eq!(undo_last(&mut f, "A"), Undone::Removal { version: 2 });
    assert_eq!(read(&f, "A").as_deref(), Some("a2"));
}

#[test]
fn undo_last_of_a_restore_removes_again() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.remove(f.env, &name("A")).unwrap();
    undo_last(&mut f, "A");
    assert_eq!(undo_last(&mut f, "A"), Undone::Restore);

    assert!(live_names(&f).is_empty());
    let t = timeline(&f, "A");
    assert!(t.removed);
    assert_eq!(
        lines(&t)[..3],
        [
            Line::E(1, Event::Remove),
            Line::E(1, Event::Restore),
            Line::E(1, Event::Remove)
        ]
    );
}

#[test]
fn undo_last_of_a_rename_onto_a_name_taken_meanwhile_changes_nothing() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    put(&mut f, "A", "new");
    let before = revision(&f);

    let result = f.vault.undo_last(f.env, &name("B"), &f.device);
    assert!(matches!(err(result), VaultError::SecretNameTaken));
    assert_eq!(live_names(&f), ["A", "B"]);
    assert_eq!(revision(&f), before);
    assert_eq!(lines(&timeline(&f, "B"))[0], Line::E(1, renamed("A", "B")));
}

#[test]
fn undo_last_with_a_wrong_key_changes_nothing_even_for_a_rename() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    let before = revision(&f);

    let result = f.vault.undo_last(f.env, &name("B"), &DeviceKey::generate());
    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(live_names(&f), ["B"]);
    assert_eq!(revision(&f), before);
}

#[test]
fn undo_last_with_a_single_version_and_no_events_is_nothing_to_undo() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    let result = f.vault.undo_last(f.env, &name("A"), &f.device);
    assert!(matches!(err(result), VaultError::NothingToUndo));
}

#[test]
fn undo_last_of_a_missing_secret_is_not_found() {
    let mut f = setup();
    let result = f.vault.undo_last(f.env, &name("NOPE"), &f.device);
    assert!(matches!(err(result), VaultError::SecretNotFound));
}

#[test]
fn undo_last_brings_back_a_secret_removed_before_events_were_recorded() {
    let (_dir, path) = v1_copy();
    let mut vault = Vault::open(&path).unwrap();
    let env = v1_env(&vault);
    let key = DeviceKey::from_seed([7; 32]);
    assert_eq!(
        vault.undo_last(env, &name("B"), &key).unwrap(),
        Undone::Removal { version: 1 }
    );
}

#[test]
fn renamed_to_finds_the_current_name_of_a_renamed_secret() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    assert_eq!(f.vault.renamed_to(f.env, &name("A")).unwrap(), None);

    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    f.vault.rename(f.env, &name("B"), &name("C")).unwrap();
    assert_eq!(
        f.vault.renamed_to(f.env, &name("A")).unwrap(),
        Some(name("C"))
    );
    assert_eq!(
        f.vault.renamed_to(f.env, &name("B")).unwrap(),
        Some(name("C"))
    );

    f.vault.rename(f.env, &name("C"), &name("A")).unwrap();
    assert_eq!(f.vault.renamed_to(f.env, &name("A")).unwrap(), None);
}

#[test]
fn renamed_to_is_per_environment() {
    let mut f = setup();
    put(&mut f, "A", "a1");
    f.vault.rename(f.env, &name("A"), &name("B")).unwrap();
    let other = f
        .vault
        .create_environment(f.project, "prod", EnvKind::Prod)
        .unwrap();
    assert_eq!(f.vault.renamed_to(other, &name("A")).unwrap(), None);
}
