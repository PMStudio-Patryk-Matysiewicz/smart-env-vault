//! Backup files (F10, [[Plany/F10 - Plan wdrożenia]]): `Vault::backup`,
//! `Backup::open`, `verify`, `compare` and `restore`, recovery with the
//! recovery key alone, no plaintext and no `state.db` data in a backup.

use rusqlite::{Connection, params};
use smart_env_vault::{
    BACKUP_FORMAT, Backup, DataPaths, DeviceKey, EnvKind, EnvironmentDiff, EnvironmentId, KeyError,
    Presence, ProjectId, RecipientKind, RecoveryKey, Role, SecretError, SecretValue, TrustDecision,
    VarName, VariableDiff, Vault, VaultError,
};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    path: PathBuf,
    vault: Vault,
    project: ProjectId,
    dev: EnvironmentId,
    prod: EnvironmentId,
    device: DeviceKey,
    recovery: RecoveryKey,
}

/// Vault with owner "trawers", device "laptop", the recovery recipient and
/// project `payments`: `dev` (`A=dev-a` set twice, so version 2 with
/// `dev-a-1` in history; `B=dev-b`) and `prod` (`A=prod-a`).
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
    let dev = vault
        .create_environment(project, "dev", EnvKind::Dev)
        .unwrap();
    let prod = vault
        .create_environment(project, "prod", EnvKind::Prod)
        .unwrap();
    vault
        .set(dev, &name("A"), &value("dev-a-1"), &device)
        .unwrap();
    vault
        .set(dev, &name("A"), &value("dev-a"), &device)
        .unwrap();
    vault
        .set(dev, &name("B"), &value("dev-b"), &device)
        .unwrap();
    vault
        .set(prod, &name("A"), &value("prod-a"), &device)
        .unwrap();
    Fixture {
        dir,
        path,
        vault,
        project,
        dev,
        prod,
        device,
        recovery,
    }
}

impl Fixture {
    fn backup_path(&self) -> PathBuf {
        self.dir.path().join("vault.backup")
    }

    /// Backs up to [`Fixture::backup_path`].
    fn backup(&self) -> PathBuf {
        let path = self.backup_path();
        self.vault.backup(&path).unwrap();
        path
    }

    fn get(&self, env: EnvironmentId, var: &str) -> Option<String> {
        self.vault
            .get(env, &name(var), &self.device)
            .unwrap()
            .map(|value| value.expose().to_owned())
    }
}

fn name(text: &str) -> VarName {
    VarName::parse(text).unwrap()
}

fn value(text: &str) -> SecretValue {
    SecretValue::new(text.to_owned()).unwrap()
}

fn err<T: std::fmt::Debug>(result: Result<T, VaultError>) -> VaultError {
    match result {
        Ok(ok) => panic!("expected an error, got {ok:?}"),
        Err(error) => error,
    }
}

fn raw(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Names of the files in `dir`, sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Flips the last byte of a ciphertext in the backup file: the current
/// value of `var` in `env`, or its history version `version`.
fn tamper(path: &Path, env: EnvironmentId, var: &str, version: Option<u32>) {
    let db = raw(path);
    let (table, key) = match version {
        None => ("secrets", None),
        Some(version) => ("secret_versions", Some(version)),
    };
    let key_id: Vec<u8> = db
        .query_row(
            "SELECT key_id FROM secrets WHERE environment_id = ?1 AND name = ?2",
            params![env, var],
            |row| row.get(0),
        )
        .unwrap();
    let (select, update) = match key {
        None => (
            format!("SELECT ciphertext FROM {table} WHERE key_id = ?1"),
            format!("UPDATE {table} SET ciphertext = ?2 WHERE key_id = ?1"),
        ),
        Some(version) => (
            format!("SELECT ciphertext FROM {table} WHERE key_id = ?1 AND version = {version}"),
            format!("UPDATE {table} SET ciphertext = ?2 WHERE key_id = ?1 AND version = {version}"),
        ),
    };
    let mut ciphertext: Vec<u8> = db.query_row(&select, [&key_id], |row| row.get(0)).unwrap();
    *ciphertext.last_mut().unwrap() ^= 0x01;
    assert_eq!(db.execute(&update, params![key_id, ciphertext]).unwrap(), 1);
}

// --- Vault::backup ------------------------------------------------------------

#[cfg(unix)]
#[test]
fn backup_file_is_readable_only_by_owner() {
    use std::os::unix::fs::PermissionsExt;
    let f = setup();
    let path = f.backup();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn backup_refuses_existing_file_and_leaves_it_untouched() {
    let f = setup();
    let path = f.backup_path();
    std::fs::write(&path, b"keep me").unwrap();

    assert!(matches!(
        err(f.vault.backup(&path)),
        VaultError::BackupExists
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
}

#[test]
fn backup_refuses_existing_directory() {
    let f = setup();
    let path = f.dir.path().join("backups");
    std::fs::create_dir(&path).unwrap();

    assert!(matches!(
        err(f.vault.backup(&path)),
        VaultError::BackupExists
    ));
}

#[test]
fn backup_summary_counts_projects_environments_and_live_variables() {
    let mut f = setup();
    f.vault
        .set(f.dev, &name("GONE"), &value("x"), &f.device)
        .unwrap();
    f.vault.remove(f.dev, &name("GONE")).unwrap();
    let billing = f.vault.create_project("billing").unwrap();
    f.vault
        .create_environment(billing, "dev", EnvKind::Dev)
        .unwrap();

    let summary = f.vault.backup(&f.backup_path()).unwrap();

    assert_eq!(summary.vault, f.vault.id());
    assert_eq!(summary.format, BACKUP_FORMAT);
    assert_eq!(summary.projects, 2);
    assert_eq!(summary.environments, 3);
    // A, B in dev and A in prod; the removed GONE does not count.
    assert_eq!(summary.variables, 3);
    assert_eq!(summary.created_at.len(), "2026-12-14 10:00:00".len());
}

#[test]
fn opened_backup_has_the_same_summary() {
    let f = setup();
    let path = f.backup_path();
    let written = f.vault.backup(&path).unwrap();

    let backup = Backup::open(&path).unwrap();

    assert_eq!(backup.summary(), &written);
}

#[test]
fn backup_needs_no_key_and_does_not_change_the_vault() {
    let f = setup();
    let before = std::fs::read(&f.path).unwrap();
    let revision = f.vault.revision(f.dev).unwrap();

    f.backup();

    assert_eq!(std::fs::read(&f.path).unwrap(), before);
    assert_eq!(f.vault.revision(f.dev).unwrap(), revision);
}

// --- restore ---------------------------------------------------------------------

#[test]
fn restore_brings_back_values_history_and_revision_of_the_backup() {
    let mut f = setup();
    let path = f.backup();
    let revision = f.vault.revision(f.dev).unwrap();
    let history = f.vault.history(f.dev, &name("A")).unwrap();
    f.vault
        .set(f.dev, &name("A"), &value("changed"), &f.device)
        .unwrap();
    f.vault
        .set(f.dev, &name("NEW"), &value("new"), &f.device)
        .unwrap();
    f.vault.remove(f.dev, &name("B")).unwrap();

    let restored = Backup::open(&path).unwrap().restore(&f.path).unwrap();
    f.vault = restored;

    assert_eq!(f.get(f.dev, "A").as_deref(), Some("dev-a"));
    assert_eq!(f.get(f.dev, "B").as_deref(), Some("dev-b"));
    assert_eq!(f.get(f.dev, "NEW"), None);
    assert_eq!(f.get(f.prod, "A").as_deref(), Some("prod-a"));
    assert_eq!(f.vault.history(f.dev, &name("A")).unwrap(), history);
    assert_eq!(f.vault.revision(f.dev).unwrap(), revision);
}

#[test]
fn restore_removes_environments_created_after_the_backup() {
    let mut f = setup();
    let path = f.backup();
    let qa = f
        .vault
        .create_environment(f.project, "qa", EnvKind::Custom)
        .unwrap();

    f.vault = Backup::open(&path).unwrap().restore(&f.path).unwrap();

    let names: Vec<String> = f
        .vault
        .environments(f.project)
        .unwrap()
        .into_iter()
        .map(|info| info.name)
        .collect();
    assert_eq!(names, ["dev", "prod"]);
    assert!(matches!(
        err(f.vault.list(qa)),
        VaultError::EnvironmentNotFound
    ));
}

#[test]
fn restore_brings_back_a_removed_environment() {
    let mut f = setup();
    let path = f.backup();
    f.vault.remove_environment(f.prod).unwrap();

    f.vault = Backup::open(&path).unwrap().restore(&f.path).unwrap();

    assert_eq!(f.get(f.prod, "A").as_deref(), Some("prod-a"));
}

#[test]
fn restore_keeps_the_vault_id_and_ids_of_the_backup() {
    let mut f = setup();
    let id = f.vault.id();
    let path = f.backup();

    f.vault = Backup::open(&path).unwrap().restore(&f.path).unwrap();

    assert_eq!(f.vault.id(), id);
    assert_eq!(f.vault.find_project("payments").unwrap(), Some(f.project));
}

#[test]
fn restore_creates_a_missing_vault_file() {
    let f = setup();
    let path = f.backup();
    let target = f.dir.path().join("elsewhere.db");

    let vault = Backup::open(&path).unwrap().restore(&target).unwrap();

    assert_eq!(vault.id(), f.vault.id());
    assert!(Vault::open(&target).is_ok());
}

#[cfg(unix)]
#[test]
fn restored_vault_is_readable_only_by_owner_and_leaves_no_temporary_files() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = setup();
    let path = f.backup();
    let before = files(f.dir.path());

    f.vault = Backup::open(&path).unwrap().restore(&f.path).unwrap();

    let mode = std::fs::metadata(&f.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(files(f.dir.path()), before);
}

#[test]
fn restore_leaves_the_backup_file_unchanged() {
    let mut f = setup();
    let path = f.backup();
    let bytes = std::fs::read(&path).unwrap();

    f.vault = Backup::open(&path).unwrap().restore(&f.path).unwrap();
    f.vault
        .set(f.dev, &name("A"), &value("after"), &f.device)
        .unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

// --- Backup::open refuses -------------------------------------------------------

#[test]
fn open_rejects_a_file_that_is_not_sqlite() {
    let f = setup();
    let path = f.backup_path();
    std::fs::write(
        &path,
        b"definitely not a backup, just some text\n".repeat(200),
    )
    .unwrap();

    assert!(matches!(
        err(Backup::open(&path)),
        VaultError::BackupCorrupted
    ));
}

#[test]
fn open_rejects_a_truncated_backup() {
    let f = setup();
    let path = f.backup();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();

    assert!(matches!(
        err(Backup::open(&path)),
        VaultError::BackupCorrupted
    ));
}

#[test]
fn open_rejects_a_plain_vault_file() {
    let f = setup();

    assert!(matches!(
        err(Backup::open(&f.path)),
        VaultError::BackupCorrupted
    ));
}

#[test]
fn open_rejects_an_unknown_format_version() {
    let f = setup();
    let path = f.backup();
    raw(&path)
        .execute("UPDATE backup_info SET format = ?1", [BACKUP_FORMAT + 1])
        .unwrap();

    assert!(matches!(
        err(Backup::open(&path)),
        VaultError::UnsupportedBackup
    ));
}

#[test]
fn open_rejects_a_newer_vault_schema() {
    let f = setup();
    let path = f.backup();
    raw(&path).pragma_update(None, "user_version", 99).unwrap();

    assert!(matches!(
        err(Backup::open(&path)),
        VaultError::UnsupportedBackup
    ));
}

#[test]
fn open_of_a_missing_file_creates_nothing() {
    let f = setup();
    let path = f.backup_path();

    assert!(Backup::open(&path).is_err());
    assert!(!path.exists());
}

#[test]
fn open_and_verify_never_change_the_backup_file() {
    let f = setup();
    let path = f.backup();
    let bytes = std::fs::read(&path).unwrap();

    let backup = Backup::open(&path).unwrap();
    backup.verify(&f.device).unwrap();
    drop(backup);

    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

// --- Backup::verify -------------------------------------------------------------

#[test]
fn verify_passes_with_the_device_key() {
    let f = setup();
    let backup = Backup::open(&f.backup()).unwrap();
    backup.verify(&f.device).unwrap();
}

#[test]
fn verify_passes_with_the_recovery_key() {
    let f = setup();
    let backup = Backup::open(&f.backup()).unwrap();
    backup.verify(&f.recovery).unwrap();
}

#[test]
fn verify_with_a_foreign_key_fails_to_unwrap() {
    let f = setup();
    let backup = Backup::open(&f.backup()).unwrap();

    assert!(matches!(
        err(backup.verify(&DeviceKey::generate())),
        VaultError::Key(KeyError::Unwrap)
    ));
}

#[test]
fn verify_detects_a_tampered_current_value() {
    let f = setup();
    let path = f.backup();
    tamper(&path, f.prod, "A", None);

    let backup = Backup::open(&path).unwrap();

    assert!(matches!(
        err(backup.verify(&f.device)),
        VaultError::Secret(SecretError::Decrypt)
    ));
}

#[test]
fn verify_detects_a_tampered_history_value() {
    let f = setup();
    let path = f.backup();
    tamper(&path, f.dev, "A", Some(1));

    let backup = Backup::open(&path).unwrap();

    assert!(matches!(
        err(backup.verify(&f.device)),
        VaultError::Secret(SecretError::Decrypt)
    ));
}

// --- Backup::compare ------------------------------------------------------------

#[test]
fn compare_finds_nothing_for_an_unchanged_vault() {
    let f = setup();
    let backup = Backup::open(&f.backup()).unwrap();

    assert_eq!(backup.compare(&f.vault).unwrap(), vec![]);
}

#[test]
fn compare_lists_changed_added_and_removed_variables() {
    let mut f = setup();
    let backup = Backup::open(&f.backup()).unwrap();
    f.vault
        .set(f.dev, &name("A"), &value("changed"), &f.device)
        .unwrap();
    f.vault
        .set(f.dev, &name("NEW"), &value("new"), &f.device)
        .unwrap();
    f.vault.remove(f.dev, &name("B")).unwrap();

    assert_eq!(
        backup.compare(&f.vault).unwrap(),
        vec![EnvironmentDiff {
            project: "payments".to_owned(),
            environment: "dev".to_owned(),
            presence: Presence::Both,
            variables: vec![
                VariableDiff {
                    name: name("A"),
                    vault_version: Some(3),
                    backup_version: Some(2),
                },
                VariableDiff {
                    name: name("B"),
                    vault_version: None,
                    backup_version: Some(1),
                },
                VariableDiff {
                    name: name("NEW"),
                    vault_version: Some(1),
                    backup_version: None,
                },
            ],
        }]
    );
}

#[test]
fn compare_lists_environments_only_in_the_vault_or_only_in_the_backup() {
    let mut f = setup();
    let backup = Backup::open(&f.backup()).unwrap();
    f.vault.remove_environment(f.prod).unwrap();
    f.vault
        .create_environment(f.project, "qa", EnvKind::Custom)
        .unwrap();

    assert_eq!(
        backup.compare(&f.vault).unwrap(),
        vec![
            EnvironmentDiff {
                project: "payments".to_owned(),
                environment: "prod".to_owned(),
                presence: Presence::OnlyInBackup,
                variables: vec![],
            },
            EnvironmentDiff {
                project: "payments".to_owned(),
                environment: "qa".to_owned(),
                presence: Presence::OnlyInVault,
                variables: vec![],
            },
        ]
    );
}

#[test]
fn compare_needs_no_key_and_matches_environments_by_id() {
    let mut f = setup();
    let backup = Backup::open(&f.backup()).unwrap();
    // A rename keeps the id: no change of presence, no changed variables.
    f.vault.rename_environment(f.dev, "development").unwrap();

    assert_eq!(backup.compare(&f.vault).unwrap(), vec![]);
}

// --- recovery with the recovery key alone (TDD 4) -------------------------------

#[test]
fn new_device_recovers_everything_with_the_recovery_key_alone() {
    let f = setup();
    let path = f.backup();
    let recovery = f.recovery;
    drop(f.vault);
    // A clean machine: only the backup file and the recovery key.
    let machine = TempDir::new().unwrap();
    let target = machine.path().join("vault.db");
    let laptop2 = DeviceKey::generate();

    let backup = Backup::open(&path).unwrap();
    backup.verify(&recovery).unwrap();
    let mut vault = backup.restore(&target).unwrap();
    let owner = vault
        .members()
        .unwrap()
        .into_iter()
        .find(|member| member.role == Role::Owner)
        .unwrap()
        .account;
    vault
        .add_device(owner, "laptop-2", &laptop2.public(), &recovery)
        .unwrap();

    let read = |env, var: &str| {
        vault
            .get(env, &name(var), &laptop2)
            .unwrap()
            .map(|value| value.expose().to_owned())
    };
    assert_eq!(read(f.dev, "A").as_deref(), Some("dev-a"));
    assert_eq!(read(f.dev, "B").as_deref(), Some("dev-b"));
    assert_eq!(read(f.prod, "A").as_deref(), Some("prod-a"));
    // Undo still works: the history DEK versions are wrapped too.
    let mut vault = vault;
    vault.undo(f.dev, &name("A"), &laptop2).unwrap();
    assert_eq!(
        vault
            .get(f.dev, &name("A"), &laptop2)
            .unwrap()
            .unwrap()
            .expose(),
        "dev-a-1"
    );
}

// --- no plaintext, no state.db (TDD 6) --------------------------------------------

#[test]
fn backup_holds_no_plaintext_and_no_key_material() {
    let marker = "PLAINTEXT-MARKER-b4c1";
    let mut f = setup();
    f.vault
        .set(f.dev, &name("M"), &value(marker), &f.device)
        .unwrap();
    f.vault
        .set(f.dev, &name("M"), &value("newer"), &f.device)
        .unwrap(); // the marker stays only in history

    let bytes = std::fs::read(f.backup()).unwrap();

    assert!(!contains(&bytes, marker.as_bytes()), "plaintext in backup");
    assert!(
        !contains(&bytes, b"AGE-SECRET-KEY"),
        "private key in backup"
    );
}

#[test]
fn backup_holds_nothing_from_state_db() {
    let dir = TempDir::new().unwrap();
    let data = DataPaths::from_root(dir.path().join("smart-env"));
    let (mut vault, state) = data.initialize().unwrap();
    let device = DeviceKey::generate();
    let account = vault.create_account("trawers").unwrap();
    vault.add_member(account, Role::Owner).unwrap();
    vault
        .add_device(account, "laptop", &device.public(), &device)
        .unwrap();
    let project = vault.create_project("payments").unwrap();
    let env = vault
        .create_environment(project, "dev", EnvKind::Dev)
        .unwrap();
    let trusted = dir.path().join("code-STATE-MARKER-91e2");
    state
        .set_trust(
            &trusted,
            &TrustDecision::Allowed {
                file_hash: [7; 32],
                project_id: project,
            },
        )
        .unwrap();
    state
        .set_chosen_environment(&dir.path().join("choice-STATE-MARKER-91e2"), project, env)
        .unwrap();
    let path = dir.path().join("vault.backup");

    vault.backup(&path).unwrap();

    let bytes = std::fs::read(&path).unwrap();
    assert!(
        !contains(&bytes, b"STATE-MARKER-91e2"),
        "state.db data in backup"
    );
}
