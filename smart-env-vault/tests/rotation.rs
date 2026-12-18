//! DEK rotation (F08 4, [[Plany/rotate - Plan wdrożenia]]): `Vault::rotate`
//! and `Vault::rotation_plan`. A new DEK version wrapped for active
//! recipients only, every value re-encrypted in one transaction, older
//! versions retired without envelopes.

use rusqlite::types::Value;
use rusqlite::{Connection, params};
use smart_env_vault::{
    Backup, DeviceKey, EnvKind, EnvironmentId, KeyError, ProjectId, Recipient, RecipientId,
    RecipientKind, RecoveryKey, Role, Rotation, SecretError, SecretValue, Unwrapper, VarName,
    Vault, VaultError,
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
    device_id: RecipientId,
    recovery_id: RecipientId,
}

/// Vault with owner "trawers", device "laptop", recipient "recovery" and
/// project `payments`:
/// - `dev`: `A` set three times (version 3, two versions in history), `B`
///   removed, `C`; five encrypted values in all;
/// - `prod`: `P`.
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
    let dev = vault
        .create_environment(project, "dev", EnvKind::Dev)
        .unwrap();
    let prod = vault
        .create_environment(project, "prod", EnvKind::Prod)
        .unwrap();
    for (var, text) in [
        ("A", "rotation-a1"),
        ("A", "rotation-a2"),
        ("A", "rotation-a3"),
        ("B", "rotation-b"),
        ("C", "rotation-c"),
    ] {
        vault.set(dev, &name(var), &value(text), &device).unwrap();
    }
    vault.remove(dev, &name("B")).unwrap();
    vault
        .set(prod, &name("P"), &value("rotation-p"), &device)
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
        device_id,
        recovery_id,
    }
}

/// Encrypted values of `dev` in the fixture: `A` ×3, `B`, `C`.
const DEV_VALUES: usize = 5;

/// Every value of the fixture, for the plaintext scan.
const PLAINTEXTS: [&str; 6] = [
    "rotation-a1",
    "rotation-a2",
    "rotation-a3",
    "rotation-b",
    "rotation-c",
    "rotation-p",
];

fn name(text: &str) -> VarName {
    VarName::parse(text).unwrap()
}

fn value(text: &str) -> SecretValue {
    SecretValue::new(text.to_owned()).unwrap()
}

fn err<T: std::fmt::Debug>(result: Result<T, VaultError>) -> VaultError {
    match result {
        Ok(value) => panic!("expected an error, got {value:?}"),
        Err(error) => error,
    }
}

fn read(vault: &Vault, env: EnvironmentId, var: &str, key: &impl Unwrapper) -> Option<String> {
    vault
        .get(env, &name(var), key)
        .unwrap()
        .map(|value| value.expose().to_owned())
}

fn labels(recipients: &[Recipient]) -> Vec<String> {
    recipients.iter().map(|r| r.label.clone()).collect()
}

/// Direct access to the database file, bypassing `Vault`.
fn raw(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

/// Every row of `sql`, as SQLite values.
fn query(path: &Path, sql: &str, env: EnvironmentId) -> Vec<Vec<Value>> {
    let db = raw(path);
    let mut statement = db.prepare(sql).unwrap();
    let columns = statement.column_count();
    statement
        .query_map(params![env], |row| {
            (0..columns).map(|i| row.get::<_, Value>(i)).collect()
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Everything rotation may touch for one environment: DEK versions,
/// envelopes, current values, history and the revision.
fn snapshot(path: &Path, env: EnvironmentId) -> Vec<Vec<Vec<Value>>> {
    [
        "SELECT * FROM environment_deks WHERE environment_id = ?1 ORDER BY version",
        "SELECT * FROM dek_wraps WHERE environment_id = ?1 ORDER BY dek_version, recipient_id",
        "SELECT * FROM secrets WHERE environment_id = ?1 ORDER BY key_id",
        "SELECT v.* FROM secret_versions v JOIN secrets s ON s.key_id = v.key_id
          WHERE s.environment_id = ?1 ORDER BY v.key_id, v.version",
        "SELECT revision FROM environments WHERE id = ?1",
    ]
    .iter()
    .map(|sql| query(path, sql, env))
    .collect()
}

/// (nonce, ciphertext) of every encrypted value of `env`: current and
/// history, in a stable order.
fn sealed(path: &Path, env: EnvironmentId) -> Vec<(Vec<u8>, Vec<u8>)> {
    let db = raw(path);
    let mut statement = db
        .prepare(
            "SELECT s.key_id, s.version, s.nonce, s.ciphertext FROM secrets s
              WHERE s.environment_id = ?1
             UNION ALL
             SELECT v.key_id, v.version, v.nonce, v.ciphertext FROM secret_versions v
               JOIN secrets s ON s.key_id = v.key_id
              WHERE s.environment_id = ?1
             ORDER BY 1, 2",
        )
        .unwrap();
    statement
        .query_map(params![env], |row| Ok((row.get(2)?, row.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Everything but the encryption of every value of `env`: identity, name,
/// version, operation and times.
fn value_metadata(path: &Path, env: EnvironmentId) -> Vec<Vec<Vec<Value>>> {
    [
        "SELECT key_id, name, version, inject, operation, restored_version, updated_at,
                deleted_at
           FROM secrets WHERE environment_id = ?1 ORDER BY key_id",
        "SELECT v.key_id, v.version, v.operation, v.restored_version, v.created_at
           FROM secret_versions v JOIN secrets s ON s.key_id = v.key_id
          WHERE s.environment_id = ?1 ORDER BY v.key_id, v.version",
    ]
    .iter()
    .map(|sql| query(path, sql, env))
    .collect()
}

/// DEK version of every encrypted value of `env`, current and history.
fn value_dek_versions(path: &Path, env: EnvironmentId) -> Vec<i64> {
    query(
        path,
        "SELECT dek_version FROM secrets WHERE environment_id = ?1
         UNION ALL
         SELECT v.dek_version FROM secret_versions v JOIN secrets s ON s.key_id = v.key_id
          WHERE s.environment_id = ?1",
        env,
    )
    .into_iter()
    .map(|row| match row[0] {
        Value::Integer(version) => version,
        ref other => panic!("dek_version {other:?}"),
    })
    .collect()
}

/// (version, retired) of every DEK version of `env`.
fn dek_versions(path: &Path, env: EnvironmentId) -> Vec<(i64, bool)> {
    let db = raw(path);
    let mut statement = db
        .prepare(
            "SELECT version, retired_at IS NOT NULL FROM environment_deks
              WHERE environment_id = ?1 ORDER BY version",
        )
        .unwrap();
    statement
        .query_map(params![env], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn wraps_of(path: &Path, env: EnvironmentId, dek_version: u32) -> i64 {
    raw(path)
        .query_row(
            "SELECT count(*) FROM dek_wraps WHERE environment_id = ?1 AND dek_version = ?2",
            params![env, dek_version],
            |row| row.get(0),
        )
        .unwrap()
}

fn rotate(f: &mut Fixture, env: EnvironmentId) -> Rotation {
    f.vault.rotate(env, &f.device).unwrap()
}

fn rotate_dev(f: &mut Fixture) -> Rotation {
    let dev = f.dev;
    rotate(f, dev)
}

// --- rotation_plan ----------------------------------------------------------

#[test]
fn plan_shows_next_version_values_and_recipients_without_changes() {
    let f = setup();
    let before = snapshot(&f.path, f.dev);

    let plan = f.vault.rotation_plan(f.dev).unwrap();

    assert_eq!(plan.environment, f.dev);
    assert_eq!((plan.from, plan.to), (1, 2));
    assert_eq!(plan.values, DEV_VALUES);
    assert_eq!(labels(&plan.recipients), ["laptop", "recovery"]);
    assert!(plan.cut_off.is_empty());
    assert_eq!(snapshot(&f.path, f.dev), before);
}

#[test]
fn plan_lists_revoked_holder_as_cut_off() {
    let mut f = setup();
    f.vault.revoke_recipient(f.recovery_id).unwrap();

    let plan = f.vault.rotation_plan(f.dev).unwrap();

    assert_eq!(labels(&plan.recipients), ["laptop"]);
    assert_eq!(labels(&plan.cut_off), ["recovery"]);
    assert!(plan.cut_off[0].revoked);
}

#[test]
fn plan_of_unknown_environment_is_not_found() {
    let f = setup();
    let unknown = EnvironmentId::new();
    assert!(matches!(
        err(f.vault.rotation_plan(unknown)),
        VaultError::EnvironmentNotFound
    ));
}

// --- rotate -----------------------------------------------------------------

#[test]
fn rotate_moves_environment_to_next_dek_version() {
    let mut f = setup();
    let plan = f.vault.rotation_plan(f.dev).unwrap();

    let done = rotate_dev(&mut f);

    assert_eq!(done, plan);
    assert_eq!(dek_versions(&f.path, f.dev), [(1, true), (2, false)]);
    assert_eq!(f.vault.rotation_plan(f.dev).unwrap().from, 2);
}

#[test]
fn values_stay_readable_by_every_active_recipient() {
    let mut f = setup();
    rotate_dev(&mut f);

    assert_eq!(
        read(&f.vault, f.dev, "A", &f.device).as_deref(),
        Some("rotation-a3")
    );
    assert_eq!(
        read(&f.vault, f.dev, "C", &f.device).as_deref(),
        Some("rotation-c")
    );
    assert_eq!(
        read(&f.vault, f.dev, "A", &f.recovery).as_deref(),
        Some("rotation-a3")
    );
    assert_eq!(
        read(&f.vault, f.dev, "C", &f.recovery).as_deref(),
        Some("rotation-c")
    );
}

#[test]
fn every_ciphertext_and_nonce_changes() {
    let mut f = setup();
    let before = sealed(&f.path, f.dev);

    rotate_dev(&mut f);

    let after = sealed(&f.path, f.dev);
    assert_eq!(after.len(), DEV_VALUES);
    for ((old_nonce, old_text), (new_nonce, new_text)) in before.iter().zip(&after) {
        assert_ne!(old_nonce, new_nonce, "nonce reused");
        assert_ne!(old_text, new_text, "ciphertext unchanged");
    }
}

#[test]
fn no_value_keeps_the_old_dek_version() {
    let mut f = setup();
    rotate_dev(&mut f);

    let versions = value_dek_versions(&f.path, f.dev);
    assert_eq!(versions.len(), DEV_VALUES);
    assert!(versions.iter().all(|&v| v == 2), "{versions:?}");
}

#[test]
fn retired_dek_keeps_its_row_but_loses_envelopes() {
    let mut f = setup();
    rotate_dev(&mut f);

    assert_eq!(wraps_of(&f.path, f.dev, 1), 0);
    assert_eq!(wraps_of(&f.path, f.dev, 2), 2);
}

#[test]
fn metadata_is_unchanged_by_rotation() {
    let mut f = setup();
    let metadata = value_metadata(&f.path, f.dev);
    let listed = f.vault.list(f.dev).unwrap();
    let history = f.vault.history(f.dev, &name("A")).unwrap();
    let timeline = f.vault.timeline(f.dev, &name("B")).unwrap();

    rotate_dev(&mut f);

    assert_eq!(value_metadata(&f.path, f.dev), metadata);
    assert_eq!(f.vault.list(f.dev).unwrap(), listed);
    assert_eq!(f.vault.history(f.dev, &name("A")).unwrap(), history);
    assert_eq!(f.vault.timeline(f.dev, &name("B")).unwrap(), timeline);
}

#[test]
fn history_versions_restore_after_rotation() {
    let mut f = setup();
    rotate_dev(&mut f);

    f.vault.restore(f.dev, &name("A"), 1, &f.device).unwrap();
    assert_eq!(
        read(&f.vault, f.dev, "A", &f.device).as_deref(),
        Some("rotation-a1")
    );
    f.vault.restore(f.dev, &name("A"), 2, &f.device).unwrap();
    assert_eq!(
        read(&f.vault, f.dev, "A", &f.device).as_deref(),
        Some("rotation-a2")
    );
}

#[test]
fn removed_value_can_be_undone_after_rotation() {
    let mut f = setup();
    rotate_dev(&mut f);

    f.vault.undo(f.dev, &name("B"), &f.device).unwrap();

    assert_eq!(
        read(&f.vault, f.dev, "B", &f.device).as_deref(),
        Some("rotation-b")
    );
}

#[test]
fn revoked_recipient_loses_access_on_rotation() {
    let mut f = setup();
    f.vault.revoke_recipient(f.recovery_id).unwrap();

    let done = rotate_dev(&mut f);

    assert_eq!(labels(&done.recipients), ["laptop"]);
    assert_eq!(labels(&done.cut_off), ["recovery"]);
    assert!(matches!(
        err(f.vault.get(f.dev, &name("A"), &f.recovery)),
        VaultError::Key(KeyError::Unwrap)
    ));
    assert_eq!(
        labels(&f.vault.environment_recipients(f.dev).unwrap()),
        ["laptop"]
    );
    assert_eq!(
        read(&f.vault, f.dev, "A", &f.device).as_deref(),
        Some("rotation-a3")
    );
    // prod was not rotated: the revoked key still opens it (A2).
    assert_eq!(
        read(&f.vault, f.prod, "P", &f.recovery).as_deref(),
        Some("rotation-p")
    );
}

#[test]
fn new_dek_is_wrapped_for_recipient_added_before_rotation() {
    let mut f = setup();
    let machine = DeviceKey::generate();
    f.vault
        .add_recipient(RecipientKind::Machine, "ci", &machine.public(), &f.device)
        .unwrap();

    let done = rotate_dev(&mut f);

    assert_eq!(labels(&done.recipients), ["laptop", "recovery", "ci"]);
    assert_eq!(
        read(&f.vault, f.dev, "A", &machine).as_deref(),
        Some("rotation-a3")
    );
}

#[test]
fn adding_recipient_after_rotation_reads_values() {
    let mut f = setup();
    rotate_dev(&mut f);
    let machine = DeviceKey::generate();

    f.vault
        .add_recipient(RecipientKind::Machine, "ci", &machine.public(), &f.device)
        .unwrap();

    assert_eq!(
        read(&f.vault, f.dev, "A", &machine).as_deref(),
        Some("rotation-a3")
    );
    assert_eq!(
        read(&f.vault, f.prod, "P", &machine).as_deref(),
        Some("rotation-p")
    );
    assert_eq!(
        wraps_of(&f.path, f.dev, 1),
        0,
        "no envelope for a retired DEK"
    );
}

#[test]
fn rotation_bumps_revision_once() {
    let mut f = setup();
    let before = f.vault.revision(f.dev).unwrap();
    let prod = f.vault.revision(f.prod).unwrap();

    rotate_dev(&mut f);

    assert_eq!(f.vault.revision(f.dev).unwrap(), before + 1);
    assert_eq!(f.vault.revision(f.prod).unwrap(), prod);
}

#[test]
fn rotating_twice_reaches_version_three() {
    let mut f = setup();
    rotate_dev(&mut f);

    let done = rotate_dev(&mut f);

    assert_eq!((done.from, done.to), (2, 3));
    assert_eq!(
        dek_versions(&f.path, f.dev),
        [(1, true), (2, true), (3, false)]
    );
    assert_eq!(wraps_of(&f.path, f.dev, 2), 0);
    assert_eq!(
        read(&f.vault, f.dev, "A", &f.device).as_deref(),
        Some("rotation-a3")
    );
    assert_eq!(f.vault.history(f.dev, &name("A")).unwrap().len(), 3);
}

#[test]
fn empty_environment_rotates() {
    let mut f = setup();
    let empty = f
        .vault
        .create_environment(f.project, "staging", EnvKind::Staging)
        .unwrap();

    let done = rotate(&mut f, empty);

    assert_eq!((done.from, done.to, done.values), (1, 2, 0));
    assert_eq!(dek_versions(&f.path, empty), [(1, true), (2, false)]);
    f.vault
        .set(empty, &name("NEW"), &value("rotation-new"), &f.device)
        .unwrap();
    assert_eq!(
        read(&f.vault, empty, "NEW", &f.recovery).as_deref(),
        Some("rotation-new")
    );
}

#[test]
fn other_environments_are_untouched() {
    let mut f = setup();
    let prod = snapshot(&f.path, f.prod);

    rotate_dev(&mut f);

    assert_eq!(snapshot(&f.path, f.prod), prod);
}

#[test]
fn rotation_with_foreign_key_changes_nothing() {
    let mut f = setup();
    let before = snapshot(&f.path, f.dev);
    let intruder = DeviceKey::generate();

    let result = f.vault.rotate(f.dev, &intruder);

    assert!(matches!(err(result), VaultError::Key(KeyError::Unwrap)));
    assert_eq!(snapshot(&f.path, f.dev), before);
}

#[test]
fn rotation_without_active_recipient_is_refused() {
    let mut f = setup();
    f.vault.revoke_recipient(f.device_id).unwrap();
    f.vault.revoke_recipient(f.recovery_id).unwrap();
    let before = snapshot(&f.path, f.dev);

    let result = f.vault.rotate(f.dev, &f.device);

    assert!(matches!(err(result), VaultError::NoRecipients));
    assert_eq!(snapshot(&f.path, f.dev), before);
}

#[test]
fn rotate_unknown_environment_is_not_found() {
    let mut f = setup();
    let unknown = EnvironmentId::new();
    assert!(matches!(
        err(f.vault.rotate(unknown, &f.device)),
        VaultError::EnvironmentNotFound
    ));
}

#[test]
fn interrupted_rotation_leaves_no_mixed_versions() {
    let mut f = setup();
    // A damaged history value stops the rotation part way.
    let db = raw(&f.path);
    let original: Vec<u8> = db
        .query_row(
            "SELECT v.ciphertext FROM secret_versions v JOIN secrets s ON s.key_id = v.key_id
              WHERE s.environment_id = ?1 AND s.name = 'A' AND v.version = 1",
            params![f.dev],
            |row| row.get(0),
        )
        .unwrap();
    let mut damaged = original.clone();
    damaged[0] ^= 0xff;
    let set_history = |ciphertext: &[u8]| {
        db.execute(
            "UPDATE secret_versions SET ciphertext = ?2
              WHERE version = 1
                AND key_id = (SELECT key_id FROM secrets WHERE environment_id = ?1 AND name = 'A')",
            params![f.dev, ciphertext],
        )
        .unwrap();
    };
    set_history(&damaged);
    let before = snapshot(&f.path, f.dev);

    let result = f.vault.rotate(f.dev, &f.device);

    assert!(matches!(
        err(result),
        VaultError::Secret(SecretError::Decrypt)
    ));
    assert_eq!(snapshot(&f.path, f.dev), before);
    assert!(value_dek_versions(&f.path, f.dev).iter().all(|&v| v == 1));

    // Repaired, the same call goes through: nothing to resume by hand.
    set_history(&original);
    let done = rotate_dev(&mut f);
    assert_eq!((done.from, done.to), (1, 2));
    assert!(value_dek_versions(&f.path, f.dev).iter().all(|&v| v == 2));
    f.vault.restore(f.dev, &name("A"), 1, &f.device).unwrap();
    assert_eq!(
        read(&f.vault, f.dev, "A", &f.device).as_deref(),
        Some("rotation-a1")
    );
}

#[test]
fn plaintext_never_reaches_disk_after_rotation() {
    let mut f = setup();
    rotate_dev(&mut f);
    let Fixture { dir, vault, .. } = f;
    drop(vault);

    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        for marker in PLAINTEXTS {
            assert!(
                !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
                "plaintext found in {}",
                path.display()
            );
        }
    }
}

#[test]
fn backup_verifies_after_rotation() {
    let mut f = setup();
    f.vault.revoke_recipient(f.recovery_id).unwrap();
    rotate_dev(&mut f);
    let path = f.dir.path().join("vault.backup");

    f.vault.backup(&path).unwrap();

    Backup::open(&path).unwrap().verify(&f.device).unwrap();
}
