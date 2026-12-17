//! Device key derived from one seed (ADR-002, A9). The reference vector is a
//! format test: it was computed outside this code (pure Python after RFC
//! 5869, 7748, 8032 and BIP-173), so changing labels or the text form fails it.

use secrecy::{ExposeSecret, SecretString};
use smart_env_vault::{DeviceKey, KeyError, RecoveryKey};

const SEED: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const SEED_TEXT: &str =
    "se-device-seed-v1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const X25519_PUBLIC: &str = "age1pq1p4yqpavvz4e5za6kupfv979jpcs2scaxt0lvxl9wgkfqw9jtdlfr4f04c844cqermwqfrew8q0e67tyz0tmf599rtvpd659la9aemj3p2eqg3tuf7gy9lk2p6ysm70pckeyn4wkdtvv8qjd4kp2vhpsv29hm5jznwwcsj79qfxy47dzpwgsnqr6jhzhlz5cwxlj69876x2wrqv7zgka294dk2xp9q802hnljjqu8vefrfq4un6fq2w29yckus0lcmvd5lwpllav3pyetc6ervl7c24m6z8xfqeyk9jyqsvdl206a6kug2y2n8j7fzupmgnw7h83zxj0lj5nauhmf0fdppchvq09tupa839mlmjr9cg76qdacrqlmxaeutzm32pu9yu83y9s0s5mfgudf67zeantq92rgemuus38rlj90g42fsl2myjezka8hsqevt3gkr39tlnq2zycrzrxz4v58rrruz2md49vc6phfxxzqxnmhygnqquwfn3tjrqwuqmdnhq4p0wltm66gfwcq8374jwrmy4rkcwpjyg3qta26eqqnpplzcep5jkwevetnqfqxfj64vstecj3l2k4n9fvk6a9erzq6237xkxphejsvrqcuyvmx6dhq5pntd2avsuysedcu4crf3ttmzfggdrjhrfkxh7ujshevjykk0fp7ts2ec7px8j2u5a95km0z9erayjvk8qx6qvfljyynpl2jxgar8pschqpcwxjhah6uswjrn3fhxha2pgxfte3rw6xyrp9kwngyq232keyv45nt994qxeamx04ty5hgcjuv5dn4lpnfh5xevcjpeju362yehd6wfva3gxku3lnyxjn4g5gmrzg84jnry9qgr98hhtukf2ws2p6wdeek2qfk4z9m33ee3php7xrccy3z6zfzyj7qy773g3d75cmk8nccrdhm0swyjmwkdfvqtwv9fysuyk892dh4s5aq75fsrcpev6pj36cjd692hypguvcaj2fxyccxlgug80c3f3uf8qpjhz9rl7amckvudgdss6e98x0kckcqlxu45a9xh4eekzurrfv844z8mkz3axkss7nc2vn45emye9jn4wzqr8vspew7ggzefg2aff57awpn8neu0tn73fn3gpwy8ezps8qyyu45p8dvtxm5y6np9cc88tnpplktdj3swju2xaqaq24c7zvt4983tgyf2axv6crl4unkfwftde4gvyvxj7xu5g539yjg3szychvskzlnysd93xc3jc2y50mthwm9s3a00srsq63d8ffz5tzshac9n7w0csenypzhgwd2uvm5zer94vrpf3vt4wfdmhydeyvre6xkvmseywkx53z6rkea8ya6ek6jnya653xx8gj64yvdslpudq2symcscr38pwxmduqe7f35fhghhnndgz3mw4st8jj2n5mra79crl7ugpnks2tm2svdj2cjj3yvc6qdwqjw5qa89s90vqugn5f4k7c3cnjxmfqdrmrjs4g4kxhpzxhker8l8y82wd2562et4naqczpkclnpfyhf2f2ecesfcq6xkmxpw6q94988qgvs56njkg03pksd8tf5v4gnta9h6ee97usz026qnp55dsurtzs56l39lenshjahhnn9zwh6fjwwu4asad2q3r0n2a0eve82xqglpuq9y7zfrswmchn9twvnk4mpsurvsnwcyq940vgsyshewv4r929qavkrv590w4756wg2399wjmvq5q72kgmpgqqftfs6ax4hcj4tv8wcf8n5kngejzgkj3s4mrrfg05x8zg49yewuf9zv8zw8h2j6gjyjh720qpwdz6749evq5u0phrpadmaq8hp6fgtf25cx8tl24fu59nud9ezac4g4atu5kqecghuu7c5rq8jszflg2stf3twg2ffz5rku6hh62ua0eey9ua047gr";
const ED25519_PUBLIC: &str = "7d827b7d392cf3b0dfe1ffe6d643a741080e1c0ce24db451ea14d730575593c3";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn secret(text: &str) -> SecretString {
    SecretString::from(text.to_owned())
}

#[test]
fn seed_derives_reference_keys() {
    let key = DeviceKey::from_seed(SEED);

    assert_eq!(key.public().to_string(), X25519_PUBLIC);
    assert_eq!(hex(key.signing_public().as_bytes()), ED25519_PUBLIC);
}

#[test]
fn text_form_is_versioned_hex_seed() {
    assert_eq!(
        DeviceKey::from_seed(SEED).to_secret().expose_secret(),
        SEED_TEXT
    );
}

#[test]
fn text_form_restores_both_keys() {
    let key = DeviceKey::from_secret(&secret(SEED_TEXT)).unwrap();

    assert_eq!(key.public().to_string(), X25519_PUBLIC);
    assert_eq!(hex(key.signing_public().as_bytes()), ED25519_PUBLIC);
}

#[test]
fn generated_key_round_trips_through_text() {
    let key = DeviceKey::generate();
    let restored = DeviceKey::from_secret(&key.to_secret()).unwrap();

    assert!(
        key.to_secret()
            .expose_secret()
            .starts_with("se-device-seed-v1:")
    );
    assert_eq!(restored.public(), key.public());
    assert_eq!(restored.signing_public(), key.signing_public());
}

#[test]
fn generated_keys_differ() {
    let (a, b) = (DeviceKey::generate(), DeviceKey::generate());

    assert_ne!(a.public(), b.public());
    assert_ne!(a.signing_public(), b.signing_public());
}

#[test]
fn rejects_other_text_forms() {
    // A valid `age` identity (the pre-A9 device key format) must be refused.
    let (_, age_identity) = RecoveryKey::generate();
    let cases = [
        age_identity.expose_secret().to_owned(),
        SEED_TEXT.replace("-v1:", "-v2:"),
        SEED_TEXT.to_uppercase(),
        SEED_TEXT[..SEED_TEXT.len() - 2].to_owned(),
        format!("{SEED_TEXT}00"),
        SEED_TEXT.replace("1f", "zz"),
        format!(" {SEED_TEXT}"),
        String::new(),
    ];
    for text in cases {
        assert_eq!(
            DeviceKey::from_secret(&secret(&text)).unwrap_err(),
            KeyError::InvalidDeviceKey,
            "{text:?}"
        );
    }
}

#[test]
fn signature_verifies_with_own_key_only() {
    let key = DeviceKey::from_seed(SEED);
    let other = DeviceKey::generate();
    let signature = key.sign(b"attest device");

    assert!(key.signing_public().verify(b"attest device", &signature));
    assert!(!key.signing_public().verify(b"attest device!", &signature));
    assert!(!other.signing_public().verify(b"attest device", &signature));
}

#[test]
fn debug_hides_seed() {
    let debug = format!("{:?}", DeviceKey::from_seed(SEED));

    assert!(!debug.contains("000102030405"));
    assert!(!debug.contains("se-device-seed"));
}
