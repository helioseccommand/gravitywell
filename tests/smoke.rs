#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use gravitywell::auth::sha256_hex;
use gravitywell::{
    CheckCaOptions, MeterClass, counter_suffix, meter_class, parse_model_grants, run_check_ca, run_check_ca_with,
};

#[test]
fn model_grants_and_meter_classification() {
    let grants = parse_model_grants("model-gateway:8810; bad:0, other.example:443");
    assert_eq!(grants.len(), 2);
    assert_eq!(meter_class(false, "model-gateway", 8810, &grants), MeterClass::Egress);
    assert_eq!(meter_class(true, "model-gateway", 8810, &grants), MeterClass::Model);
    assert_eq!(meter_class(true, "Model-Gateway.", 8810, &grants), MeterClass::Model);
    assert_eq!(meter_class(true, "memory-broker", 8765, &grants), MeterClass::Internal);
    assert_eq!(MeterClass::Model.redis_suffix(), "model_bytes");
    assert_eq!(MeterClass::Internal.redis_suffix(), "internal_bytes");
    assert_eq!(MeterClass::Egress.redis_suffix(), "bytes");
}

#[test]
fn counter_suffix_groups_allow_variants() {
    assert_eq!(counter_suffix("allowed"), "allowed");
    assert_eq!(counter_suffix("allowed_tor"), "allowed");
    assert_eq!(counter_suffix("blocked"), "blocked");
    assert_eq!(counter_suffix("denied"), "blocked");
}

#[test]
fn check_ca_accepts_unset_and_rejects_missing_file() {
    assert!(run_check_ca(None).is_ok());
    assert!(run_check_ca(Some("")).is_ok());
    assert!(run_check_ca(Some("/nonexistent/ca-bundle.pem")).is_err());

    let require = CheckCaOptions { require: true, print_sha256: false };
    assert!(run_check_ca_with(None, require).is_err());
    assert!(run_check_ca_with(Some("   "), require).is_err());
}

#[test]
fn check_ca_validates_pem_rejects_keys_and_prints_sha256() {
    let dir = std::env::temp_dir().join(format!("gw-ca-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let empty = dir.join("empty.pem");
    std::fs::write(&empty, b"").unwrap();
    assert!(run_check_ca(empty.to_str()).is_err());

    let garbage = dir.join("garbage.pem");
    std::fs::write(&garbage, b"not a pem file\n").unwrap();
    assert!(run_check_ca(garbage.to_str()).is_err());

    let with_key = dir.join("key.pem");
    std::fs::write(&with_key, b"-----BEGIN CERTIFICATE-----\nAAA=\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nBBB=\n-----END PRIVATE KEY-----\n").unwrap();
    assert!(run_check_ca(with_key.to_str()).is_err());

    let valid = dir.join("valid.pem");
    let pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    std::fs::write(&valid, pem).unwrap();
    let digest = run_check_ca_with(valid.to_str(), CheckCaOptions { require: true, print_sha256: true }).unwrap();
    assert_eq!(digest.as_deref(), Some(sha256_hex(pem).as_str()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = dir.join("locked.pem");
        std::fs::write(&locked, pem).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&locked).is_err() {
            assert!(run_check_ca(locked.to_str()).is_err());
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
