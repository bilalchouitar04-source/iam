use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn cli_policy_validate_and_audit_verify() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let db = dir.path().join("state.db");
    let audit_db = dir.path().join("audit.db");
    let policy_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("policies/example-policy.yaml");

    let mut cmd = Command::cargo_bin("iamctl").unwrap_or_else(|e| panic!("bin: {e}"));
    cmd.arg("--db")
        .arg(&db)
        .arg("--audit-db")
        .arg(&audit_db)
        .arg("init");
    cmd.assert().success();

    let mut validate = Command::cargo_bin("iamctl").unwrap_or_else(|e| panic!("bin: {e}"));
    validate
        .arg("--db")
        .arg(&db)
        .arg("--audit-db")
        .arg(&audit_db)
        .arg("policy")
        .arg("validate")
        .arg(&policy_path);
    validate
        .assert()
        .success()
        .stdout(predicate::str::contains("policy is valid"));

    let mut verify = Command::cargo_bin("iamctl").unwrap_or_else(|e| panic!("bin: {e}"));
    verify
        .arg("--db")
        .arg(&db)
        .arg("--audit-db")
        .arg(&audit_db)
        .arg("audit")
        .arg("verify");
    verify
        .assert()
        .success()
        .stdout(predicate::str::contains("OK"));
}
