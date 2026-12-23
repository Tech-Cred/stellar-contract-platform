use assert_cmd::Command;
use observatory_interface::ContractInterface;
use observatory_testutil::{module_with_spec, spec::spec_function};
use std::io::Write;

#[test]
fn stored_interfaces_and_matrix_use_the_same_changes_as_wasm() {
    let old_bytes = module_with_spec(&[
        spec_function("keep", &[], None),
        spec_function("remove", &[], None),
    ]);
    let new_bytes = module_with_spec(&[spec_function("keep", &[], None)]);
    let mut old = tempfile::NamedTempFile::new().unwrap();
    let mut new = tempfile::NamedTempFile::new().unwrap();
    old.write_all(&old_bytes).unwrap();
    new.write_all(&new_bytes).unwrap();
    let mut stored = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    stored
        .write_all(&serde_json::to_vec(&ContractInterface::from_wasm(&old_bytes).unwrap()).unwrap())
        .unwrap();
    let output = |left: &std::path::Path| {
        Command::cargo_bin("stellar-contract-platform")
            .unwrap()
            .arg("diff")
            .arg(left)
            .arg(new.path())
            .arg("--format")
            .arg("json")
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    };
    assert_eq!(output(old.path()), output(stored.path()));
    let matrix = Command::cargo_bin("stellar-contract-platform")
        .unwrap()
        .args(["compat", "matrix"])
        .arg(stored.path())
        .arg(new.path())
        .args(["--format", "json"])
        .assert()
        .code(6)
        .get_output()
        .stdout
        .clone();
    let matrix: serde_json::Value = serde_json::from_slice(&matrix).unwrap();
    assert_eq!(matrix["data"]["rows"][0]["kind"], "function_removed");
    assert_eq!(matrix["data"]["strict_status"], "incompatible");
    let mut invalid = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    invalid.write_all(b"{\"schema_version\":\"999\"}").unwrap();
    Command::cargo_bin("stellar-contract-platform")
        .unwrap()
        .arg("diff")
        .arg(invalid.path())
        .arg(new.path())
        .assert()
        .code(4);
}
