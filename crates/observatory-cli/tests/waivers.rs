use std::io::Write;

use assert_cmd::Command;
use observatory_testutil::module_with_spec;
use observatory_testutil::spec::spec_function;
use serde_json::json;

#[test]
fn waiver_cli_changes_only_explicitly_accepted_verdicts() {
    let mut old = tempfile::NamedTempFile::new().unwrap();
    let mut new = tempfile::NamedTempFile::new().unwrap();
    old.write_all(&module_with_spec(&[
        spec_function("keep", &[], None),
        spec_function("remove", &[], None),
    ]))
    .unwrap();
    new.write_all(&module_with_spec(&[spec_function("keep", &[], None)]))
        .unwrap();
    let mut waiver = tempfile::NamedTempFile::new().unwrap();
    let document = json!({"version": 1, "waivers": [{
        "kind": "function_removed", "path": "function::remove",
        "reason": "approved migration", "expires": "9999-12-31"
    }]});
    waiver.write_all(document.to_string().as_bytes()).unwrap();
    let mut command = Command::cargo_bin("stellar-contract-platform").unwrap();
    command
        .arg("compat")
        .arg(old.path())
        .arg(new.path())
        .assert()
        .code(6);
    let mut command = Command::cargo_bin("stellar-contract-platform").unwrap();
    let output = command
        .arg("compat")
        .arg(old.path())
        .arg(new.path())
        .arg("--waiver-file")
        .arg(waiver.path())
        .arg("--format")
        .arg("json")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["data"]["waivers"][0]["matched"], true);
    assert_eq!(
        report["data"]["diff"]["changes"].as_array().unwrap().len(),
        1
    );
    let mut expired = tempfile::NamedTempFile::new().unwrap();
    let mut document = document;
    document["waivers"][0]["expires"] = json!("2000-01-01");
    expired.write_all(document.to_string().as_bytes()).unwrap();
    Command::cargo_bin("stellar-contract-platform")
        .unwrap()
        .arg("compat")
        .arg(old.path())
        .arg(new.path())
        .arg("--waiver-file")
        .arg(expired.path())
        .assert()
        .failure();
}
