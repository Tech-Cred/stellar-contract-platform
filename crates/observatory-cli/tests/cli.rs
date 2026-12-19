//! End-to-end CLI tests. These spawn the built binary and exercise the full
//! pipeline against deterministic fixtures; no network access is required.

use std::io::Write;

use assert_cmd::Command;
use observatory_testutil::spec::{
    spec_enum_with_doc, spec_function, spec_function_with_doc, spec_struct, spec_struct_with_doc,
    spec_union_with_doc, ty_udt,
};
use observatory_testutil::{minimal_module, module_with_spec};
use predicates::prelude::*;
use stellar_xdr::{ScSpecEntry, ScSpecTypeDef};

fn binary() -> Command {
    Command::cargo_bin("stellar-contract-platform").expect("binary builds")
}

fn write_temp(bytes: &[u8], suffix: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::Builder::new()
        .suffix(suffix)
        .tempfile()
        .expect("create temp file");
    file.write_all(bytes).expect("write temp file");
    file.flush().expect("flush temp file");
    file
}

fn contract_entries() -> Vec<ScSpecEntry> {
    vec![
        spec_function(
            "transfer",
            &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::I128)],
            Some(ScSpecTypeDef::Bool),
        ),
        spec_struct("Recipient", &[("address", ScSpecTypeDef::Address)]),
    ]
}

#[test]
fn inspect_reports_contract_spec() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args(["inspect", file.path().to_str().unwrap(), "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"has_contract_spec\": true"))
        .stdout(predicate::str::contains("\"schema_version\""));
}

#[test]
fn inspect_dumps_a_custom_section_and_reports_absence() {
    let module = observatory_testutil::module_with_custom_section("hello", &[9, 8, 7]);
    let file = write_temp(&module, ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--dump-section",
            "hello",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"present\": true"))
        .stdout(predicate::str::contains("\"hex\": \"090807\""));

    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--dump-section",
            "missing",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("custom section `missing`: absent"));
}

#[test]
fn inspect_security_emits_audit() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"audit\""));
}

#[test]
fn inspect_security_applies_a_baseline_suppression() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let baseline = write_temp(
        b"suppressions:\n  - rule: artifact.no-code\n    reason: generated artifact\n",
        ".yml",
    );
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"suppressed\": 1"))
        .stdout(predicate::str::contains("\"findings\": []"));
}

#[test]
fn inspect_security_rejects_an_invalid_baseline() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let baseline = write_temp(
        b"{\"suppressions\":[{\"rule\":\"artifact.nope\",\"reason\":\"x\"}]}",
        ".json",
    );
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown audit rule id"));
}

#[test]
fn spec_lists_functions() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args(["spec", file.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("transfer"));
}

fn documented_entries() -> Vec<ScSpecEntry> {
    vec![
        spec_function_with_doc(
            "transfer",
            "Transfer tokens to a recipient.\nEmits a transfer event.",
            &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::I128)],
            Some(ScSpecTypeDef::Bool),
        ),
        spec_struct_with_doc(
            "Recipient",
            "A transfer recipient.",
            &[
                ("address", "The recipient address.", ScSpecTypeDef::Address),
                ("memo", "", ScSpecTypeDef::U32),
            ],
        ),
        spec_union_with_doc(
            "Payload",
            "A transfer payload.",
            &[
                ("None", "No payload.", None),
                (
                    "Amount",
                    "An amount payload.",
                    Some(vec![ScSpecTypeDef::I128]),
                ),
            ],
        ),
        spec_enum_with_doc(
            "Status",
            "Transfer status.",
            &[("Active", "The transfer is active.", 0), ("Paused", "", 1)],
        ),
    ]
}

#[test]
fn spec_renders_documentation_in_human_output() {
    let file = write_temp(&module_with_spec(&documented_entries()), ".wasm");
    let path = file.path().to_str().unwrap();
    binary()
        .args(["spec", path])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Transfer tokens to a recipient.\n      Emits a transfer event.",
        ))
        .stdout(predicate::str::contains("A transfer recipient."))
        .stdout(predicate::str::contains("A transfer payload."))
        .stdout(predicate::str::contains("Transfer status."));

    // JSON output is unchanged: docs remain structured fields on the model.
    binary()
        .args(["spec", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"doc\": \"Transfer tokens to a recipient.\\\\nEmits a transfer event.\"",
        ));
}

#[test]
fn spec_omits_empty_documentation() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    let output = binary()
        .args(["spec", file.path().to_str().unwrap()])
        .output()
        .expect("run binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fn transfer"));
    assert!(
        !stdout.lines().any(|line| line.trim().is_empty()),
        "empty docs must not emit blank lines: {stdout}"
    );
}

#[test]
fn spec_type_renders_udt_documentation() {
    let file = write_temp(&module_with_spec(&documented_entries()), ".wasm");
    let path = file.path().to_str().unwrap();

    binary()
        .args(["spec", path, "--type", "Recipient"])
        .assert()
        .success()
        .stdout(predicate::str::contains("struct Recipient"))
        .stdout(predicate::str::contains("A transfer recipient."))
        .stdout(predicate::str::contains("field address: address"))
        .stdout(predicate::str::contains("The recipient address."));

    binary()
        .args(["spec", path, "--type", "Payload"])
        .assert()
        .success()
        .stdout(predicate::str::contains("union Payload"))
        .stdout(predicate::str::contains("A transfer payload."))
        .stdout(predicate::str::contains("case None"))
        .stdout(predicate::str::contains("No payload."))
        .stdout(predicate::str::contains("case Amount(i128)"))
        .stdout(predicate::str::contains("An amount payload."));

    let first = binary()
        .args(["spec", path, "--type", "Status"])
        .output()
        .expect("run binary");
    assert!(first.status.success());
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(stdout.contains("enum Status"));
    assert!(stdout.contains("Transfer status."));
    assert!(stdout.contains("case Active = 0"));
    assert!(stdout.contains("The transfer is active."));

    // The same type renders identically on repeated runs.
    let second = binary()
        .args(["spec", path, "--type", "Status"])
        .output()
        .expect("run binary");
    assert_eq!(first.stdout, second.stdout);

    // JSON output remains structured and unchanged.
    binary()
        .args(["spec", path, "--type", "Recipient", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"doc\": \"The recipient address.\"",
        ));
}

#[test]
fn fingerprint_is_sha256() {
    let file = write_temp(&minimal_module(), ".wasm");
    binary()
        .args(["fingerprint", file.path().to_str().unwrap(), "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("artifact_sha256"))
        .stdout(predicate::str::contains("interface_sha256"));
}

#[test]
fn diff_and_compat_report_breaking_change() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");

    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("function::b"))
        .stdout(predicate::str::contains("breaking"));

    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
        ])
        .assert()
        .code(6)
        .stdout(predicate::str::contains("incompatible"));
}

#[test]
fn events_filters_fixture() {
    use stellar_xdr::{Limits, ScSymbol, StringM, WriteXdr};
    let topic = stellar_xdr::ScVal::Symbol(ScSymbol(StringM::try_from("transfer").unwrap()))
        .to_xdr_base64(Limits::none())
        .unwrap();
    let fixture = format!(
        r#"{{"events":[{{"contractId":"CAAA","type":"contract","topics":["{topic}"],"data":null}}]}}"#
    );
    let file = write_temp(fixture.as_bytes(), ".json");
    binary()
        .args([
            "events",
            file.path().to_str().unwrap(),
            "--topic",
            "transfer",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 1"));
}

#[test]
fn completions_emit_non_empty_scripts() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        binary()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::is_empty().not())
            .stdout(predicate::str::contains("stellar-contract-platform"));
    }
}

#[test]
fn doctor_reports_capabilities() {
    binary()
        .args(["doctor", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("fingerprint"))
        .stdout(predicate::str::contains("fixture/mock only"));
}

#[test]
fn missing_file_is_an_input_error() {
    binary()
        .args(["inspect", "definitely-missing.wasm"])
        .assert()
        .code(3);
}

#[test]
fn invalid_arguments_are_a_usage_error() {
    binary().arg("not-a-command").assert().code(2);
}

#[test]
fn api_openapi_documents_contract_routes() {
    binary()
        .args(["api", "openapi"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"openapi\""))
        .stdout(predicate::str::contains("/api/v1/contracts/inspect"))
        .stdout(predicate::str::contains("securitySchemes"));
}

#[test]
fn format_json_matches_the_json_flag() {
    binary()
        .args(["doctor", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\""));
    binary()
        .args(["doctor", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\""));
}

#[test]
fn json_compact_emits_single_line_identical_to_pretty() {
    let pretty = binary()
        .args(["doctor", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let compact = binary()
        .args(["doctor", "--json", "--compact"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let pretty_text = String::from_utf8(pretty).expect("utf-8 pretty JSON");
    let compact_text = String::from_utf8(compact).expect("utf-8 compact JSON");
    let pretty_value: serde_json::Value =
        serde_json::from_str(&pretty_text).expect("valid pretty JSON");
    let compact_value: serde_json::Value =
        serde_json::from_str(&compact_text).expect("valid compact JSON");
    assert_eq!(pretty_value, compact_value);
    assert!(compact_text.ends_with('\n'));
    assert_eq!(compact_text.matches('\n').count(), 1);
}

#[test]
fn compact_requires_json_output() {
    binary()
        .args(["doctor", "--compact"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--compact requires JSON output"));
    binary()
        .args(["doctor", "--format", "text", "--compact"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--compact requires JSON output"));
    let file = write_temp(&minimal_module(), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--format",
            "sarif",
            "--compact",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--compact requires JSON output"));
}

#[test]
fn inspect_security_emits_deterministic_sarif() {
    let file = write_temp(&minimal_module(), ".wasm");
    let path = file.path().to_str().unwrap().to_string();
    let run = || {
        let output = binary()
            .args(["inspect", &path, "--security", "--format", "sarif"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(output).expect("utf-8 stdout")
    };

    let first = run();
    assert_eq!(first, run(), "SARIF output must be deterministic");
    let document: serde_json::Value = serde_json::from_str(&first).expect("valid SARIF JSON");
    assert_eq!(document["version"], "2.1.0");
    let rules = document["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules");
    let results = document["runs"][0]["results"].as_array().expect("results");
    assert!(rules.iter().any(|rule| rule["id"] == "artifact.no-code"));
    assert!(!results.is_empty());
    for result in results {
        let rule_id = result["ruleId"].as_str().expect("result rule id");
        assert!(rules.iter().any(|rule| rule["id"] == rule_id));
    }
}

#[test]
fn sarif_requires_the_security_flag() {
    let file = write_temp(&minimal_module(), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("inspect --security"));
}

#[test]
fn format_human_is_an_alias_for_text() {
    binary()
        .args(["doctor", "--format", "human"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stellar-contract-platform"))
        .stdout(predicate::str::contains("\"schema_version\"").not());
    binary()
        .args(["doctor", "--format", "text"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stellar-contract-platform"));
}

#[test]
fn verbose_writes_diagnostics_to_stderr_and_quiet_suppresses_them() {
    binary()
        .args(["doctor", "--verbose"])
        .assert()
        .success()
        .stderr(predicate::str::contains("running `doctor`"));
    binary()
        .args(["doctor"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    binary()
        .args(["doctor", "--verbose", "--quiet"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains("stellar-contract-platform"));
}

fn instance_xdr(hash: [u8; 32]) -> String {
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
        Hash, LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
    };
    let data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::Wasm(Hash(hash)),
            storage: None,
        }),
    });
    data.to_xdr_base64(Limits::none()).unwrap()
}

fn code_xdr(wasm: &[u8], hash: [u8; 32]) -> String {
    use stellar_xdr::{
        ContractCodeCostInputs, ContractCodeEntry, ContractCodeEntryExt, ContractCodeEntryV1,
        ExtensionPoint, Hash, LedgerEntryData, Limits, WriteXdr,
    };
    let data = LedgerEntryData::ContractCode(ContractCodeEntry {
        ext: ContractCodeEntryExt::V1(ContractCodeEntryV1 {
            ext: ExtensionPoint::V0,
            cost_inputs: ContractCodeCostInputs {
                ext: ExtensionPoint::V0,
                n_instructions: 1,
                n_functions: 1,
                n_globals: 0,
                n_table_entries: 0,
                n_types: 0,
                n_data_segments: 0,
                n_elem_segments: 0,
                n_imports: 0,
                n_exports: 1,
                n_data_segment_bytes: 0,
            },
        }),
        hash: Hash(hash),
        code: wasm.to_vec().try_into().unwrap(),
    });
    data.to_xdr_base64(Limits::none()).unwrap()
}

fn instance_fixture(hash: [u8; 32]) -> String {
    format!(
        r#"{{"getLedgerEntries":{{"__sequence":[{{"entries":[{{"key":"","xdr":"{}"}}]}}]}}}}"#,
        instance_xdr(hash)
    )
}

fn deployment_fixture(hash: [u8; 32], wasm: &[u8]) -> String {
    format!(
        r#"{{"getLedgerEntries":{{"__sequence":[{{"entries":[{{"key":"","xdr":"{}"}}]}},{{"entries":[{{"key":"","xdr":"{}"}}]}}]}}}}"#,
        instance_xdr(hash),
        code_xdr(wasm, hash)
    )
}

const EMPTY_LEDGER_ENTRIES_FIXTURE: &str =
    r#"{"getLedgerEntries":{"__sequence":[{"entries":[]}]}}"#;

fn verify_artifact_args<'a>(wasm: &'a str, contract: &'a str, fixture: &'a str) -> [&'a str; 7] {
    [
        "verify",
        "artifact",
        wasm,
        "--contract",
        contract,
        "--rpc-fixture",
        fixture,
    ]
}

#[test]
fn unsupported_configuration_extension_exits_5() {
    let config = write_temp(b"project: {}\n", ".txt");
    let config = config.path().to_str().unwrap();
    binary()
        .args(["inspect", "unused.wasm", "--config", config, "--json"])
        .assert()
        .code(5)
        .stdout(predicate::str::contains("\"kind\":\"error\""))
        .stdout(predicate::str::contains("\"code\":\"unsupported\""));

    binary()
        .args(["inspect", "unused.wasm", "--config", config])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("error: unsupported:"))
        .stderr(predicate::str::contains(
            "unsupported configuration extension",
        ));
}

#[test]
fn verify_artifact_mismatch_exits_7() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );

    binary()
        .args(args)
        .arg("--json")
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"kind\": \"verify\""))
        .stdout(predicate::str::contains("\"status\": \"MISMATCH\""))
        .stdout(predicate::str::contains("\"deployed_wasm_hash\""));

    binary()
        .args(args)
        .assert()
        .code(7)
        .stdout(predicate::str::contains("status: Mismatch"))
        .stdout(predicate::str::contains("deployed_wasm_hash:"));
}

#[test]
fn verify_artifact_inconclusive_exits_8() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );

    binary()
        .args(args)
        .arg("--json")
        .assert()
        .code(8)
        .stdout(predicate::str::contains("\"kind\": \"verify\""))
        .stdout(predicate::str::contains(
            "\"status\": \"INSUFFICIENT_DATA\"",
        ));

    binary()
        .args(args)
        .assert()
        .code(8)
        .stdout(predicate::str::contains("status: InsufficientData"))
        .stdout(predicate::str::contains(
            "no contract instance entry was returned",
        ));
}

#[test]
fn verify_failure_policy_can_ignore_a_mismatch() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let config = write_temp(b"ci:\n  fail_on: INSUFFICIENT_DATA\n", ".yml");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );

    binary()
        .args(args)
        .arg("--config")
        .arg(config.path().to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains("status: Mismatch"));
}

#[test]
fn verify_failure_policy_can_fail_on_inconclusive_results_only() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );
    let ignore = write_temp(b"ci:\n  fail_on: MISMATCH\n", ".yml");
    binary()
        .args(args)
        .arg("--config")
        .arg(ignore.path().to_str().unwrap())
        .assert()
        .success();

    let fail = write_temp(b"ci:\n  fail_on: MISMATCH, INSUFFICIENT_DATA\n", ".yml");
    binary()
        .args(args)
        .arg("--config")
        .arg(fail.path().to_str().unwrap())
        .assert()
        .code(8);
}

#[test]
fn verify_failure_policy_rejects_unknown_statuses() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    let config = write_temp(b"ci:\n  fail_on: MAYBE\n", ".yml");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );
    binary()
        .args(args)
        .arg("--config")
        .arg(config.path().to_str().unwrap())
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown verification status"));
}

#[test]
fn verify_interface_reports_a_match_against_a_fixture() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = format!(
        r#"{{"getLedgerEntries":{{"__sequence":[{{"entries":[{{"key":"","xdr":"{}"}}]}},{{"entries":[{{"key":"","xdr":"{}"}}]}}]}}}}"#,
        instance_xdr([7u8; 32]),
        code_xdr(&wasm, [7u8; 32])
    );
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"interface_match\": true"))
        .stdout(predicate::str::contains(
            "\"source_verification\": \"not_performed\"",
        ))
        .stdout(predicate::str::contains("\"compatibility\""));
}

#[test]
fn verify_interface_dump_interface_writes_and_protects_the_file() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = deployment_fixture([7u8; 32], &wasm);
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("deployed-interface.json");
    let base_args = [
        "verify",
        "interface",
        wasm_file.path().to_str().unwrap(),
        "--contract",
        &contract_id,
        "--rpc-fixture",
        fixture_file.path().to_str().unwrap(),
    ];

    binary()
        .args(base_args)
        .arg("--dump-interface")
        .arg(&output)
        .arg("--json")
        .assert()
        .success();
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    let interface = observatory_interface::ContractInterface::from_wasm(&wasm).unwrap();
    let expected: serde_json::Value =
        serde_json::from_slice(&interface.canonical_json().unwrap()).unwrap();
    assert_eq!(saved, expected);

    std::fs::write(&output, "keep me").unwrap();
    binary()
        .args(base_args)
        .arg("--dump-interface")
        .arg(&output)
        .assert()
        .success()
        .stdout(predicate::str::contains("interface: identical"))
        .stderr(predicate::str::contains(
            "refusing to overwrite existing file",
        ));
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "keep me");

    binary()
        .args(base_args)
        .arg("--dump-interface")
        .arg(&output)
        .arg("--force")
        .assert()
        .success();
    let replaced = std::fs::read_to_string(&output).unwrap();
    assert_ne!(replaced, "keep me");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&replaced).unwrap(),
        expected
    );

    // A dump failure is reported but does not change the verification exit code.
    let blocker = directory.path().join("not-a-directory");
    std::fs::write(&blocker, "file").unwrap();
    let blocked = blocker.join("nested.json");
    let mismatch_fixture = deployment_fixture(
        [7u8; 32],
        &module_with_spec(&[spec_function("goodbye", &[], None)]),
    );
    let mismatch_file = write_temp(mismatch_fixture.as_bytes(), ".json");
    binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            mismatch_file.path().to_str().unwrap(),
            "--dump-interface",
            blocked.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"interface_match\": false"))
        .stderr(predicate::str::contains("cannot create dump directory"));

    // Without a fetched deployed interface there is nothing to dump; the
    // inconclusive verdict and exit code are unchanged.
    let empty_fixture = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            empty_fixture.path().to_str().unwrap(),
            "--dump-interface",
            output.to_str().unwrap(),
        ])
        .assert()
        .code(8)
        .stdout(predicate::str::contains("interface: unknown"))
        .stderr(predicate::str::contains(
            "deployed interface is unavailable",
        ));
}

#[test]
fn deployment_compare_reports_identical_local_artifacts_as_matched() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let left = write_temp(&wasm, ".wasm");
    let right = write_temp(&wasm, ".wasm");
    binary()
        .args([
            "deployment",
            "compare",
            "--left-wasm",
            left.path().to_str().unwrap(),
            "--right-wasm",
            right.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"deployment.compare\""))
        .stdout(predicate::str::contains("\"hash\": \"match\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));
}

#[test]
fn deployment_compare_separates_hash_from_interface_changes() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let mut other = wasm.clone();
    other.extend(observatory_testutil::custom_section("build", b"different"));
    let left = write_temp(&wasm, ".wasm");
    let right = write_temp(&other, ".wasm");

    binary()
        .args([
            "deployment",
            "compare",
            "--left-wasm",
            left.path().to_str().unwrap(),
            "--right-wasm",
            right.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"hash\": \"mismatch\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));

    let changed = module_with_spec(&[spec_function("goodbye", &[], None)]);
    let changed_file = write_temp(&changed, ".wasm");
    binary()
        .args([
            "deployment",
            "compare",
            "--left-wasm",
            left.path().to_str().unwrap(),
            "--right-wasm",
            changed_file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"interface\": \"mismatch\""))
        .stdout(predicate::str::contains("function::hello"));
}

#[test]
fn deployment_compare_accepts_two_rpc_fixtures() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let left_fixture = deployment_fixture([7u8; 32], &wasm);
    let right_fixture = deployment_fixture([7u8; 32], &wasm);
    let left = write_temp(left_fixture.as_bytes(), ".json");
    let right = write_temp(right_fixture.as_bytes(), ".json");
    binary()
        .args([
            "deployment",
            "compare",
            "--contract",
            &contract_id,
            "--left-fixture",
            left.path().to_str().unwrap(),
            "--right-fixture",
            right.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"hash\": \"match\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));
}

fn metadata_module() -> Vec<u8> {
    use stellar_xdr::{
        Limits, ScEnvMetaEntry, ScEnvMetaEntryInterfaceVersion, ScMetaEntry, ScMetaV0, WriteXdr,
    };
    let mut module = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let env = ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(ScEnvMetaEntryInterfaceVersion {
        protocol: 22,
        pre_release: 0,
    });
    module.extend(observatory_testutil::custom_section(
        observatory_wasm::CONTRACT_ENV_META_SECTION,
        &env.to_xdr(Limits::none()).unwrap(),
    ));
    let metadata = [
        ScMetaEntry::ScMetaV0(ScMetaV0 {
            key: "rsver".try_into().unwrap(),
            val: "1.85.0".try_into().unwrap(),
        }),
        ScMetaEntry::ScMetaV0(ScMetaV0 {
            key: "dep:serde".try_into().unwrap(),
            val: "1.0.200".try_into().unwrap(),
        }),
    ];
    let mut payload = Vec::new();
    for entry in metadata {
        payload.extend(entry.to_xdr(Limits::none()).unwrap());
    }
    module.extend(observatory_testutil::custom_section(
        observatory_wasm::CONTRACT_META_SECTION,
        &payload,
    ));
    module
}

#[test]
fn repro_reports_dependency_metadata_deterministically() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    binary()
        .args([
            "repro",
            path,
            "--dependencies",
            "--reference",
            path,
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro.dependencies\""))
        .stdout(predicate::str::contains("\"name\": \"serde\""))
        .stdout(predicate::str::contains("\"version\": \"1.0.200\""))
        .stdout(predicate::str::contains("\"state\": \"match\""));
}

#[test]
fn repro_reports_metadata_without_claiming_source_reproduction() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    binary()
        .args(["repro", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro\""))
        .stdout(predicate::str::contains("\"protocol\": 22"))
        .stdout(predicate::str::contains("\"rsver\""))
        .stdout(predicate::str::contains("\"state\": \"not_compared\""))
        .stdout(predicate::str::contains(
            "\"source_reproduction\": \"not_performed\"",
        ));

    binary()
        .args(["repro", path, "--reference", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"state\": \"match\""));
}

#[test]
fn repro_sbom_is_valid_json_and_marks_absent_data() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    let output = binary()
        .args(["repro", path, "--sbom", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro.sbom\""))
        .stdout(predicate::str::contains(
            "\"format\": \"observatory-sbom/1\"",
        ))
        .stdout(predicate::str::contains("\"algorithm\": \"sha256\""))
        .stdout(predicate::str::contains("\"dependencies\""))
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(document["data"]["component"]["name"].is_null());
    assert_eq!(document["data"]["dependencies"][0]["name"], "serde");
    assert!(document["data"]["component"]["version"].is_null());
    assert_eq!(
        document["data"]["unavailable"],
        serde_json::json!(["component.name", "component.version"])
    );
}

#[test]
fn diff_markdown_renders_severity_sections() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--markdown",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("# Interface diff"))
        .stdout(predicate::str::contains("## Breaking"))
        .stdout(predicate::str::contains("`function::b`"));
}

#[test]
fn config_file_selects_compatibility_policy() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    let config = write_temp(
        b"analysis:\n  compatibility:\n    policy: lenient\n",
        ".yml",
    );
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--config",
            config.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"compatible\""));

    // The same change is incompatible under the default strict policy.
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
        ])
        .assert()
        .code(6);
}

#[test]
fn policy_file_selects_rules_and_echoes_the_resolved_policy() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    let lenient = write_temp(
        b"function_removal_is_breaking: false\n\
          signature_change_is_breaking: false\n\
          type_removal_is_breaking: false\n\
          type_change_is_breaking: false\n\
          event_removal_is_breaking: false\n\
          event_change_is_breaking: false\n",
        ".yml",
    );
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--policy-file",
            lenient.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"compatible\""))
        .stdout(predicate::str::contains(
            "\"function_removal_is_breaking\": false",
        ));

    let invalid = write_temp(b"function_removal_is_breaking: sometimes\n", ".yml");
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--policy-file",
            invalid.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("function_removal_is_breaking"))
        .stdout(predicate::str::contains("\"code\":\"invalid_input\""));
}

fn config_fixture() -> tempfile::NamedTempFile {
    write_temp(
        b"project:\n  name: demo\n  network: testnet\n\
          analysis:\n  compatibility:\n    policy: strict\n\
          rpc:\n  endpoint: https://base.example.org/rpc?api_key=SECRETBASE\n  connect_timeout_secs: 4\n  read_timeout_secs: 9\n  max_response_bytes: 4096\n\
          api:\n  require_auth: false\n  rate_limit:\n    limit: 7\n    window_secs: 20\n  route_limits:\n    /api/v1/contracts/inspect:\n      limit: 2\n      window_secs: 10\n  cors:\n    allowed_origins:\n      - https://app.example.com\n\
          ci:\n  fail_on: MISMATCH\n\
          profile: testnet\n\
          profiles:\n  testnet:\n    endpoint: https://testnet.example.org/rpc?token=SECRETTOKEN\n    policy: lenient\n  public:\n    endpoint: https://public.example.org\n    policy: strict\n",
        ".yml",
    )
}

#[test]
fn config_show_renders_text_and_json_for_selected_profile() {
    let config = config_fixture();
    let path = config.path().to_str().unwrap();
    binary()
        .args(["config", "show", "--config", path, "--profile", "testnet"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("config: {path}")))
        .stdout(predicate::str::contains("profile: testnet"))
        .stdout(predicate::str::contains("project.name: demo"))
        .stdout(predicate::str::contains("project.network: testnet"))
        .stdout(predicate::str::contains(
            "analysis.compatibility.policy: lenient",
        ))
        .stdout(predicate::str::contains(
            "rpc.endpoint: https://testnet.example.org/rpc?token=***",
        ))
        .stdout(predicate::str::contains("rpc.connect_timeout_secs: 4"))
        .stdout(predicate::str::contains("rpc.read_timeout_secs: 9"))
        .stdout(predicate::str::contains("rpc.max_response_bytes: 4096"))
        .stdout(predicate::str::contains("api.require_auth: false"))
        .stdout(predicate::str::contains("api.rate_limit: 7/20s"))
        .stdout(predicate::str::contains(
            "api.route_limits[/api/v1/contracts/inspect]: 2/10s",
        ))
        .stdout(predicate::str::contains(
            "api.cors.allowed_origins: https://app.example.com",
        ))
        .stdout(predicate::str::contains("ci.fail_on: MISMATCH"))
        .stdout(predicate::str::contains("SECRET").not());

    let output = binary()
        .env("OBSERVATORY_API_KEY", "supersecret-env-value")
        .env("SCO_API_KEY", "supersecret-env-value")
        .args([
            "config",
            "show",
            "--config",
            path,
            "--profile",
            "testnet",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"config.show\""))
        .stdout(predicate::str::contains("SECRET").not())
        .stdout(predicate::str::contains("supersecret-env-value").not())
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert_eq!(data["config_path"], path);
    assert_eq!(data["profile"], "testnet");
    assert_eq!(data["project"]["name"], "demo");
    assert_eq!(data["project"]["network"], "testnet");
    assert_eq!(data["analysis"]["compatibility_policy"], "lenient");
    assert_eq!(
        data["rpc"]["endpoint"],
        "https://testnet.example.org/rpc?token=***"
    );
    assert_eq!(data["rpc"]["connect_timeout_secs"], 4);
    assert_eq!(data["rpc"]["read_timeout_secs"], 9);
    assert_eq!(data["rpc"]["max_response_bytes"], 4096);
    assert_eq!(data["api"]["require_auth"], false);
    assert_eq!(data["api"]["rate_limit"]["limit"], 7);
    assert_eq!(data["api"]["rate_limit"]["window_secs"], 20);
    assert_eq!(
        data["api"]["route_limits"]["/api/v1/contracts/inspect"]["limit"],
        2
    );
    assert_eq!(
        data["api"]["route_limits"]["/api/v1/contracts/inspect"]["window_secs"],
        10
    );
    assert_eq!(
        data["api"]["cors"]["allowed_origins"],
        serde_json::json!(["https://app.example.com"])
    );
    assert_eq!(data["ci"]["fail_on"], serde_json::json!(["MISMATCH"]));
}

#[test]
fn config_show_changes_when_switching_profiles() {
    let config = config_fixture();
    let path = config.path().to_str().unwrap();
    let output = binary()
        .args([
            "config",
            "show",
            "--config",
            path,
            "--profile",
            "public",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("SECRET").not())
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert_eq!(data["profile"], "public");
    assert_eq!(data["analysis"]["compatibility_policy"], "strict");
    assert_eq!(data["rpc"]["endpoint"], "https://public.example.org");
    assert_eq!(data["rpc"]["connect_timeout_secs"], 4);
}

#[test]
fn config_show_reports_defaults_without_a_config_file() {
    let directory = tempfile::tempdir().unwrap();
    binary()
        .current_dir(directory.path())
        .args(["config", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("config: <built-in defaults>"))
        .stdout(predicate::str::contains("profile: <none>"))
        .stdout(predicate::str::contains("project.network: testnet"))
        .stdout(predicate::str::contains(
            "analysis.compatibility.policy: strict",
        ))
        .stdout(predicate::str::contains("rpc.connect_timeout_secs: 10"))
        .stdout(predicate::str::contains("rpc.read_timeout_secs: 30"))
        .stdout(predicate::str::contains("rpc.max_response_bytes: 8388608"))
        .stdout(predicate::str::contains("api.require_auth: true"))
        .stdout(predicate::str::contains("api.rate_limit: 120/60s"));

    let output = binary()
        .current_dir(directory.path())
        .args(["config", "show", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert!(data["config_path"].is_null());
    assert!(data["profile"].is_null());
    assert!(data["rpc"]["endpoint"].is_null());
    assert_eq!(data["api"]["rate_limit"]["limit"], 120);
}

#[test]
fn config_show_reports_missing_explicit_file_consistently() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.yml");
    binary()
        .args(["config", "show", "--config", missing.to_str().unwrap()])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot read"));
}

#[test]
fn schema_command_prints_every_report_schema_byte_identically() {
    let schema_dir = format!("{}/../../docs/schemas", env!("CARGO_MANIFEST_DIR"));
    let mut kinds: Vec<String> = std::fs::read_dir(&schema_dir)
        .expect("read docs/schemas")
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|name| name.strip_suffix(".schema.json").map(str::to_string))
        .filter(|kind| kind != "interface")
        .collect();
    kinds.sort_unstable();

    let list = binary()
        .args(["schema", "--list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        String::from_utf8(list).expect("utf-8 list"),
        kinds
            .iter()
            .map(|kind| format!("{kind}\n"))
            .collect::<String>(),
        "schema --list must match the report schemas on disk"
    );

    for kind in &kinds {
        let expected = std::fs::read_to_string(format!("{schema_dir}/{kind}.schema.json"))
            .unwrap_or_else(|error| panic!("cannot read schema `{kind}`: {error}"));
        let output = binary()
            .args(["schema", kind])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        assert_eq!(
            String::from_utf8(output).expect("utf-8 schema"),
            expected,
            "bundled schema for `{kind}` differs from docs/schemas"
        );
    }
}

#[test]
fn schema_command_rejects_unknown_and_missing_kinds_listing_valid_kinds() {
    let list = binary()
        .args(["schema", "--list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let listed = String::from_utf8(list).expect("utf-8 list");
    let valid = listed.lines().collect::<Vec<_>>().join(", ");

    binary()
        .args(["schema", "not-a-kind"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown schema kind `not-a-kind`"))
        .stderr(predicate::str::contains(&valid));

    binary()
        .args(["schema"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("schema requires a report kind"))
        .stderr(predicate::str::contains(&valid));
}

#[test]
fn schema_command_does_not_require_a_config_file() {
    let directory = tempfile::tempdir().expect("temp dir");
    binary()
        .current_dir(directory.path())
        .args(["schema", "inspect"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"kind\": { \"const\": \"inspect\" }",
        ));
}

#[test]
fn verify_compare_classifies_sdk_versions_under_a_policy() {
    let left = write_temp(br#"{"rssdkver":"22.0.0","rsver":"1.85.0"}"#, ".json");
    let right = write_temp(br#"{"rssdkver":"22.0.1","rsver":"1.86.0"}"#, ".json");
    let unparsable = write_temp(br#"{"rssdkver":"nightly","rsver":"1.86.0"}"#, ".json");
    let left = left.path().to_str().unwrap();
    let right = right.path().to_str().unwrap();
    let unparsable = unparsable.path().to_str().unwrap();

    let output = binary()
        .args(["verify", "compare", left, right, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["equal"], false);
    assert_eq!(document["data"]["sdk_version"]["classification"], "patch");
    assert_eq!(document["data"]["sdk_version"]["same_major"], true);
    assert_eq!(document["data"]["sdk_version"]["same_minor"], true);
    assert_eq!(document["data"]["sdk_version"]["policy"], "exact");
    assert_eq!(document["data"]["sdk_version"]["compatible"], false);
    assert_eq!(document["data"]["sdk_version"]["left_parsed"]["patch"], 0);
    assert_eq!(document["data"]["sdk_version"]["right_parsed"]["patch"], 1);

    binary()
        .args([
            "verify",
            "compare",
            left,
            right,
            "--sdk-policy",
            "patch",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"classification\": \"patch\""))
        .stdout(predicate::str::contains("\"policy\": \"patch\""))
        .stdout(predicate::str::contains("\"compatible\": true"));

    binary()
        .args(["verify", "compare", left, right, "--sdk-policy", "minor"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "sdk_version: Patch (compatible: true",
        ));

    binary()
        .args(["verify", "compare", left, right, "--sdk-policy", "bogus"])
        .assert()
        .code(2);

    let output = binary()
        .args(["verify", "compare", left, unparsable, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["sdk_version"]["classification"], "unknown");
    assert!(document["data"]["sdk_version"]["right_parsed"].is_null());
    assert_eq!(document["data"]["differences"].as_array().unwrap().len(), 2);
}

#[test]
fn audit_rules_lists_every_rule_in_text_and_json() {
    let text = binary()
        .args(["audit", "rules"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Audit rules:"))
        .stdout(predicate::str::contains(
            "artifact.no-code\tWARN\tstable\tModule contains no code section",
        ))
        .stdout(predicate::str::contains(
            "artifact.memory64\tWARN\texperimental\t",
        ))
        .stdout(predicate::str::contains("25 rules (14 experimental)"))
        .get_output()
        .stdout
        .clone();
    let quiet = binary()
        .args(["audit", "rules", "--quiet"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Audit rules:").not())
        .stdout(predicate::str::contains("25 rules").not())
        .stdout(predicate::str::contains("artifact.no-code\tWARN\tstable"))
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(text).unwrap();
    for id in observatory_audit::RULE_IDS {
        assert_eq!(
            text.lines()
                .filter(|line| line.split('\t').next() == Some(*id))
                .count(),
            1,
            "rule `{id}` must appear once in text output"
        );
    }
    assert!(quiet.len() < text.len());

    let first = binary()
        .args(["audit", "rules", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let second = binary()
        .args(["audit", "rules", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(first, second, "JSON rules output must be deterministic");
    let document: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(document["kind"], "audit.rules");
    let rules = document["data"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), observatory_audit::RULE_IDS.len());
    let ids: Vec<&str> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, observatory_audit::RULE_IDS);
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        assert_eq!(
            rule["experimental"].as_bool().unwrap(),
            observatory_audit::EXPERIMENTAL_RULE_IDS.contains(&id)
        );
    }
}

#[test]
fn verify_batch_recursive_discovers_sorted_artifacts_and_honours_depth() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let fixture_path = fixture_file.path().to_str().unwrap();

    let root = tempfile::tempdir().unwrap();
    for relative in [
        "b.wasm",
        "a.wasm",
        "nested/c.wasm",
        "nested/deep/d.wasm",
        ".hidden/ignored.wasm",
        "target/ignored.wasm",
        "node_modules/ignored.wasm",
        "notes.txt",
    ] {
        let path = root.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &wasm).unwrap();
    }

    let output = binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
            "--json",
        ])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"kind\": \"verify.batch\""))
        .stdout(predicate::str::contains("\"total\": 4"))
        .stdout(predicate::str::contains("\"mismatched\": 4"))
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let results = document["data"]["results"].as_array().unwrap();
    let suffixes: Vec<String> = results
        .iter()
        .map(|result| {
            let artifact = result["artifact"].as_str().unwrap().replace('\\', "/");
            artifact
                .rsplit_once("/")
                .map(|(_, tail)| tail.to_string())
                .unwrap()
        })
        .collect();
    assert_eq!(suffixes, ["a.wasm", "b.wasm", "c.wasm", "d.wasm"]);

    let output = binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
            "--max-depth",
            "1",
            "--json",
        ])
        .assert()
        .code(7)
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["summary"]["total"], 3);

    let output = binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
            "--max-depth",
            "0",
            "--json",
        ])
        .assert()
        .code(7)
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["summary"]["total"], 2);
}

#[test]
fn verify_batch_recursive_rejects_invalid_inputs() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(instance_fixture([7u8; 32]).as_bytes(), ".json");
    let fixture_path = fixture_file.path().to_str().unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.wasm"), &wasm).unwrap();

    let missing = root.path().join("missing");
    binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            missing.to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot read recursive directory"));

    let empty = tempfile::tempdir().unwrap();
    binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            empty.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no .wasm artifacts found"));

    binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--recursive requires --contract"));

    let manifest = write_temp(br#"{"entries":[]}"#, ".json");
    binary()
        .args([
            "verify",
            "batch",
            manifest.path().to_str().unwrap(),
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("either a manifest or --recursive"));

    binary()
        .args(["verify", "batch"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "requires a manifest or --recursive",
        ));
}

#[test]
fn verify_batch_reports_aggregate_status_from_a_manifest() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let contract_a = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let contract_b = format!("{}", stellar_strkey::Contract([10u8; 32]));
    let wasm_path = wasm_file.path().to_str().unwrap();
    let fixture_path = fixture_file.path().to_str().unwrap();
    let manifest = serde_json::json!({
        "entries": [
            {"artifact": wasm_path, "contract": contract_a, "rpc_fixture": fixture_path},
            {"artifact": wasm_path, "contract": contract_b, "rpc_fixture": fixture_path}
        ]
    });
    let manifest_file = write_temp(manifest.to_string().as_bytes(), ".json");

    binary()
        .args(["verify", "batch", manifest_file.path().to_str().unwrap()])
        .arg("--json")
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"kind\": \"verify.batch\""))
        .stdout(predicate::str::contains("\"total\": 2"))
        .stdout(predicate::str::contains("\"mismatched\": 2"));
}
