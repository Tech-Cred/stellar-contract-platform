# CI integration

The Observatory is designed to run in CI: deterministic output, stable JSON
envelopes, and meaningful exit codes.

## Exit codes for gating

| Code | Use |
| ---- | --- |
| `0` | pass |
| `6` | incompatible interface change (`compat`), or `diff --fail-on` threshold reached |
| `7` | verification mismatch (`verify artifact`) |
| `8` | verification inconclusive |

## Example: detect breaking interface changes

```yaml
name: Interface compatibility
on: pull_request
jobs:
  compat:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - name: Build
        run: cargo build --release
      - name: Build baseline
        run: |
          git worktree add baseline origin/${{ github.base_ref }}
          cargo build --release --manifest-path baseline/Cargo.toml || true
      - name: Compare interfaces
        run: |
          ./target/release/stellar-contract-platform compat \
            baseline/target/release/contract.wasm \
            contract.wasm --json > compat.json
```

## Example: verify a released artifact

```yaml
      - name: Verify artifact
        run: |
          ./target/release/stellar-contract-platform verify artifact \
            contract.wasm --contract C... --rpc-fixture ci/rpc.json --network testnet
```

By default a mismatch exits `7` and an inconclusive or errored comparison exits
`8`. To accept inconclusive results without accepting a mismatch, set:

```yaml
ci:
  fail_on: MISMATCH
```

`fail_on` is a comma-separated list of `MISMATCH`, `INSUFFICIENT_DATA`, and
`ERROR`; statuses left out exit `0`. See
[verification.md](verification.md#artifact-verification).

## Baseline-vs-head compatibility job

Run this check on pull requests against the committed fixtures in
`fixtures/compat/` with the strict policy:

```bash
./target/debug/stellar-contract-platform compat \
  fixtures/compat/baseline.wasm fixtures/compat/head.wasm --policy strict
```

The fixtures contain only a `contractspecv0` section, so the job does not build a
Soroban contract and needs no WASM target. An incompatible change to
`fixtures/compat/head.wasm` exits `6` and fails the job.

Run the committed negative pair
(`fixtures/compat/negative/baseline.wasm` vs `negative/head.wasm`) as well and
assert that it reports `incompatible` with exit code `6`; that step exercises the
failure path on every run, even when the gate pair is compatible.
See [`../fixtures/compat/README.md`](../fixtures/compat/README.md) for the fixture
contents.

The GitHub Actions definition for this job is supplied in the pull request that
added the fixtures and is not committed here; commit it as
`.github/workflows/compat.yml` to enable the check.

## Branch protection

For `main`, require these pull-request checks from the `CI` workflow so a
change cannot merge with a broken platform or drift in generated artifacts:

- `Format`
- `Clippy`
- `OpenAPI sync`
- `Test (ubuntu-latest)`, `Test (macos-latest)`, and `Test (windows-latest)`
- `Coverage`
- `MSRV (1.88.0)`
- `Package dry run`
- `Docs`

The dependency security audit is path-triggered
and scheduled, so require it only if the repository uses a merge queue or a
separate always-on audit policy. Keep the three `Test (...)` checks required
individually: a single platform passing does not cover the others.

## Coverage

The `Coverage` CI job runs pinned `cargo-llvm-cov` on pull requests and pushes to
`main`, writes a summary to the job summary, uploads `lcov.info` and
`summary.txt` artifacts, and fails below the documented workspace line-coverage
floor. The floor ratchets upward as coverage improves. See
[testing.md](testing.md#coverage) for the exact commands.

## JSON reports

Every command supports `--json`. Reports are wrapped in a versioned envelope:

```json
{ "schema_version": "1.0", "kind": "compat", "tool": "...", "version": "...", "data": {} }
```

Automation should pin `schema_version` and treat unknown `kind` values as errors.
See [schema-versioning.md](schema-versioning.md) for additive versus breaking
schema changes and the deprecation policy.

## GitHub Action

The composite action lives at `.github/actions/observatory`. It installs the CLI
and runs `inspect`, `diff`, `compat`, or `verify`, writing a JSON report (or a
SARIF report for `inspect`). It is a deterministic analysis helper, not a
security audit or certification.

By default the action downloads the prebuilt release asset matching the runner
OS/architecture for `version` (default `v0.1.0`), verifies its `.sha256`
checksum, extracts it under `RUNNER_TEMP`, and prepends it to `PATH`. No Rust
toolchain is needed. Supported release targets are `Linux/X64`,
`macOS/ARM64`, and `Windows/X64`; unsupported platforms, missing assets, and
checksum mismatches fail closed. Use `install: git` (with `ref`) to fall back to
`cargo install --git`, or `path` for a local checkout.

| Input | Default | Meaning |
| ----- | ------- | ------- |
| `command` | `inspect` | `inspect`, `diff`, `compat`, or `verify`. |
| `wasm` | required | Artifact to inspect, or the updated artifact for `diff`/`compat`/`verify`. |
| `baseline` | empty | Baseline artifact; required for `diff` and `compat`. |
| `report` | `observatory-report.json` | Path for the JSON report; empty and not written when `format` is `sarif`. |
| `format` | `json` | `json`, or `sarif` for `inspect` with `security: true`. |
| `sarif` | `observatory-report.sarif` | Path for the SARIF report when `format` is `sarif`. |
| `security` | `false` | Pass `--security` to `inspect`. Required for `format: sarif`. |
| `version` | `v0.1.0` | Release tag downloaded when `path` is empty and `install` is `release`. |
| `install` | `release` | `release` downloads the pinned, checksum-verified binary; `git` runs `cargo install --git`. |
| `repository` | `Tech-Cred/stellar-contract-platform` | Repository to download the release from, or install from with `install: git`. |
| `ref` | `main` | Git ref, tag, or commit to install when `install` is `git`. |
| `path` | empty | Local `observatory-cli` crate path; takes precedence over `install` and `version`. |
| `policy-file` | empty | Compatibility policy document inside the workspace (`compat` only); forwarded as `--policy-file`. |
| `failure-threshold` | empty | Compatibility failure threshold `strict`, `lenient`, or `additive` (`compat` only); forwarded as `--policy`. Empty keeps the project/config default. |
| `contract` | empty | Deployed contract id (`C...` StrKey) for `verify`. |
| `rpc-fixture` | empty | Offline JSON RPC fixture for `verify`; required until live RPC is wired. |
| `network` | empty | Network label for `verify`; forwarded as `--network` when set. |

Outputs: `exit-code` (the CLI exit code), `report` (the JSON report path, empty
for SARIF), and `sarif` (the SARIF report path, empty otherwise). `format: sarif`
runs `inspect --security --format sarif`, validates the SARIF 2.1.0 document, and
leaves the JSON `report` output empty. `verify` forwards to `verify artifact
--contract --rpc-fixture --json`; a missing `rpc-fixture` or an unsupported
command/format combination exits `2` with an `::error::` annotation before the
CLI runs.

A Rust toolchain is required only for `install: git` or `path`; add
`dtolnay/rust-toolchain` before the action in those modes. `policy-file` must
exist and resolve inside the workspace before the CLI runs; `policy-file` and
`failure-threshold` cannot be combined because the policy document defines the
rules. Supplying a lenient policy document or `failure-threshold: lenient` makes
the demo's breaking change report `compatible` and exit `0`, while the default
strict behavior exits `6`.

When `GITHUB_STEP_SUMMARY` is set (inside GitHub Actions), the action appends a
bounded Markdown section to the job summary with the command result, exit code,
and up to ten top findings or changes. Table cells are escaped, long values are
truncated, and error reports show only the stable error code; full output stays
in the step log and report artifact. If Python is unavailable the action falls
back to a minimal result table. Outside GitHub Actions the step summary is not
written and exit codes are unchanged. The summary helper has unit tests in
`.github/actions/observatory/test_summary.py`.

```yaml
name: Contract checks
on: pull_request
jobs:
  observatory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - name: Inspect the artifact (JSON)
        uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
        with:
          command: inspect
          wasm: contract.wasm
          security: "true"
          report: observatory-inspect.json
      - name: Inspect the artifact (SARIF)
        uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
        with:
          command: inspect
          wasm: contract.wasm
          security: "true"
          format: sarif
          sarif: observatory.sarif
      - name: Compare against the baseline
        uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
        with:
          command: compat
          baseline: baseline.wasm
          wasm: contract.wasm
          report: observatory-compat.json
      - name: Compare with a repository compatibility policy
        uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
        with:
          command: compat
          baseline: baseline.wasm
          wasm: contract.wasm
          policy-file: .github/observatory-policy.yml
          report: observatory-compat-policy.json
      - name: Compare with a lenient failure threshold
        uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
        with:
          command: compat
          baseline: baseline.wasm
          wasm: contract.wasm
          failure-threshold: lenient
          report: observatory-compat-lenient.json
      - name: Verify the artifact against an offline RPC fixture
        uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
        with:
          command: verify
          wasm: contract.wasm
          contract: CAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQTD2L
          rpc-fixture: ci/rpc-fixture.json
          network: testnet
          report: observatory-verify.json
```

`compat` exits `6` for an incompatible change and `verify` exits `7` on a
mismatch or `8` when inconclusive, so those steps fail the job. Use
`continue-on-error: true` on a step when the report is advisory, or inspect
`steps.<id>.outputs.exit-code` to gate explicitly.

The repository workflow `.github/workflows/observatory-action.yml` exercises all
four commands against the demo fixtures, including policy-file and
failure-threshold compat runs, missing-policy validation, SARIF output, verify
with and without a fixture, invalid command/format combinations, and a separate
job that installs the pinned release asset with `version` (no `path`) and
asserts the installed CLI version.

## GitLab CI

A ready-to-adapt GitLab pipeline lives in
[`examples/gitlab-ci.yml`](examples/gitlab-ci.yml), documented in
[`examples/README.md`](examples/README.md). It builds the CLI from a pinned ref
with a Rust cache, runs `inspect --security` (SARIF and JSON), `diff`, `compat
--policy-file`, and `verify artifact` on merge requests, the default branch, and
tags, and retains the JSON/SARIF reports for 30 days. The companion
[`examples/compatibility-policy.yml`](examples/compatibility-policy.yml) and
[`examples/rpc-fixture.json`](examples/rpc-fixture.json) let the example run
against the repository fixtures; replace the pipeline variables with your WASM
artifacts, policy, contract id, and fixture. The commands need no credentials;
do not hard-code secrets in CI configuration.

## Dependency deny policy

`deny.toml` runs `cargo-deny` on every pull request (see the
`security-audit.yml` workflow, job `cargo-deny`) and checks advisories, licenses,
duplicate/wildcard bans, and crate sources.

- **Advisories**: yanked crates are denied; a vulnerability is fixed by updating
  the lockfile, not by ignoring it.
- **Licenses**: only common permissive/public-domain licenses and the
  weak-copyleft licenses already present (MPL-2.0) are allowed, each listed in
  `deny.toml`. Add a license only with a documented reason in review.
- **Bans**: wildcard dependencies are denied; duplicate versions are warnings so
  they can be reduced deliberately.
- **Sources**: only crates.io is allowed; unknown registries and git sources are
  denied.

To reproduce locally:

```bash
cargo install cargo-deny --locked
cargo deny check
```
