//! `stellar-contract-platform` command-line interface.
//!
//! Exit codes:
//! * `0` success
//! * `2` usage error
//! * `3` input or filesystem error
//! * `4` parse/decode error
//! * `5` unsupported feature
//! * `6` an interface change was incompatible
//! * `7` verification mismatch
//! * `8` verification was inconclusive

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static REPORT_OUTPUT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Route primary report output either to an in-memory buffer (when `--output`
/// is active) or to stdout. Diagnostics never pass through here.
fn write_report(args: std::fmt::Arguments<'_>) {
    use std::io::Write;
    REPORT_OUTPUT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(buffer) = slot.as_mut() {
            let _ = buffer.write_fmt(args);
        } else {
            let _ = std::io::stdout().write_fmt(args);
        }
    });
}

fn write_report_bytes(bytes: &[u8]) {
    use std::io::Write;
    REPORT_OUTPUT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(buffer) = slot.as_mut() {
            let _ = buffer.write_all(bytes);
        } else {
            let _ = std::io::stdout().write_all(bytes);
        }
    });
}

fn begin_report_capture() {
    REPORT_OUTPUT.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
}

fn take_report_capture() -> Option<Vec<u8>> {
    REPORT_OUTPUT.with(|slot| slot.borrow_mut().take())
}

macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::write_report(format_args!($($arg)*));
    }};
}

macro_rules! println {
    ($($arg:tt)*) => {{
        $crate::write_report(format_args!($($arg)*));
        $crate::write_report(format_args!("\n"));
    }};
}

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use observatory_compat::{assess, CompatibilityStatus};
use observatory_core::limits::MAX_WASM_BYTES;
use observatory_core::{
    ExitCode as ObservatoryExit, Network, ObservatoryError, OutputFormat, Result,
};
use observatory_deployment::{
    build_manifest_report, ManifestComparisonReport, ManifestEntryOutcome, DEFAULT_LEFT_NETWORK,
    DEFAULT_RIGHT_NETWORK,
};
use observatory_diff::{diff, AllowlistFile, ChangeKind, Severity};
use observatory_interface::ContractInterface;
use observatory_output::{report, ErrorReport};
use observatory_rpc::{
    Endpoint, HealthResult, MockTransport, RetryPolicy, RpcClient, SystemClock, Transport,
};
use observatory_spec::SpecEntityKind;
use observatory_verify::VerificationStatus;
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "stellar-contract-platform",
    version,
    about = "Contract intelligence, inspection, compatibility, and verification for Stellar/Soroban",
    long_about = None
)]
struct Cli {
    /// Emit machine-readable JSON (alias for `--format json`).
    #[arg(long, global = true)]
    json: bool,

    /// Emit JSON as a single compact line (requires JSON output).
    #[arg(long, global = true)]
    compact: bool,

    /// Output format.
    #[arg(long, value_enum, global = true)]
    format: Option<FormatArg>,

    /// Path to a project configuration file (`observatory.yml`/`.toml`/`.json`).
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Select a named per-network configuration profile.
    #[arg(long, global = true, value_name = "NAME")]
    profile: Option<String>,

    /// Increase logging verbosity (repeatable).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Suppress non-essential output.
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Write the primary command report atomically to FILE instead of stdout.
    #[arg(long, global = true, value_name = "FILE")]
    output: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect a WASM contract artifact.
    Inspect {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
        /// Also run bounded interface/artifact heuristics.
        #[arg(long)]
        security: bool,
        /// Dump a named custom section as bounded hex (max 64 KiB).
        #[arg(long, value_name = "NAME")]
        dump_section: Option<String>,
        /// Baseline suppression file (`.json`, `.yml`/`.yaml`, or `.toml`).
        #[arg(long, value_name = "FILE", requires = "security")]
        baseline: Option<PathBuf>,
        /// Run only the listed audit rules (repeatable; requires `--security`).
        #[arg(long = "rule", value_name = "ID", requires = "security")]
        rule: Vec<String>,
        /// Skip the listed audit rules (repeatable; requires `--security`).
        #[arg(long = "ignore-rule", value_name = "ID", requires = "security")]
        ignore_rule: Vec<String>,
    },
    /// Inspect the contract specification embedded in a WASM artifact.
    Spec {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
        /// Show a single function by name.
        #[arg(long, conflicts_with = "type")]
        function: Option<String>,
        /// Show a single type by name.
        #[arg(long, value_name = "TYPE")]
        r#type: Option<String>,
        /// Case-insensitive substring filter on entity names.
        #[arg(long, value_name = "QUERY")]
        search: Option<String>,
        /// Restrict results to one entity kind.
        #[arg(long, value_enum, value_name = "KIND")]
        kind: Option<SpecKindArg>,
    },
    /// Extract the canonical contract interface from a WASM artifact.
    Interface {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
    },
    /// Analyze contract events from a JSON fixture, mock `getEvents` page, or live RPC.
    Events {
        /// Path to an event fixture JSON file.
        file: Option<PathBuf>,
        /// Path to a mock `getEvents` RPC fixture (offline; overrides live RPC).
        #[arg(long, value_name = "PATH", conflicts_with = "file")]
        rpc_fixture: Option<PathBuf>,
        /// Filter by contract id.
        #[arg(long)]
        contract: Option<String>,
        /// Filter by topic text.
        #[arg(long)]
        topic: Option<String>,
        /// Filter by event type.
        #[arg(long = "type")]
        event_type: Option<String>,
        /// Exclude diagnostic events.
        #[arg(long)]
        exclude_diagnostic: bool,
        /// Only return events at or after this ledger sequence (inclusive).
        #[arg(long, value_name = "LEDGER")]
        from_ledger: Option<u32>,
        /// Only return events at or before this ledger sequence (inclusive).
        #[arg(long, value_name = "LEDGER")]
        to_ledger: Option<u32>,
        /// Limit the number of returned events.
        #[arg(long)]
        limit: Option<usize>,
        /// Summarize the filtered event counts by contract and type.
        #[arg(long)]
        summary: bool,
        /// RPC endpoint URL for live `getEvents` (requires the `live` feature).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
        /// Network label used to select the default RPC URL when `--rpc-url` is omitted.
        #[arg(long)]
        network: Option<String>,
    },
    /// Query the latest ledger through the configured RPC endpoint.
    #[command(subcommand)]
    Rpc(RpcCommand),
    /// Diff two contract interfaces.
    Diff {
        /// Baseline contract WASM or canonical interface JSON, or `-` to read from stdin.
        old: PathBuf,
        /// Updated contract WASM or canonical interface JSON, or `-` to read from stdin (not both).
        new: PathBuf,
        /// Explicit input format for the baseline (overrides format detection by extension).
        #[arg(long, value_enum, value_name = "FORMAT")]
        old_format: Option<DiffInputFormatArg>,
        /// Explicit input format for the updated side (overrides format detection by extension).
        #[arg(long, value_enum, value_name = "FORMAT")]
        new_format: Option<DiffInputFormatArg>,
        /// Render the diff as Markdown (human mode only).
        #[arg(long)]
        markdown: bool,
        /// Versioned allowlist file of acknowledged changes (`.json`, `.yml`/`.yaml`, or `.toml`).
        #[arg(long, value_name = "FILE")]
        allowlist: Option<PathBuf>,
        /// Show only breaking changes in human/Markdown output; JSON keeps the
        /// full summary and filters `changes` to breaking entries.
        #[arg(long)]
        breaking_only: bool,
        /// Print counts grouped by severity and change kind instead of the full change list
        /// (incompatible with --markdown in human mode).
        #[arg(long)]
        stat: bool,
        /// Exit 6 when the diff reaches this severity threshold. Omit (or use
        /// `never`) to always exit 0. `warning` gates on non-additive findings
        /// (informational notices and breaking changes); purely additive
        /// non-breaking changes never fail.
        #[arg(long, value_enum, value_name = "THRESHOLD")]
        fail_on: Option<DiffFailOnArg>,
    },
    /// Assess compatibility of two contract interfaces.
    #[command(subcommand_precedence_over_arg = true)]
    Compat {
        #[command(subcommand)]
        command: Option<CompatSubcommand>,
        /// Baseline contract WASM, or `-` to read from stdin.
        old: Option<PathBuf>,
        /// Updated contract WASM, or `-` to read from stdin (not both).
        new: Option<PathBuf>,
        /// Compatibility policy: `strict`, `lenient`, or `additive` (overrides the project config).
        #[arg(long, conflicts_with = "policy_file", global = true)]
        policy: Option<String>,
        /// Compatibility policy document (`.yml`, `.yaml`, `.toml`, or `.json`).
        #[arg(long, value_name = "FILE", global = true)]
        policy_file: Option<PathBuf>,
        /// Explicit JSON compatibility waiver file.
        #[arg(long, value_name = "FILE")]
        waiver_file: Option<PathBuf>,
    },
    /// Compare strict and lenient compatibility verdicts by change kind.
    Matrix {
        /// Baseline contract WASM or canonical interface JSON.
        old: PathBuf,
        /// Updated contract WASM or canonical interface JSON.
        new: PathBuf,
        /// Add a custom policy column (repeatable).
        #[arg(long = "policy-file", value_name = "FILE")]
        policy_files: Vec<PathBuf>,
    },
    /// Compute deterministic fingerprints for a contract artifact.
    Fingerprint {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
        /// Print per-component input digests.
        #[arg(long)]
        explain: bool,
        /// Exclude a named custom section from the artifact fingerprint.
        #[arg(long = "ignore-custom-section", value_name = "NAME")]
        ignore_custom_section: Vec<String>,
        /// Hash only the contract specification and canonical interface.
        #[arg(long)]
        source_only: bool,
    },
    /// Query RPC endpoint metadata or probe its health.
    #[command(subcommand)]
    Rpc(RpcCommand),
    /// Inspect a deployed contract using an RPC fixture or live endpoint.
    #[command(subcommand)]
    Deployment(DeploymentCommand),
    /// Verify a local artifact against a deployment, or compare build metadata.
    #[command(subcommand)]
    Verify(VerifyCommand),
    /// Inspect audit rules and their metadata.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Report embedded environment and build metadata for reproducibility.
    Repro {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
        /// Reference artifact to compare embedded metadata against, or `-` for stdin.
        #[arg(long)]
        reference: Option<PathBuf>,
        /// Report `dep:` dependency entries and compare them with `--reference`.
        #[arg(long, conflicts_with = "sbom")]
        dependencies: bool,
        /// Emit a minimal SBOM instead of the reproducibility report.
        #[arg(long, conflicts_with_all = ["reference", "dependencies"])]
        sbom: bool,
        /// SBOM output format (requires `--sbom`): `observatory` (default) or `cyclonedx`.
        #[arg(long = "sbom-format", value_enum, value_name = "FORMAT")]
        sbom_format: Option<SbomFormatArg>,
    },
    /// Run the REST API server or print its OpenAPI document.
    #[command(subcommand)]
    Api(ApiCommand),
    /// Inspect configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Report environment and capabilities.
    Doctor,
    /// Print a bundled JSON Schema for a report kind.
    Schema {
        /// Report kind to print (omit with `--list`).
        kind: Option<String>,
        /// List the available report kinds.
        #[arg(long, conflicts_with = "kind")]
        list: bool,
    },
    /// Generate a shell completion script.
    Completions {
        /// Shell to generate completions for.
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Subcommand)]
enum CompatSubcommand {
    /// Explain how a change kind is classified by the active compatibility policy.
    Explain {
        /// Stable snake_case change kind (for example `function_removed`).
        #[arg(value_name = "CHANGE_KIND")]
        change_kind: String,
    },
    /// Compare strict and lenient verdicts by change kind. Exit follows strict.
    Matrix {
        /// Baseline WASM or canonical interface JSON.
        old: PathBuf,
        /// Updated WASM or canonical interface JSON.
        new: PathBuf,
        /// Add a custom policy column (repeatable).
        #[arg(long = "policy-file", value_name = "FILE")]
        policy_files: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum RpcCommand {
    /// Probe the configured RPC endpoint with a bounded getHealth request.
    Health {
        /// RPC endpoint URL for the live transport (or use configured `rpc.endpoint` / network default).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
        /// Network label used to select the default RPC endpoint when no URL or configured endpoint is set.
        #[arg(long)]
        network: Option<String>,
        /// JSON fixture mapping RPC method to result (offline mock; overrides live RPC).
        #[arg(long, value_name = "PATH")]
        rpc_fixture: Option<PathBuf>,
    },
    /// Display the network served by an RPC endpoint.
    Network {
        /// JSON fixture mapping RPC method to result.
        #[arg(long)]
        rpc_fixture: Option<PathBuf>,
        /// Network label used to select the endpoint and check its passphrase.
        #[arg(long)]
        network: Option<String>,
        /// RPC endpoint URL for the live transport (or use configured `rpc.endpoint`).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
    },
}
    },
}

#[derive(Debug, Subcommand)]
enum DeploymentCommand {
    /// Inspect a deployed contract.
    Inspect {
        /// Contract id (C... strkey).
        contract: String,
        /// JSON fixture mapping RPC method to result.
        #[arg(long)]
        rpc_fixture: Option<PathBuf>,
        /// Network label (defaults to the project config, then `testnet`).
        #[arg(long)]
        network: Option<String>,
        /// RPC endpoint URL for the live transport (or use configured `rpc.endpoint`).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
    },
    /// Compare one contract across two networks or local artifacts.
    Compare {
        /// Contract id (required when either side uses an RPC fixture).
        #[arg(long)]
        contract: Option<String>,
        /// Local WASM artifact for the left side, or `-` for stdin.
        #[arg(long, conflicts_with = "left_fixture")]
        left_wasm: Option<PathBuf>,
        /// RPC fixture for the left side (requires `--contract`).
        #[arg(long)]
        left_fixture: Option<PathBuf>,
        /// Network label for the left side.
        #[arg(long, default_value = "mainnet")]
        left_network: String,
        /// Local WASM artifact for the right side, or `-` for stdin (not both).
        #[arg(long, conflicts_with = "right_fixture")]
        right_wasm: Option<PathBuf>,
        /// RPC fixture for the right side (requires `--contract`).
        #[arg(long)]
        right_fixture: Option<PathBuf>,
        /// Network label for the right side.
        #[arg(long, default_value = "testnet")]
        right_network: String,
        /// Render a Markdown report instead of text (only supported by compare).
        #[arg(long)]
        markdown: bool,
    },
    /// Compare every contract listed in a versioned JSON manifest.
    Manifest {
        /// Path to the deployment comparison manifest.
        manifest: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum RpcCommand {
    /// Print the latest ledger sequence and available metadata.
    LatestLedger {
        /// Offline mock JSON-RPC response fixture.
        #[arg(long, value_name = "PATH")]
        rpc_fixture: Option<PathBuf>,
        /// RPC endpoint URL for live transport.
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
        /// Network label used to select the default RPC URL.
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum VerifyCommand {
    /// Verify a local artifact against a deployed contract.
    Artifact {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
        /// Contract id (C... strkey).
        #[arg(long)]
        contract: String,
        /// JSON fixture mapping RPC method to result.
        #[arg(long)]
        rpc_fixture: Option<PathBuf>,
        /// Network label (defaults to the project config, then `testnet`).
        #[arg(long)]
        network: Option<String>,
        /// RPC endpoint URL for the live transport (or use configured `rpc.endpoint`).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
    },
    /// Compare the local interface against the deployed contract's interface.
    Interface {
        /// Path to a `.wasm` file, or `-` to read from stdin.
        wasm: PathBuf,
        /// Contract id (C... strkey).
        #[arg(long)]
        contract: String,
        /// JSON fixture mapping RPC method to result.
        #[arg(long)]
        rpc_fixture: Option<PathBuf>,
        /// Network label (defaults to the project config, then `testnet`).
        #[arg(long)]
        network: Option<String>,
        /// RPC endpoint URL for the live transport (or use configured `rpc.endpoint`).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
        /// Save the fetched deployed canonical interface JSON to FILE.
        #[arg(long, value_name = "FILE")]
        dump_interface: Option<PathBuf>,
        /// Overwrite FILE when `--dump-interface` is set.
        #[arg(long, requires = "dump_interface")]
        force: bool,
    },
    /// Parse and print a build metadata JSON document.
    Metadata {
        /// Path to a build metadata JSON file.
        file: PathBuf,
    },
    /// Compare two build metadata JSON documents.
    Compare {
        /// Left metadata JSON file.
        left: PathBuf,
        /// Right metadata JSON file.
        right: PathBuf,
        /// Highest SDK version difference accepted as compatible.
        #[arg(long, value_enum, default_value_t = SdkPolicyArg::Exact)]
        sdk_policy: SdkPolicyArg,
    },
    /// Verify every artifact listed in a batch manifest or discovered recursively.
    Batch {
        /// JSON manifest with an `entries` array (see docs/cli.md).
        manifest: Option<PathBuf>,
        /// Discover `.wasm` artifacts under DIR instead of reading a manifest.
        #[arg(long, value_name = "DIR")]
        recursive: Option<PathBuf>,
        /// Contract id applied to every artifact discovered with `--recursive`.
        #[arg(long, requires = "recursive")]
        contract: Option<String>,
        /// JSON fixture applied to every artifact discovered with `--recursive`.
        #[arg(long, value_name = "FILE", requires = "recursive")]
        rpc_fixture: Option<PathBuf>,
        /// Maximum directory depth beneath `--recursive` (0 = only DIR itself).
        #[arg(long, requires = "recursive")]
        max_depth: Option<usize>,
        /// Fallback network for entries that omit `network`.
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchManifest {
    entries: Vec<BatchEntry>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEntry {
    artifact: PathBuf,
    contract: String,
    rpc_fixture: PathBuf,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// List every audit rule with severity, experimental status, and description.
    Rules,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Print the effective merged configuration for the selected profile.
    Show,
}

#[derive(Debug, Subcommand)]
enum ApiCommand {
    /// Serve the REST API.
    Serve {
        /// Address to bind, for example 127.0.0.1:8080.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Disable authentication (local development only).
        #[arg(long)]
        no_auth: bool,
        /// Requests allowed per window.
        #[arg(long)]
        rate_limit: Option<u32>,
        /// Rate-limit window length in seconds.
        #[arg(long, default_value_t = 60)]
        window_secs: u64,
        /// Register a key as ROLE:PLAINTEXT (repeatable), for example developer:sco_...
        #[arg(long = "key")]
        keys: Vec<String>,
        /// Maximum concurrent in-flight connections.
        #[arg(long, default_value_t = 64)]
        max_connections: usize,
        /// Socket read timeout in seconds.
        #[arg(long, default_value_t = 10)]
        read_timeout_secs: u64,
        /// Socket write timeout in seconds.
        #[arg(long, default_value_t = 10)]
        write_timeout_secs: u64,
        /// Maximum request line size in bytes.
        #[arg(long, default_value_t = 8 * 1024)]
        max_request_line_bytes: usize,
        /// Maximum single header line size in bytes.
        #[arg(long, default_value_t = 8 * 1024)]
        max_header_line_bytes: usize,
        /// Maximum number of header lines.
        #[arg(long, default_value_t = 100)]
        max_headers: usize,
        /// Maximum request body size in bytes.
        #[arg(long, default_value_t = 8 * 1024 * 1024)]
        max_body_bytes: usize,
    },
    /// Print the OpenAPI document.
    Openapi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SdkPolicyArg {
    /// Only byte-identical SDK versions are compatible.
    Exact,
    /// Patch-level differences with the same major/minor are compatible.
    Patch,
    /// Minor-level differences with the same major are also compatible.
    Minor,
    /// Any parsed difference is compatible.
    Major,
}

impl From<SdkPolicyArg> for observatory_verify::SdkCompatibilityPolicy {
    fn from(value: SdkPolicyArg) -> Self {
        match value {
            SdkPolicyArg::Exact => Self::Exact,
            SdkPolicyArg::Patch => Self::Patch,
            SdkPolicyArg::Minor => Self::Minor,
            SdkPolicyArg::Major => Self::Major,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SpecKindArg {
    /// Functions.
    Function,
    /// Structs.
    Struct,
    /// Enums.
    Enum,
    /// Unions.
    Union,
    /// Error enums.
    ErrorEnum,
    /// Events.
    Event,
}

impl From<SpecKindArg> for SpecEntityKind {
    fn from(value: SpecKindArg) -> Self {
        match value {
            SpecKindArg::Function => SpecEntityKind::Function,
            SpecKindArg::Struct => SpecEntityKind::Struct,
            SpecKindArg::Enum => SpecEntityKind::Enum,
            SpecKindArg::Union => SpecEntityKind::Union,
            SpecKindArg::ErrorEnum => SpecEntityKind::ErrorEnum,
            SpecKindArg::Event => SpecEntityKind::Event,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum FormatArg {
    /// Human-readable text.
    #[value(alias = "human")]
    Text,
    /// Machine-readable JSON.
    Json,
    /// SARIF 2.1.0 for audit findings (requires `inspect --security`).
    Sarif,
    /// CSV for `events` records.
    Csv,
    /// JUnit XML for batch verification results (requires `verify batch`).
    Junit,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Text => OutputFormat::Human,
            FormatArg::Json => OutputFormat::Json,
            FormatArg::Sarif => OutputFormat::Sarif,
            FormatArg::Csv => OutputFormat::Human,
            // JUnit is handled separately by the CLI before `run`.
            FormatArg::Junit => OutputFormat::Human,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum DiffInputFormatArg {
    /// A compiled contract WASM artifact.
    Wasm,
    /// A canonical contract interface JSON document.
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum DiffFailOnArg {
    /// Fail only when a breaking change is present.
    Breaking,
    /// Fail on non-additive findings: informational notices and breaking changes.
    Warning,
    /// Never fail on diff findings.
    Never,
}

impl From<DiffInputFormatArg> for InterfaceInputFormat {
    fn from(value: DiffInputFormatArg) -> Self {
        match value {
            DiffInputFormatArg::Wasm => InterfaceInputFormat::Wasm,
            DiffInputFormatArg::Json => InterfaceInputFormat::Json,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SbomFormatArg {
    /// Minimal `observatory-sbom/1` document.
    Observatory,
    /// CycloneDX 1.5 JSON document.
    Cyclonedx,
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Inspect { .. } => "inspect",
        Command::Spec { .. } => "spec",
        Command::Interface { .. } => "interface",
        Command::Events { .. } => "events",
        Command::Rpc(_) => "rpc",
        Command::Diff { .. } => "diff",
        Command::Compat { .. } => "compat",
        Command::Matrix { .. } => "matrix",
        Command::Fingerprint { .. } => "fingerprint",
        Command::Rpc(_) => "rpc",
        Command::Deployment(_) => "deployment",
        Command::Verify(_) => "verify",
        Command::Audit(_) => "audit",
        Command::Repro { .. } => "repro",
        Command::Api(_) => "api",
        Command::Config(_) => "config",
        Command::Doctor => "doctor",
        Command::Schema { .. } => "schema",
        Command::Completions { .. } => "completions",
    }
}

const SCHEMAS: &[(&str, &str)] = &[
    (
        "audit.rules",
        include_str!("../../../docs/schemas/audit.rules.schema.json"),
    ),
    (
        "compat",
        include_str!("../../../docs/schemas/compat.schema.json"),
    ),
    (
        "deployment",
        include_str!("../../../docs/schemas/deployment.schema.json"),
    ),
    (
        "diff",
        include_str!("../../../docs/schemas/diff.schema.json"),
    ),
    (
        "diff.stat",
        include_str!("../../../docs/schemas/diff.stat.schema.json"),
    ),
    (
        "doctor",
        include_str!("../../../docs/schemas/doctor.schema.json"),
    ),
    (
        "error",
        include_str!("../../../docs/schemas/error.schema.json"),
    ),
    (
        "events",
        include_str!("../../../docs/schemas/events.schema.json"),
    ),
    (
        "events.summary",
        include_str!("../../../docs/schemas/events.summary.schema.json"),
    ),
    (
        "fingerprint",
        include_str!("../../../docs/schemas/fingerprint.schema.json"),
    ),
    (
        "health",
        include_str!("../../../docs/schemas/health.schema.json"),
    ),
    (
        "inspect",
        include_str!("../../../docs/schemas/inspect.schema.json"),
    ),
    (
        "metrics",
        include_str!("../../../docs/schemas/metrics.schema.json"),
    ),
    (
        "readiness",
        include_str!("../../../docs/schemas/readiness.schema.json"),
    ),
    (
        "repro",
        include_str!("../../../docs/schemas/repro.schema.json"),
    ),
    (
        "repro.dependencies",
        include_str!("../../../docs/schemas/repro.dependencies.schema.json"),
    ),
    (
        "repro.sbom",
        include_str!("../../../docs/schemas/repro.sbom.schema.json"),
    ),
    (
        "repro.sbom.cyclonedx",
        include_str!("../../../docs/schemas/repro.sbom.cyclonedx.schema.json"),
    ),
    (
        "rpc.network",
        include_str!("../../../docs/schemas/rpc.network.schema.json"),
    ),
    (
        "rpc.health",
        include_str!("../../../docs/schemas/rpc.health.schema.json"),
    ),
    (
        "security",
        include_str!("../../../docs/schemas/security.schema.json"),
    ),
    (
        "spec",
        include_str!("../../../docs/schemas/spec.schema.json"),
    ),
    (
        "spec.function",
        include_str!("../../../docs/schemas/spec.function.schema.json"),
    ),
    (
        "spec.type",
        include_str!("../../../docs/schemas/spec.type.schema.json"),
    ),
    (
        "verify",
        include_str!("../../../docs/schemas/verify.schema.json"),
    ),
    (
        "verify.compare",
        include_str!("../../../docs/schemas/verify.compare.schema.json"),
    ),
    (
        "verify.interface",
        include_str!("../../../docs/schemas/verify.interface.schema.json"),
    ),
    (
        "verify.metadata",
        include_str!("../../../docs/schemas/verify.metadata.schema.json"),
    ),
    (
        "version",
        include_str!("../../../docs/schemas/version.schema.json"),
    ),
];

fn schema_kinds() -> String {
    SCHEMAS
        .iter()
        .map(|(kind, _)| *kind)
        .collect::<Vec<_>>()
        .join(", ")
}

fn run_schema(kind: Option<&str>, list: bool) -> Result<ObservatoryExit> {
    if list {
        for (kind, _) in SCHEMAS {
            println!("{kind}");
        }
        return Ok(ObservatoryExit::Success);
    }
    let Some(kind) = kind else {
        return Err(ObservatoryError::invalid(format!(
            "schema requires a report kind; valid kinds: {}",
            schema_kinds()
        )));
    };
    match SCHEMAS.iter().find(|(name, _)| *name == kind) {
        Some((_, schema)) => {
            print!("{schema}");
            Ok(ObservatoryExit::Success)
        }
        None => Err(ObservatoryError::invalid(format!(
            "unknown schema kind `{kind}`; valid kinds: {}",
            schema_kinds()
        ))),
    }
}

/// Install the tracing subscriber: stderr logs filtered by `RUST_LOG`
/// (default `info`). Spans carry no artifact contents.
fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let format_arg = cli.format.unwrap_or_else(|| {
        if matches!(&cli.command, Command::Interface { .. }) {
            FormatArg::Json
        } else {
            FormatArg::Text
        }
    });
    let junit = !cli.json && matches!(format_arg, FormatArg::Junit);
    let format = if cli.json {
        OutputFormat::Json
    } else if junit {
        OutputFormat::Human
    } else {
        format_arg.into()
    };
    if cli.output.is_some() {
        begin_report_capture();
    }
    match run(&cli, format, junit) {
        Ok(code) => {
            if let Some(path) = &cli.output {
                let buffered = take_report_capture().unwrap_or_default();
                if let Err(error) = write_output_atomically(path, &buffered) {
                    emit_error_to(format, &error, true);
                    return ExitCode::from(error.exit_code().code());
                }
            }
            ExitCode::from(code.code())
        }
        Err(error) => {
            let _ = take_report_capture();
            if cli.output.is_some() {
                emit_error_to(format, &error, true);
            } else {
                emit_error(format, &error);
            }
            ExitCode::from(error.exit_code().code())
        }
    }
}

fn run(cli: &Cli, format: OutputFormat, junit: bool) -> Result<ObservatoryExit> {
    if let Some(path) = &cli.output {
        if matches!(&cli.command, Command::Api(ApiCommand::Serve { .. })) {
            return Err(ObservatoryError::invalid(
                "`--output` is not supported for `api serve`",
            ));
        }
        validate_output_path(path)?;
    }
    if cli.compact && format != OutputFormat::Json {
        return Err(ObservatoryError::invalid(
            "--compact requires JSON output (`--json` or `--format json`)",
        ));
    }
    if cli.format == FormatArg::Csv && !cli.json {
        if !matches!(&cli.command, Command::Events { .. }) {
            return Err(ObservatoryError::invalid(
                "`--format csv` is only available for `events`",
            ));
        }
        if matches!(&cli.command, Command::Events { summary: true, .. }) {
            return Err(ObservatoryError::invalid(
                "`--format csv` cannot be combined with `events --summary`",
            ));
        }
    }
    if format == OutputFormat::Sarif
        && !matches!(&cli.command, Command::Inspect { security: true, .. })
    {
        return Err(ObservatoryError::invalid(
            "SARIF output is only available for `inspect --security`",
        ));
    }
    if junit && !matches!(&cli.command, Command::Verify(VerifyCommand::Batch { .. })) {
        return Err(ObservatoryError::invalid(
            "JUnit output is only available for `verify batch`",
        ));
    }
    if cli.verbose > 0 && !cli.quiet {
        eprintln!(
            "{}: running `{}` (format={format})",
            observatory_core::TOOL_NAME,
            command_name(&cli.command)
        );
    }
    if let Command::Schema { kind, list } = &cli.command {
        return run_schema(kind.as_deref(), *list);
    }
    let LoadedConfig {
        project,
        path: config_path,
    } = load_config(cli)?;
    project.selected_profile(cli.profile.as_deref())?;
    match &cli.command {
        Command::Inspect {
            wasm,
            security,
            dump_section,
            baseline,
            rule,
            ignore_rule,
        } => {
            let bytes = load_wasm_input(wasm)?;
            let report = observatory_wasm::inspect(&bytes)?;
            let interface = ContractInterface::from_wasm(&bytes).ok();
            let rule_filter = observatory_audit::RuleFilter {
                include: rule.clone(),
                ignore: ignore_rule.clone(),
            };
            let (audit_config, filter_metadata) = if rule_filter.is_empty() {
                (project.audit.clone(), None)
            } else {
                let (config, metadata) = project.audit.resolve_rule_filter(&rule_filter)?;
                (config, Some(metadata))
            };
            let mut audit = observatory_audit::audit_artifact_with_config(&report, &audit_config)?;
            if *security {
                if let Some(interface) = &interface {
                    audit = audit.merge(observatory_audit::audit_interface_with_config(
                        interface,
                        &audit_config,
                    )?);
                }
            }
            let mut suppression_summary = None;
            if let Some(path) = baseline {
                match load_baseline_input(path)? {
                    BaselineInput::Suppressions(suppressions) => {
                        let (filtered, summary) = audit.apply_suppressions_with_summary(
                            &suppressions,
                            &observatory_audit::current_utc_date(),
                        )?;
                        audit = filtered;
                        suppression_summary = Some(summary);
                    }
                    BaselineInput::Report(baseline) => {
                        let comparison =
                            audit.compare_baseline(&baseline, Some(&report.artifact_sha256))?;
                        audit = comparison.report;
                    }
                }
            }
            if let Some(metadata) = filter_metadata {
                audit = audit.with_rule_filter(metadata);
            }
            if format == OutputFormat::Sarif {
                let document = observatory_audit::to_sarif(&audit);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&document)
                        .map_err(|error| ObservatoryError::internal(error.to_string()))?
                );
                return Ok(ObservatoryExit::Success);
            }
            let section = match dump_section {
                Some(name) => {
                    let dump = observatory_wasm::dump_custom_section(&bytes, name)?;
                    Some(serde_json::json!({
                        "name": name,
                        "present": dump.is_some(),
                        "size_bytes": dump.as_ref().map(|dump| dump.size_bytes),
                        "hex": dump.as_ref().map(|dump| &dump.hex),
                    }))
                }
                None => None,
            };
            let mut payload = serde_json::json!({
                "wasm": report,
                "interface": interface,
                "audit": if *security { Some(audit) } else { None },
            });
            if let Some(section) = section {
                payload["section"] = section;
            }
            if let Some(summary) = suppression_summary {
                payload["suppression_summary"] = serde_json::json!(summary);
            }
            emit(format, cli.compact, "inspect", &payload, || {
                print_inspect(&payload)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Spec {
            wasm,
            function,
            r#type,
            search,
            kind,
        } => {
            let bytes = load_wasm_input(wasm)?;
            let parsed = observatory_spec::parse_wasm(&bytes)?;
            let kind = kind.map(SpecEntityKind::from);
            if let Some(kind) = kind {
                if function.is_some() && kind != SpecEntityKind::Function {
                    return Err(ObservatoryError::invalid(format!(
                        "--function cannot be combined with --kind {kind}"
                    )));
                }
                if r#type.is_some() && !kind.is_type() {
                    return Err(ObservatoryError::invalid(format!(
                        "--type cannot be combined with --kind {kind}"
                    )));
                }
            }
            let spec = parsed.filtered(search.as_deref(), kind);
            let summary = observatory_spec::summarize(&spec);
            if let Some(name) = function {
                let found = spec.function(name).cloned().ok_or_else(|| {
                    ObservatoryError::invalid(format!("no function named `{name}`"))
                })?;
                let payload = serde_json::json!({ "function": &found, "summary": &summary });
                let display = format!("function {}({})", found.name, render_params(&found.inputs));
                emit(format, cli.compact, "spec.function", &payload, || {
                    println!("{display}");
                })?;
                return Ok(ObservatoryExit::Success);
            }
            if let Some(name) = r#type {
                let payload = serde_json::json!({
                    "structs": spec.structs.iter().filter(|item| &item.name == name).collect::<Vec<_>>(),
                    "unions": spec.unions.iter().filter(|item| &item.name == name).collect::<Vec<_>>(),
                    "enums": spec.enums.iter().filter(|item| &item.name == name).collect::<Vec<_>>(),
                    "error_enums": spec.error_enums.iter().filter(|item| &item.name == name).collect::<Vec<_>>(),
                });
                let empty = payload["structs"].as_array().is_none_or(Vec::is_empty)
                    && payload["unions"].as_array().is_none_or(Vec::is_empty)
                    && payload["enums"].as_array().is_none_or(Vec::is_empty)
                    && payload["error_enums"].as_array().is_none_or(Vec::is_empty);
                if empty {
                    return Err(ObservatoryError::invalid(format!("no type named `{name}`")));
                }
                emit(format, cli.compact, "spec.type", &payload, || {
                    print_type(&spec, name)
                })?;
                return Ok(ObservatoryExit::Success);
            }
            let payload = serde_json::json!({ "spec": &spec, "summary": &summary });
            emit(format, cli.compact, "spec", &payload, || {
                print_spec(&spec, &summary)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Interface { wasm } => {
            let bytes = load_wasm_input(wasm)?;
            let interface = ContractInterface::from_wasm(&bytes)?;
            if format == OutputFormat::Json {
                let document = if cli.compact {
                    interface.canonical_json()?
                } else {
                    serde_json::to_vec_pretty(&interface).map_err(|error| {
                        ObservatoryError::internal(format!("interface serialization: {error}"))
                    })?
                };
                write_report_bytes(&document);
                write_report_bytes(b"\n");
            } else {
                println!("schema_version: {}", interface.schema_version);
                println!("functions: {}", interface.functions.len());
                println!("structs: {}", interface.structs.len());
                println!("unions: {}", interface.unions.len());
                println!("enums: {}", interface.enums.len());
                println!("error_enums: {}", interface.error_enums.len());
                println!("events: {}", interface.events.len());
                println!("total_entities: {}", interface.entity_count());
                println!("fingerprint: {}", interface.fingerprint()?);
            }
            Ok(ObservatoryExit::Success)
        }
        Command::Events {
            file,
            rpc_fixture,
            contract,
            topic,
            event_type,
            exclude_diagnostic,
            from_ledger,
            to_ledger,
            limit,
            summary,
            rpc_url,
            network,
        } => {
            let events = match (file, rpc_fixture) {
                (Some(file), None) => {
                    let text = read_text(file)?;
                    observatory_events::parse_events_str(&text)?
                }
                (Some(_), Some(_)) => {
                    return Err(observatory_core::ObservatoryError::invalid(
                        "events accepts either a fixture file or --rpc-fixture, not both",
                    ));
                }
                (None, fixture) => {
                    let network = resolve_network(&project, network);
                    let client = rpc_client(
                        &project,
                        cli.profile.as_deref(),
                        fixture.as_deref(),
                        rpc_url.as_deref(),
                        &network,
                    )?;
                    fetch_rpc_events(&client, *limit)?
                }
            };
            let topic = topic
                .as_deref()
                .map(observatory_events::TopicFilter::parse)
                .transpose()?;
            let event_filter = observatory_events::EventFilter {
                contract: contract.clone(),
                topic,
                event_type: event_type.clone(),
                exclude_diagnostic: *exclude_diagnostic,
                from_ledger: *from_ledger,
                to_ledger: *to_ledger,
                limit: *limit,
            };
            event_filter.validate()?;
            let ordered = observatory_events::sort_events(&events);
            let filtered = observatory_events::filter(&ordered, &event_filter);
            if *summary {
                let payload = serde_json::json!({
                    "total": filtered.len(),
                    "groups": observatory_events::summarize(&filtered),
                });
                emit(format, cli.compact, "events.summary", &payload, || {
                    print_events_summary(&payload)
                })?;
                return Ok(ObservatoryExit::Success);
            }
            if cli.format == FormatArg::Csv && !cli.json {
                print_events_csv(&filtered);
                return Ok(ObservatoryExit::Success);
            }
            let payload = serde_json::json!({
                "total": events.len(),
                "returned": filtered.len(),
                "events": filtered,
            });
            emit(format, cli.compact, "events", &payload, || {
                print_events(&payload)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Rpc(RpcCommand::LatestLedger {
            rpc_fixture,
            rpc_url,
            network,
        }) => {
            let network = resolve_network(&project, network);
            let client = rpc_client(
                &project,
                cli.profile.as_deref(),
                rpc_fixture.as_deref(),
                rpc_url.as_deref(),
                &network,
            )?;
            let latest = client.get_latest_ledger()?;
            let payload = serde_json::to_value(&latest)
                .map_err(|error| ObservatoryError::internal(error.to_string()))?;
            emit(format, cli.compact, "rpc.latest-ledger", &payload, || {
                println!("ledger: {}", latest.sequence);
                if let Some(id) = &latest.id {
                    println!("id: {id}");
                }
                if let Some(protocol) = latest.protocol_version {
                    println!("protocol_version: {protocol}");
                }
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Diff {
            old,
            new,
            old_format,
            new_format,
            markdown,
            allowlist,
            breaking_only,
            stat,
            fail_on,
        } => {
            if *stat && *markdown && format == OutputFormat::Human {
                return Err(ObservatoryError::invalid(
                    "`--stat` cannot be combined with `--markdown`",
                ));
            }
            // Validate the allowlist before any WASM parsing work.
            let allowlist = match allowlist {
                Some(path) => {
                    let parsed = load_allowlist(path)?;
                    parsed.validate(&observatory_diff::current_utc_date())?;
                    Some(parsed)
                }
                None => None,
            };
            reject_two_stdin(old, new)?;
            let old_interface =
                load_interface_with_format(old, old_format.map(InterfaceInputFormat::from))?;
            let new_interface =
                load_interface_with_format(new, new_format.map(InterfaceInputFormat::from))?;
            let mut result = diff(&old_interface, &new_interface);
            if let Some(allowlist) = &allowlist {
                result.apply_allowlist(allowlist, &observatory_diff::current_utc_date())?;
            }
            if *stat {
                let summary = result.stat();
                emit(format, cli.compact, "diff.stat", &summary, || {
                    print_diff_stat(&summary)
                })?;
                return Ok(ObservatoryExit::Success);
            }
            let filtered;
            let view = if *breaking_only {
                filtered = result.breaking_only();
                &filtered
            } else {
                &result
            };
            if *markdown && format == OutputFormat::Human {
                if *breaking_only {
                    print!(
                        "{}",
                        observatory_diff::render_markdown_breaking_only(&result)
                    );
                } else {
                    print!("{}", observatory_diff::render_markdown(&result));
                }
            } else {
                emit(format, cli.compact, "diff", view, || print_diff(view))?;
            }
            let gate_reached = match fail_on {
                None | Some(DiffFailOnArg::Never) => false,
                Some(DiffFailOnArg::Breaking) => {
                    result.highest_severity() == Some(Severity::Breaking)
                }
                Some(DiffFailOnArg::Warning) => result
                    .changes
                    .iter()
                    .any(|change| change.severity != Severity::NonBreaking),
            };
            Ok(if gate_reached {
                ObservatoryExit::Incompatible
            } else {
                ObservatoryExit::Success
            })
        }
        Command::Compat {
            command,
            old,
            new,
            policy,
            policy_file,
            waiver_file,
        } => match command {
            Some(CompatSubcommand::Explain { change_kind }) => {
                if old.is_some() || new.is_some() {
                    return Err(ObservatoryError::invalid(
                        "`compat explain` accepts a change kind, not WASM inputs",
                    ));
                }
                let kind = parse_change_kind(change_kind)?;
                let (policy, policy_source) = resolve_compatibility_policy(
                    &project,
                    config_path.as_deref(),
                    cli.profile.as_deref(),
                    policy.as_deref(),
                    policy_file.as_deref(),
                )?;
                let breaking = policy.is_breaking(kind);
                let classification = if breaking { "breaking" } else { "non-breaking" };
                let line = format!(
                    "{} is {classification} under policy source `{policy_source}`.",
                    kind.as_str()
                );
                let payload = serde_json::json!({
                    "change_kind": kind.as_str(),
                    "breaking": breaking,
                    "policy_source": policy_source,
                });
                emit(format, cli.compact, "compat", &payload, || {
                    println!("{line}")
                })?;
                Ok(ObservatoryExit::Success)
            }
            Some(CompatSubcommand::Matrix {
                old,
                new,
                policy_files,
            }) => {
                reject_two_stdin(old, new)?;
                let old_interface = load_interface(old)?;
                let new_interface = load_interface(new)?;
                let strict = assess(
                    &old_interface,
                    &new_interface,
                    observatory_platform::CompatibilityPolicy::strict(),
                );
                let lenient = assess(
                    &old_interface,
                    &new_interface,
                    observatory_platform::CompatibilityPolicy::lenient(),
                );
                let custom_policies = policy_files
                    .iter()
                    .map(|path| {
                        observatory_platform::load_policy(path)
                            .map(|policy| (path.display().to_string(), policy))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let mut rows = Vec::new();
                for kind in observatory_diff::ChangeKind::ALL {
                    let strict_count =
                        strict.diff.summary.by_kind.get(&kind).copied().unwrap_or(0);
                    if strict_count == 0 {
                        continue;
                    }
                    let has_substantive_change = strict.diff.changes.iter().any(|change| {
                        change.kind == kind && change.severity != Severity::Informational
                    });
                    rows.push(serde_json::json!({
                        "kind": kind.as_str(),
                        "count": strict_count,
                        "strict": if has_substantive_change && strict.policy.is_breaking(kind) { "breaking" } else { "note" },
                        "lenient": if has_substantive_change && lenient.policy.is_breaking(kind) { "breaking" } else { "note" },
                        "custom": custom_policies.iter().map(|(name, policy)| serde_json::json!({"policy": name, "blocks": has_substantive_change && policy.is_breaking(kind)})).collect::<Vec<_>>(),
                    }));
                }
                let payload = serde_json::json!({
                    "rows": rows,
                    "strict_status": strict.status,
                    "lenient_status": lenient.status,
                });
                emit(format, cli.compact, "matrix", &payload, || {
                    print!("kind\tcount\tstrict\tlenient");
                    for (name, _) in &custom_policies {
                        print!("\t{name}");
                    }
                    println!();
                    for row in payload["rows"].as_array().into_iter().flatten() {
                        print!(
                            "{}\t{}\t{}\t{}",
                            row["kind"].as_str().unwrap_or_default(),
                            row["count"],
                            row["strict"].as_str().unwrap_or_default(),
                            row["lenient"].as_str().unwrap_or_default()
                        );
                        for verdict in row["custom"].as_array().into_iter().flatten() {
                            print!(
                                "\t{}",
                                if verdict["blocks"] == true {
                                    "breaking"
                                } else {
                                    "note"
                                }
                            );
                        }
                        println!();
                    }
                })?;
                Ok(match strict.status {
                    CompatibilityStatus::Incompatible => ObservatoryExit::Incompatible,
                    _ => ObservatoryExit::Success,
                })
            }
            None => {
                let old = old.as_ref().ok_or_else(|| {
                    ObservatoryError::invalid("compat requires OLD and NEW WASM inputs")
                })?;
                let new = new.as_ref().ok_or_else(|| {
                    ObservatoryError::invalid("compat requires OLD and NEW WASM inputs")
                })?;
                reject_two_stdin(old, new)?;
                let (policy, policy_source) = resolve_compatibility_policy(
                    &project,
                    config_path.as_deref(),
                    cli.profile.as_deref(),
                    policy.as_deref(),
                    policy_file.as_deref(),
                )?;
                let old_interface = load_interface(old)?;
                let new_interface = load_interface(new)?;
                let assessment = if let Some(path) = waiver_file {
                    let bytes = observatory_core::limits::read_bounded(
                        std::fs::File::open(path).map_err(ObservatoryError::Io)?,
                        1024 * 1024,
                        "compatibility waiver file",
                    )?;
                    let waiver: observatory_compat::CompatibilityWaiverFile =
                        serde_json::from_slice(&bytes).map_err(|error| {
                            ObservatoryError::decode(format!(
                                "invalid compatibility waiver JSON in `{}`: {error}",
                                path.display()
                            ))
                        })?;
                    observatory_compat::assess_with_waivers(
                        &old_interface,
                        &new_interface,
                        policy,
                        &waiver,
                        &observatory_audit::current_utc_date(),
                    )?
                } else {
                    assess(&old_interface, &new_interface, policy)
                }
                .with_policy_source(policy_source);
                emit(format, cli.compact, "compat", &assessment, || {
                    print_compat(&assessment)
                })?;
                Ok(match assessment.status {
                    CompatibilityStatus::Incompatible => ObservatoryExit::Incompatible,
                    _ => ObservatoryExit::Success,
                })
            }
        },
        Command::Fingerprint {
            wasm,
            explain,
            ignore_custom_section,
            source_only,
        } => {
            if *source_only {
                let bytes = load_wasm_input(wasm)?;
                let spec = observatory_wasm::extract_custom_section(
                    &bytes,
                    observatory_wasm::CONTRACT_SPEC_SECTION,
                )?
                .ok_or_else(|| {
                    ObservatoryError::invalid("--source-only requires a contractspecv0 section")
                })?;
                let interface = ContractInterface::from_wasm(&bytes)?;
                let canonical = interface.canonical_json()?;
                let source_fingerprint =
                    observatory_wasm::source_only_fingerprint(&spec, &canonical);
                let mut payload = serde_json::json!({
                    "mode": "source_only",
                    "algorithm": observatory_wasm::FingerprintAlgorithm::Sha256.as_str(),
                    "version": observatory_wasm::SOURCE_ONLY_FINGERPRINT_VERSION,
                    "source_only_sha256": source_fingerprint,
                });
                if *explain {
                    payload["components"] = serde_json::json!([
                        {
                            "name": "contract_spec",
                            "size_bytes": spec.len() as u64,
                            "sha256": observatory_wasm::artifact_fingerprint(&spec),
                        },
                        {
                            "name": "canonical_interface",
                            "size_bytes": canonical.len() as u64,
                            "sha256": observatory_wasm::artifact_fingerprint(&canonical),
                        },
                    ]);
                }
                emit(format, cli.compact, "fingerprint", &payload, || {
                    print_fingerprint(&payload)
                })?;
                return Ok(ObservatoryExit::Success);
            }

        Command::Matrix {
            old,
            new,
            policy_files,
        } => {
            reject_two_stdin(old, new)?;
            let old_interface = load_interface(old)?;
            let new_interface = load_interface(new)?;
            let strict = assess(
                &old_interface,
                &new_interface,
                observatory_platform::CompatibilityPolicy::strict(),
            );
            let lenient = assess(
                &old_interface,
                &new_interface,
                observatory_platform::CompatibilityPolicy::lenient(),
            );
            let custom_policies = policy_files
                .iter()
                .map(|path| {
                    observatory_platform::load_policy(path)
                        .map(|policy| (path.display().to_string(), policy))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut rows = Vec::new();
            for kind in observatory_diff::ChangeKind::ALL {
                let strict_count = strict.diff.summary.by_kind.get(&kind).copied().unwrap_or(0);
                if strict_count == 0 {
                    continue;
                }
                let has_substantive_change = strict.diff.changes.iter().any(|change| {
                    change.kind == kind && change.severity != Severity::Informational
                });
                rows.push(serde_json::json!({
                    "kind": kind.as_str(),
                    "count": strict_count,
                    "strict": if has_substantive_change && strict.policy.is_breaking(kind) { "breaking" } else { "note" },
                    "lenient": if has_substantive_change && lenient.policy.is_breaking(kind) { "breaking" } else { "note" },
                    "custom": custom_policies.iter().map(|(name, policy)| serde_json::json!({"policy": name, "blocks": has_substantive_change && policy.is_breaking(kind)})).collect::<Vec<_>>(),
                }));
            }
            let payload = serde_json::json!({
                "rows": rows,
                "strict_status": strict.status,
                "lenient_status": lenient.status,
            });
            emit(format, cli.compact, "matrix", &payload, || {
                print!("kind\tcount\tstrict\tlenient");
                for (name, _) in &custom_policies {
                    print!("\t{name}");
                }
                println!();
                for row in payload["rows"].as_array().into_iter().flatten() {
                    print!(
                        "{}\t{}\t{}\t{}",
                        row["kind"].as_str().unwrap_or_default(),
                        row["count"],
                        row["strict"].as_str().unwrap_or_default(),
                        row["lenient"].as_str().unwrap_or_default()
                    );
                    for verdict in row["custom"].as_array().into_iter().flatten() {
                        print!(
                            "\t{}",
                            if verdict["blocks"] == true {
                                "breaking"
                            } else {
                                "note"
                            }
                        );
                    }
                    println!();
                }
            })?;
            Ok(match strict.status {
                CompatibilityStatus::Incompatible => ObservatoryExit::Incompatible,
                _ => ObservatoryExit::Success,
            })
        }
            // Hash by streaming so large artifacts are not buffered whole. The
            // interface fingerprint still needs the bytes; when the artifact
            // exceeds the load bound it is simply omitted. Stdin is read once.
            let (artifact, artifact_size, loaded) = if is_stdin(wasm) {
                let bytes = load_wasm_input(wasm)?;
                let size = bytes.len() as u64;
                (
                    observatory_wasm::artifact_fingerprint(&bytes),
                    size,
                    Some(bytes),
                )
            } else {
                let artifact = observatory_wasm::artifact_fingerprint_file(wasm)?;
                let size = std::fs::metadata(wasm).map(|metadata| metadata.len())?;
                (artifact, size, observatory_wasm::load_file(wasm).ok())
            };
            let spec = match &loaded {
                Some(bytes) => observatory_wasm::contract_spec_fingerprint(bytes)?,
                None => None,
            };
            let interface_details = match &loaded {
                Some(bytes) => ContractInterface::from_wasm(bytes)
                    .ok()
                    .map(|interface| interface.fingerprint_details())
                    .transpose()?,
                None => None,
            };
            let artifact = if ignore_custom_section.is_empty() {
                artifact
            } else {
                let bytes = loaded.as_deref().ok_or_else(|| {
                    ObservatoryError::invalid(
                        "--ignore-custom-section requires a readable artifact",
                    )
                })?;
                observatory_wasm::artifact_fingerprint_ignoring_custom_sections(
                    bytes,
                    ignore_custom_section,
                )?
            };
            let interface = interface_details
                .as_ref()
                .map(|details| details.sha256.clone());
            let mut payload = serde_json::json!({
                "algorithm": observatory_wasm::FingerprintAlgorithm::Sha256.as_str(),
                "version": observatory_wasm::FINGERPRINT_VERSION,
                "artifact_sha256": artifact.clone(),
                "interface_sha256": interface,
            });
            if !ignore_custom_section.is_empty() {
                payload["ignored_custom_sections"] = serde_json::json!(ignore_custom_section);
                payload["interface_fingerprint_affected"] = serde_json::json!(false);
                payload["artifact_framing"] = serde_json::json!("observatory:artifact:sections:v1");
            }
            if *explain {
                let components = serde_json::json!([
                    {
                        "name": "artifact",
                        "size_bytes": artifact_size,
                        "sha256": artifact.clone(),
                    },
                    {
                        "name": "contract_spec",
                        "size_bytes": spec.as_ref().map(|item| item.size_bytes as u64),
                        "sha256": spec.as_ref().map(|item| item.sha256.clone()),
                    },
                    {
                        "name": "canonical_interface",
                        "size_bytes": interface_details
                            .as_ref()
                            .map(|item| item.size_bytes as u64),
                        "sha256": interface_details.as_ref().map(|item| item.sha256.clone()),
                    },
                ]);
                payload["components"] = components;
            }
            emit(format, cli.compact, "fingerprint", &payload, || {
                print_fingerprint(&payload)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Rpc(RpcCommand::Network {
            rpc_fixture,
            network,
            rpc_url,
        }) => {
            let network = resolve_rpc_network(&project, cli.profile.as_deref(), network);
            let expected_network = network.parse::<Network>()?;
            let client = rpc_client(
                &project,
                cli.profile.as_deref(),
                rpc_fixture.as_deref(),
                rpc_url.as_deref(),
                &network,
            )?;
            let endpoint_host = if rpc_fixture.is_some() {
                rpc_endpoint(
                    &project,
                    cli.profile.as_deref(),
                    rpc_url.as_deref(),
                    &network,
                )?
                .host()
                .to_string()
            } else {
                client.endpoint().host().to_string()
            };
            let info = client.get_network()?;
            let matches_expected = info.passphrase == expected_network.passphrase();
            let warning = (!matches_expected).then(|| {
                format!(
                    "RPC endpoint `{endpoint_host}` reports an unexpected network passphrase; expected {} ({}) but received `{}`",
                    expected_network.name(),
                    expected_network.passphrase(),
                    info.passphrase
                )
            });
            let payload = serde_json::json!({
                "endpoint_host": endpoint_host,
                "network": expected_network.name(),
                "passphrase": info.passphrase,
                "protocol_version": info.protocol_version,
                "matches_expected": matches_expected,
                "warning": warning,
            });
            emit(format, cli.compact, "rpc.network", &payload, || {
                print_rpc_network(&payload)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Rpc(RpcCommand::Health {
            rpc_url,
            network,
            rpc_fixture,
        }) => {
            let network = resolve_network(&project, network);
            let (client, endpoint_class) = rpc_health_client(
                &project,
                cli.profile.as_deref(),
                rpc_fixture.as_deref(),
                rpc_url.as_deref(),
                &network,
            )?;
            let endpoint = client.endpoint().as_str().to_string();
            let started = std::time::Instant::now();
            let health = client.get_health_with_retry(&RetryPolicy::default(), &SystemClock)?;
            let latency_ms = started.elapsed().as_millis() as u64;
            let report = RpcHealthReport {
                reachable: true,
                endpoint,
                endpoint_class,
                latency_ms,
                health,
            };
            emit(format, cli.compact, "rpc.health", &report, || {
                print_rpc_health(&report)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Deployment(DeploymentCommand::Inspect {
            contract,
            rpc_fixture,
            network,
            rpc_url,
        }) => {
            let network = resolve_network(&project, network);
            let _ = network.parse::<Network>()?;
            let client = rpc_client(
                &project,
                cli.profile.as_deref(),
                rpc_fixture.as_deref(),
                rpc_url.as_deref(),
                &network,
            )?;
            let info = observatory_deployment::inspect_with_executable_check(&client, contract)?;
            emit(format, cli.compact, "deployment", &info, || {
                print_deployment(&info)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Deployment(DeploymentCommand::Compare {
            contract,
            left_wasm,
            left_fixture,
            left_network,
            right_wasm,
            right_fixture,
            right_network,
            markdown,
        }) => {
            if left_wasm.as_deref().is_some_and(is_stdin)
                && right_wasm.as_deref().is_some_and(is_stdin)
            {
                return Err(ObservatoryError::invalid(
                    "only one side may read from stdin (`-`)",
                ));
            }
            let contract = contract.as_deref();
            let left = load_network_contract(
                contract,
                left_network,
                left_wasm.as_deref(),
                left_fixture.as_deref(),
            )?;
            let right = load_network_contract(
                contract,
                right_network,
                right_wasm.as_deref(),
                right_fixture.as_deref(),
            )?;
            let comparison = observatory_deployment::compare_networks(left, right);
            if *markdown && format == OutputFormat::Human {
                print!("{}", observatory_deployment::render_markdown(&comparison));
            } else {
                emit(
                    format,
                    cli.compact,
                    "deployment.compare",
                    &comparison,
                    || print_network_comparison(&comparison),
                )?;
            }
            Ok(ObservatoryExit::Success)
        }
        Command::Deployment(DeploymentCommand::Manifest { manifest }) => {
            let report = run_deployment_manifest(manifest)?;
            emit(format, cli.compact, "deployment.manifest", &report, || {
                print_manifest_report(&report)
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Verify(VerifyCommand::Artifact {
            wasm,
            contract,
            rpc_fixture,
            network,
            rpc_url,
        }) => {
            let failures = verification_failure_policy(&project)?;
            let bytes = load_wasm_input(wasm)?;
            let network = resolve_network(&project, network);
            let client = rpc_client(
                &project,
                cli.profile.as_deref(),
                rpc_fixture.as_deref(),
                rpc_url.as_deref(),
                &network,
            )?;
            let result =
                observatory_verify::verify_local_vs_deployed(&bytes, &client, contract, &network)?;
            emit(format, cli.compact, "verify", &result, || {
                print_verification(&result)
            })?;
            Ok(verification_exit(result.status, &failures))
        }
        Command::Verify(VerifyCommand::Interface {
            wasm,
            contract,
            rpc_fixture,
            network,
            rpc_url,
            dump_interface,
            force,
        }) => {
            let failures = verification_failure_policy(&project)?;
            let bytes = load_wasm_input(wasm)?;
            let network = resolve_network(&project, network);
            let client = rpc_client(
                &project,
                cli.profile.as_deref(),
                rpc_fixture.as_deref(),
                rpc_url.as_deref(),
                &network,
            )?;
            let (mut result, deployed_interface) =
                observatory_verify::verify_interface_with_deployed_code(
                    &bytes, &client, contract, &network,
                )?;
            if let Some(compatibility) = result.compatibility.take() {
                result.compatibility = Some(compatibility.with_policy_source("default"));
            }
            emit(format, cli.compact, "verify.interface", &result, || {
                print_interface_verification(&result);
            })?;
            if let Some(path) = dump_interface {
                let dump = match &deployed_interface {
                    Some(interface) => write_dumped_interface(path, interface, *force),
                    None => Err(ObservatoryError::invalid(format!(
                        "deployed interface is unavailable; cannot dump to `{}`",
                        path.display()
                    ))),
                };
                if let Err(error) = dump {
                    emit_dump_error(format, &error);
                }
            }
            let status = match result.interface_match {
                Some(true) => VerificationStatus::Match,
                Some(false) => VerificationStatus::Mismatch,
                None => VerificationStatus::InsufficientData,
            };
            Ok(verification_exit(status, &failures))
        }
        Command::Verify(VerifyCommand::Metadata { file }) => {
            let value = read_json(file)?;
            let metadata = observatory_verify::BuildMetadata::from_json(&value)?;
            emit(format, cli.compact, "verify.metadata", &metadata, || {
                for (key, value) in &metadata.entries {
                    println!("{key} = {value}");
                }
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Verify(VerifyCommand::Compare {
            left,
            right,
            sdk_policy,
        }) => {
            let left = observatory_verify::BuildMetadata::from_json(&read_json(left)?)?;
            let right = observatory_verify::BuildMetadata::from_json(&read_json(right)?)?;
            let comparison = observatory_verify::compare_build_metadata_with_policy(
                &left,
                &right,
                (*sdk_policy).into(),
            );
            emit(format, cli.compact, "verify.compare", &comparison, || {
                println!("equal: {}", comparison.equal);
                for difference in &comparison.differences {
                    println!(
                        "  {}\n    left:  {}\n    right: {}",
                        difference.key,
                        difference.left.as_deref().unwrap_or("<none>"),
                        difference.right.as_deref().unwrap_or("<none>")
                    );
                }
                if let Some(sdk) = &comparison.sdk_version {
                    println!(
                        "sdk_version: {:?} (compatible: {}, policy: {:?})",
                        sdk.classification, sdk.compatible, sdk.policy
                    );
                    println!("  {}", sdk.detail);
                }
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Verify(VerifyCommand::Batch {
            manifest,
            recursive,
            contract,
            rpc_fixture,
            max_depth,
            network,
        }) => {
            let failures = verification_failure_policy(&project)?;
            let results = match (manifest, recursive) {
                (Some(_), Some(_)) => {
                    return Err(ObservatoryError::invalid(
                        "verify batch accepts either a manifest or --recursive <DIR>, not both",
                    ));
                }
                (None, None) => {
                    return Err(ObservatoryError::invalid(
                        "verify batch requires a manifest or --recursive <DIR>",
                    ));
                }
                (Some(manifest), None) => {
                    let value = read_json(manifest)?;
                    let manifest: BatchManifest =
                        serde_json::from_value(value).map_err(|error| {
                            ObservatoryError::invalid(format!("invalid batch manifest: {error}"))
                        })?;
                    if manifest.entries.is_empty() {
                        return Err(ObservatoryError::invalid(
                            "batch manifest must contain at least one entry",
                        ));
                    }
                    let mut results = Vec::with_capacity(manifest.entries.len());
                    for entry in &manifest.entries {
                        let bytes = observatory_wasm::load_file(&entry.artifact)?;
                        let client = fixture_client(&entry.rpc_fixture)?;
                        let choice = entry.network.clone().or_else(|| network.clone());
                        let network = resolve_network(&project, &choice);
                        results.push(observatory_verify::verify_local_vs_deployed(
                            &bytes,
                            &client,
                            &entry.contract,
                            &network,
                        )?);
                    }
                    results
                }
                (None, Some(directory)) => {
                    let contract = contract.as_deref().ok_or_else(|| {
                        ObservatoryError::invalid("--recursive requires --contract")
                    })?;
                    let rpc_fixture = rpc_fixture.as_ref().ok_or_else(|| {
                        ObservatoryError::invalid("--recursive requires --rpc-fixture")
                    })?;
                    // Validate the shared fixture once so a malformed fixture is a
                    // usage/input error rather than an error on every artifact.
                    fixture_client(rpc_fixture)?;
                    let paths = observatory_verify::discover_wasm_artifacts(directory, *max_depth)?;
                    if paths.is_empty() {
                        return Err(ObservatoryError::invalid(format!(
                            "no .wasm artifacts found under `{}`",
                            directory.display()
                        )));
                    }
                    let resolved_network = resolve_network(&project, network);
                    let mut results = Vec::with_capacity(paths.len());
                    for path in paths {
                        let artifact = path.display().to_string();
                        let mut result = match observatory_wasm::load_file(&path) {
                            Ok(bytes) => match fixture_client(rpc_fixture) {
                                Ok(client) => match observatory_verify::verify_local_vs_deployed(
                                    &bytes,
                                    &client,
                                    contract,
                                    &resolved_network,
                                ) {
                                    Ok(result) => result,
                                    Err(error) => batch_entry_error(
                                        contract,
                                        &resolved_network,
                                        &artifact,
                                        format!("verification failed: {error}"),
                                    ),
                                },
                                Err(error) => batch_entry_error(
                                    contract,
                                    &resolved_network,
                                    &artifact,
                                    format!("invalid rpc fixture: {error}"),
                                ),
                            },
                            Err(error) => batch_entry_error(
                                contract,
                                &resolved_network,
                                &artifact,
                                format!("cannot read artifact: {error}"),
                            ),
                        };
                        result.artifact = Some(artifact);
                        results.push(result);
                    }
                    results
                }
            };
            let batch = observatory_verify::BatchVerification::from_results(results);
            if junit {
                print!("{}", observatory_verify::render_junit_xml(&batch));
            } else {
                emit(format, cli.compact, "verify.batch", &batch, || {
                    print_batch(&batch)
                })?;
            }
            Ok(verification_exit(batch.status(), &failures))
        }
        Command::Audit(AuditCommand::Rules) => {
            let payload = serde_json::json!({ "rules": observatory_audit::RULE_REGISTRY });
            emit(format, cli.compact, "audit.rules", &payload, || {
                print_audit_rules(cli.quiet);
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Repro {
            wasm,
            reference,
            dependencies,
            sbom,
            sbom_format,
        } => {
            if sbom_format.is_some() && !*sbom {
                return Err(ObservatoryError::invalid(
                    "`--sbom-format` requires `--sbom`",
                ));
            }
            if is_stdin(wasm) && reference.as_deref().is_some_and(is_stdin) {
                return Err(ObservatoryError::invalid(
                    "only one WASM input may read from stdin (`-`)",
                ));
            }
            let bytes = load_wasm_input(wasm)?;
            let reference_bytes = reference
                .as_ref()
                .map(|path| load_wasm_input(path))
                .transpose()?;
            if *sbom {
                match sbom_format.unwrap_or(SbomFormatArg::Observatory) {
                    SbomFormatArg::Observatory => {
                        let document = observatory_verify::sbom(&bytes)?;
                        emit(format, cli.compact, "repro.sbom", &document, || {
                            print_sbom(&document);
                        })?;
                    }
                    SbomFormatArg::Cyclonedx => {
                        let document = observatory_verify::cyclonedx_sbom(&bytes)?;
                        emit(
                            format,
                            cli.compact,
                            "repro.sbom.cyclonedx",
                            &document,
                            || {
                                print_cyclonedx_sbom(&document);
                            },
                        )?;
                    }
                }
            } else if *dependencies {
                let report =
                    observatory_verify::dependency_report(&bytes, reference_bytes.as_deref())?;
                emit(format, cli.compact, "repro.dependencies", &report, || {
                    print_dependencies(&report);
                })?;
            } else {
                let report =
                    observatory_verify::reproducibility_report(&bytes, reference_bytes.as_deref())?;
                emit(format, cli.compact, "repro", &report, || {
                    print_reproducibility(&report);
                })?;
            }
            Ok(ObservatoryExit::Success)
        }
        Command::Api(ApiCommand::Openapi) => {
            let document = observatory_api::openapi::document();
            let json = if cli.compact {
                serde_json::to_string(&document)
            } else {
                serde_json::to_string_pretty(&document)
            }
            .map_err(|error| ObservatoryError::internal(error.to_string()))?;
            println!("{json}");
            Ok(ObservatoryExit::Success)
        }
        Command::Api(ApiCommand::Serve {
            bind,
            no_auth,
            rate_limit,
            window_secs,
            keys,
            max_connections,
            read_timeout_secs,
            write_timeout_secs,
            max_request_line_bytes,
            max_header_line_bytes,
            max_headers,
            max_body_bytes,
        }) => {
            init_tracing();
            let config = observatory_platform::PlatformConfig {
                require_auth: if *no_auth {
                    false
                } else {
                    project.api.require_auth
                },
                rate_limit: observatory_platform::RateLimitConfig {
                    limit: rate_limit.unwrap_or_else(|| project.rate_limit().limit),
                    window_secs: if rate_limit.is_some() {
                        *window_secs
                    } else {
                        project.rate_limit().window_secs
                    },
                },
                route_limits: project.route_limits(),
                key_limits: project.key_limits(),
                cors: project.cors(),
                webhook_store_path: project
                    .webhook_store_path()
                    .map(std::path::Path::to_path_buf),
                key_store_path: project.key_store_path().map(std::path::Path::to_path_buf),
                job_store_path: project.job_store_path().map(std::path::Path::to_path_buf),
                trusted_proxies: project.trusted_proxies(),
                security_headers: project.security_headers(),
                audit_log: project.audit_log(),
            };
            let webhooks = match &config.webhook_store_path {
                Some(path) => observatory_platform::WebhookStore::open(path)?,
                None => observatory_platform::WebhookStore::new(),
            };
            let key_store: Box<dyn observatory_platform::KeyStore> = match &config.key_store_path {
                Some(path) => Box::new(observatory_platform::FileKeyStore::open(path)?),
                None => Box::new(observatory_platform::ApiKeyStore::new()),
            };
            let api = observatory_api::Api::open(config, key_store, webhooks)?;
            for spec in keys {
                let (role, plaintext) = spec.split_once(':').ok_or_else(|| {
                    ObservatoryError::invalid(format!("--key must be ROLE:KEY, got `{spec}`"))
                })?;
                let role: observatory_platform::Role =
                    role.parse().map_err(ObservatoryError::invalid)?;
                api.insert_plaintext_key(plaintext, role, "cli")?;
            }
            let limits = observatory_api::HttpLimits {
                max_connections: *max_connections,
                read_timeout: std::time::Duration::from_secs(*read_timeout_secs),
                write_timeout: std::time::Duration::from_secs(*write_timeout_secs),
                max_request_line_bytes: *max_request_line_bytes,
                max_header_line_bytes: *max_header_line_bytes,
                max_headers: *max_headers,
                max_body_bytes: *max_body_bytes,
            };
            let listener = std::net::TcpListener::bind(bind).map_err(ObservatoryError::Io)?;
            let addr = listener.local_addr().map_err(ObservatoryError::Io)?;
            if !cli.quiet {
                eprintln!("stellar-contract-platform API listening on http://{addr}");
            }
            observatory_api::http::serve_with_limits(listener, std::sync::Arc::new(api), limits);
            Ok(ObservatoryExit::Success)
        }
        Command::Config(ConfigCommand::Show) => {
            let resolved = project.resolved(cli.profile.as_deref(), config_path.as_deref())?;
            emit(format, cli.compact, "config.show", &resolved, || {
                print_config(&resolved);
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Doctor => {
            let networks = Network::all()
                .iter()
                .map(|network| {
                    serde_json::json!({
                        "name": network.name(),
                        "passphrase": network.passphrase(),
                        "default_rpc_url": network.default_rpc_url(),
                    })
                })
                .collect::<Vec<_>>();
            let payload = serde_json::json!({
                "tool": observatory_core::TOOL_NAME,
                "version": env!("CARGO_PKG_VERSION"),
                "schema_version": observatory_core::SCHEMA_VERSION,
                "capabilities": [
                    "inspect", "spec", "events", "rpc", "rpc.health", "diff", "compat",
                    "fingerprint", "deployment", "verify", "repro", "doctor"
                ],
                "rpc_transport": rpc_transport_description(),
                "networks": networks,
            });
            emit(format, cli.compact, "doctor", &payload, || {
                println!("{} {}", payload["tool"], payload["version"]);
                println!("rpc transport: {}", payload["rpc_transport"]);
            })?;
            Ok(ObservatoryExit::Success)
        }
        Command::Schema { kind, list } => run_schema(kind.as_deref(), *list),
        Command::Completions { shell } => {
            let mut command = Cli::command();
            let name = command.get_name().to_string();
            let mut buffer = Vec::new();
            clap_complete::generate(*shell, &mut command, name, &mut buffer);
            write_report_bytes(&buffer);
            Ok(ObservatoryExit::Success)
        }
    }
}

struct LoadedConfig {
    project: observatory_platform::ProjectConfig,
    path: Option<PathBuf>,
}

fn load_config(cli: &Cli) -> Result<LoadedConfig> {
    let env = observatory_platform::process_env_overrides();
    if let Some(path) = &cli.config {
        return Ok(LoadedConfig {
            project: observatory_platform::ProjectConfig::from_path_with_env(path, &env)?,
            path: Some(path.clone()),
        });
    }
    let directory = std::env::current_dir().map_err(ObservatoryError::Io)?;
    let (path, project) = observatory_platform::ProjectConfig::discover_with_env(&directory, &env)?;
    Ok(LoadedConfig { project, path })
}

fn parse_change_kind(name: &str) -> Result<ChangeKind> {
    ChangeKind::ALL
        .into_iter()
        .find(|kind| kind.as_str() == name)
        .ok_or_else(|| {
            let valid = ChangeKind::ALL
                .iter()
                .map(|kind| kind.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            ObservatoryError::invalid(format!(
                "unknown change kind `{name}`; expected one of: {valid}"
            ))
        })
}

fn resolve_compatibility_policy(
    project: &observatory_platform::ProjectConfig,
    config_path: Option<&Path>,
    profile: Option<&str>,
    policy_name: Option<&str>,
    policy_file: Option<&Path>,
) -> Result<(observatory_platform::CompatibilityPolicy, String)> {
    if let Some(path) = policy_file {
        return Ok((
            observatory_platform::load_policy(path)?,
            path.display().to_string(),
        ));
    }
    if let Some(name) = policy_name {
        let policy = match name {
            "strict" => observatory_platform::CompatibilityPolicy::strict(),
            "lenient" => observatory_platform::CompatibilityPolicy::lenient(),
            "additive" => observatory_platform::CompatibilityPolicy::additive(),
            other => {
                return Err(ObservatoryError::invalid(format!(
                    "unknown policy `{other}`; expected strict, lenient, or additive"
                )))
            }
        };
        return Ok((policy, format!("preset:{name}")));
    }

    let selected_profile = project.selected_profile(profile)?;
    let profile_name = profile.or(project.profile.as_deref());
    let policy = project.compatibility_policy_for(profile)?;
    let source = if selected_profile.is_some_and(|profile| profile.policy.is_some()) {
        profile_name.unwrap_or("profile").to_string()
    } else if let Some(path) = config_path {
        path.display().to_string()
    } else {
        "default".to_string()
    };
    Ok((policy, source))
}

fn resolve_network(
    project: &observatory_platform::ProjectConfig,
    provided: &Option<String>,
) -> String {
    provided
        .clone()
        .unwrap_or_else(|| project.effective_network().to_string())
}

fn resolve_rpc_network(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    provided: &Option<String>,
) -> String {
    provided
        .clone()
        .or_else(|| profile.or(project.profile.as_deref()).map(str::to_string))
        .unwrap_or_else(|| project.effective_network().to_string())
}

/// Verification statuses that fail the build, from `ci.fail_on`.
///
/// The default keeps the historical policy: a mismatch is exit `7` and an
/// inconclusive or errored comparison is exit `8`.
fn verification_failure_policy(
    project: &observatory_platform::ProjectConfig,
) -> Result<BTreeSet<String>> {
    project.ci.failure_statuses()
}

fn verification_exit(status: VerificationStatus, failures: &BTreeSet<String>) -> ObservatoryExit {
    let name = match status {
        VerificationStatus::Match => "MATCH",
        VerificationStatus::Mismatch => "MISMATCH",
        VerificationStatus::InsufficientData => "INSUFFICIENT_DATA",
        VerificationStatus::Error => "ERROR",
    };
    if !failures.contains(name) {
        return ObservatoryExit::Success;
    }
    match status {
        VerificationStatus::Match => ObservatoryExit::Success,
        VerificationStatus::Mismatch => ObservatoryExit::Mismatch,
        VerificationStatus::InsufficientData | VerificationStatus::Error => {
            ObservatoryExit::InsufficientData
        }
    }
}

fn is_stdin(path: &Path) -> bool {
    path == Path::new("-")
}

/// Read a WASM artifact from a path, or from stdin when the path is `-`.
fn load_wasm_input(path: &Path) -> Result<Vec<u8>> {
    if is_stdin(path) {
        return observatory_core::limits::read_bounded(
            std::io::stdin().lock(),
            MAX_WASM_BYTES,
            "stdin (`-`)",
        );
    }
    observatory_wasm::load_file(path)
}

fn reject_two_stdin(old: &Path, new: &Path) -> Result<()> {
    if is_stdin(old) && is_stdin(new) {
        return Err(ObservatoryError::invalid(
            "only one WASM input may read from stdin (`-`)",
        ));
    }
    Ok(())
}

fn load_interface(path: &Path) -> Result<ContractInterface> {
    if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
        let file = std::fs::File::open(path).map_err(|error| {
            ObservatoryError::invalid(format!("cannot read `{}`: {error}", path.display()))
        })?;
        let bytes = observatory_core::limits::read_bounded(
            file,
            observatory_core::limits::MAX_WASM_BYTES,
            &format!("interface JSON `{}`", path.display()),
        )?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
            ObservatoryError::decode(format!(
                "invalid canonical interface JSON in `{}`: {error}",
                path.display()
            ))
        })?;
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/schemas/interface.schema.json"))
                .map_err(|error| ObservatoryError::decode(error.to_string()))?;
        let validator = jsonschema::validator_for(&schema)
            .map_err(|error| ObservatoryError::decode(error.to_string()))?;
        validator.validate(&value).map_err(|error| {
            ObservatoryError::decode(format!(
                "invalid interface JSON in `{}`: {error}",
                path.display()
            ))
        })?;
        let mut interface: ContractInterface = serde_json::from_value(value)
            .map_err(|error| ObservatoryError::decode(error.to_string()))?;
        interface.canonicalize();
        return Ok(interface);
    }
    let bytes = load_wasm_input(path)?;
    ContractInterface::from_wasm(&bytes)
}

enum InterfaceInputFormat {
    Wasm,
    Json,
}

/// Detect the interface input format from the explicit override, or from the
/// `.json` extension when no override is provided. Stdin defaults to WASM.
fn interface_input_format(
    path: &Path,
    explicit: Option<InterfaceInputFormat>,
) -> InterfaceInputFormat {
    if let Some(format) = explicit {
        return format;
    }
    let is_json = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
    if is_json {
        InterfaceInputFormat::Json
    } else {
        InterfaceInputFormat::Wasm
    }
}

fn load_interface_with_format(
    path: &Path,
    explicit: Option<InterfaceInputFormat>,
) -> Result<ContractInterface> {
    let format = interface_input_format(path, explicit);
    match format {
        InterfaceInputFormat::Wasm => load_interface(path),
        InterfaceInputFormat::Json => {
            let bytes = if is_stdin(path) {
                observatory_core::limits::read_bounded(
                    std::io::stdin().lock(),
                    MAX_WASM_BYTES,
                    "stdin (`-`)",
                )?
            } else {
                std::fs::read(path).map_err(|error| {
                    ObservatoryError::Io(std::io::Error::new(
                        error.kind(),
                        format!("cannot read `{}`: {error}", path.display()),
                    ))
                })?
            };
            ContractInterface::from_json(&bytes)
        }
    }
}

fn rpc_transport_description() -> &'static str {
    #[cfg(feature = "live")]
    {
        "fixture/mock and live HTTP transport (live enabled via --features live)"
    }
    #[cfg(not(feature = "live"))]
    {
        "fixture/mock only (live HTTP transport disabled at build time; enable with --features live)"
    }
}

enum CliTransport {
    Fixture(MockTransport),
    #[cfg(feature = "live")]
    Live(observatory_rpc::FailoverTransport<observatory_rpc::HttpTransport>),
}

impl Transport for CliTransport {
    fn send(&self, request: &serde_json::Value) -> Result<serde_json::Value> {
        match self {
            CliTransport::Fixture(transport) => transport.send(request),
            #[cfg(feature = "live")]
            CliTransport::Live(transport) => transport.send(request),
        }
    }

    fn last_endpoint(&self) -> Option<&Endpoint> {
        match self {
            CliTransport::Fixture(_) => None,
            #[cfg(feature = "live")]
            CliTransport::Live(transport) => transport.last_endpoint(),
        }
    }

    fn clear_last_endpoint(&self) {
        match self {
            CliTransport::Fixture(_) => {}
            #[cfg(feature = "live")]
            CliTransport::Live(transport) => transport.clear_last_endpoint(),
        }
    }
}

#[cfg(not(feature = "live"))]
const LIVE_RPC_DISABLED_MESSAGE: &str = "live RPC transport is not enabled in this build; pass --rpc-fixture <FILE>, or rebuild with `--features live` to use --rpc-url/--network";

#[derive(Debug, Serialize)]
struct RpcHealthReport {
    reachable: bool,
    endpoint: String,
    endpoint_class: String,
    latency_ms: u64,
    health: HealthResult,
}

fn fixture_client(path: &Path) -> Result<RpcClient<CliTransport>> {
    let value = read_json(path)?;
    let transport = MockTransport::from_json(&value)?;
    let endpoint = Endpoint::parse("https://fixture.invalid")?;
    Ok(RpcClient::new(endpoint, CliTransport::Fixture(transport)))
}

fn rpc_client(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    fixture: Option<&Path>,
    rpc_url: Option<&str>,
    network: &str,
) -> Result<RpcClient<CliTransport>> {
    if let Some(url) = rpc_url {
        let _ = Endpoint::parse(url)?;
    }
    if let Some(path) = fixture {
        return with_rpc_cache(fixture_client(path)?, project);
    }
    with_rpc_cache(
        rpc_client_live(project, profile, rpc_url, network)?,
        project,
    )
}

fn with_rpc_cache<T: Transport>(
    client: RpcClient<T>,
    project: &observatory_platform::ProjectConfig,
) -> Result<RpcClient<T>> {
    Ok(match project.rpc_cache_config()? {
        Some(config) => client.with_cache_config(config),
        None => client,
    })
}

fn rpc_endpoint(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    rpc_url: Option<&str>,
    network: &str,
) -> Result<Endpoint> {
    if let Some(url) = rpc_url {
        return Endpoint::parse(url);
    }
    if let Some(url) = project.rpc_endpoint_for(profile)? {
        return Endpoint::parse(url);
    }
    let network: Network = network.parse()?;
    Endpoint::parse(network.default_rpc_url())
}

fn rpc_health_client(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    fixture: Option<&Path>,
    rpc_url: Option<&str>,
    network: &str,
) -> Result<(RpcClient<CliTransport>, String)> {
    if let Some(url) = rpc_url {
        let _ = Endpoint::parse(url)?;
    }
    if let Some(path) = fixture {
        return Ok((fixture_client(path)?, "mock".to_string()));
    }
    rpc_health_client_live(project, profile, rpc_url, network)
}

#[cfg(feature = "live")]
fn resolve_live_endpoint(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    rpc_url: Option<&str>,
    network: &str,
) -> Result<(Endpoint, Vec<std::net::IpAddr>)> {
    let endpoint = if let Some(url) = rpc_url {
        Endpoint::parse(url)?
    } else if let Some(url) = project.rpc_endpoint_for(profile)? {
        Endpoint::parse(url)?
    } else {
        let network: Network = network.parse()?;
        Endpoint::parse(network.default_rpc_url())?
    };
    let policy = if endpoint.is_loopback() {
        observatory_rpc::SsrfPolicy::local()
    } else {
        observatory_rpc::SsrfPolicy::strict()
    };
    let addresses = endpoint.validate_ssrf(&policy)?;
    Ok((endpoint, addresses))
}

#[cfg(feature = "live")]
fn build_live_client(
    project: &observatory_platform::ProjectConfig,
    endpoint: Endpoint,
) -> Result<RpcClient<CliTransport>> {
    let transport = observatory_rpc::HttpTransport::with_timeouts(
        endpoint.clone(),
        project.rpc_timeouts()?,
        project.rpc_max_response_bytes()?,
    )?;
    Ok(RpcClient::new(endpoint, CliTransport::Live(transport)))
}

#[cfg(feature = "live")]
fn rpc_client_live(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    rpc_url: Option<&str>,
    network: &str,
) -> Result<RpcClient<CliTransport>> {
    let endpoints = if let Some(url) = rpc_url {
        vec![Endpoint::parse(url)?]
    } else if let Some(urls) = project.rpc_endpoints_for(profile)? {
        urls.into_iter()
            .map(Endpoint::parse)
            .collect::<Result<Vec<_>>>()?
    } else {
        let network: Network = network.parse()?;
        vec![Endpoint::parse(network.default_rpc_url())?]
    };
    let timeouts = project.rpc_timeouts()?;
    let max_response_bytes = project.rpc_max_response_bytes()?;
    let mut transports = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let policy = if endpoint.is_loopback() {
            observatory_rpc::SsrfPolicy::local()
        } else {
            observatory_rpc::SsrfPolicy::strict()
        };
        endpoint.validate_ssrf(&policy)?;
        let transport = observatory_rpc::HttpTransport::with_timeouts(
            endpoint.clone(),
            timeouts,
            max_response_bytes,
        )?;
        transports.push((endpoint, transport));
    }
    let endpoint = transports
        .first()
        .map(|(endpoint, _)| endpoint.clone())
        .ok_or_else(|| ObservatoryError::invalid("RPC endpoint list must not be empty"))?;
    let transport = observatory_rpc::FailoverTransport::new(transports)?;
    Ok(RpcClient::new(endpoint, CliTransport::Live(transport)))
}

#[cfg(feature = "live")]
fn rpc_health_client_live(
    project: &observatory_platform::ProjectConfig,
    profile: Option<&str>,
    rpc_url: Option<&str>,
    network: &str,
) -> Result<(RpcClient<CliTransport>, String)> {
    let (endpoint, addresses) = resolve_live_endpoint(project, profile, rpc_url, network)?;
    let mut classes = BTreeSet::new();
    for address in &addresses {
        let class = observatory_rpc::net::classify(*address);
        let name = serde_json::to_value(class)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".to_string());
        classes.insert(name);
    }
    let endpoint_class = match classes.len() {
        0 => "unknown".to_string(),
        1 => classes
            .into_iter()
            .next()
            .unwrap_or_else(|| "unknown".to_string()),
        _ => "mixed".to_string(),
    };
    Ok((build_live_client(project, endpoint)?, endpoint_class))
}

#[cfg(not(feature = "live"))]
fn rpc_client_live(
    _project: &observatory_platform::ProjectConfig,
    _profile: Option<&str>,
    _rpc_url: Option<&str>,
    _network: &str,
) -> Result<RpcClient<CliTransport>> {
    Err(ObservatoryError::invalid(LIVE_RPC_DISABLED_MESSAGE))
}

#[cfg(not(feature = "live"))]
fn rpc_health_client_live(
    _project: &observatory_platform::ProjectConfig,
    _profile: Option<&str>,
    _rpc_url: Option<&str>,
    _network: &str,
) -> Result<(RpcClient<CliTransport>, String)> {
    Err(ObservatoryError::invalid(LIVE_RPC_DISABLED_MESSAGE))
}

fn fetch_rpc_events<T: Transport>(
    client: &RpcClient<T>,
    limit: Option<usize>,
) -> Result<Vec<observatory_events::EventRecord>> {
    let page_limit = limit.unwrap_or(100).clamp(1, 1000);
    let mut events = Vec::new();
    let mut cursor: Option<String> = None;
    // Bound the number of requests even if a fixture keeps returning a cursor.
    for _ in 0..1000 {
        let mut pagination = serde_json::json!({ "limit": page_limit });
        if let Some(cursor) = &cursor {
            pagination["cursor"] = serde_json::json!(cursor);
        }
        let page = client.get_events(serde_json::json!({ "pagination": pagination }))?;
        for event in &page.events {
            events.push(observatory_events::parse_rpc_event(event)?);
        }
        if events.len() > observatory_core::limits::MAX_EVENTS {
            return Err(ObservatoryError::invalid(format!(
                "RPC events exceeded the {} event limit",
                observatory_core::limits::MAX_EVENTS
            )));
        }
        match page.cursor {
            Some(next) if !next.is_empty() && cursor.as_deref() != Some(next.as_str()) => {
                cursor = Some(next);
            }
            _ => break,
        }
    }
    Ok(events)
}

fn load_network_contract(
    contract: Option<&str>,
    network: &str,
    wasm: Option<&Path>,
    fixture: Option<&Path>,
) -> Result<observatory_deployment::NetworkContract> {
    match (wasm, fixture) {
        (Some(path), None) => {
            let bytes = load_wasm_input(path)?;
            observatory_deployment::network_contract_from_wasm(network, contract, &bytes)
        }
        (None, Some(path)) => {
            let contract = contract.ok_or_else(|| {
                ObservatoryError::invalid(
                    "--contract is required when a side is loaded from an RPC fixture",
                )
            })?;
            let client = fixture_client(path)?;
            observatory_deployment::network_contract_from_rpc(&client, contract, network)
        }
        _ => Err(ObservatoryError::invalid(
            "each side needs exactly one of --left-wasm/--left-fixture (or the right equivalents)",
        )),
    }
}

/// Resolve a manifest-relative path, leaving absolute paths and stdin intact.
fn resolve_manifest_path(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() || is_stdin(path) {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Load and compare every contract in a deployment manifest.
///
/// The manifest is parsed and fully validated before any artifact is read or
/// RPC fixture is contacted, so structural errors cannot produce a partial
/// run. Per-entry loading failures are retained in the report instead.
fn run_deployment_manifest(path: &Path) -> Result<ManifestComparisonReport> {
    let text = read_text(path)?;
    let manifest = observatory_deployment::parse_manifest(&text)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));

    let mut stdin_seen = false;
    for entry in &manifest.contracts {
        for side in [&entry.left, &entry.right] {
            if side.wasm.as_deref().is_some_and(is_stdin) {
                if stdin_seen {
                    return Err(ObservatoryError::invalid(
                        "only one manifest side may read from stdin (`-`)",
                    ));
                }
                stdin_seen = true;
            }
        }
    }

    let mut outcomes = Vec::with_capacity(manifest.contracts.len());
    for entry in &manifest.contracts {
        let contract = entry.contract.as_deref();
        let left_network = entry
            .left
            .network
            .clone()
            .unwrap_or_else(|| DEFAULT_LEFT_NETWORK.to_string());
        let right_network = entry
            .right
            .network
            .clone()
            .unwrap_or_else(|| DEFAULT_RIGHT_NETWORK.to_string());
        let left_wasm = entry
            .left
            .wasm
            .as_deref()
            .map(|value| resolve_manifest_path(base, value));
        let left_fixture = entry
            .left
            .fixture
            .as_deref()
            .map(|value| resolve_manifest_path(base, value));
        let right_wasm = entry
            .right
            .wasm
            .as_deref()
            .map(|value| resolve_manifest_path(base, value));
        let right_fixture = entry
            .right
            .fixture
            .as_deref()
            .map(|value| resolve_manifest_path(base, value));

        let result = (|| {
            let left = load_network_contract(
                contract,
                &left_network,
                left_wasm.as_deref(),
                left_fixture.as_deref(),
            )?;
            let right = load_network_contract(
                contract,
                &right_network,
                right_wasm.as_deref(),
                right_fixture.as_deref(),
            )?;
            Ok(observatory_deployment::compare_networks(left, right))
        })();

        outcomes.push(ManifestEntryOutcome {
            name: entry.name.clone(),
            contract_id: entry.contract.clone(),
            left_network,
            right_network,
            result,
        });
    }

    Ok(build_manifest_report(manifest.version, outcomes))
}

fn print_manifest_report(report: &ManifestComparisonReport) {
    println!(
        "{} contracts: {} matched, {} mismatched, {} unknown, {} errors",
        report.summary.total,
        report.summary.matched,
        report.summary.mismatched,
        report.summary.unknown,
        report.summary.errors
    );
    for entry in &report.contracts {
        match &entry.comparison {
            Some(comparison) => println!(
                "{}: hash {:?}, interface {:?}",
                entry.name, comparison.hash, comparison.interface
            ),
            None => println!(
                "{}: ERROR {}",
                entry.name,
                entry.error.as_deref().unwrap_or("unknown error")
            ),
        }
    }
}

fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|error| {
        ObservatoryError::invalid(format!("cannot read `{}`: {error}", path.display()))
    })
}

fn read_json(path: &Path) -> Result<serde_json::Value> {
    let text = read_text(path)?;
    serde_json::from_str(&text).map_err(|error| {
        ObservatoryError::decode(format!("invalid JSON in `{}`: {error}", path.display()))
    })
}

enum BaselineInput {
    Suppressions(observatory_audit::SuppressionFile),
    Report(observatory_audit::AuditBaseline),
}

fn load_baseline_input(path: &Path) -> Result<BaselineInput> {
    let format = observatory_platform::ConfigFormat::from_path(path)?;
    if format == observatory_platform::ConfigFormat::Json {
        let text = read_text(path)?;
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
            ObservatoryError::invalid(format!(
                "invalid baseline file `{}`: invalid JSON: {error}",
                path.display()
            ))
        })?;
        let is_suppression_file = value
            .as_object()
            .is_some_and(|object| object.contains_key("suppressions"));
        if is_suppression_file {
            let parsed: observatory_audit::SuppressionFile = serde_json::from_value(value)
                .map_err(|error| {
                    ObservatoryError::invalid(format!(
                        "invalid suppression file `{}`: {error}",
                        path.display()
                    ))
                })?;
            return Ok(BaselineInput::Suppressions(parsed));
        }
        return observatory_audit::AuditBaseline::parse_json(&text)
            .map(BaselineInput::Report)
            .map_err(|error| {
                ObservatoryError::invalid(format!(
                    "invalid baseline file `{}`: {error}",
                    path.display()
                ))
            });
    }
    load_suppressions(path).map(BaselineInput::Suppressions)
}

fn load_allowlist(path: &Path) -> Result<AllowlistFile> {
    let format = observatory_platform::ConfigFormat::from_path(path)?;
    let text = read_text(path)?;
    let parsed: std::result::Result<AllowlistFile, String> = match format {
        observatory_platform::ConfigFormat::Yaml => {
            serde_yaml_ng::from_str(&text).map_err(|error| error.to_string())
        }
        observatory_platform::ConfigFormat::Toml => {
            toml::from_str(&text).map_err(|error| error.to_string())
        }
        observatory_platform::ConfigFormat::Json => {
            serde_json::from_str(&text).map_err(|error| error.to_string())
        }
    };
    parsed.map_err(|error| {
        ObservatoryError::invalid(format!(
            "invalid allowlist file `{}`: {error}",
            path.display()
        ))
    })
}

fn load_suppressions(path: &Path) -> Result<observatory_audit::SuppressionFile> {
    let format = observatory_platform::ConfigFormat::from_path(path)?;
    let text = read_text(path)?;
    let parsed: std::result::Result<observatory_audit::SuppressionFile, String> = match format {
        observatory_platform::ConfigFormat::Yaml => {
            serde_yaml_ng::from_str(&text).map_err(|error| error.to_string())
        }
        observatory_platform::ConfigFormat::Toml => {
            toml::from_str(&text).map_err(|error| error.to_string())
        }
        observatory_platform::ConfigFormat::Json => {
            serde_json::from_str(&text).map_err(|error| error.to_string())
        }
    };
    parsed.map_err(|error| {
        ObservatoryError::invalid(format!(
            "invalid suppression file `{}`: {error}",
            path.display()
        ))
    })
}

fn emit<T: Serialize>(
    format: OutputFormat,
    compact: bool,
    kind: &str,
    data: &T,
    human: impl FnOnce(),
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            let report = report(kind, data);
            if compact {
                println!("{}", report.to_json()?);
            } else {
                println!("{}", report.to_json_pretty()?);
            }
        }
        OutputFormat::Human => human(),
        OutputFormat::Sarif => {
            return Err(ObservatoryError::invalid(
                "SARIF output is only available for `inspect --security`",
            ));
        }
    }
    Ok(())
}

fn emit_error(format: OutputFormat, error: &ObservatoryError) {
    emit_error_to(format, error, false);
}

fn emit_error_to(format: OutputFormat, error: &ObservatoryError, to_stderr: bool) {
    match format {
        OutputFormat::Json => {
            let rendered = ErrorReport::from_error(error).to_json().unwrap_or_default();
            if to_stderr {
                eprintln!("{rendered}");
            } else {
                println!("{rendered}");
            }
        }
        OutputFormat::Human | OutputFormat::Sarif => eprintln!("error: {error}"),
    }
}

/// Validate a `--output` target before doing any work. Rejects directories,
/// symlinks (to avoid following them unexpectedly), and paths without a file
/// name.
fn validate_output_path(path: &Path) -> Result<()> {
    if path.file_name().is_none() {
        return Err(ObservatoryError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("output path `{}` does not name a file", path.display()),
        )));
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            return Err(ObservatoryError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("output path `{}` is a directory", path.display()),
            )));
        }
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(ObservatoryError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "output path `{}` is a symbolic link; refusing to write through it",
                    path.display()
                ),
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ObservatoryError::Io(std::io::Error::new(
                error.kind(),
                format!("cannot inspect output path `{}`: {error}", path.display()),
            )));
        }
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        match std::fs::metadata(parent) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(ObservatoryError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("output directory `{}` is not a directory", parent.display()),
                )));
            }
            Err(error) => {
                return Err(ObservatoryError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "output directory `{}` is unavailable: {error}",
                        parent.display()
                    ),
                )));
            }
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `path`: stream to a unique temporary file in the
/// target directory, then rename into place. Any failure removes the temporary
/// file and leaves an existing target untouched.
fn write_output_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);
    validate_output_path(path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().map_or_else(
        || "output".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let temporary = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.flush()
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temporary);
        return Err(ObservatoryError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot write output `{}`: {error}", path.display()),
        )));
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(ObservatoryError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot replace output `{}`: {error}", path.display()),
        )));
    }
    Ok(())
}

/// Report a non-fatal failure on stderr without disturbing the JSON report on
/// stdout or the command's exit code.
fn emit_dump_error(format: OutputFormat, error: &ObservatoryError) {
    match format {
        OutputFormat::Json => {
            eprintln!(
                "{}",
                ErrorReport::from_error(error).to_json().unwrap_or_default()
            );
        }
        OutputFormat::Human | OutputFormat::Sarif => eprintln!("error: {error}"),
    }
}

/// Atomically write the deployed canonical interface JSON to `path`, refusing
/// to replace an existing file unless `force` is set.
fn write_dumped_interface(path: &Path, interface: &ContractInterface, force: bool) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);
    let bytes = interface.canonical_json()?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            ObservatoryError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "cannot create dump directory `{}`: {error}",
                    parent.display()
                ),
            ))
        })?;
    }
    let file_name = path.file_name().map_or_else(
        || "interface".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let temporary = path.with_file_name(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.flush()
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temporary);
        return Err(ObservatoryError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot write interface dump `{}`: {error}", path.display()),
        )));
    }
    let publish = if force {
        std::fs::rename(&temporary, path)
    } else {
        std::fs::hard_link(&temporary, path).and_then(|()| std::fs::remove_file(&temporary))
    };
    match publish {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            if !force && path.exists() {
                Err(ObservatoryError::invalid(format!(
                    "refusing to overwrite existing file `{}`; pass --force to replace it",
                    path.display()
                )))
            } else {
                Err(ObservatoryError::Io(std::io::Error::new(
                    error.kind(),
                    format!("cannot write interface dump `{}`: {error}", path.display()),
                )))
            }
        }
    }
}

fn render_params(params: &[observatory_spec::SpecParam]) -> String {
    params
        .iter()
        .map(|param| format!("{}: {}", param.name, param.ty))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Expand the escape sequences that `StringM` uses in its `Display` output.
///
/// Documents are decoded from XDR into the model via `Display`, which escapes
/// newlines and other control bytes. Human output should show the real text.
fn unescape_doc(doc: &str) -> String {
    let mut out = String::with_capacity(doc.len());
    let mut chars = doc.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Print a documentation string, indented, omitting an empty doc entirely.
fn print_doc(doc: &str, indent: &str) {
    let doc = unescape_doc(doc);
    let doc = doc.trim();
    if doc.is_empty() {
        return;
    }
    for line in doc.lines() {
        println!("{indent}{}", line.trim_end());
    }
}

fn print_config(config: &observatory_platform::ResolvedConfig) {
    match &config.config_path {
        Some(path) => println!("config: {}", path.display()),
        None => println!("config: <built-in defaults>"),
    }
    match &config.profile {
        Some(profile) => println!("profile: {profile}"),
        None => println!("profile: <none>"),
    }
    println!(
        "project.name: {}",
        config.project.name.as_deref().unwrap_or("<none>")
    );
    println!("project.network: {}", config.project.network);
    println!(
        "analysis.compatibility.policy: {}",
        config.analysis.compatibility_policy
    );
    println!(
        "rpc.endpoint: {}",
        config.rpc.endpoint.as_deref().unwrap_or("<none>")
    );
    println!(
        "rpc.endpoints: {}",
        if config.rpc.endpoints.is_empty() {
            "<none>".to_string()
        } else {
            config.rpc.endpoints.join(", ")
        }
    );
    println!(
        "rpc.connect_timeout_secs: {}",
        config.rpc.connect_timeout_secs
    );
    println!("rpc.read_timeout_secs: {}", config.rpc.read_timeout_secs);
    println!("rpc.max_response_bytes: {}", config.rpc.max_response_bytes);
    println!("rpc.cache.enabled: {}", config.rpc.cache_enabled);
    println!("rpc.cache.ttl_secs: {}", config.rpc.cache_ttl_secs);
    println!("rpc.cache.max_entries: {}", config.rpc.cache_max_entries);
    println!("api.require_auth: {}", config.api.require_auth);
    println!(
        "api.rate_limit: {}/{}s",
        config.api.rate_limit.limit, config.api.rate_limit.window_secs
    );
    for (path, limit) in &config.api.route_limits {
        println!(
            "api.route_limits[{path}]: {}/{}s",
            limit.limit, limit.window_secs
        );
    }
    for (id, limit) in &config.api.key_limits {
        println!(
            "api.key_limits[{id}]: {}/{}s",
            limit.limit, limit.window_secs
        );
    }
    match &config.api.key_store_path {
        Some(path) => println!("api.key_store_path: {}", path.display()),
        None => println!("api.key_store_path: <none>"),
    }
    if config.api.cors.allowed_origins.is_empty() {
        println!("api.cors.allowed_origins: <none>");
    } else {
        println!(
            "api.cors.allowed_origins: {}",
            config.api.cors.allowed_origins.join(", ")
        );
    }
    println!(
        "api.cors.allowed_methods: {}",
        config.api.cors.allowed_methods.join(", ")
    );
    println!(
        "api.cors.allowed_headers: {}",
        config.api.cors.allowed_headers.join(", ")
    );
    if config.api.trusted_proxies.is_empty() {
        println!("api.trusted_proxies: <none>");
    } else {
        println!(
            "api.trusted_proxies: {}",
            config.api.trusted_proxies.join(", ")
        );
    }
    println!(
        "api.security_headers.enabled: {}",
        config.api.security_headers.enabled
    );
    println!("ci.fail_on: {}", config.ci.fail_on.join(", "));
    match &config.audit.enabled {
        Some(enabled) => println!("audit.enabled: {}", enabled.join(", ")),
        None => println!("audit.enabled: <default>"),
    }
    for (rule, severity) in &config.audit.severity {
        println!("audit.severity[{rule}]: {severity:?}");
    }
}

fn print_inspect(payload: &serde_json::Value) {
    let wasm = &payload["wasm"];
    println!(
        "artifact: {}",
        wasm["artifact_sha256"].as_str().unwrap_or_default()
    );
    println!(
        "size: {} bytes, version {}",
        wasm["size_bytes"], wasm["version"]
    );
    println!(
        "functions: {}, exports: {}, imports: {}, custom sections: {}",
        wasm["function_count"],
        wasm["exports"].as_array().map_or(0, Vec::len),
        wasm["imports"].as_array().map_or(0, Vec::len),
        wasm["custom_sections"].as_array().map_or(0, Vec::len)
    );
    println!(
        "contract spec: {}",
        if wasm["has_contract_spec"].as_bool().unwrap_or(false) {
            "present"
        } else {
            "absent"
        }
    );
    if let Some(imports) = wasm["imports"]
        .as_array()
        .filter(|entries| !entries.is_empty())
    {
        println!("imports:");
        for import in imports {
            let module = import["module"].as_str().unwrap_or_default();
            let name = import["name"].as_str().unwrap_or_default();
            let kind = import["kind"].as_str().unwrap_or_default();
            let signature = import
                .get("signature")
                .and_then(format_wasm_signature)
                .unwrap_or_default();
            println!("  import {kind} {module}.{name}{signature}");
        }
    }
    if let Some(exports) = wasm["exports"]
        .as_array()
        .filter(|entries| !entries.is_empty())
    {
        println!("exports:");
        for export in exports {
            let name = export["name"].as_str().unwrap_or_default();
            let kind = export["kind"].as_str().unwrap_or_default();
            let signature = export
                .get("signature")
                .and_then(format_wasm_signature)
                .unwrap_or_default();
            println!("  export {kind} {name}{signature}");
        }
    }
    if let Some(audit) = payload.get("audit").filter(|value| !value.is_null()) {
        let suppressed = audit["suppressed"].as_u64().unwrap_or(0);
        let baselined = audit["baselined_findings"].as_array().map_or(0, Vec::len);
        if suppressed > 0 || baselined > 0 {
            println!(
                "audit: {} ({suppressed} suppressed, {baselined} baselined)",
                audit["status"].as_str().unwrap_or("PASS")
            );
        } else {
            println!("audit: {}", audit["status"].as_str().unwrap_or("PASS"));
        }
        if let Some(removed) = audit["removed_findings"].as_array() {
            for entry in removed {
                println!(
                    "baseline removed: {} {}",
                    entry["rule"].as_str().unwrap_or_default(),
                    entry["path"].as_str().unwrap_or("<none>")
                );
            }
        }
    }
    if let Some(summary) = payload
        .get("suppression_summary")
        .filter(|value| !value.is_null())
    {
        if let Some(entries) = summary["unmatched_entries"].as_array() {
            for entry in entries {
                println!(
                    "suppression unmatched: {} {}",
                    entry["rule"].as_str().unwrap_or_default(),
                    entry["path"].as_str().unwrap_or("<none>")
                );
            }
        }
        if let Some(entries) = summary["expiring_soon"].as_array() {
            for entry in entries {
                println!(
                    "suppression expiring: {} {} expires {}",
                    entry["rule"].as_str().unwrap_or_default(),
                    entry["path"].as_str().unwrap_or("<none>"),
                    entry["expires"].as_str().unwrap_or_default()
                );
            }
        }
    }
    if let Some(section) = payload.get("section").filter(|value| !value.is_null()) {
        let name = section["name"].as_str().unwrap_or_default();
        if section["present"].as_bool().unwrap_or(false) {
            println!(
                "custom section `{name}`: {} bytes",
                section["size_bytes"].as_u64().unwrap_or(0)
            );
            println!("{}", section["hex"].as_str().unwrap_or_default());
        } else {
            println!("custom section `{name}`: absent");
        }
    }
}

fn format_wasm_signature(signature: &serde_json::Value) -> Option<String> {
    let params = signature.get("params")?.as_array()?;
    let results = signature.get("results")?.as_array()?;
    let params = params
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let results = results
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    let results = if results.is_empty() {
        "()".to_string()
    } else {
        results.join(", ")
    };
    Some(format!("({params}) -> {results}"))
}

fn print_spec(spec: &observatory_spec::ContractSpec, summary: &observatory_spec::SpecReport) {
    println!(
        "functions: {}, structs: {}, unions: {}, enums: {}, errors: {}, events: {}",
        summary.functions,
        summary.structs,
        summary.unions,
        summary.enums,
        summary.error_enums,
        summary.events
    );
    for function in &spec.functions {
        println!(
            "  fn {}({}) -> {}",
            function.name,
            render_params(&function.inputs),
            function
                .outputs
                .first()
                .map(ToString::to_string)
                .unwrap_or_else(|| "()".to_string())
        );
        print_doc(&function.doc, "      ");
    }
    for item in &spec.structs {
        println!("  struct {}", item.name);
        print_doc(&item.doc, "      ");
    }
    for item in &spec.unions {
        println!("  union {}", item.name);
        print_doc(&item.doc, "      ");
    }
    for item in &spec.enums {
        println!("  enum {}", item.name);
        print_doc(&item.doc, "      ");
    }
    for item in &spec.error_enums {
        println!("  error enum {}", item.name);
        print_doc(&item.doc, "      ");
    }
    for event in &spec.events {
        println!("  event {}", event.name);
        print_doc(&event.doc, "      ");
    }
}

fn print_type(spec: &observatory_spec::ContractSpec, name: &str) {
    for item in spec.structs.iter().filter(|item| item.name == name) {
        println!("struct {}", item.name);
        print_doc(&item.doc, "  ");
        for field in &item.fields {
            println!("  field {}: {}", field.name, field.ty);
            print_doc(&field.doc, "    ");
        }
    }
    for item in spec.unions.iter().filter(|item| item.name == name) {
        println!("union {}", item.name);
        print_doc(&item.doc, "  ");
        for case in &item.cases {
            if case.types.is_empty() {
                println!("  case {}", case.name);
            } else {
                let types = case
                    .types
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("  case {}({types})", case.name);
            }
            print_doc(&case.doc, "    ");
        }
    }
    for item in spec.enums.iter().filter(|item| item.name == name) {
        println!("enum {}", item.name);
        print_doc(&item.doc, "  ");
        for case in &item.cases {
            println!("  case {} = {}", case.name, case.value);
            print_doc(&case.doc, "    ");
        }
    }
    for item in spec.error_enums.iter().filter(|item| item.name == name) {
        println!("error enum {}", item.name);
        print_doc(&item.doc, "  ");
        for case in &item.cases {
            println!("  case {} = {}", case.name, case.value);
            print_doc(&case.doc, "    ");
        }
    }
}

fn print_events(payload: &serde_json::Value) {
    println!("events: {} of {}", payload["returned"], payload["total"]);
    if let Some(events) = payload["events"].as_array() {
        for event in events {
            println!(
                "  [{}] {} topics={}",
                event["ledger"],
                event["event_type"].as_str().unwrap_or(""),
                event["topics"].as_array().map_or(0, Vec::len)
            );
        }
    }
}

fn print_events_summary(payload: &serde_json::Value) {
    println!("events: {}", payload["total"]);
    if let Some(groups) = payload["groups"].as_array() {
        for group in groups {
            let contract = group["contract_id"].as_str().unwrap_or("<none>");
            let event_type = group["event_type"].as_str().unwrap_or("");
            println!("  {contract} {event_type}: {}", group["count"]);
        }
    }
}

fn print_diff_stat(summary: &observatory_diff::DiffSummary) {
    println!("severity      count");
    println!("breaking      {}", summary.breaking);
    println!("non_breaking  {}", summary.non_breaking);
    println!("informational {}", summary.informational);
    println!("total         {}", summary.total);
    if summary.acknowledged > 0 {
        println!("acknowledged  {}", summary.acknowledged);
    }
    println!("");
    println!("kind                  count");
    if summary.by_kind.is_empty() {
        println!("(none)                0");
    } else {
        for (kind, count) in &summary.by_kind {
            println!("{:<20}  {}", kind.as_str(), count);
        }
    }
}

fn print_events_csv(events: &[observatory_events::EventRecord]) {
    let mut output = String::from("ledger,tx_hash,contract_id,event_type,topics,data\r\n");
    for event in events {
        let cells = [
            serde_json::json!(event.ledger).to_string(),
            serde_json::json!(&event.tx_hash).to_string(),
            serde_json::json!(&event.contract_id).to_string(),
            serde_json::json!(&event.event_type).to_string(),
            serde_json::json!(&event.topics).to_string(),
            event.data.clone(),
        ];
        output.push_str(
            &cells
                .iter()
                .map(|cell| csv_escape(cell))
                .collect::<Vec<_>>()
                .join(","),
        );
        output.push_str("\r\n");
    }
    write_report_bytes(output.as_bytes());
}

fn csv_escape(cell: &str) -> String {
    if cell.contains(',') || cell.contains('"') || cell.contains('\r') || cell.contains('\n') {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

fn print_rpc_network(payload: &serde_json::Value) {
    println!("endpoint: {}", payload["endpoint_host"]);
    println!("expected network: {}", payload["network"]);
    println!("passphrase: {}", payload["passphrase"]);
    if !payload["protocol_version"].is_null() {
        println!("protocol version: {}", payload["protocol_version"]);
    }
    if let Some(warning) = payload["warning"].as_str() {
        println!("warning: {warning}");
    } else {
        println!("network passphrase matches configuration");
    }
}

fn print_rpc_health(report: &RpcHealthReport) {
    println!("endpoint: {}", report.endpoint);
    println!("endpoint_class: {}", report.endpoint_class);
    println!("reachable: {}", report.reachable);
    println!("latency_ms: {}", report.latency_ms);
    println!("status: {}", report.health.status);
    println!("latest_ledger: {}", report.health.latest_ledger);
    println!("oldest_ledger: {}", report.health.oldest_ledger);
    println!(
        "ledger_retention_window: {}",
        report.health.ledger_retention_window
    );
}

fn print_diff(result: &observatory_diff::InterfaceDiff) {
    println!(
        "changes: {} breaking, {} non-breaking, {} informational",
        result.summary.breaking, result.summary.non_breaking, result.summary.informational
    );
    if result.summary.acknowledged > 0 {
        println!("acknowledged: {}", result.summary.acknowledged);
    }
    for change in &result.changes {
        let marker = match change.severity {
            Severity::Breaking => "!",
            Severity::NonBreaking => "+",
            Severity::Informational => "~",
        };
        println!("{marker} {}: {}", change.path, change.detail);
    }
    for change in &result.acknowledged_changes {
        println!("= {}: {} (acknowledged)", change.path, change.detail);
    }
}

fn print_compat(assessment: &observatory_compat::CompatibilityAssessment) {
    let status = match assessment.status {
        CompatibilityStatus::Compatible => "compatible",
        CompatibilityStatus::Incompatible => "incompatible",
        CompatibilityStatus::Unknown => "unknown",
    };
    println!("status: {status}");
    if let Some(source) = &assessment.policy_source {
        println!("policy_source: {source}");
    }
    for outcome in &assessment.waivers {
        println!(
            "  waiver {} {}: {} (expires {})",
            outcome.waiver.kind.as_str(),
            outcome.waiver.path,
            if outcome.matched {
                "matched"
            } else {
                "unmatched"
            },
            outcome.waiver.expires
        );
    }
    for reason in &assessment.reasons {
        println!(
            "  {} {}",
            if reason.breaking { "breaking" } else { "note" },
            reason.message
        );
    }
}

fn print_fingerprint(payload: &serde_json::Value) {
    if payload["mode"] == "source_only" {
        println!("mode: source_only");
        println!("algorithm: {}", payload["algorithm"]);
        println!("version: {}", payload["version"]);
        println!("source_only_sha256: {}", payload["source_only_sha256"]);
        if let Some(components) = payload["components"].as_array() {
            println!("components:");
            for component in components {
                let name = component["name"].as_str().unwrap_or("<unknown>");
                let size = component["size_bytes"].as_u64().map_or_else(
                    || "<unavailable>".to_string(),
                    |bytes| format!("{bytes} bytes"),
                );
                let digest = component["sha256"].as_str().unwrap_or("<none>");
                println!("  {name}: {size} sha256={digest}");
            }
        }
        return;
    }

    println!(
        "algorithm: {}",
        payload["algorithm"]
            .as_str()
            .unwrap_or_else(|| observatory_wasm::FingerprintAlgorithm::Sha256.as_str())
    );
    println!(
        "version: {}",
        payload["version"]
            .as_u64()
            .unwrap_or(u64::from(observatory_wasm::FINGERPRINT_VERSION))
    );
    println!("artifact_sha256: {}", payload["artifact_sha256"]);
    if let Some(names) = payload["ignored_custom_sections"].as_array() {
        println!(
            "ignored_custom_sections: {}",
            names
                .iter()
                .filter_map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("interface_fingerprint_affected: false");
    }
    if let Some(interface) = payload["interface_sha256"].as_str() {
        println!("interface_sha256: {interface}");
    }
    if let Some(components) = payload["components"].as_array() {
        println!("components:");
        for component in components {
            let name = component["name"].as_str().unwrap_or("<unknown>");
            let size = component["size_bytes"].as_u64().map_or_else(
                || "<unavailable>".to_string(),
                |bytes| format!("{bytes} bytes"),
            );
            let digest = component["sha256"].as_str().unwrap_or("<none>");
            println!("  {name}: {size} sha256={digest}");
        }
    }
}

fn print_deployment(info: &observatory_deployment::DeploymentInfo) {
    println!("contract: {}", info.contract_id);
    println!("found: {}", info.found);
    println!(
        "wasm_hash: {}",
        info.wasm_hash.as_deref().unwrap_or("<unknown>")
    );
    if let Some(ledger) = info.last_modified_ledger_seq {
        println!("last_modified_ledger_seq: {ledger}");
    }
    if let Some(ledger) = info.live_until_ledger_seq {
        println!("live_until_ledger_seq: {ledger}");
    }
    if let Some(storage) = &info.storage {
        println!(
            "storage: {} entries ({} inspected{})",
            storage.entry_count,
            storage.inspected_entries,
            if storage.truncated { ", truncated" } else { "" }
        );
        for (kind, count) in &storage.key_types {
            println!("  key {kind}: {count}");
        }
        for (kind, count) in &storage.value_types {
            println!("  value {kind}: {count}");
        }
    }
    if let Some(check) = &info.executable_hash_check {
        print_executable_hash_check(check);
    }
}

fn print_executable_hash_check(check: &observatory_deployment::ExecutableHashCheck) {
    let status = match check.status {
        observatory_deployment::ExecutableHashStatus::Verified => "verified",
        observatory_deployment::ExecutableHashStatus::Mismatch => "mismatch",
        observatory_deployment::ExecutableHashStatus::Unavailable => "unavailable",
        observatory_deployment::ExecutableHashStatus::NotApplicable => "not_applicable",
        observatory_deployment::ExecutableHashStatus::Error => "error",
    };
    println!("executable_hash_check: {status}");
    if let Some(expected) = &check.expected_hash {
        println!("  expected: {expected}");
    }
    if let Some(actual) = &check.actual_hash {
        println!("  actual: {actual}");
    }
    println!("  detail: {}", check.detail);
}

fn print_network_comparison(comparison: &observatory_deployment::NetworkComparison) {
    let verdict = |value: observatory_deployment::ComparisonVerdict| match value {
        observatory_deployment::ComparisonVerdict::Match => "match",
        observatory_deployment::ComparisonVerdict::Mismatch => "mismatch",
        observatory_deployment::ComparisonVerdict::Unknown => "unknown",
    };
    println!(
        "networks: {} vs {}",
        comparison.left.network, comparison.right.network
    );
    println!(
        "wasm_hash: {} ({} vs {})",
        verdict(comparison.hash),
        comparison.left.wasm_hash.as_deref().unwrap_or("<unknown>"),
        comparison.right.wasm_hash.as_deref().unwrap_or("<unknown>")
    );
    println!(
        "live_until_ledger_seq: {} vs {}",
        comparison
            .left
            .live_until_ledger_seq
            .map_or_else(|| "<unknown>".to_string(), |value| value.to_string()),
        comparison
            .right
            .live_until_ledger_seq
            .map_or_else(|| "<unknown>".to_string(), |value| value.to_string())
    );
    println!("interface: {}", verdict(comparison.interface));
    if let Some(diff) = &comparison.interface_diff {
        print_diff(diff);
    }
}

fn print_interface_verification(result: &observatory_verify::InterfaceVerification) {
    match result.interface_match {
        Some(true) => println!("interface: identical"),
        Some(false) => println!("interface: differs"),
        None => println!("interface: unknown ({})", result.detail),
    }
    if let Some(local) = &result.local_interface_sha256 {
        println!("local_interface_sha256: {local}");
    }
    if let Some(deployed) = &result.deployed_interface_sha256 {
        println!("deployed_interface_sha256: {deployed}");
    }
    println!("artifact: {:?}", result.artifact.status);
    print_executable_hash_check(&result.executable_hash_check);
    println!("source_verification: {}", result.source_verification);
    if let Some(diff) = &result.diff {
        print_diff(diff);
    }
    if let Some(compatibility) = &result.compatibility {
        print_compat(compatibility);
    }
}

fn print_sbom(sbom: &observatory_verify::Sbom) {
    println!("format: {}", sbom.format);
    println!(
        "component: {}@{}",
        sbom.component.name.as_deref().unwrap_or("<unknown>"),
        sbom.component.version.as_deref().unwrap_or("<unknown>")
    );
    for hash in &sbom.component.hashes {
        println!("{}: {}", hash.algorithm, hash.value);
    }
    match &sbom.dependencies {
        Some(dependencies) => {
            println!("dependencies:");
            for dependency in dependencies {
                println!(
                    "  {} = {}",
                    dependency.name,
                    dependency.version.as_deref().unwrap_or("<unknown>")
                );
            }
        }
        None => println!("dependencies: <unavailable>"),
    }
    if !sbom.unavailable.is_empty() {
        println!("unavailable: {}", sbom.unavailable.join(", "));
    }
}

fn print_cyclonedx_sbom(document: &observatory_verify::CycloneDxSbom) {
    println!("bomFormat: {}", document.bom_format);
    println!("specVersion: {}", document.spec_version);
    println!(
        "component: {}@{}",
        document.metadata.component.name,
        document
            .metadata
            .component
            .version
            .as_deref()
            .unwrap_or("<unknown>")
    );
    for hash in &document.metadata.component.hashes {
        println!("  {}: {}", hash.alg, hash.content);
    }
    println!("components: {}", document.components.len());
    for component in &document.components {
        println!(
            "  {} {} {}",
            component.component_type,
            component.name,
            component.version.as_deref().unwrap_or("<unknown>")
        );
    }
}

fn print_dependencies(report: &observatory_verify::DependencyReport) {
    match &report.dependencies {
        Some(dependencies) => {
            println!("dependencies:");
            for dependency in dependencies {
                println!(
                    "  {} = {}",
                    dependency.name,
                    dependency.version.as_deref().unwrap_or("<unknown>")
                );
            }
        }
        None => println!("dependencies: <unavailable>"),
    }
    let state = match report.comparison.state {
        observatory_verify::DependencyComparisonState::Unavailable => "unavailable",
        observatory_verify::DependencyComparisonState::Match => "match",
        observatory_verify::DependencyComparisonState::Mismatch => "mismatch",
    };
    println!("comparison: {state}");
    println!("{}", report.comparison.detail);
    for difference in &report.comparison.differences {
        println!(
            "  {}\n    left:  {}\n    right: {}",
            difference.name,
            difference.left.as_deref().unwrap_or("<none>"),
            difference.right.as_deref().unwrap_or("<none>")
        );
    }
}

fn print_reproducibility(report: &observatory_verify::ReproducibilityReport) {
    match &report.env_meta {
        Some(meta) => println!(
            "environment: protocol {}, pre-release {}",
            meta.protocol, meta.pre_release
        ),
        None => println!("environment: <none>"),
    }
    match &report.build_metadata {
        Some(metadata) if !metadata.entries.is_empty() => {
            println!("build metadata:");
            for (key, value) in &metadata.entries {
                println!("  {key} = {value}");
            }
        }
        _ => println!("build metadata: <none>"),
    }
    let state = match report.comparison.state {
        observatory_verify::MetadataComparisonState::NotCompared => "not_compared",
        observatory_verify::MetadataComparisonState::Match => "match",
        observatory_verify::MetadataComparisonState::Mismatch => "mismatch",
    };
    println!("comparison: {state}");
    println!("{}", report.comparison.detail);
    println!("source_reproduction: {}", report.source_reproduction);
    println!("note: source reproduction was not performed");
}

fn print_verification(result: &observatory_verify::VerificationResult) {
    println!("status: {:?}", result.status);
    println!("{detail}", detail = result.detail);
    println!("local_wasm_hash: {}", result.local_wasm_hash);
    if let Some(deployed) = &result.deployed_wasm_hash {
        println!("deployed_wasm_hash: {deployed}");
    }
}

fn print_audit_rules(quiet: bool) {
    let rules = observatory_audit::RULE_REGISTRY;
    if !quiet {
        println!("Audit rules:");
    }
    for rule in rules {
        let severity = match rule.default_severity {
            observatory_audit::FindingSeverity::Error => "ERROR",
            observatory_audit::FindingSeverity::Warn => "WARN",
        };
        let status = if rule.experimental {
            "experimental"
        } else {
            "stable"
        };
        println!("{}\t{severity}\t{status}\t{}", rule.id, rule.description);
    }
    if !quiet {
        let experimental = rules.iter().filter(|rule| rule.experimental).count();
        println!("{} rules ({experimental} experimental)", rules.len());
    }
}

fn batch_entry_error(
    contract: &str,
    network: &str,
    artifact: &str,
    detail: String,
) -> observatory_verify::VerificationResult {
    observatory_verify::VerificationResult {
        status: VerificationStatus::Error,
        contract_id: contract.to_string(),
        network: network.to_string(),
        local_wasm_hash: String::new(),
        deployed_wasm_hash: None,
        detail,
        artifact: Some(artifact.to_string()),
    }
}

fn print_batch(batch: &observatory_verify::BatchVerification) {
    for result in &batch.results {
        println!(
            "{}: {:?} ({})",
            result.contract_id, result.status, result.detail
        );
    }
    println!(
        "total: {} matched: {} mismatched: {} insufficient_data: {}",
        batch.summary.total,
        batch.summary.matched,
        batch.summary.mismatched,
        batch.summary.insufficient_data
    );
}

#[cfg(test)]
mod csv_tests {
    use super::csv_escape;

    #[test]
    fn csv_escaping_quotes_commas_quotes_and_line_breaks() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("comma,value"), "\"comma,value\"");
        assert_eq!(csv_escape("quote\"value"), "\"quote\"\"value\"");
        assert_eq!(
            csv_escape("line one\r\nline two"),
            "\"line one\r\nline two\""
        );
    }
}
