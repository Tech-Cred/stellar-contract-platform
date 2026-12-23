//! Safe, deterministic inspection of Soroban contract WASM.
//!
//! This crate never executes a module. It parses the binary with a bounded,
//! streaming parser and reports structure. All failures become
//! [`observatory_core::ObservatoryError`].
//!
//! The report is stable, ordered, and JSON-serializable so it can be used in
//! CI. Ordering of imports, exports, and custom sections follows module order,
//! which is meaningful for WASM.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;

use observatory_core::hash::sha256_hex;
use observatory_core::limits::{
    MAX_CUSTOM_SECTIONS, MAX_DATA_SEGMENTS, MAX_ELEMENT_SEGMENTS, MAX_EXPORTS, MAX_IMPORTS,
    MAX_MEMORIES, MAX_NAME_ENTRIES, MAX_TABLES, MAX_WASM_BYTES,
};
use observatory_core::{ObservatoryError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmparser::{
    CompositeInnerType, ElementItems, ExternalKind, KnownCustom, Parser, Payload, TypeRef,
    Validator,
};

/// Custom section name carrying the Soroban contract specification.
pub const CONTRACT_SPEC_SECTION: &str = "contractspecv0";
/// Custom section name carrying contract-level metadata.
pub const CONTRACT_META_SECTION: &str = "contractmetav0";
/// Custom section name carrying the contract environment metadata.
pub const CONTRACT_ENV_META_SECTION: &str = "contractenvmetav0";

/// Maximum custom-section payload size that [`dump_custom_section`] will
/// return as hex, in bytes (64 KiB).
///
/// The cap bounds both the copy and the rendered output. Larger sections are
/// rejected rather than truncated, so a dump is never mistaken for the whole
/// payload.
pub const MAX_DUMP_BYTES: usize = 64 * 1024;

/// Chunk size used when hashing a file incrementally, in bytes (64 KiB).
///
/// Streaming hashing keeps peak memory bounded by this buffer regardless of the
/// artifact size.
pub const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum number of `producers` entries retained across all categories.
pub const MAX_PRODUCER_ENTRIES: usize = 64;

/// Preamble that identifies a WebAssembly component-model binary.
///
/// A core module declares version `1` as `01 00 00 00`. A component declares
/// version `0x0d`, layer `1`, and a reserved `0`, as `0d 00 01 00`. Inspecting
/// components is out of scope for this crate.
pub const COMPONENT_PREAMBLE: [u8; 4] = [0x0d, 0x00, 0x01, 0x00];

/// A resolved WebAssembly function type signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSignature {
    /// Parameter value type names, in order.
    pub params: Vec<String>,
    /// Result value type names, in order.
    pub results: Vec<String>,
}

/// A single import entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportInfo {
    /// Import module, for example `env`.
    pub module: String,
    /// Import name.
    pub name: String,
    /// Import kind: `func`, `table`, `memory`, `global`, or `tag`.
    pub kind: String,
    /// Resolved function signature for function imports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<FunctionSignature>,
}

/// A single export entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportInfo {
    /// Export name.
    pub name: String,
    /// Export kind: `func`, `table`, `memory`, `global`, or `tag`.
    pub kind: String,
    /// Resolved function signature for function exports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<FunctionSignature>,
}

/// A custom section entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSectionInfo {
    /// Section name.
    pub name: String,
    /// Payload size in bytes.
    pub size: usize,
}

/// Memory declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInfo {
    /// Initial number of 64 KiB pages.
    pub initial_pages: u64,
    /// Maximum number of pages, if declared.
    pub maximum_pages: Option<u64>,
    /// Whether the memory is shared.
    pub shared: bool,
    /// Whether this is a 64-bit memory (the WebAssembly `memory64` proposal).
    pub memory64: bool,
}

/// One `producers` entry: a tool name and its version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerEntry {
    /// Tool name, preserved verbatim.
    pub name: String,
    /// Tool version, preserved verbatim.
    pub version: String,
}

/// Build provenance decoded from the `producers` custom section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducersInfo {
    /// `language` entries.
    pub language: Vec<ProducerEntry>,
    /// `processed-by` entries.
    pub processed_by: Vec<ProducerEntry>,
    /// `sdk` entries.
    pub sdk: Vec<ProducerEntry>,
}

/// The start section, when declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartInfo {
    /// Index of the start function.
    pub function_index: u32,
}

/// A bounded summary of a data segment. Contents are never retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSegmentInfo {
    /// Payload size in bytes.
    pub size_bytes: usize,
}

/// A bounded summary of an element segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementSegmentInfo {
    /// Number of items in the segment.
    pub item_count: usize,
}

/// A table declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableInfo {
    /// Element type, for example `funcref`.
    pub element_type: String,
    /// Initial number of elements.
    pub initial: u64,
    /// Maximum number of elements, if declared.
    pub maximum: Option<u64>,
}

/// The result of inspecting a WASM artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmReport {
    /// Artifact size in bytes.
    pub size_bytes: usize,
    /// WASM binary version.
    pub version: u32,
    /// SHA-256 of the artifact bytes.
    pub artifact_sha256: String,
    /// Number of types declared.
    pub type_count: usize,
    /// Number of functions declared.
    pub function_count: usize,
    /// Number of tables declared.
    pub table_count: usize,
    /// Number of globals declared.
    pub global_count: usize,
    /// Start section, when declared.
    pub start: Option<StartInfo>,
    /// Number of data segments declared.
    pub data_segment_count: usize,
    /// Bounded data segment summaries; never the segment contents.
    pub data_segments: Vec<DataSegmentInfo>,
    /// Number of element segments declared.
    pub element_segment_count: usize,
    /// Bounded element segment summaries.
    pub element_segments: Vec<ElementSegmentInfo>,
    /// Bounded table declarations.
    pub tables: Vec<TableInfo>,
    /// Declared memories.
    pub memories: Vec<MemoryInfo>,
    /// Declared imports in module order.
    pub imports: Vec<ImportInfo>,
    /// Declared exports in module order.
    pub exports: Vec<ExportInfo>,
    /// Custom sections in module order.
    pub custom_sections: Vec<CustomSectionInfo>,
    /// Build provenance from the `producers` section, when present and valid.
    pub producers: Option<ProducersInfo>,
    /// Module name from the WASM `name` custom section, when present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    /// Function names from the WASM `name` custom section, keyed by function
    /// index, when present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_names: Option<BTreeMap<u32, String>>,
    /// Type names from the WASM `name` custom section, keyed by type index,
    /// when present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_names: Option<BTreeMap<u32, String>>,
    /// Total byte size of the code section.
    pub code_section_bytes: usize,
    /// Whether a `contractspecv0` section is present.
    pub has_contract_spec: bool,
    /// Size of the `contractspecv0` section payload, if present.
    pub contract_spec_bytes: Option<usize>,
    /// Whether any bounded report list was truncated by a limit.
    ///
    /// This covers tables, data and element segments, memories, imports,
    /// exports, custom sections, and `producers` entries. Counts read from
    /// section headers remain exact when a retained list is clipped.
    pub truncated: bool,
}

impl WasmReport {
    /// Names of exported functions, in module order.
    #[must_use]
    pub fn exported_function_names(&self) -> Vec<&str> {
        self.exports
            .iter()
            .filter(|export| export.kind == "func")
            .map(|export| export.name.as_str())
            .collect()
    }
}

/// Read a WASM artifact from disk with a hard size bound.
pub fn load_file(path: &Path) -> Result<Vec<u8>> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        ObservatoryError::Io(std::io::Error::new(
            error.kind(),
            format!("{}: {error}", path.display()),
        ))
    })?;
    if metadata.len() > MAX_WASM_BYTES as u64 {
        return Err(ObservatoryError::invalid(format!(
            "`{}` is {} bytes, which exceeds the {} byte limit",
            path.display(),
            metadata.len(),
            MAX_WASM_BYTES
        )));
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() > MAX_WASM_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "`{}` exceeds the {} byte limit",
            path.display(),
            MAX_WASM_BYTES
        )));
    }
    Ok(bytes)
}

fn check_module_preamble(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 8 {
        return Err(ObservatoryError::wasm(
            "input is too short to be a WASM module",
        ));
    }
    if &bytes[0..4] != b"\0asm" {
        return Err(ObservatoryError::wasm(
            "input does not start with the WASM magic bytes",
        ));
    }
    if bytes[4..8] == COMPONENT_PREAMBLE {
        return Err(ObservatoryError::unsupported(
            "WebAssembly component-model binaries are not supported; \
             only core WASM modules are in scope for contract inspection",
        ));
    }
    Ok(())
}

/// Validate that `bytes` is a well-formed WASM module.
///
/// This performs a full `wasmparser` validation pass, including function
/// bodies. [`inspect`] intentionally remains a bounded structural parser and
/// does not validate code sections.
pub fn validate(bytes: &[u8]) -> Result<()> {
    check_module_preamble(bytes)?;
    if bytes.len() > MAX_WASM_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "input exceeds the {MAX_WASM_BYTES} byte limit"
        )));
    }
    check_duplicate_export_names(bytes)?;
    Validator::new()
        .validate_all(bytes)
        .map(|_| ())
        .map_err(|error| ObservatoryError::wasm(error.to_string()))
}

fn duplicate_export_error(name: &str) -> ObservatoryError {
    ObservatoryError::wasm(format!(
        "duplicate export name `{name}` (duplicate count: 2)"
    ))
}

fn check_duplicate_export_names(bytes: &[u8]) -> Result<()> {
    let mut names = HashSet::new();
    for payload in Parser::new(0).parse_all(bytes) {
        if let Payload::ExportSection(reader) =
            payload.map_err(|error| ObservatoryError::wasm(error.to_string()))?
        {
            for export in reader {
                let export = export.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                if !names.insert(export.name.to_string()) {
                    return Err(duplicate_export_error(export.name));
                }
            }
        }
    }
    Ok(())
}

/// Inspect a WASM module without executing it.
pub fn inspect(bytes: &[u8]) -> Result<WasmReport> {
    check_module_preamble(bytes)?;

    let mut report = WasmReport {
        size_bytes: bytes.len(),
        version: 0,
        artifact_sha256: sha256_hex(bytes),
        type_count: 0,
        function_count: 0,
        table_count: 0,
        global_count: 0,
        start: None,
        data_segment_count: 0,
        data_segments: Vec::new(),
        element_segment_count: 0,
        element_segments: Vec::new(),
        tables: Vec::new(),
        memories: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        custom_sections: Vec::new(),
        producers: None,
        module_name: None,
        function_names: None,
        type_names: None,
        code_section_bytes: 0,
        has_contract_spec: false,
        contract_spec_bytes: None,
        truncated: false,
    };

    let mut types: Vec<Option<FunctionSignature>> = Vec::new();
    let mut imported_function_types: Vec<u32> = Vec::new();
    let mut defined_function_types: Vec<u32> = Vec::new();
    let mut export_names = HashSet::new();

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
        match payload {
            Payload::Version { num, .. } => report.version = u32::from(num),
            Payload::TypeSection(reader) => {
                report.type_count = reader.count() as usize;
                for group in reader {
                    let group = group.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    for subtype in group.into_types() {
                        let signature = match subtype.composite_type.inner {
                            CompositeInnerType::Func(func) => Some(FunctionSignature {
                                params: func.params().iter().map(ToString::to_string).collect(),
                                results: func.results().iter().map(ToString::to_string).collect(),
                            }),
                            _ => None,
                        };
                        types.push(signature);
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                report.function_count = reader.count() as usize;
                for type_index in reader {
                    let type_index =
                        type_index.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    resolve_type_signature(&types, type_index, "function")?;
                    defined_function_types.push(type_index);
                }
            }
            Payload::TableSection(reader) => {
                report.table_count = reader.count() as usize;
                for table in reader {
                    let table = table.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    if report.tables.len() >= MAX_TABLES {
                        report.truncated = true;
                        break;
                    }
                    report.tables.push(TableInfo {
                        element_type: table.ty.element_type.to_string(),
                        initial: table.ty.initial,
                        maximum: table.ty.maximum,
                    });
                }
            }
            Payload::GlobalSection(reader) => report.global_count = reader.count() as usize,
            Payload::StartSection { func, .. } => {
                report.start = Some(StartInfo {
                    function_index: func,
                });
            }
            Payload::DataSection(reader) => {
                report.data_segment_count = reader.count() as usize;
                for data in reader {
                    let data = data.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    if report.data_segments.len() >= MAX_DATA_SEGMENTS {
                        report.truncated = true;
                        break;
                    }
                    report.data_segments.push(DataSegmentInfo {
                        size_bytes: data.data.len(),
                    });
                }
            }
            Payload::ElementSection(reader) => {
                report.element_segment_count = reader.count() as usize;
                for element in reader {
                    let element =
                        element.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    if report.element_segments.len() >= MAX_ELEMENT_SEGMENTS {
                        report.truncated = true;
                        break;
                    }
                    let item_count = match &element.items {
                        ElementItems::Functions(items) => items.count() as usize,
                        ElementItems::Expressions(_, items) => items.count() as usize,
                    };
                    report
                        .element_segments
                        .push(ElementSegmentInfo { item_count });
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    let memory =
                        memory.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    if report.memories.len() >= MAX_MEMORIES {
                        report.truncated = true;
                        continue;
                    }
                    report.memories.push(MemoryInfo {
                        initial_pages: memory.initial,
                        maximum_pages: memory.maximum,
                        shared: memory.shared,
                        memory64: memory.memory64,
                    });
                }
            }
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import =
                        import.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    let kind = type_ref_kind(&import.ty);
                    let signature = match &import.ty {
                        TypeRef::Func(type_index) | TypeRef::FuncExact(type_index) => {
                            imported_function_types.push(*type_index);
                            Some(resolve_type_signature(
                                &types,
                                *type_index,
                                "function import",
                            )?)
                        }
                        _ => None,
                    };
                    if report.imports.len() < MAX_IMPORTS {
                        report.imports.push(ImportInfo {
                            module: import.module.to_string(),
                            name: import.name.to_string(),
                            kind: kind.to_string(),
                            signature,
                        });
                    } else {
                        report.truncated = true;
                    }
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    if report.exports.len() >= MAX_EXPORTS {
                        report.truncated = true;
                        break;
                    }
                    let export =
                        export.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
                    if !export_names.insert(export.name.to_string()) {
                        return Err(duplicate_export_error(export.name));
                    }
                    let kind = external_kind(&export.kind);
                    let signature = if kind == "func" {
                        Some(resolve_function_signature(
                            &types,
                            &imported_function_types,
                            &defined_function_types,
                            export.index,
                        )?)
                    } else {
                        None
                    };
                    report.exports.push(ExportInfo {
                        name: export.name.to_string(),
                        kind: kind.to_string(),
                        signature,
                    });
                }
            }
            Payload::CodeSectionStart { size, .. } => report.code_section_bytes = size as usize,
            Payload::CustomSection(section) => {
                if report.custom_sections.len() >= MAX_CUSTOM_SECTIONS {
                    report.truncated = true;
                    continue;
                }
                let name = section.name().to_string();
                let size = section.data().len();
                if name == CONTRACT_SPEC_SECTION {
                    report.has_contract_spec = true;
                    report.contract_spec_bytes = Some(size);
                }
                if name == "producers" && report.producers.is_none() {
                    if let KnownCustom::Producers(reader) = section.as_known() {
                        let (producers, truncated) = collect_producers(reader);
                        report.producers = Some(producers);
                        report.truncated |= truncated;
                    }
                }
                if name == "name"
                    && report.module_name.is_none()
                    && report.function_names.is_none()
                    && report.type_names.is_none()
                {
                    if let KnownCustom::Name(reader) = section.as_known() {
                        let names = collect_name_section(reader);
                        report.module_name = names.module;
                        report.function_names = names.functions;
                        report.type_names = names.types;
                        report.truncated |= names.truncated;
                    }
                }
                report
                    .custom_sections
                    .push(CustomSectionInfo { name, size });
            }
            _ => {}
        }
    }

    if report.version == 0 {
        return Err(ObservatoryError::wasm("missing or invalid WASM version"));
    }

    Ok(report)
}

/// A bounded hex dump of a custom section payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionDump {
    /// Section name.
    pub name: String,
    /// Payload size in bytes.
    pub size_bytes: usize,
    /// Payload rendered as lowercase hex.
    pub hex: String,
}

/// Dump a named custom section payload as bounded hex.
///
/// Returns `Ok(None)` when the section is absent and a structured error when
/// its payload exceeds [`MAX_DUMP_BYTES`]. The section is only read, never
/// executed.
pub fn dump_custom_section(bytes: &[u8], name: &str) -> Result<Option<SectionDump>> {
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
        if let Payload::CustomSection(section) = payload {
            if section.name() == name {
                let data = section.data();
                if data.len() > MAX_DUMP_BYTES {
                    return Err(ObservatoryError::invalid(format!(
                        "custom section `{name}` is {} bytes, exceeding the {MAX_DUMP_BYTES} byte dump limit",
                        data.len()
                    )));
                }
                let mut hex = String::with_capacity(data.len() * 2);
                for byte in data {
                    std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"))
                        .expect("writing to a String cannot fail");
                }
                return Ok(Some(SectionDump {
                    name: name.to_string(),
                    size_bytes: data.len(),
                    hex,
                }));
            }
        }
    }
    Ok(None)
}

/// Extract the raw bytes of a named custom section, if present.
pub fn extract_custom_section(bytes: &[u8], name: &str) -> Result<Option<Vec<u8>>> {
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
        if let Payload::CustomSection(section) = payload {
            if section.name() == name {
                return Ok(Some(section.data().to_vec()));
            }
        }
    }
    Ok(None)
}

/// Fingerprint hash algorithm identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FingerprintAlgorithm {
    /// SHA-256.
    #[default]
    #[serde(rename = "sha256")]
    Sha256,
}

impl FingerprintAlgorithm {
    /// The stable wire name of the algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }
}

impl std::fmt::Display for FingerprintAlgorithm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Version of the fingerprint input definition.
///
/// Bump this only when the hashed input representation changes. It does not
/// select a hash algorithm; that is identified by [`FingerprintAlgorithm`].
pub const FINGERPRINT_VERSION: u32 = 1;

/// Version of the source-only fingerprint framing.
pub const SOURCE_ONLY_FINGERPRINT_VERSION: u32 = 1;

/// Compute the canonical artifact fingerprint (SHA-256 of the bytes).
#[must_use]
pub fn artifact_fingerprint(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// Hash the contract specification and canonical interface using the
/// versioned, length-framed source-only fingerprint definition.
#[must_use]
pub fn source_only_fingerprint(spec_section: &[u8], canonical_interface: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"stellar-contract-platform\0source-only\0");
    hasher.update(SOURCE_ONLY_FINGERPRINT_VERSION.to_be_bytes());
    update_framed_fingerprint_input(&mut hasher, b"contractspecv0", spec_section);
    update_framed_fingerprint_input(
        &mut hasher,
        b"canonical-interface-json",
        canonical_interface,
    );
    hex::encode(hasher.finalize())
}

fn update_framed_fingerprint_input(hasher: &mut Sha256, name: &[u8], bytes: &[u8]) {
    hasher.update((name.len() as u64).to_be_bytes());
    hasher.update(name);
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Byte size and digest of the raw `contractspecv0` custom section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractSpecFingerprint {
    /// Raw section payload size in bytes.
    pub size_bytes: usize,
    /// SHA-256 of the raw section payload, lowercase hex.
    pub sha256: String,
}

/// Compute the digest of the raw `contractspecv0` custom section, if present.
///
/// The digest covers the section payload bytes as stored in the artifact. It
/// is informational and independent of canonical interface fingerprinting.
pub fn contract_spec_fingerprint(bytes: &[u8]) -> Result<Option<ContractSpecFingerprint>> {
    let Some(section) = extract_custom_section(bytes, CONTRACT_SPEC_SECTION)? else {
        return Ok(None);
    };
    Ok(Some(ContractSpecFingerprint {
        size_bytes: section.len(),
        sha256: artifact_fingerprint(&section),
    }))
}

/// Compute an artifact fingerprint while excluding named custom sections.
///
/// The framing uses a domain tag, the module header, and each retained section's
/// ID, little-endian 64-bit payload length, and payload in module order.
/// Original LEB128 length prefixes are omitted; the input is never mutated.
pub fn artifact_fingerprint_ignoring_custom_sections(
    bytes: &[u8],
    ignored: &[String],
) -> Result<String> {
    if ignored.len() > 64 {
        return Err(ObservatoryError::invalid(
            "at most 64 custom sections may be ignored",
        ));
    }
    let mut ignored_names = std::collections::BTreeSet::new();
    for name in ignored {
        if name.is_empty() || name.len() > 256 || !ignored_names.insert(name.as_str()) {
            return Err(ObservatoryError::invalid(format!(
                "invalid or duplicate custom section name `{name}`"
            )));
        }
    }
    if ignored.is_empty() {
        return Ok(artifact_fingerprint(bytes));
    }
    if bytes.len() > MAX_WASM_BYTES || !bytes.starts_with(b"\0asm\x01\0\0\0") {
        return Err(ObservatoryError::invalid(
            "expected a bounded core WASM module",
        ));
    }
    for payload in Parser::new(0).parse_all(bytes) {
        payload.map_err(|error| ObservatoryError::wasm(error.to_string()))?;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"observatory:artifact:sections:v1\0");
    hasher.update(&bytes[..8]);
    let mut reader = wasmparser::BinaryReader::new(&bytes[8..], 8);
    while !reader.eof() {
        let id = reader
            .read_u8()
            .map_err(|e| ObservatoryError::wasm(e.to_string()))?;
        let length = reader
            .read_var_u32()
            .map_err(|e| ObservatoryError::wasm(e.to_string()))? as usize;
        let payload = reader
            .read_bytes(length)
            .map_err(|e| ObservatoryError::wasm(e.to_string()))?;
        if id == 0 {
            let mut custom = wasmparser::BinaryReader::new(payload, 0);
            let name = custom
                .read_string()
                .map_err(|e| ObservatoryError::wasm(e.to_string()))?;
            if ignored_names.contains(name) {
                continue;
            }
        }
        hasher.update([id]);
        hasher.update((payload.len() as u64).to_le_bytes());
        hasher.update(payload);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Compute the artifact fingerprint by streaming the file in bounded chunks.
///
/// Unlike [`artifact_fingerprint`], this never holds the whole artifact in
/// memory: peak memory is one [`HASH_CHUNK_BYTES`] buffer, regardless of file
/// size. The digest is identical to hashing the full contents at once.
pub fn artifact_fingerprint_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|error| {
        ObservatoryError::Io(std::io::Error::new(
            error.kind(),
            format!("{}: {error}", path.display()),
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_CHUNK_BYTES];
    loop {
        let read = file.read(&mut buffer).map_err(|error| {
            ObservatoryError::Io(std::io::Error::new(
                error.kind(),
                format!("{}: {error}", path.display()),
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Decode `producers` entries, bounding the total retained.
fn collect_producers(reader: wasmparser::ProducersSectionReader<'_>) -> (ProducersInfo, bool) {
    let mut info = ProducersInfo::default();
    let mut total = 0usize;
    let mut truncated = false;
    for field in reader {
        let Ok(field) = field else {
            continue;
        };
        let category = field.name;
        for value in field.values {
            let Ok(value) = value else {
                continue;
            };
            if total >= MAX_PRODUCER_ENTRIES {
                truncated = true;
                break;
            }
            let entry = ProducerEntry {
                name: value.name.to_string(),
                version: value.version.to_string(),
            };
            match category {
                "language" => info.language.push(entry),
                "processed-by" => info.processed_by.push(entry),
                "sdk" => info.sdk.push(entry),
                _ => continue,
            }
            total += 1;
        }
        if truncated {
            break;
        }
    }
    (info, truncated)
}

struct NameSectionInfo {
    module: Option<String>,
    functions: Option<BTreeMap<u32, String>>,
    types: Option<BTreeMap<u32, String>>,
    truncated: bool,
}

/// Decode module, function, and type names from a `name` custom section.
///
/// Malformed subsections or entries stop name decoding for this section but
/// never fail inspection. At most `MAX_NAME_ENTRIES` function and type names
/// combined are retained.
fn collect_name_section(reader: wasmparser::NameSectionReader<'_>) -> NameSectionInfo {
    let mut info = NameSectionInfo {
        module: None,
        functions: None,
        types: None,
        truncated: false,
    };
    let mut retained = 0usize;
    for subsection in reader {
        let Ok(subsection) = subsection else {
            break;
        };
        match subsection {
            wasmparser::Name::Module { name, .. } if info.module.is_none() => {
                info.module = Some(name.to_string());
            }
            wasmparser::Name::Function(map) => {
                let target = info.functions.get_or_insert_with(BTreeMap::new);
                if insert_names(target, map, &mut retained) {
                    info.truncated = true;
                    break;
                }
            }
            wasmparser::Name::Type(map) => {
                let target = info.types.get_or_insert_with(BTreeMap::new);
                if insert_names(target, map, &mut retained) {
                    info.truncated = true;
                    break;
                }
            }
            _ => {}
        }
    }
    info
}

/// Insert a name map into `target`, returning `true` when the entry bound is hit.
fn insert_names(
    target: &mut BTreeMap<u32, String>,
    reader: wasmparser::NameMap<'_>,
    retained: &mut usize,
) -> bool {
    for naming in reader {
        let Ok(naming) = naming else {
            break;
        };
        if target.contains_key(&naming.index) {
            continue;
        }
        if *retained >= MAX_NAME_ENTRIES {
            return true;
        }
        target.insert(naming.index, naming.name.to_string());
        *retained += 1;
    }
    false
}

fn resolve_type_signature(
    types: &[Option<FunctionSignature>],
    type_index: u32,
    context: &str,
) -> Result<FunctionSignature> {
    let index = type_index as usize;
    match types.get(index) {
        Some(Some(signature)) => Ok(signature.clone()),
        Some(None) => Err(ObservatoryError::wasm(format!(
            "{context} references type index {type_index}, which is not a function type"
        ))),
        None => Err(ObservatoryError::wasm(format!(
            "{context} references type index {type_index}, which is out of bounds for {} declared type(s)",
            types.len()
        ))),
    }
}

fn resolve_function_signature(
    types: &[Option<FunctionSignature>],
    imported_function_types: &[u32],
    defined_function_types: &[u32],
    function_index: u32,
) -> Result<FunctionSignature> {
    let index = function_index as usize;
    let type_index = if let Some(type_index) = imported_function_types.get(index) {
        *type_index
    } else {
        let defined_index = index.saturating_sub(imported_function_types.len());
        *defined_function_types.get(defined_index).ok_or_else(|| {
            ObservatoryError::wasm(format!(
                "function export references index {function_index}, which is out of bounds for {} declared function(s)",
                imported_function_types.len() + defined_function_types.len()
            ))
        })?
    };
    resolve_type_signature(types, type_index, "function export")
}

fn type_ref_kind(ty: &TypeRef) -> &'static str {
    match ty {
        TypeRef::Func(_) => "func",
        TypeRef::Table(_) => "table",
        TypeRef::Memory(_) => "memory",
        TypeRef::Global(_) => "global",
        TypeRef::Tag(_) => "tag",
        TypeRef::FuncExact(_) => "func",
    }
}

fn external_kind(kind: &ExternalKind) -> &'static str {
    match kind {
        ExternalKind::Func => "func",
        ExternalKind::Table => "table",
        ExternalKind::Memory => "memory",
        ExternalKind::Global => "global",
        ExternalKind::Tag => "tag",
        ExternalKind::FuncExact => "func",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_testutil::{
        minimal_module, module_with_custom_section, module_with_producers, CONTRACT_SPEC_SECTION,
    };

    fn encode_uleb(mut value: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn module_with_memories(count: usize) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_uleb(count, &mut payload);
        for _ in 0..count {
            // Memory type: no maximum, initial size of zero pages.
            payload.extend_from_slice(&[0x00, 0x00]);
        }
        let mut module = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        module.push(0x05); // Memory section id.
        encode_uleb(payload.len(), &mut module);
        module.extend_from_slice(&payload);
        module
    }

    #[test]
    fn inspects_minimal_module() {
        let report = inspect(&minimal_module()).unwrap();
        assert_eq!(report.version, 1);
        assert_eq!(report.size_bytes, 8);
        assert!(report.imports.is_empty());
        assert!(report.exports.is_empty());
        assert!(!report.has_contract_spec);
        assert_eq!(report.artifact_sha256, sha256_hex(&minimal_module()));
    }

    #[test]
    fn rejects_short_input() {
        let error = inspect(&[0x00, 0x61]).unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));
    }

    #[test]
    fn rejects_bad_magic() {
        let error = inspect(b"not wasm at all!!").unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));
    }

    #[test]
    fn rejects_component_model_binaries() {
        let component = [b"\0asm".as_slice(), &COMPONENT_PREAMBLE].concat();
        let error = inspect(&component).unwrap_err();
        assert_eq!(
            error.code(),
            observatory_core::ErrorCode::Unsupported,
            "{error}"
        );
        let ObservatoryError::Unsupported(message) = error else {
            panic!("expected unsupported error");
        };
        assert!(message.contains("component"), "{message}");
    }

    #[test]
    fn validate_rejects_type_invalid_function_body() {
        let wasm = wat::parse_str("(module (func (result f64) i32.const 1))").unwrap();
        assert!(inspect(&wasm).is_ok(), "inspect must stay a bounded parser");
        let error = validate(&wasm).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Wasm);
    }

    #[test]
    fn validate_rejects_invalid_local_index() {
        let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        // Type section: one () -> () function type.
        wasm.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
        // Function section: one function using type 0.
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // Code section: one body with `local.get 5`, which has no such local.
        wasm.extend_from_slice(&[0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x05, 0x0b]);
        let error = validate(&wasm).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Wasm);
    }

    #[test]
    fn validate_accepts_valid_modules() {
        for wasm in [
            minimal_module(),
            module_with_custom_section("hello", &[1, 2, 3]),
            wat::parse_str("(module (func (result i32) i32.const 1))").unwrap(),
        ] {
            validate(&wasm).unwrap();
        }
    }

    #[test]
    fn validate_preserves_preamble_error_codes() {
        assert_eq!(
            validate(&[0x00, b'a']).unwrap_err().code(),
            observatory_core::ErrorCode::Wasm
        );
        assert_eq!(
            validate(b"not wasm at all!!").unwrap_err().code(),
            observatory_core::ErrorCode::Wasm
        );
        let component = [b"\0asm".as_slice(), &COMPONENT_PREAMBLE].concat();
        assert_eq!(
            validate(&component).unwrap_err().code(),
            observatory_core::ErrorCode::Unsupported
        );
    }

    #[test]
    fn validate_rejects_oversized_input_before_validation() {
        let mut oversized = vec![0u8; MAX_WASM_BYTES + 1];
        oversized[0..8].copy_from_slice(&[0x00, b'a', b's', b'm', 0x01, 0, 0, 0]);
        let error = validate(&oversized).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::InvalidInput);
    }

    #[test]
    fn detects_contract_spec_section() {
        let module = module_with_custom_section(CONTRACT_SPEC_SECTION, &[1, 2, 3, 4]);
        let report = inspect(&module).unwrap();
        assert!(report.has_contract_spec);
        assert_eq!(report.contract_spec_bytes, Some(4));
        assert!(report
            .custom_sections
            .iter()
            .any(|section| section.name == CONTRACT_SPEC_SECTION));
    }

    #[test]
    fn extracts_custom_section_bytes() {
        let module = module_with_custom_section("hello", &[9, 8, 7]);
        let data = extract_custom_section(&module, "hello").unwrap();
        assert_eq!(data, Some(vec![9, 8, 7]));
        assert_eq!(extract_custom_section(&module, "missing").unwrap(), None);
    }

    #[test]
    fn dumps_a_custom_section_as_bounded_hex() {
        let module = module_with_custom_section("hello", &[9, 8, 7]);
        let dump = dump_custom_section(&module, "hello").unwrap().unwrap();
        assert_eq!(dump.name, "hello");
        assert_eq!(dump.size_bytes, 3);
        assert_eq!(dump.hex, "090807");
    }

    #[test]
    fn dumps_absent_section_as_none() {
        let module = module_with_custom_section("hello", &[1]);
        assert_eq!(dump_custom_section(&module, "missing").unwrap(), None);
    }

    #[test]
    fn rejects_a_section_larger_than_the_dump_limit() {
        let payload = vec![0u8; MAX_DUMP_BYTES + 1];
        let module = module_with_custom_section("big", &payload);
        let error = dump_custom_section(&module, "big").unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        assert!(error.to_string().contains("dump limit"));
    }

    #[test]
    fn rejects_duplicate_export_names_in_inspection_and_validation() {
        let wasm = wat::parse_str(r#"(module (func (export "shared")) (func (export "shared")))"#)
            .unwrap();

        for error in [inspect(&wasm).unwrap_err(), validate(&wasm).unwrap_err()] {
            assert_eq!(error.code(), observatory_core::ErrorCode::Wasm);
            assert!(error.to_string().contains("`shared`"), "{error}");
            assert!(error.to_string().contains("duplicate count: 2"), "{error}");
        }
    }

    #[test]
    fn reports_imports_exports_and_memory() {
        let wasm = wat::parse_str(
            r#"(module
                (import "env" "dbg" (func $dbg (param i32)))
                (memory 1 2)
                (func (export "hello") (param i32) (result i32) local.get 0)
                (global (export "g") i32 (i32.const 7))
            )"#,
        )
        .unwrap();
        let report = inspect(&wasm).unwrap();
        assert_eq!(report.imports.len(), 1);
        assert_eq!(report.imports[0].module, "env");
        assert_eq!(report.imports[0].name, "dbg");
        assert_eq!(report.imports[0].kind, "func");
        assert!(report.exported_function_names().contains(&"hello"));
        assert_eq!(report.memories.len(), 1);
        assert_eq!(report.memories[0].initial_pages, 1);
        assert_eq!(report.memories[0].maximum_pages, Some(2));
        assert!(!report.memories[0].memory64);
        assert!(report.code_section_bytes > 0);
    }

    #[test]
    fn bounds_retained_memories_and_marks_truncated() {
        let module = module_with_memories(MAX_MEMORIES + 1);
        let report = inspect(&module).unwrap();
        assert_eq!(report.memories.len(), MAX_MEMORIES);
        assert!(report.truncated);
    }

    #[test]
    fn exactly_the_memory_limit_is_not_truncated() {
        let module = module_with_memories(MAX_MEMORIES);
        let report = inspect(&module).unwrap();
        assert_eq!(report.memories.len(), MAX_MEMORIES);
        assert!(!report.truncated);
    }

    #[test]
    fn reports_start_tables_data_and_element_details() {
        let wasm = wat::parse_str(
            r#"(module
                (table 2 4 funcref)
                (memory 1)
                (global i32 (i32.const 7))
                (func $f)
                (start $f)
                (data (i32.const 0) "hello")
                (elem (i32.const 0) $f)
            )"#,
        )
        .unwrap();
        let report = inspect(&wasm).unwrap();
        assert_eq!(report.start, Some(StartInfo { function_index: 0 }));
        assert_eq!(report.table_count, 1);
        assert_eq!(report.tables.len(), 1);
        assert_eq!(report.tables[0].element_type, "funcref");
        assert_eq!(report.tables[0].initial, 2);
        assert_eq!(report.tables[0].maximum, Some(4));
        assert_eq!(report.global_count, 1);
        assert_eq!(report.data_segment_count, 1);
        assert_eq!(
            report.data_segments,
            vec![DataSegmentInfo { size_bytes: 5 }]
        );
        assert_eq!(report.element_segment_count, 1);
        assert_eq!(
            report.element_segments,
            vec![ElementSegmentInfo { item_count: 1 }]
        );
        // Segment contents must never be materialised in the report.
        assert!(!format!("{report:?}").contains("hello"));
    }

    #[test]
    fn reports_absent_start_data_and_element_sections() {
        let report = inspect(&minimal_module()).unwrap();
        assert_eq!(report.start, None);
        assert_eq!(report.table_count, 0);
        assert!(report.tables.is_empty());
        assert_eq!(report.data_segment_count, 0);
        assert!(report.data_segments.is_empty());
        assert_eq!(report.element_segment_count, 0);
        assert!(report.element_segments.is_empty());
    }

    #[test]
    fn malformed_detail_sections_are_structured_errors() {
        // A data section that declares one segment but supplies no payload.
        let wasm = [b"\0asm".as_slice(), &[1, 0, 0, 0], &[11, 2, 1, 0]].concat();
        let error = inspect(&wasm).unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));

        // A start section whose declared length runs past the input.
        let wasm = [b"\0asm".as_slice(), &[1, 0, 0, 0], &[8, 3, 0]].concat();
        let error = inspect(&wasm).unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));
    }

    #[test]
    fn fingerprint_changes_with_content() {
        let a = artifact_fingerprint(&minimal_module());
        let b = artifact_fingerprint(&module_with_custom_section("x", &[1]));
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn source_only_fingerprint_frames_and_hashes_both_components() {
        let baseline = source_only_fingerprint(b"spec", b"interface");
        assert_eq!(baseline.len(), 64);
        assert_ne!(
            baseline,
            source_only_fingerprint(b"changed spec", b"interface")
        );
        assert_ne!(
            baseline,
            source_only_fingerprint(b"spec", b"changed interface")
        );
        assert_ne!(
            source_only_fingerprint(b"ab", b"c"),
            source_only_fingerprint(b"a", b"bc")
        );
    }

    #[test]
    fn fingerprint_metadata_defaults_to_sha256_version_1() {
        assert_eq!(
            FingerprintAlgorithm::default(),
            FingerprintAlgorithm::Sha256
        );
        assert_eq!(FingerprintAlgorithm::Sha256.as_str(), "sha256");
        assert_eq!(FingerprintAlgorithm::Sha256.to_string(), "sha256");
        assert_eq!(FINGERPRINT_VERSION, 1);
    }

    #[test]
    fn ignored_sections_do_not_affect_digest_even_when_sizes_change() {
        let a = module_with_custom_section("metadata", &[1]);
        let b = module_with_custom_section("metadata", &[2; 200]);
        let ignored = vec!["metadata".to_string()];
        assert_eq!(
            artifact_fingerprint_ignoring_custom_sections(&a, &ignored).unwrap(),
            artifact_fingerprint_ignoring_custom_sections(&b, &ignored).unwrap()
        );
        assert_ne!(artifact_fingerprint(&a), artifact_fingerprint(&b));
        assert_eq!(
            artifact_fingerprint_ignoring_custom_sections(&a, &[]).unwrap(),
            artifact_fingerprint(&a)
        );
        assert!(artifact_fingerprint_ignoring_custom_sections(&a, &[String::new()]).is_err());
        assert!(artifact_fingerprint_ignoring_custom_sections(&a, &vec!["x".into(); 65]).is_err());
    }

    #[test]
    fn load_file_bound_is_enforced() {
        let error = load_file(Path::new("does-not-exist.wasm")).unwrap_err();
        assert!(matches!(error, ObservatoryError::Io(_)));
    }

    #[test]
    fn streaming_and_in_memory_hashes_match() {
        let payload = vec![0x42u8; HASH_CHUNK_BYTES * 3 + 17];
        let module = module_with_custom_section("blob", &payload);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("artifact.wasm");
        std::fs::write(&path, &module).unwrap();

        assert_eq!(
            artifact_fingerprint(&module),
            artifact_fingerprint_file(&path).unwrap()
        );
    }

    #[test]
    fn streaming_hash_reports_io_errors() {
        let error = artifact_fingerprint_file(Path::new("does-not-exist.wasm")).unwrap_err();
        assert!(matches!(error, ObservatoryError::Io(_)));
    }

    #[test]
    fn reports_memory64_flag() {
        let wasm64 = wat::parse_str("(module (memory i64 1 2))").unwrap();
        let report = inspect(&wasm64).unwrap();
        assert_eq!(report.memories.len(), 1);
        assert!(report.memories[0].memory64);

        let wasm32 = wat::parse_str("(module (memory 1 2))").unwrap();
        let report = inspect(&wasm32).unwrap();
        assert!(!report.memories[0].memory64);
    }

    #[test]
    fn reports_producers_custom_section() {
        let module = module_with_producers(&[
            ("language", &[("Rust", "1.80")]),
            ("processed-by", &[("rustc", "1.80.0")]),
            ("sdk", &[("soroban-sdk", "21.0.0")]),
        ]);
        let report = inspect(&module).unwrap();
        let producers = report.producers.expect("producers section");
        assert_eq!(
            producers.language,
            vec![ProducerEntry {
                name: "Rust".to_string(),
                version: "1.80".to_string(),
            }]
        );
        assert_eq!(producers.processed_by[0].name, "rustc");
        assert_eq!(producers.sdk[0].name, "soroban-sdk");
    }

    #[test]
    fn absent_producers_is_not_an_error() {
        let report = inspect(&minimal_module()).unwrap();
        assert!(report.producers.is_none());
    }

    #[test]
    fn resolves_typed_function_imports_and_exports() {
        let wasm = wat::parse_str(
            r#"(module
                (type $unary (func (param i32) (result i64)))
                (import "env" "log" (func $log (param i32 i64) (result f32)))
                (import "env" "mem" (memory 1))
                (import "env" "tab" (table 1 funcref))
                (import "env" "g_in" (global i32))
                (func $run (type $unary) i64.const 0)
                (export "run" (func $run))
                (export "log" (func $log))
                (export "mem" (memory 0))
                (global (export "g_out") i32 (i32.const 1))
            )"#,
        )
        .unwrap();
        let report = inspect(&wasm).unwrap();

        let log = report
            .imports
            .iter()
            .find(|import| import.name == "log")
            .expect("log import");
        assert_eq!(
            log.signature,
            Some(FunctionSignature {
                params: vec!["i32".to_string(), "i64".to_string()],
                results: vec!["f32".to_string()],
            })
        );

        for name in ["mem", "tab", "g_in"] {
            let import = report
                .imports
                .iter()
                .find(|import| import.name == name)
                .expect("non-function import");
            assert_eq!(import.signature, None, "{name}");
        }

        let run = report
            .exports
            .iter()
            .find(|export| export.name == "run")
            .expect("run export");
        assert_eq!(
            run.signature,
            Some(FunctionSignature {
                params: vec!["i32".to_string()],
                results: vec!["i64".to_string()],
            })
        );

        let log_export = report
            .exports
            .iter()
            .find(|export| export.name == "log")
            .expect("log export");
        assert_eq!(log_export.signature, log.signature);

        for name in ["mem", "g_out"] {
            let export = report
                .exports
                .iter()
                .find(|export| export.name == name)
                .expect("non-function export");
            assert_eq!(export.signature, None, "{name}");
        }
    }

    #[test]
    fn non_function_entries_omit_signature_and_decode_legacy_json() {
        let wasm = wat::parse_str(
            r#"(module
                (import "env" "mem" (memory 1))
                (global (export "g_out") i32 (i32.const 1))
            )"#,
        )
        .unwrap();
        let report = inspect(&wasm).unwrap();
        let import = serde_json::to_value(&report.imports[0]).unwrap();
        assert_eq!(
            import,
            serde_json::json!({ "module": "env", "name": "mem", "kind": "memory" })
        );
        let export = serde_json::to_value(&report.exports[0]).unwrap();
        assert_eq!(
            export,
            serde_json::json!({ "name": "g_out", "kind": "global" })
        );

        let legacy: ImportInfo = serde_json::from_value(serde_json::json!({
            "module": "env",
            "name": "dbg",
            "kind": "func"
        }))
        .unwrap();
        assert_eq!(legacy.signature, None);
    }

    #[test]
    fn malformed_type_and_function_indices_are_structured_errors() {
        let mut module = minimal_module();
        // One `() -> ()` type.
        module.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        // One imported function referencing type index 7, which does not exist.
        module.extend_from_slice(&[2, 9, 1, 3, b'e', b'n', b'v', 1, b'f', 0, 7]);
        let error = inspect(&module).unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));
        assert!(error.to_string().contains("type index 7"), "{error}");

        let mut module = minimal_module();
        module.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        // One defined function referencing type index 9.
        module.extend_from_slice(&[3, 2, 1, 9]);
        let error = inspect(&module).unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));
        assert!(error.to_string().contains("type index 9"), "{error}");

        let mut module = minimal_module();
        module.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        module.extend_from_slice(&[3, 2, 1, 0]);
        module.extend_from_slice(&[10, 4, 1, 2, 0, 0x0b]);
        // Export function index 5 when only one function exists.
        module.extend_from_slice(&[7, 9, 1, 5, b'g', b'h', b'o', b's', b't', 0, 5]);
        let error = inspect(&module).unwrap_err();
        assert!(matches!(error, ObservatoryError::Wasm(_)));
        assert!(error.to_string().contains("index 5"), "{error}");
    }

    fn encode_name_map(entries: &[(u32, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_uleb(entries.len(), &mut out);
        for &(index, name) in entries {
            encode_uleb(index as usize, &mut out);
            encode_uleb(name.len(), &mut out);
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    fn encode_name_subsection(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        encode_uleb(payload.len(), &mut out);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn reports_names_from_wat_name_section() {
        let wasm = wat::parse_str(
            r#"(module $demo
                (type $unary (func (param i32)))
                (func $first (type $unary))
                (func $second)
            )"#,
        )
        .unwrap();
        let report = inspect(&wasm).unwrap();
        assert_eq!(report.module_name.as_deref(), Some("demo"));
        let functions = report.function_names.as_ref().expect("function names");
        assert_eq!(functions.get(&0).map(String::as_str), Some("first"));
        assert_eq!(functions.get(&1).map(String::as_str), Some("second"));
        let types = report.type_names.as_ref().expect("type names");
        assert_eq!(types.get(&0).map(String::as_str), Some("unary"));

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["module_name"], "demo");
        assert_eq!(json["function_names"]["0"], "first");
        assert_eq!(json["function_names"]["1"], "second");
        assert_eq!(json["type_names"]["0"], "unary");
    }

    #[test]
    fn omits_names_when_name_section_is_absent() {
        for wasm in [minimal_module(), wat::parse_str("(module (func))").unwrap()] {
            let report = inspect(&wasm).unwrap();
            assert!(report.module_name.is_none());
            assert!(report.function_names.is_none());
            assert!(report.type_names.is_none());
            let json = serde_json::to_value(&report).unwrap();
            let object = json.as_object().unwrap();
            assert!(!object.contains_key("module_name"));
            assert!(!object.contains_key("function_names"));
            assert!(!object.contains_key("type_names"));
        }
    }

    #[test]
    fn malformed_name_sections_do_not_fail_inspection() {
        let mut payload = encode_name_subsection(1, &[1, 0, 5, b'a']);
        let mut module_name = vec![4];
        module_name.extend_from_slice(b"demo");
        payload.extend(encode_name_subsection(0, &module_name));
        let module = module_with_custom_section("name", &payload);
        let report = inspect(&module).unwrap();
        assert_eq!(report.module_name.as_deref(), Some("demo"));
        let functions = report.function_names.as_ref().expect("function names");
        assert!(functions.is_empty());

        let module = module_with_custom_section("name", &[1, 8, 1, 0, 1, b'f']);
        let report = inspect(&module).unwrap();
        assert!(report.module_name.is_none());
        assert!(report
            .function_names
            .as_ref()
            .is_none_or(BTreeMap::is_empty));
    }

    #[test]
    fn bounds_retained_name_entries_and_marks_truncated() {
        let entries: Vec<(u32, String)> = (0..=MAX_NAME_ENTRIES)
            .map(|index| (index as u32, format!("fn{index}")))
            .collect();
        let borrowed: Vec<(u32, &str)> = entries
            .iter()
            .map(|(index, name)| (*index, name.as_str()))
            .collect();
        let payload = encode_name_subsection(1, &encode_name_map(&borrowed));
        let module = module_with_custom_section("name", &payload);
        let report = inspect(&module).unwrap();
        let functions = report.function_names.as_ref().expect("function names");
        assert_eq!(functions.len(), MAX_NAME_ENTRIES);
        assert!(functions.contains_key(&0));
        assert!(!functions.contains_key(&(MAX_NAME_ENTRIES as u32)));
        assert!(report.truncated);
    }

    #[test]
    fn exactly_the_name_entry_limit_is_not_truncated() {
        let entries: Vec<(u32, String)> = (0..MAX_NAME_ENTRIES)
            .map(|index| (index as u32, format!("fn{index}")))
            .collect();
        let borrowed: Vec<(u32, &str)> = entries
            .iter()
            .map(|(index, name)| (*index, name.as_str()))
            .collect();
        let payload = encode_name_subsection(1, &encode_name_map(&borrowed));
        let module = module_with_custom_section("name", &payload);
        let report = inspect(&module).unwrap();
        assert_eq!(
            report.function_names.as_ref().map(BTreeMap::len),
            Some(MAX_NAME_ENTRIES)
        );
        assert!(!report.truncated);
    }
}
