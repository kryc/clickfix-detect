use crate::{BinaryCapability, ReportEngine};
use serde::{Deserialize, Serialize};

macro_rules! report_enum {
    ($name:ident, $source:path, $($variant:ident),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }

        impl From<$source> for $name {
            fn from(value: $source) -> Self {
                match value {
                    $(<$source>::$variant => Self::$variant),+
                }
            }
        }
    };
}

report_enum!(
    ReportBinaryFormat,
    binary_inspector::BinaryFormat,
    Pe,
    Elf,
    MachO,
    MachOFat
);
report_enum!(
    ReportBinaryKind,
    binary_inspector::BinaryKind,
    Executable,
    SharedLibrary,
    Object,
    Core,
    Bundle,
    Driver,
    Unknown
);
report_enum!(
    ReportInspectionStatus,
    binary_inspector::InspectionStatus,
    Complete,
    Partial
);
report_enum!(
    ReportSignatureValidationStatus,
    binary_inspector::SignatureValidationStatus,
    NotPresent,
    IntegrityValid,
    CryptographicallyValid,
    Invalid,
    Unsupported
);
report_enum!(
    ReportBinaryIndicatorKind,
    binary_inspector::BinaryIndicatorKind,
    Url,
    Domain,
    IpAddress,
    Path
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSignatureValidation {
    pub status: ReportSignatureValidationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_signature_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_chain_valid: Option<bool>,
    pub signer_count: usize,
    pub certificate_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<String>,
}

impl From<binary_inspector::SignatureValidation> for ReportSignatureValidation {
    fn from(value: binary_inspector::SignatureValidation) -> Self {
        Self {
            status: value.status.into(),
            algorithm: value.algorithm,
            content_digest_valid: value.content_digest_valid,
            cryptographic_signature_valid: value.cryptographic_signature_valid,
            certificate_chain_valid: value.certificate_chain_valid,
            signer_count: value.signer_count,
            certificate_count: value.certificate_count,
            issues: value.issues,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBinarySection {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy_milli_bits: Option<u16>,
}

impl From<binary_inspector::BinarySection> for ReportBinarySection {
    fn from(value: binary_inspector::BinarySection) -> Self {
        Self {
            name: value.name,
            virtual_address: value.virtual_address,
            virtual_size: value.virtual_size,
            file_offset: value.file_offset,
            file_size: value.file_size,
            readable: value.readable,
            writable: value.writable,
            executable: value.executable,
            entropy_milli_bits: value.entropy_milli_bits,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBinaryImport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u64>,
}

impl From<binary_inspector::BinaryImport> for ReportBinaryImport {
    fn from(value: binary_inspector::BinaryImport) -> Self {
        Self {
            library: value.library,
            symbol: value.symbol,
            ordinal: value.ordinal,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBinaryHardening {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_independent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_executable_stack: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_canary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_flow_guard: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high_entropy_va: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relro: Option<bool>,
}

impl From<binary_inspector::BinaryHardening> for ReportBinaryHardening {
    fn from(value: binary_inspector::BinaryHardening) -> Self {
        Self {
            position_independent: value.position_independent,
            non_executable_stack: value.non_executable_stack,
            stack_canary: value.stack_canary,
            signed: value.signed,
            control_flow_guard: value.control_flow_guard,
            high_entropy_va: value.high_entropy_va,
            relro: value.relro,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBinaryIndicator {
    pub kind: ReportBinaryIndicatorKind,
    pub value: String,
}

impl From<binary_inspector::BinaryIndicator> for ReportBinaryIndicator {
    fn from(value: binary_inspector::BinaryIndicator) -> Self {
        Self {
            kind: value.kind.into(),
            value: value.value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryInspection {
    pub sha256: String,
    pub original_size: usize,
    pub inspected_bytes: usize,
    pub format: ReportBinaryFormat,
    pub kind: ReportBinaryKind,
    pub status: ReportInspectionStatus,
    pub architectures: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    pub little_endian: bool,
    pub is_64_bit: bool,
    pub sections: Vec<ReportBinarySection>,
    pub imports: Vec<ReportBinaryImport>,
    pub exports: Vec<String>,
    pub dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    pub hardening: ReportBinaryHardening,
    pub overlay_bytes: usize,
    pub certificate_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_validation: Option<ReportSignatureValidation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entitlement_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packer_markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_entropy_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gnu_properties: Vec<String>,
    pub capabilities: Vec<BinaryCapability>,
    pub indicators: Vec<ReportBinaryIndicator>,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

impl BinaryInspection {
    pub(crate) fn from_facts(
        facts: binary_inspector::BinaryInspection,
        high_entropy_sections: Vec<String>,
        capabilities: Vec<BinaryCapability>,
    ) -> Self {
        Self {
            sha256: facts.sha256,
            original_size: facts.original_size,
            inspected_bytes: facts.inspected_bytes,
            format: facts.format.into(),
            kind: facts.kind.into(),
            status: facts.status.into(),
            architectures: facts.architectures,
            entry_point: facts.entry_point,
            little_endian: facts.little_endian,
            is_64_bit: facts.is_64_bit,
            sections: facts.sections.into_iter().map(Into::into).collect(),
            imports: facts.imports.into_iter().map(Into::into).collect(),
            exports: facts.exports,
            dependencies: facts.dependencies,
            runtime_paths: facts.runtime_paths,
            interpreter: facts.interpreter,
            build_id: facts.build_id,
            hardening: facts.hardening.into(),
            overlay_bytes: facts.overlay_bytes,
            certificate_count: facts.certificate_count,
            signature_bytes: facts.signature_bytes,
            signature_validation: facts.signature_validation.map(Into::into),
            entitlement_keys: facts.entitlement_keys,
            packer_markers: facts.packer_markers,
            high_entropy_sections,
            gnu_properties: facts.gnu_properties,
            capabilities,
            indicators: facts.indicators.into_iter().map(Into::into).collect(),
            warnings: facts.warnings,
            truncated: facts.truncated,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBinaryInspectionSource {
    pub name: String,
    pub engine: ReportEngine,
    pub depth: usize,
}

impl From<emulator_core::BinaryInspectionSource> for ReportBinaryInspectionSource {
    fn from(source: emulator_core::BinaryInspectionSource) -> Self {
        Self {
            name: source.name,
            engine: source.engine.into(),
            depth: source.depth,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryInspectionRecord {
    pub inspection: BinaryInspection,
    pub sources: Vec<ReportBinaryInspectionSource>,
}
