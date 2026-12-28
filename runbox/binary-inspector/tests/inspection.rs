use binary_inspector::{
    inspect, probe_format, BinaryFormat, BinaryInspectionLimits, BinaryKind, InspectionStatus,
    SignatureValidationStatus,
};

#[test]
fn probes_supported_magic_without_parsing() {
    assert_eq!(probe_format(b"MZ"), Some(BinaryFormat::Pe));
    assert_eq!(probe_format(b"\x7fELF"), Some(BinaryFormat::Elf));
    assert_eq!(
        probe_format(&[0xcf, 0xfa, 0xed, 0xfe]),
        Some(BinaryFormat::MachO)
    );
    assert_eq!(probe_format(b"plain text"), None);
}

#[test]
fn malformed_recognized_binaries_return_partial_reports() {
    let cases: [(&[u8], BinaryFormat); 3] = [
        (b"MZ-not-a-valid-pe", BinaryFormat::Pe),
        (b"\x7fELF-not-valid", BinaryFormat::Elf),
        (&[0xcf, 0xfa, 0xed, 0xfe], BinaryFormat::MachO),
    ];

    for (bytes, format) in cases {
        let inspection = inspect(bytes, &BinaryInspectionLimits::default()).unwrap();
        assert_eq!(inspection.format, format);
        assert_eq!(inspection.status, InspectionStatus::Partial);
        assert_ne!(inspection.warnings, [] as [std::string::String; 0]);
    }
}

#[test]
fn parses_minimal_elf64_executable() {
    let bytes = minimal_elf64();
    let inspection = inspect(&bytes, &BinaryInspectionLimits::default()).unwrap();

    assert_eq!(inspection.format, BinaryFormat::Elf);
    assert_eq!(inspection.kind, BinaryKind::Executable);
    assert_eq!(inspection.architectures, ["x86_64"]);
    assert_eq!(inspection.entry_point, Some(0x0040_0078));
    assert!(inspection.is_64_bit);
}

#[test]
fn parses_minimal_macho64_executable() {
    let bytes = minimal_macho64();
    let inspection = inspect(&bytes, &BinaryInspectionLimits::default()).unwrap();

    assert_eq!(inspection.format, BinaryFormat::MachO);
    assert_eq!(inspection.kind, BinaryKind::Executable);
    assert_eq!(inspection.architectures, ["x86_64"]);
    assert!(inspection.is_64_bit);
    assert_eq!(
        inspection.signature_validation.unwrap().status,
        SignatureValidationStatus::NotPresent
    );
}

#[test]
fn parses_minimal_pe64_executable() {
    let bytes = minimal_pe64();
    let inspection = inspect(&bytes, &BinaryInspectionLimits::default()).unwrap();

    assert_eq!(inspection.format, BinaryFormat::Pe);
    assert_eq!(inspection.kind, BinaryKind::Executable);
    assert_eq!(inspection.architectures, ["x86_64"]);
    assert_eq!(inspection.entry_point, Some(0x1000));
    assert!(inspection.is_64_bit);
    assert_eq!(inspection.sections[0].name, ".text");
    assert_eq!(
        inspection.signature_validation.unwrap().status,
        SignatureValidationStatus::NotPresent
    );
}

#[test]
fn reports_pe_overlay_entropy_and_packer_markers() {
    let mut bytes = minimal_pe64();
    let section = 0x98 + 0xf0;
    bytes[section..section + 8].copy_from_slice(b"UPX0\0\0\0\0");
    for (index, byte) in bytes[0x200..0x400].iter_mut().enumerate() {
        *byte = u8::try_from(index % 256).unwrap();
    }
    bytes[0x220..0x224].copy_from_slice(b"UPX!");
    bytes.extend_from_slice(b"overlay-data");

    let inspection = inspect(&bytes, &BinaryInspectionLimits::default()).unwrap();

    assert_eq!(inspection.overlay_bytes, b"overlay-data".len());
    assert!(inspection
        .packer_markers
        .iter()
        .any(|marker| marker == "upx"));
    assert!(inspection.high_entropy_sections.is_empty());
    assert!(inspection.sections[0].entropy_milli_bits.unwrap() >= 7_200);
}

#[test]
fn inspection_limits_produce_partial_reports() {
    let mut bytes = minimal_elf64();
    bytes.resize(512, 0);
    let limits = BinaryInspectionLimits {
        max_inspected_bytes: 64,
        ..BinaryInspectionLimits::default()
    };
    let inspection = inspect(&bytes, &limits).unwrap();

    assert_eq!(inspection.status, InspectionStatus::Partial);
    assert!(inspection.truncated);
    assert_eq!(inspection.inspected_bytes, 64);
}

#[test]
fn elf_truncation_counts_the_entries_that_collection_reports() {
    let limits = BinaryInspectionLimits {
        max_imports: 1,
        ..BinaryInspectionLimits::default()
    };
    let inspection = inspect(&dynamic_elf64_importing_system(), &limits).unwrap();
    assert_eq!(inspection.imports.len(), 1);
    assert_eq!(inspection.imports[0].symbol, "system");
    assert!(inspection.capabilities.is_empty());
    assert!(inspection.warnings.is_empty(), "{:?}", inspection.warnings);
    assert_eq!(inspection.status, InspectionStatus::Complete);

    let limits = BinaryInspectionLimits {
        max_sections: 0,
        ..BinaryInspectionLimits::default()
    };
    let inspection = inspect(&minimal_elf64(), &limits).unwrap();
    assert_eq!(
        inspection.sections,
        [] as [binary_inspector::BinarySection; 0]
    );
    assert!(inspection
        .warnings
        .iter()
        .any(|warning| warning == "ELF section list truncated"));
    assert_eq!(inspection.status, InspectionStatus::Partial);
}

#[test]
fn elf_nobits_sections_have_no_file_bytes_and_header_table_is_not_overlay() {
    let bytes = relocatable_elf64_with_bss();
    let inspection = inspect(&bytes, &BinaryInspectionLimits::default()).unwrap();

    assert_eq!(inspection.kind, BinaryKind::Object);
    let bss = inspection
        .sections
        .iter()
        .find(|section| section.name == ".bss")
        .unwrap();
    assert_eq!(bss.virtual_size, 32);
    assert_eq!(bss.file_size, 0);
    assert_eq!(bss.entropy_milli_bits, None);
    assert_eq!(inspection.overlay_bytes, 0);

    let mut appended = bytes;
    appended.extend_from_slice(b"trailing");
    let inspection = inspect(&appended, &BinaryInspectionLimits::default()).unwrap();
    assert_eq!(inspection.overlay_bytes, b"trailing".len());
}

/// ELF64 `ET_REL` object: header, `.shstrtab` data, then a trailing
/// three-entry section-header table (null, `.bss`, `.shstrtab`).
fn relocatable_elf64_with_bss() -> Vec<u8> {
    const SHSTRTAB: &[u8] = b"\0.bss\0.shstrtab\0";
    let names = 64;
    let table = names + SHSTRTAB.len();
    let mut bytes = vec![0_u8; table + 3 * 64];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 1);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 40, table as u64);
    put_u16(&mut bytes, 52, 64);
    put_u16(&mut bytes, 58, 64);
    put_u16(&mut bytes, 60, 3);
    put_u16(&mut bytes, 62, 2);
    bytes[names..table].copy_from_slice(SHSTRTAB);

    let bss = table + 64;
    put_u32(&mut bytes, bss, 1);
    put_u32(&mut bytes, bss + 4, 8);
    put_u64(&mut bytes, bss + 8, 3);
    put_u64(&mut bytes, bss + 24, table as u64);
    put_u64(&mut bytes, bss + 32, 32);
    put_u64(&mut bytes, bss + 48, 8);

    let strtab = table + 128;
    put_u32(&mut bytes, strtab, 6);
    put_u32(&mut bytes, strtab + 4, 3);
    put_u64(&mut bytes, strtab + 24, names as u64);
    put_u64(&mut bytes, strtab + 32, SHSTRTAB.len() as u64);
    put_u64(&mut bytes, strtab + 48, 1);
    bytes
}

/// ELF64 shared object whose dynamic symbol table holds the mandatory null
/// symbol plus one undefined `system` import.
fn dynamic_elf64_importing_system() -> Vec<u8> {
    const DYNSTR: &[u8] = b"\0system\0";
    let (dynstr, dynsym, hash, dynamic) = (176, 184, 232, 256);
    let mut bytes = vec![0_u8; dynamic + 6 * 16];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 3);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 32, 64);
    put_u16(&mut bytes, 52, 64);
    put_u16(&mut bytes, 54, 56);
    put_u16(&mut bytes, 56, 2);
    put_u16(&mut bytes, 58, 64);

    let size = bytes.len() as u64;
    for (header, (kind, offset, length)) in [(1, 0, size), (2, dynamic as u64, 96)]
        .into_iter()
        .enumerate()
    {
        let at = 64 + header * 56;
        put_u32(&mut bytes, at, kind);
        put_u32(&mut bytes, at + 4, 4);
        put_u64(&mut bytes, at + 8, offset);
        put_u64(&mut bytes, at + 16, offset);
        put_u64(&mut bytes, at + 24, offset);
        put_u64(&mut bytes, at + 32, length);
        put_u64(&mut bytes, at + 40, length);
        put_u64(&mut bytes, at + 48, 8);
    }

    bytes[dynstr..dynstr + DYNSTR.len()].copy_from_slice(DYNSTR);
    put_u32(&mut bytes, dynsym + 24, 1);
    bytes[dynsym + 28] = 0x12;
    for (index, value) in [1_u32, 2, 1, 0, 0].into_iter().enumerate() {
        put_u32(&mut bytes, hash + index * 4, value);
    }
    let entries = [
        (4, hash),
        (5, dynstr),
        (6, dynsym),
        (10, DYNSTR.len()),
        (11, 24),
        (0, 0),
    ];
    for (index, (tag, value)) in entries.into_iter().enumerate() {
        put_u64(&mut bytes, dynamic + index * 16, tag);
        put_u64(&mut bytes, dynamic + index * 16 + 8, value as u64);
    }
    bytes
}

fn minimal_elf64() -> Vec<u8> {
    let mut bytes = vec![0_u8; 120];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 2);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0x0040_0078);
    put_u64(&mut bytes, 32, 64);
    put_u16(&mut bytes, 52, 64);
    put_u16(&mut bytes, 54, 56);
    put_u16(&mut bytes, 56, 1);
    put_u16(&mut bytes, 58, 64);
    put_u32(&mut bytes, 64, 1);
    put_u32(&mut bytes, 68, 5);
    put_u64(&mut bytes, 72, 0);
    put_u64(&mut bytes, 80, 0x0040_0000);
    put_u64(&mut bytes, 88, 0x0040_0000);
    put_u64(&mut bytes, 96, 120);
    put_u64(&mut bytes, 104, 120);
    put_u64(&mut bytes, 112, 0x1000);
    bytes
}

#[test]
fn universal_macho_reports_absolute_segment_offsets_per_slice() {
    let slices = [
        (0x0100_0007_u32, 3_u32, 0x1000_usize),
        (0x0100_000c, 0, 0x2000),
    ];
    let mut bytes = vec![0_u8; 0x2000 + 104];
    bytes[0..4].copy_from_slice(&0xcafe_babe_u32.to_be_bytes());
    bytes[4..8].copy_from_slice(&2_u32.to_be_bytes());
    for (index, (cputype, cpusubtype, offset)) in slices.into_iter().enumerate() {
        let slice = macho64_slice_with_segment(cputype, cpusubtype);
        let fields = [
            cputype,
            cpusubtype,
            u32::try_from(offset).unwrap(),
            u32::try_from(slice.len()).unwrap(),
            12,
        ];
        for (field, value) in fields.into_iter().enumerate() {
            let at = 8 + index * 20 + field * 4;
            bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
        }
        bytes[offset..offset + slice.len()].copy_from_slice(&slice);
    }

    let inspection = inspect(&bytes, &BinaryInspectionLimits::default()).unwrap();

    assert_eq!(inspection.format, BinaryFormat::MachOFat);
    assert_eq!(inspection.architectures, ["x86_64", "arm64"]);
    let offsets = inspection
        .sections
        .iter()
        .map(|section| (section.name.as_str(), section.file_offset))
        .collect::<Vec<_>>();
    assert_eq!(offsets, [("__TEXT", 0x1000), ("__TEXT", 0x2000)]);
}

/// Thin 64-bit Mach-O executable with one `__TEXT` segment at inner file
/// offset 0 covering the header and load command.
fn macho64_slice_with_segment(cputype: u32, cpusubtype: u32) -> Vec<u8> {
    let mut bytes = minimal_macho64();
    put_u32(&mut bytes, 4, cputype);
    put_u32(&mut bytes, 8, cpusubtype);
    put_u32(&mut bytes, 16, 1);
    put_u32(&mut bytes, 20, 72);
    bytes.resize(32 + 72, 0);
    put_u32(&mut bytes, 32, 0x19);
    put_u32(&mut bytes, 36, 72);
    bytes[40..46].copy_from_slice(b"__TEXT");
    put_u64(&mut bytes, 64, 0x1000);
    put_u64(&mut bytes, 72, 0);
    put_u64(&mut bytes, 80, 104);
    put_u32(&mut bytes, 88, 5);
    put_u32(&mut bytes, 92, 5);
    bytes
}

fn minimal_macho64() -> Vec<u8> {
    let mut bytes = vec![0_u8; 32];
    bytes[0..4].copy_from_slice(&0xfeed_facf_u32.to_le_bytes());
    put_u32(&mut bytes, 4, 0x0100_0007);
    put_u32(&mut bytes, 8, 3);
    put_u32(&mut bytes, 12, 2);
    put_u32(&mut bytes, 16, 0);
    put_u32(&mut bytes, 20, 0);
    put_u32(&mut bytes, 24, 0x0020_0000);
    bytes
}

fn minimal_pe64() -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x400];
    bytes[0..2].copy_from_slice(b"MZ");
    put_u32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut bytes, 0x84, 0x8664);
    put_u16(&mut bytes, 0x86, 1);
    put_u16(&mut bytes, 0x94, 0xf0);
    put_u16(&mut bytes, 0x96, 0x22);

    let optional = 0x98;
    put_u16(&mut bytes, optional, 0x20b);
    put_u32(&mut bytes, optional + 4, 0x200);
    put_u32(&mut bytes, optional + 16, 0x1000);
    put_u32(&mut bytes, optional + 20, 0x1000);
    put_u64(&mut bytes, optional + 24, 0x1_4000_0000);
    put_u32(&mut bytes, optional + 32, 0x1000);
    put_u32(&mut bytes, optional + 36, 0x200);
    put_u16(&mut bytes, optional + 40, 6);
    put_u16(&mut bytes, optional + 48, 6);
    put_u32(&mut bytes, optional + 56, 0x2000);
    put_u32(&mut bytes, optional + 60, 0x200);
    put_u16(&mut bytes, optional + 68, 3);
    put_u16(&mut bytes, optional + 70, 0x160);
    put_u64(&mut bytes, optional + 72, 0x10_0000);
    put_u64(&mut bytes, optional + 80, 0x1000);
    put_u64(&mut bytes, optional + 88, 0x10_0000);
    put_u64(&mut bytes, optional + 96, 0x1000);
    put_u32(&mut bytes, optional + 108, 16);

    let section = optional + 0xf0;
    bytes[section..section + 5].copy_from_slice(b".text");
    put_u32(&mut bytes, section + 8, 1);
    put_u32(&mut bytes, section + 12, 0x1000);
    put_u32(&mut bytes, section + 16, 0x200);
    put_u32(&mut bytes, section + 20, 0x200);
    put_u32(&mut bytes, section + 36, 0x6000_0020);
    bytes[0x200] = 0xc3;
    bytes
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
