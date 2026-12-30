use super::*;

fn minimal_elf64() -> Vec<u8> {
    let mut bytes = vec![0_u8; 120];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x0040_0078_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x0040_0000_u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&0x0040_0000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&120_u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&120_u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes
}

#[test]
fn virtual_host_records_but_does_not_execute_network_intents() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.network_intent(NetworkIntent {
        method: "GET".into(),
        url: "https://example.invalid/payload".into(),
        origin: "unit test".into(),
        depth: 0,
    });

    let snapshot = host.snapshot();
    assert_eq!(snapshot.observables.len(), 2);
    assert_eq!(snapshot.trace[0].kind, EventKind::NetworkIntent);
    assert_eq!(snapshot.network_activity.len(), 1);
    assert_eq!(
        snapshot.network_activity[0].outcome,
        NetworkOutcome::Blocked
    );
}

#[test]
fn aggregate_retention_limits_bound_host_state() {
    let limits = AnalysisLimits {
        max_artifact_bytes: 8,
        max_artifacts: 1,
        max_total_artifact_bytes: 4,
        max_virtual_files: 4,
        max_total_virtual_file_bytes: 5,
        max_trace_events: 1,
        max_observables: 1,
        max_warnings: 4,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::new(limits);

    host.add_artifact(
        ArtifactKind::DecodedText,
        "first",
        "text/plain",
        b"abcdefgh",
        0,
    );
    host.add_artifact(
        ArtifactKind::DecodedText,
        "second",
        "text/plain",
        b"ignored",
        0,
    );
    host.add_virtual_file(r"C:\one.bin", b"1234").unwrap();
    assert!(matches!(
        host.add_virtual_file(r"C:\two.bin", b"5678"),
        Err(HostError::DiskFull)
    ));
    host.add_observable(Observable {
        kind: ObservableKind::Domain,
        value: "one.invalid".into(),
        source: "test".into(),
        depth: 0,
    });
    host.add_observable(Observable {
        kind: ObservableKind::Domain,
        value: "two.invalid".into(),
        source: "test".into(),
        depth: 0,
    });

    let snapshot = host.snapshot();
    assert_eq!(snapshot.artifacts.len(), 1);
    assert_eq!(snapshot.artifacts[0].text.as_deref(), Some("abcd"));
    assert!(snapshot.artifacts[0].truncated);
    assert_eq!(
        snapshot
            .virtual_files
            .iter()
            .map(|file| file.size)
            .sum::<usize>(),
        4
    );
    assert_eq!(snapshot.trace.len(), 1);
    assert_eq!(snapshot.observables.len(), 1);
    assert!(snapshot.limits_reached >= 3);
    assert_ne!(snapshot.warnings, [] as [std::string::String; 0]);
}

#[test]
fn artifacts_keep_complete_binary_bytes_when_previews_are_limited() {
    let limits = AnalysisLimits {
        max_artifact_bytes: 3,
        max_total_artifact_bytes: 3,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::new(limits);
    let bytes = [0, 0xff, 2, 3, 4, 5];
    let id = host.add_artifact(
        ArtifactKind::Binary,
        "binary",
        "application/octet-stream",
        &bytes,
        0,
    );

    assert_eq!(host.artifact_content(id).unwrap(), Some(bytes.to_vec()));
    assert_eq!(
        host.artifact_content_range(id, 2, 3).unwrap(),
        Some(vec![2, 3, 4])
    );
    assert_eq!(host.artifact_content(0).unwrap(), None);
    assert_eq!(host.artifact_content(id + 1).unwrap(), None);
    let snapshot = host.snapshot();
    assert!(snapshot.artifacts[0].truncated);
    assert!(snapshot.artifacts[0].text.is_none());
}

#[test]
fn artifact_content_is_compressed_and_queryable_across_chunks() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let bytes = vec![0x80; content::CHUNK_SIZE * 2 + 5];
    let id = host.add_artifact(
        ArtifactKind::Binary,
        "large.bin",
        "application/octet-stream",
        &bytes,
        0,
    );

    assert!(host.evidence.stored_bytes() < bytes.len());
    assert_eq!(host.artifact_content(id).unwrap(), Some(bytes.clone()));
    assert_eq!(
        host.artifact_content_range(id, content::CHUNK_SIZE - 2, 5)
            .unwrap(),
        Some(bytes[content::CHUNK_SIZE - 2..content::CHUNK_SIZE + 3].to_vec())
    );
    assert_eq!(host.clone().artifact_content(id).unwrap(), Some(bytes));
}

#[test]
fn artifact_that_fills_evidence_budget_is_retained_before_execution_stops() {
    for limit in [3, 4] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_total_evidence_bytes: limit,
            ..AnalysisLimits::default()
        });
        let id = host.add_artifact(ArtifactKind::DecodedText, "first", "text/plain", b"abcd", 0);
        assert_eq!(host.artifact_content(id).unwrap(), Some(b"abcd".to_vec()));
        assert!(matches!(
            host.check_analysis_limit(),
            Err(HostError::EvidenceLimit)
        ));
        assert!(matches!(
            host.consume_step(Engine::Runbox, 0, "continuing"),
            Err(HostError::EvidenceLimit)
        ));
        assert_eq!(
            host.add_artifact(ArtifactKind::Binary, "later", "", b"x", 0),
            0
        );
        assert_eq!(host.snapshot().artifacts.len(), 1);
        assert_eq!(host.snapshot().limits_reached, 1);
    }
}

#[test]
fn zero_evidence_budget_stops_before_emulation() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 0,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "starting"),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(host.snapshot().limits_reached, 1);
}

#[test]
fn deleting_files_frees_capacity_and_retains_each_complete_version() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_virtual_file_bytes: 4,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\test.bin", b"abcd").unwrap();
    assert!(host.remove_virtual_file(r"C:\test.bin"));
    assert!(host.virtual_file(r"C:\test.bin").is_none());
    host.add_virtual_file(r"C:\test.bin", &[0, 0xff, 2, 3])
        .unwrap();
    assert!(host.remove_virtual_file(r"C:\test.bin"));

    assert_eq!(host.deleted_files().len(), 2);
    assert_eq!(host.deleted_files()[0].path, r"c:\test.bin");
    assert_eq!(host.deleted_files()[0].size, 4);
    assert_eq!(
        host.deleted_file_content(1).unwrap(),
        Some(b"abcd".to_vec())
    );
    assert_eq!(
        host.deleted_file_content(2).unwrap(),
        Some(vec![0, 0xff, 2, 3])
    );
    assert_eq!(
        host.deleted_file_content_range(2, 1, 2).unwrap(),
        Some(vec![0xff, 2])
    );
    assert_eq!(host.deleted_file_content(0).unwrap(), None);
    assert_eq!(host.deleted_file_content(3).unwrap(), None);
}

#[test]
fn recursive_delete_retains_triggering_file_and_stops_before_later_files() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/dir/a", b"aa").unwrap();
    host.add_virtual_file("/tmp/dir/b", b"bbbb").unwrap();
    host.add_virtual_file("/tmp/dir/c", b"ccc").unwrap();
    host.add_virtual_file("/tmp/dir-sibling/d", b"d").unwrap();

    assert!(!host.remove_virtual_directory("/tmp/dir", true));
    assert_eq!(host.deleted_files().len(), 2);
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"aa".to_vec()));
    assert_eq!(
        host.deleted_file_content(2).unwrap(),
        Some(b"bbbb".to_vec())
    );
    assert!(host.virtual_file("/tmp/dir/a").is_none());
    assert!(host.virtual_file("/tmp/dir/b").is_none());
    assert_eq!(host.virtual_file("/tmp/dir/c"), Some(b"ccc".as_slice()));
    assert_eq!(
        host.virtual_file("/tmp/dir-sibling/d"),
        Some(b"d".as_slice())
    );
    assert!(host.directory_exists("/tmp/dir"));
    assert!(matches!(
        host.check_analysis_limit(),
        Err(HostError::EvidenceLimit)
    ));
}

#[test]
fn artifacts_and_deleted_files_share_the_logical_evidence_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 5,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\test.bin", b"bbbb").unwrap();
    let id = host.add_artifact(ArtifactKind::Binary, "decoded", "", b"aa", 0);
    assert!(host.remove_virtual_file(r"C:\test.bin"));

    assert_eq!(host.artifact_content(id).unwrap(), Some(b"aa".to_vec()));
    assert_eq!(
        host.deleted_file_content(1).unwrap(),
        Some(b"bbbb".to_vec())
    );
    assert!(matches!(
        host.check_analysis_limit(),
        Err(HostError::EvidenceLimit)
    ));
}

#[test]
fn binary_inspection_uses_original_bytes_and_caches_by_hash() {
    let bytes = minimal_elf64();
    let limits = AnalysisLimits {
        max_artifact_bytes: bytes.len(),
        max_total_virtual_file_bytes: bytes.len() * 2,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::linux(limits);

    host.add_virtual_file("/tmp/payload", &bytes).unwrap();
    host.add_virtual_file("/tmp/copy", &bytes).unwrap();

    let snapshot = host.snapshot();
    assert_eq!(snapshot.binary_inspections.len(), 1);
    assert_eq!(snapshot.binary_inspections[0].inspection.original_size, 120);
    assert_eq!(
        snapshot.binary_inspections[0].inspection.inspected_bytes,
        120
    );
    assert_eq!(snapshot.binary_inspections[0].sources.len(), 2);
    assert_eq!(
        snapshot
            .virtual_files
            .iter()
            .find(|file| file.path == "/tmp/payload")
            .map(|file| file.size),
        Some(bytes.len())
    );
    let expected_sha256 = sha256_hex(&bytes);
    assert!(snapshot
        .virtual_files
        .iter()
        .all(|file| file.binary_inspection_sha256.as_deref() == Some(expected_sha256.as_str())));
}

#[test]
fn binary_inspection_tracks_prefix_across_file_mutations() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = "/tmp/payload";
    host.add_virtual_file(path, b"x").unwrap();
    assert_eq!(host.inspect_virtual_binary(path, Engine::Runbox, 0), None);

    host.add_virtual_file(path, b"M").unwrap();
    host.write_file(path, b"Z", true, Engine::Runbox, 0)
        .unwrap();
    assert!(host
        .inspect_virtual_binary(path, Engine::Runbox, 0)
        .is_some());

    let writer = host.open_virtual_file_write(path, false).unwrap().unwrap();
    assert!(host.seek_virtual_file_write_handle(writer, 0));
    assert!(host.write_virtual_file_handle(writer, b"no").unwrap());
    assert_eq!(host.inspect_virtual_binary(path, Engine::Runbox, 0), None);
    assert!(host.seek_virtual_file_write_handle(writer, 0));
    assert!(host.write_virtual_file_handle(writer, b"\x7fELF").unwrap());
    assert!(host
        .move_file(path, "/tmp/moved", Engine::Runbox, 0)
        .unwrap());
    assert!(host
        .inspect_virtual_binary("/tmp/moved", Engine::Runbox, 0)
        .is_some());
    assert!(host.close_virtual_file_write_handle(writer));
}

#[test]
fn move_to_script_extension_inspects_complete_content() {
    let bytes = include_bytes!("../../script-signature-inspector/tests/fixtures/valid-ascii.ps1");
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source.tmp", bytes).unwrap();
    assert!(host.snapshot().script_signatures.is_empty());
    assert!(host
        .move_file("/tmp/source.tmp", "/tmp/script.ps1", Engine::Runbox, 0)
        .unwrap());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.script_signatures.len(), 1);
    assert_eq!(host.virtual_file("/tmp/script.ps1"), Some(bytes.as_slice()));
    assert!(snapshot.virtual_files.iter().any(|file| {
        file.path == "/tmp/script.ps1"
            && file.script_signature_sha256.as_deref() == Some(sha256_hex(bytes).as_str())
    }));
}

#[test]
fn script_signature_inspection_uses_original_bytes_and_caches_by_hash() {
    let bytes = include_bytes!("../../script-signature-inspector/tests/fixtures/valid-ascii.ps1");
    let limits = AnalysisLimits {
        max_artifact_bytes: bytes.len(),
        max_total_virtual_file_bytes: bytes.len() * 2,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::new(limits);

    host.add_virtual_file(r"C:\Temp\signed.ps1", bytes).unwrap();
    host.add_virtual_file(r"C:\Temp\copy.ps1", bytes).unwrap();

    let snapshot = host.snapshot();
    assert_eq!(snapshot.script_signatures.len(), 1);
    assert_eq!(
        snapshot.script_signatures[0].inspection.status,
        ScriptSignatureStatus::CryptographicallyValid
    );
    assert_eq!(snapshot.script_signatures[0].sources.len(), 2);
    let expected_sha256 = sha256_hex(bytes);
    assert!(snapshot
        .virtual_files
        .iter()
        .all(|file| file.script_signature_sha256.as_deref() == Some(expected_sha256.as_str())));
}

#[test]
fn malformed_binary_magic_is_retained_as_partial_inspection() {
    let mut host = VirtualHost::new(AnalysisLimits::default());

    host.add_virtual_file(r"C:\Temp\broken.exe", b"MZ-broken")
        .unwrap();

    let snapshot = host.snapshot();
    assert_eq!(snapshot.binary_inspections.len(), 1);
    assert_eq!(
        snapshot.binary_inspections[0].inspection.status,
        InspectionStatus::Partial
    );
    assert_ne!(
        snapshot.binary_inspections[0].inspection.warnings,
        [] as [std::string::String; 0]
    );
}

#[test]
fn virtual_host_uses_windows_11_environment_defaults() {
    let host = VirtualHost::new(AnalysisLimits::default());

    assert_eq!(host.environment("OS"), Some("Windows_NT"));
    assert_eq!(host.environment("COMPUTERNAME"), Some("ANALYSIS-HOST"));
    assert_eq!(host.environment("USERNAME"), Some("analysis"));
    assert_eq!(host.environment("USERDOMAIN"), Some("ANALYSIS"));
    assert_eq!(host.environment("PROCESSOR_ARCHITECTURE"), Some("AMD64"));
    assert_eq!(host.environment("ProgramFiles"), Some(r"C:\Program Files"));
    assert_eq!(
        host.environment("LOCALAPPDATA"),
        Some(r"C:\Users\analysis\AppData\Local")
    );
    assert!(host
        .environment("PATH")
        .is_some_and(|path| path.contains("WindowsPowerShell")));
    assert!(host.environment_entries().len() >= 35);
    assert!(host.directory_exists(r"C:\Users\analysis\Desktop"));
    assert!(host.is_executable(r"C:\Windows\System32\cmd.exe"));
    assert!(host.is_executable(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
    assert!(host.snapshot().virtual_files.is_empty());
    assert!(host.snapshot().virtual_directories.is_empty());
}

#[test]
fn virtual_host_supports_macos_paths_and_case_sensitive_environment() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());

    assert_eq!(host.platform(), HostPlatform::MacOs);
    assert_eq!(host.environment("HOME"), Some("/Users/analysis"));
    assert_eq!(host.environment("home"), None);
    assert!(host.directory_exists("/Users/analysis/Downloads"));
    assert!(host.is_executable("/bin/bash"));
    host.add_virtual_file("/Users/analysis/Test.sh", b"echo safe")
        .unwrap();
    assert_eq!(
        host.virtual_file("/Users/analysis/Test.sh"),
        Some(&b"echo safe"[..])
    );
    assert!(host.virtual_file("/users/analysis/test.sh").is_none());
}

#[test]
fn virtual_host_supports_linux_paths_environment_and_executables() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());

    assert_eq!(host.platform(), HostPlatform::Linux);
    assert_eq!(host.environment("HOME"), Some("/home/analysis"));
    assert_eq!(host.environment("home"), None);
    assert!(host.directory_exists("/etc/systemd/system"));
    assert!(host.directory_exists("/home/analysis/.config/systemd/user"));
    assert!(host.is_executable("/bin/bash"));
    assert!(host.is_executable("/usr/bin/systemctl"));
    assert!(host
        .virtual_file("/etc/os-release")
        .is_some_and(|bytes| bytes.starts_with(b"NAME=\"Analysis Linux\"")));
    host.add_virtual_file("/etc/systemd/system/example.service", b"[Service]\n")
        .unwrap();
    assert_eq!(
        host.virtual_file("/etc/systemd/system/example.service"),
        Some(&b"[Service]\n"[..])
    );
}

#[test]
fn posix_normalization_preserves_unresolved_parents() {
    for (input, expected) in [
        ("../../a/../b", "../../b"),
        ("a/../../b", "../b"),
        ("/../../a", "/a"),
        ("a/..", "."),
        ("/a/..", "/"),
    ] {
        assert_eq!(normalize_posix_path(input), expected, "{input}");
    }
}

#[test]
fn posix_paths_preserve_spaces_quotes_and_backslashes() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/file", b"parent").unwrap();
        for path in ["/tmp/ name ", "/tmp/\"name\"", "/tmp/file\\child"] {
            host.add_virtual_file(path, b"data").unwrap();
            assert_eq!(host.virtual_file(path), Some(&b"data"[..]), "{path}");
        }
        assert_eq!(host.virtual_file("/tmp/name"), None);
        assert_eq!(host.virtual_file("/tmp/file/child"), None);
    }
}

#[test]
fn posix_relative_paths_round_trip_through_create_list_and_remove() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        let engine = Engine::Bash;

        host.write_file("notes/./day/a.txt", b"one", false, engine, 0)
            .unwrap();
        host.create_directory("notes/new", engine, 0).unwrap();
        assert!(host.directory_exists("notes"), "{platform:?}");
        assert!(host.directory_exists("./notes/day"), "{platform:?}");
        assert!(host.directory_exists("notes/new"), "{platform:?}");
        assert!(!host.directory_exists("/notes"), "{platform:?}");
        let directories = host.list_directories("notes/", engine, 0);
        assert!(
            ["notes/day", "notes/new"]
                .iter()
                .all(|expected| directories.iter().any(|path| path == expected)),
            "{platform:?}: {directories:?}"
        );
        assert!(directories.iter().all(|path| !path.starts_with('/')));
        assert_eq!(
            host.list_files("notes/day/", engine, 0),
            ["notes/day/a.txt"]
        );

        host.write_file("../shared/b.txt", b"two", false, engine, 0)
            .unwrap();
        assert_eq!(
            host.list_files("../shared/", engine, 0),
            ["../shared/b.txt"]
        );
        assert!(host.directory_exists("../shared"), "{platform:?}");
        assert!(host.virtual_file("shared/b.txt").is_none(), "{platform:?}");
        assert!(host.delete_directory("../shared", true, engine, 0));
        assert_eq!(
            host.list_files("../shared/", engine, 0),
            [] as [std::string::String; 0]
        );

        assert!(!host.delete_directory("notes", false, engine, 0));
        assert!(
            host.delete_directory("notes", true, engine, 0),
            "{platform:?}"
        );
        assert_eq!(
            host.list_files("notes/", engine, 0),
            [] as [std::string::String; 0]
        );
        assert_eq!(
            host.list_directories("notes", engine, 0),
            [] as [std::string::String; 0]
        );
        assert!(!host.directory_exists("notes/day"));
    }
}

#[test]
fn listings_preserve_raw_prefix_matches_and_order() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    for path in ["/tmp/tree/a/file", "/tmp/tree/ab/file", "/tmp/tree/b/file"] {
        host.add_virtual_file(path, b"x").unwrap();
    }
    assert_eq!(
        host.list_files("/tmp/tree/a", Engine::Runbox, 0),
        ["/tmp/tree/a/file", "/tmp/tree/ab/file"]
    );
    assert_eq!(
        host.list_directories("/tmp/tree/a", Engine::Runbox, 0),
        ["/tmp/tree/a", "/tmp/tree/ab"]
    );
    assert!(host
        .list_files("/tmp/tree/aa", Engine::Runbox, 0)
        .is_empty());
    assert!(host
        .list_directories("/tmp/tree/z", Engine::Runbox, 0)
        .is_empty());
}

#[test]
fn virtual_environment_mutation_api_adds_and_removes_entries() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Tools").unwrap();
    host.add_virtual_file(r"C:\Tools\config.txt", b"safe")
        .unwrap();
    host.add_virtual_executable(r"C:\Tools\tool.exe").unwrap();
    host.set_environment_variable("TOOL_HOME", r"C:\Tools");
    host.set_registry_value(r"HKCU\Software\Example\Path", r"C:\Tools");

    assert_eq!(
        host.virtual_file(r"C:\Tools\config.txt"),
        Some(&b"safe"[..])
    );
    assert!(host
        .virtual_directory_paths()
        .contains(&r"c:\tools".to_owned()));
    assert!(host
        .virtual_executable_paths()
        .contains(&r"c:\tools\tool.exe".to_owned()));
    assert_eq!(host.environment_variable("tool_home"), Some(r"C:\Tools"));
    assert_eq!(
        host.registry_value(r"HKCU\Software\Example\Path"),
        Some(r"C:\Tools")
    );

    assert!(host.remove_virtual_executable(r"C:\Tools\tool.exe"));
    assert!(host.remove_virtual_file(r"C:\Tools\config.txt"));
    assert!(host.remove_virtual_directory(r"C:\Tools", false));
    assert!(host.remove_environment_variable("TOOL_HOME"));
    assert_eq!(
        host.remove_registry_value(r"HKCU\Software\Example\Path", false),
        1
    );
}

#[test]
fn enabled_network_rejects_private_destinations() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_policy(NetworkPolicy::public_http());
    let response = host.network_request(NetworkIntent {
        method: "GET".into(),
        url: "http://127.0.0.1/private".into(),
        origin: "unit test".into(),
        depth: 0,
    });

    assert!(response.is_none());
    let snapshot = host.snapshot();
    assert!(snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Unsupported
            && event.message.contains("destination is not public")));
    assert_eq!(snapshot.network_activity[0].outcome, NetworkOutcome::Failed);
    assert!(snapshot.network_activity[0]
        .error
        .as_deref()
        .is_some_and(|error| error.contains("destination is not public")));
}

#[test]
fn exact_network_fixtures_override_enabled_network() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_network_policy(NetworkPolicy::public_http());
    host.register_network_response(
        "GET",
        "http://127.0.0.1/fixture",
        NetworkResponse::text("fixture"),
    );

    let response = host.network_request(NetworkIntent {
        method: "GET".into(),
        url: "http://127.0.0.1/fixture".into(),
        origin: "unit test".into(),
        depth: 0,
    });

    assert_eq!(response, Some(NetworkResponse::text("fixture")));
    let activity = &host.snapshot().network_activity[0];
    assert_eq!(activity.outcome, NetworkOutcome::Fixture);
    assert_eq!(activity.status, Some(200));
    assert_eq!(activity.response_bytes, Some(7));
}

#[test]
fn file_accounting_and_digests_follow_every_mutation() {
    fn check(host: &VirtualHost) {
        let retained: Vec<_> = host.files.values().filter(|file| !file.baseline).collect();
        assert_eq!(host.retained_file_count, retained.len());
        assert_eq!(host.file_paths_by_id.len(), host.file_links_by_id.len());
        for (path, file) in &host.files {
            assert!(host.file_links_by_id[&file.id].contains(path));
            assert_eq!(host.file_ids_by_path.get(path), Some(&file.id));
            assert_eq!(host.files[&host.file_paths_by_id[&file.id]].id, file.id);
        }
        assert_eq!(
            host.file_ids_by_path.len(),
            host.file_links_by_id.values().map(BTreeSet::len).sum()
        );
        for (file_id, paths) in &host.file_links_by_id {
            assert!(!paths.is_empty());
            assert_eq!(
                paths
                    .iter()
                    .filter(|path| host.file_ids_by_path[*path] == *file_id)
                    .count(),
                paths.len()
            );
        }
        assert_eq!(
            host.retained_file_bytes,
            retained
                .iter()
                .map(|file| file.content.len())
                .sum::<usize>()
        );
        assert_eq!(
            host.virtual_volume().used_bytes,
            host.files
                .values()
                .map(|file| u64::try_from(file.content.len()).unwrap())
                .sum::<u64>()
        );
        for file in host.files.values() {
            assert_eq!(file.sha256(), sha256_hex(&file.content.read().unwrap()));
        }
    }

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_artifact_bytes: 256,
        ..AnalysisLimits::default()
    });
    check(&host);
    host.add_virtual_file("/tmp/work/a", b"first").unwrap();
    host.write_file("/tmp/work/a", b"second", true, Engine::Bash, 0)
        .unwrap();
    host.add_virtual_executable("/tmp/work/a").unwrap();
    host.add_virtual_executable("/etc/os-release").unwrap();
    check(&host);

    let mut cloned = host.clone();
    host.add_virtual_file("/tmp/work/a", b"replacement")
        .unwrap();
    assert!(host.add_virtual_file("/tmp/work/a", &[0; 257]).is_err());
    check(&host);
    check(&cloned);
    assert!(host.remove_virtual_directory("/tmp/work", true));
    assert!(host.remove_virtual_file("/etc/os-release"));
    assert!(cloned.remove_virtual_file("/tmp/work/a"));
    check(&host);
    check(&cloned);
}

#[test]
fn each_inspectable_append_keeps_its_own_evidence() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let script = r"C:\Temp\sample.ps1";
    host.add_virtual_file(script, b"Write-Output 1").unwrap();
    host.write_file(script, b"\n", true, Engine::Runbox, 0)
        .unwrap();

    let binary = r"C:\Temp\sample.bin";
    let elf = minimal_elf64();
    host.add_virtual_file(binary, &elf).unwrap();
    host.write_file(binary, b"x", true, Engine::Runbox, 0)
        .unwrap();

    let snapshot = host.snapshot();
    assert_eq!(snapshot.script_signatures.len(), 2);
    assert_eq!(snapshot.binary_inspections.len(), 2);
    let script_file = snapshot
        .virtual_files
        .iter()
        .find(|file| file.path.ends_with("sample.ps1"))
        .unwrap();
    assert_eq!(
        script_file.script_signature_sha256.as_deref(),
        Some(sha256_hex(b"Write-Output 1\n").as_str())
    );
    let binary_file = snapshot
        .virtual_files
        .iter()
        .find(|file| file.path.ends_with("sample.bin"))
        .unwrap();
    let mut appended = elf;
    appended.push(b'x');
    assert_eq!(
        binary_file.binary_inspection_sha256.as_deref(),
        Some(sha256_hex(&appended).as_str())
    );
}

#[test]
fn oversized_virtual_file_appends_and_replacements_preserve_existing_content() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 5,
        max_total_virtual_file_bytes: 10,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\one.txt", b"1234").unwrap();
    let before = host.snapshot();
    assert!(matches!(
        host.write_file(r"C:\one.txt", b"56", true, Engine::Cmd, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(b"1234".as_slice()));
    assert!(matches!(
        host.add_virtual_file(r"C:\one.txt", b"abcdef"),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(b"1234".as_slice()));
    let after = host.snapshot();
    assert_eq!(
        after.virtual_files[0].sha256,
        before.virtual_files[0].sha256
    );
    assert_eq!(after.limits_reached, before.limits_reached + 2);
    assert_eq!(
        after
            .trace
            .iter()
            .filter(|event| event.kind == EventKind::FileWrite)
            .count(),
        before
            .trace
            .iter()
            .filter(|event| event.kind == EventKind::FileWrite)
            .count()
    );
    host.write_file(r"C:\one.txt", b"5", true, Engine::Cmd, 0)
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\one.txt"), Some(b"12345".as_slice()));
    assert!(!host.snapshot().virtual_files[0].truncated);
}

#[test]
fn oversized_virtual_file_creation_preserves_aggregate_budget_and_baselines() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_artifact_bytes: 5,
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    let baseline = host.virtual_file("/etc/os-release").unwrap().to_vec();
    host.add_virtual_file("/tmp/one", b"1234").unwrap();
    assert!(matches!(
        host.add_virtual_file("/new-dir/two", b"567"),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file("/new-dir/two"), None);
    assert!(!host.directory_exists("/new-dir"));
    assert!(matches!(
        host.add_virtual_file("/etc/os-release", b"123456"),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.virtual_file("/etc/os-release"),
        Some(baseline.as_slice())
    );
    host.add_virtual_file("/tmp/one", b"12").unwrap();
    host.add_virtual_file("/new-dir/two", b"567").unwrap();
    assert_eq!(host.virtual_file("/new-dir/two"), Some(b"567".as_slice()));
    assert!(host.remove_virtual_file("/tmp/one"));
    host.add_virtual_file("/third", b"123").unwrap();
}

#[test]
fn baseline_promotion_counts_existing_bytes_against_the_budget() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_virtual_file_bytes: 5,
        ..AnalysisLimits::default()
    });
    let host_api: &mut dyn Host = &mut host;
    assert!(matches!(
        host_api.write_file("/etc/os-release", b"x", true, Engine::Bash, 0),
        Err(HostError::DiskFull)
    ));
    assert!(matches!(
        host_api.register_executable("/etc/os-release", Engine::Bash, 0),
        Err(HostError::DiskFull)
    ));
    let snapshot = host.snapshot();
    assert!(snapshot.virtual_files.is_empty());
    assert!(snapshot.trace.iter().any(|event| {
        event.kind == EventKind::LimitReached
            && event
                .message
                .contains("exceeds the remaining virtual file budget")
    }));

    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let original = host.snapshot();
    let host_api: &mut dyn Host = &mut host;
    let baseline = host_api
        .read_file("/etc/os-release", Engine::Bash, 0)
        .unwrap();
    host_api
        .write_file("/etc/os-release", b"x", true, Engine::Bash, 0)
        .unwrap();
    let snapshot = host.snapshot();
    assert!(original.virtual_files.is_empty());
    assert_eq!(snapshot.virtual_files.len(), 1);
    assert_eq!(snapshot.virtual_files[0].size, baseline.len() + 1);
    assert!(!snapshot.virtual_files[0].truncated);
}

#[test]
fn full_trace_does_not_attach_network_metadata_to_earlier_events() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_trace_events: 1,
        ..AnalysisLimits::default()
    });
    host.register_network_response(
        "GET",
        "https://example.invalid/payload",
        NetworkResponse::text("ok"),
    );
    let host_api: &mut dyn Host = &mut host;
    host_api.emit(TraceEvent::new(0, Engine::Cmd, EventKind::Input, "input"));
    let retained = host.snapshot().trace;
    let host_api: &mut dyn Host = &mut host;
    let response = host_api.network_request(NetworkIntent {
        method: "GET".into(),
        url: "https://example.invalid/payload".into(),
        origin: "unit test".into(),
        depth: 1,
    });

    assert_eq!(response, Some(NetworkResponse::text("ok")));
    let snapshot = host.snapshot();
    assert_eq!(snapshot.trace.len(), 1);
    assert_eq!(snapshot.trace[0].message, retained[0].message);
    assert_eq!(snapshot.trace[0].data, retained[0].data);
    assert_eq!(snapshot.network_activity[0].status, Some(200));
    assert_eq!(snapshot.network_activity[0].response_bytes, Some(2));
}

#[test]
fn event_log_retains_recent_observations_without_changing_report_trace() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_trace_events: 2,
        ..AnalysisLimits::default()
    });
    for message in ["one", "two", "three"] {
        host.emit(TraceEvent::new(
            0,
            Engine::Runbox,
            EventKind::Command,
            message,
        ));
    }
    let page = host
        .event_log()
        .read(event_log::EventCursor::default(), 10)
        .unwrap();
    assert_eq!(page.missed, 1);
    assert_eq!(
        page.events
            .iter()
            .map(|event| event.message.as_str())
            .collect::<Vec<_>>(),
        ["two", "three"]
    );
    assert_eq!(
        host.trace_events()
            .iter()
            .map(|event| event.message.as_str())
            .collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert_eq!(host.snapshot().limits_reached, 1);
}

#[test]
fn host_subscribers_receive_observations_even_when_retention_is_disabled() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_trace_events: 0,
        max_event_subscribers: 1,
        max_event_subscriber_queue: 1,
        ..AnalysisLimits::default()
    });
    let subscriber = host.event_log_mut().subscribe(1).unwrap();
    host.emit(TraceEvent::new(
        0,
        Engine::Runbox,
        EventKind::Command,
        "one",
    ));
    assert_eq!(subscriber.try_recv().unwrap().message, "one");
    assert!(host.trace_events().is_empty());
    assert_eq!(
        host.event_log()
            .read(event_log::EventCursor::default(), 10)
            .unwrap()
            .missed,
        1
    );
}

#[test]
fn execution_steps_reset_for_each_outer_scope_but_share_the_session_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_steps: 3,
        max_execution_steps: Some(2),
        ..AnalysisLimits::default()
    });
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "test").unwrap();
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "nested").unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "nested"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "outer"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "next execution")
        .unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "session"),
        Err(HostError::StepLimit)
    ));
    host.end_execution();
    assert_eq!(host.snapshot().steps_used, 3);
}

#[test]
fn virtual_host_returns_cloned_registered_network_responses() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let response = NetworkResponse {
        status: 200,
        headers: BTreeMap::from([("content-type".into(), "text/plain".into())]),
        body: b"fixture body".to_vec(),
    };
    host.register_network_response("GET", "https://example.invalid/payload", response.clone());

    let intent = NetworkIntent {
        method: "GET".into(),
        url: "https://example.invalid/payload".into(),
        origin: "unit test".into(),
        depth: 2,
    };
    let host_api: &mut dyn Host = &mut host;
    let mut first = host_api.network_request(intent.clone()).unwrap();
    first.body.clear();
    assert_eq!(host_api.network_request(intent), Some(response));

    let snapshot = host.snapshot();
    assert_eq!(snapshot.trace.len(), 2);
    assert!(snapshot
        .trace
        .iter()
        .all(|event| event.kind == EventKind::NetworkIntent));
    assert_eq!(snapshot.trace[0].data["method"], "GET");
    assert_eq!(
        snapshot.trace[0].data["url"],
        "https://example.invalid/payload"
    );
    assert_eq!(snapshot.trace[0].data["response_status"], "200");
    let observations = host
        .event_log()
        .read(event_log::EventCursor::default(), 10)
        .unwrap();
    assert_eq!(observations.events.len(), 2);
    assert!(!observations.events[0].data.contains_key("response_status"));
    assert_eq!(snapshot.observables.len(), 2);
}

#[test]
fn virtual_host_requires_an_exact_method_and_url_fixture_match() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.clear_default_network_response();
    host.register_network_response(
        "GET",
        "https://example.invalid/payload",
        NetworkResponse {
            status: 204,
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
    );

    assert!(host
        .network_request(NetworkIntent {
            method: "POST".into(),
            url: "https://example.invalid/payload".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());
    assert!(host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/other".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());

    assert_eq!(host.snapshot().trace.len(), 2);
}

#[test]
fn virtual_host_blocks_unconfigured_requests_without_synthetic_responses() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    assert!(host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/default".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());
    assert!(host
        .network_request_detailed(NetworkRequest {
            method: "POST".into(),
            url: "https://example.invalid/default".into(),
            headers: BTreeMap::new(),
            body: b"body".to_vec(),
            origin: "unit test".into(),
            depth: 0,
        })
        .is_none());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.network_activity.len(), 2);
    assert!(snapshot
        .network_activity
        .iter()
        .all(|activity| activity.outcome == NetworkOutcome::Blocked && activity.status.is_none()));
}

#[test]
fn default_process_requests_remain_deferred() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let intent = ProcessIntent {
        program: "tool.exe".into(),
        args: vec!["safe".into()],
        command_line: "tool.exe safe".into(),
        origin: "unit test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\Users\analysis".into(),
        causes: Vec::new(),
    };

    assert_eq!(host.process_request(intent.clone()).unwrap(), None);
    assert_eq!(host.take_process_intents().len(), 1);
    assert_eq!(host.snapshot().trace[0].kind, EventKind::ProcessIntent);
}

#[test]
fn starting_a_queued_process_removes_only_that_process_from_the_queue() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let intent = |program: &str| ProcessIntent {
        program: program.into(),
        args: Vec::new(),
        command_line: program.into(),
        origin: "test".into(),
        depth: 0,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    host.process_intent(intent("first")).unwrap();
    host.process_intent(intent("second")).unwrap();
    let second = host.processes()[1].id;
    assert!(host.begin_process(second));
    assert!(host.finish_process(second, Some(0)));
    assert_eq!(host.pop_process_handoff().unwrap().intent.program, "first");
    assert!(host.pop_process_handoff().is_none());
    assert!(host.pop_process_intent().is_none());
}

#[test]
fn environment_snapshots_isolate_writes_and_normalize_cross_platform_swaps() {
    let mut windows = VirtualHost::new(AnalysisLimits::default());
    windows.set_environment("Example", "original");
    let mut snapshot = windows.snapshot_environment();
    windows.set_environment("EXAMPLE", "changed");
    windows.swap_environment(&mut snapshot);
    assert_eq!(windows.environment("example"), Some("original"));
    windows.swap_environment(&mut snapshot);
    assert_eq!(windows.environment("example"), Some("changed"));

    let mut linux = VirtualHost::linux(AnalysisLimits::default());
    linux.set_environment("MixedCase", "linux");
    let mut foreign = linux.snapshot_environment();
    windows.swap_environment(&mut foreign);
    assert_eq!(windows.environment("mixedcase"), Some("linux"));
    windows.swap_environment(&mut foreign);
    assert_eq!(windows.environment("example"), Some("changed"));
    assert_eq!(windows.environment("mixedcase"), None);

    let mut supplied = EnvironmentSnapshot::from_entries(vec![("Custom".into(), "value".into())]);
    windows.swap_environment(&mut supplied);
    assert_eq!(windows.environment("CUSTOM"), Some("value"));
}

#[test]
fn process_handoffs_preserve_queued_launch_environments() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment("TEST", "host");
    let parent = host.register_entry_process("parent", "parent").unwrap();
    assert!(host.begin_process(parent));
    let intent = ProcessIntent {
        program: "child".into(),
        args: Vec::new(),
        command_line: "child".into(),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: String::new(),
        causes: Vec::new(),
    };
    host.set_environment("TEST", "first");
    host.process_intent(intent.clone()).unwrap();
    host.set_environment("TEST", "second");
    host.process_intent(intent).unwrap();
    assert!(host.finish_process(parent, Some(0)));

    let first = host.pop_process_handoff().unwrap();
    let remaining = host.take_process_handoffs();
    assert_eq!(remaining.len(), 1);
    for (handoff, expected) in [
        (first, "first"),
        (remaining.into_iter().next().unwrap(), "second"),
    ] {
        assert_eq!(handoff.intent.program, "child");
        assert!(handoff
            .environment
            .iter()
            .any(|(name, value)| name == "TEST" && value == expected));
        assert_eq!(
            host.processes()
                .iter()
                .find(|process| process.id == handoff.id)
                .unwrap()
                .state,
            ProcessState::HandedOff
        );
    }
    assert!(host.pop_process_handoff().is_none());
    assert!(host.process_environments.is_empty());
    assert_eq!(host.environment("TEST"), Some("host"));
}

#[test]
fn process_environments_are_inherited_at_launch_and_isolated_across_slices() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment("TEST", "host");
    let first = host.register_entry_process("first", "first").unwrap();
    let second = host.register_entry_process("second", "second").unwrap();
    assert!(host.begin_process(first));
    host.set_environment("TEST", "first");
    let child = host.register_entry_process("child", "child").unwrap();
    host.set_environment("TEST", "first-later");
    assert!(host.begin_process(child));
    assert_eq!(host.environment("TEST"), Some("first"));
    host.set_environment("TEST", "child");
    assert!(host.finish_process(child, Some(0)));
    assert_eq!(host.environment("TEST"), Some("first-later"));
    assert!(host.suspend_process(first));
    assert!(host.begin_process(second));
    assert_eq!(host.environment("TEST"), Some("host"));
    host.remove_environment("TEST");
    assert!(host.suspend_process(second));
    assert!(host.resume_process(first));
    assert_eq!(host.environment("TEST"), Some("first-later"));
    assert!(host.finish_process(first, Some(0)));
    assert!(host.resume_process(second));
    assert_eq!(host.environment("TEST"), None);
    assert!(host.finish_process(second, Some(0)));
    assert_eq!(host.environment("TEST"), Some("host"));
    assert!(host.process_environments.is_empty());
}

#[test]
fn windows_process_environment_keeps_case_insensitive_lookup() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_environment("Example", "original");
    let process = host.register_entry_process("test", "test").unwrap();
    assert!(host.begin_process(process));
    host.set_environment("EXAMPLE", "changed");
    assert_eq!(host.environment("example"), Some("changed"));
    assert!(host.remove_environment("eXaMpLe"));
    assert_eq!(host.environment("EXAMPLE"), None);
    assert!(host.finish_process(process, None));
    assert_eq!(host.environment("example"), Some("original"));
}

#[test]
fn suspended_processes_resume_with_correct_child_parentage() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let first = host.register_entry_process("first", "first").unwrap();
    let second = host.register_entry_process("second", "second").unwrap();
    assert!(host.begin_process(first));
    assert!(host.suspend_process(first));
    assert!(!host.finish_process(first, Some(0)));
    assert!(host.begin_process(second));
    assert!(host.suspend_process(second));
    assert!(host.resume_process(first));
    assert!(!host.resume_process(first));
    let child = host
        .register_process_request(&ProcessIntent {
            program: "child".into(),
            args: Vec::new(),
            command_line: "child".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: String::new(),
            causes: Vec::new(),
        })
        .unwrap();
    assert_eq!(
        host.processes()
            .iter()
            .find(|record| record.id == child)
            .unwrap()
            .parent,
        Some(first)
    );
    assert!(host.finish_process(first, Some(0)));
    assert!(!host.resume_process(first));
    assert!(host.resume_process(second));
    assert!(host.finish_process(second, None));
    assert_eq!(
        host.processes()
            .iter()
            .find(|record| record.id == first)
            .unwrap()
            .state,
        ProcessState::Exited(0)
    );
    assert_eq!(
        host.processes()
            .iter()
            .find(|record| record.id == second)
            .unwrap()
            .state,
        ProcessState::Interrupted
    );
}

#[test]
fn suspended_execution_scopes_keep_budgets_and_host_identity() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_execution_steps: Some(2),
        ..AnalysisLimits::default()
    });
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "first slice").unwrap();
    let process = host.register_entry_process("test", "test").unwrap();
    assert!(host.begin_process(process));
    assert!(host.suspend_execution_scope().is_none());
    assert!(host.suspend_process(process));
    host.begin_execution();
    assert!(host.suspend_execution_scope().is_none());
    host.end_execution();
    let suspended = host.suspend_execution_scope().unwrap();

    let mut other = host.clone();
    let suspended = other.resume_execution_scope(suspended).unwrap_err();
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "independent execution")
        .unwrap();
    let suspended = host.resume_execution_scope(suspended).unwrap_err();
    host.end_execution();

    assert!(host.resume_process(process));
    let suspended = host.resume_execution_scope(suspended).unwrap_err();
    assert!(host.suspend_process(process));
    host.resume_execution_scope(suspended).unwrap();
    host.consume_step(Engine::Runbox, 0, "second slice")
        .unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
}

#[test]
fn forked_execution_scopes_share_the_parent_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_execution_steps: Some(3),
        ..AnalysisLimits::default()
    });
    assert!(host.fork_execution_scope().is_none());
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "parent one").unwrap();
    let child = host.fork_execution_scope().unwrap();
    let mut cloned_host = host.clone();
    cloned_host
        .consume_step(Engine::Runbox, 0, "clone is independent")
        .unwrap();
    host.begin_execution();
    assert!(host.fork_execution_scope().is_none());
    host.end_execution();
    host.consume_step(Engine::Runbox, 0, "parent two").unwrap();
    let parent = host.suspend_execution_scope().unwrap();
    host.resume_execution_scope(child).unwrap();
    host.consume_step(Engine::Runbox, 0, "child").unwrap();
    let child = host.suspend_execution_scope().unwrap();
    host.resume_execution_scope(parent).unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "parent over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
    host.begin_execution();
    host.consume_step(Engine::Runbox, 0, "independent").unwrap();
    host.end_execution();
    host.resume_execution_scope(child).unwrap();
    assert!(matches!(
        host.consume_step(Engine::Runbox, 0, "child over budget"),
        Err(HostError::ExecutionStepLimit)
    ));
    host.end_execution();
}

#[test]
fn exact_network_fixture_overrides_default_response() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fallback");
    host.register_network_response(
        "GET",
        "https://example.invalid/exact",
        NetworkResponse::text("exact"),
    );

    let exact = host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/exact".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .unwrap();
    let fallback = host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/other".into(),
            origin: "unit test".into(),
            depth: 0,
        })
        .unwrap();

    assert_eq!(exact.body, b"exact");
    assert_eq!(fallback.body, b"fallback");
}

#[test]
fn network_responder_receives_requests_and_respects_fixture_precedence() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fallback");
    host.register_network_response(
        "POST",
        "https://example.invalid/exact",
        NetworkResponse::text("exact"),
    );
    host.set_network_responder(|request: &NetworkRequest| {
        assert_ne!(request.url, "https://example.invalid/exact");
        if request.url.ends_with("/respond") {
            assert_eq!(request.method, "POST");
            assert_eq!(request.headers["x-test"], "header");
            assert_eq!(request.body, b"request body");
            Ok(Some(NetworkResponse::text("responded")))
        } else {
            Ok(None)
        }
    });
    let request = |url: &str| NetworkRequest {
        method: "POST".into(),
        url: format!("https://example.invalid/{url}"),
        headers: BTreeMap::from([("x-test".into(), "header".into())]),
        body: b"request body".to_vec(),
        origin: "test".into(),
        depth: 1,
    };
    assert_eq!(
        host.network_request_detailed(request("exact"))
            .unwrap()
            .body,
        b"exact"
    );
    assert_eq!(
        host.network_request_detailed(request("respond"))
            .unwrap()
            .body,
        b"responded"
    );
    assert_eq!(
        host.network_request_detailed(request("other"))
            .unwrap()
            .body,
        b"fallback"
    );
    let snapshot = host.snapshot();
    assert_eq!(
        snapshot.network_activity[0].outcome,
        NetworkOutcome::Fixture
    );
    assert_eq!(
        snapshot.network_activity[1].outcome,
        NetworkOutcome::Responded
    );
    assert_eq!(
        snapshot.network_activity[2].outcome,
        NetworkOutcome::Blocked
    );
    assert_eq!(snapshot.trace[1].data["request_body_bytes"], "12");
    assert_eq!(snapshot.trace[1].data["network_access"], "responder");

    let mut cloned = host.clone();
    assert_eq!(
        cloned
            .network_request_detailed(request("respond"))
            .unwrap()
            .body,
        b"responded"
    );
    cloned.clear_network_responder();
    assert_eq!(
        cloned
            .network_request_detailed(request("respond"))
            .unwrap()
            .body,
        b"fallback"
    );
}

#[test]
fn network_responder_errors_stop_fallback_and_are_recorded() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fallback");
    host.set_network_responder(|_: &NetworkRequest| Err("fixture failure".into()));
    assert!(host
        .network_request(NetworkIntent {
            method: "GET".into(),
            url: "https://example.invalid/failure".into(),
            origin: "test".into(),
            depth: 0,
        })
        .is_none());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.network_activity[0].outcome, NetworkOutcome::Failed);
    assert_eq!(
        snapshot.network_activity[0].error.as_deref(),
        Some("fixture failure")
    );
}

#[test]
fn virtual_files_are_case_insensitive() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.write_file(
        r"C:\Temp\Drop.txt",
        b"payload",
        false,
        Engine::PowerShell,
        0,
    )
    .unwrap();

    assert_eq!(
        host.read_file(r"c:\temp\drop.txt", Engine::PowerShell, 0),
        Some(b"payload".to_vec())
    );
}

#[test]
fn windows_hard_links_share_identity_metadata_and_storage_accounting() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 1,
        max_total_virtual_file_bytes: 4,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\source.bin", b"data")
        .unwrap();
    let source_id = host.virtual_file_id(r"C:\Temp\source.bin").unwrap();
    let file_objects_before_link = host.files.len();
    let path_count_before_link = host.virtual_file_paths().len();
    let volume_before_link = host.virtual_volume();

    assert!(Host::create_hard_link(
        &mut host,
        r"C:\Temp\source.bin",
        r"c:\temp\alias.bin",
        Engine::Runbox,
        0,
    )
    .unwrap());
    assert_eq!(host.virtual_file_id(r"C:\TEMP\ALIAS.BIN"), Some(source_id));
    assert_eq!(host.files.len(), file_objects_before_link);
    assert_eq!(host.virtual_file_paths().len(), path_count_before_link + 1);
    assert_eq!(host.virtual_volume(), volume_before_link);
    assert_eq!(host.retained_file_count, 1);
    assert_eq!(host.retained_file_bytes, 4);
    assert_eq!(
        host.snapshot()
            .virtual_files
            .iter()
            .filter(|file| file.size == 4)
            .count(),
        2
    );

    let attributes = VirtualFileAttributes {
        hidden: true,
        ..VirtualFileAttributes::default()
    };
    let timestamps = VirtualTimestamps {
        created_millis: 1,
        modified_millis: 2,
        accessed_millis: 3,
    };
    assert!(host
        .set_virtual_file_attributes(r"C:\Temp\alias.bin", attributes)
        .unwrap());
    assert!(host
        .set_virtual_file_timestamps(r"C:\Temp\alias.bin", timestamps)
        .unwrap());
    assert_eq!(
        host.virtual_file_timestamps(r"C:\Temp\source.bin"),
        Some(timestamps)
    );
    assert!(host
        .set_virtual_file_mode(r"C:\Temp\alias.bin", 0o640)
        .unwrap());
    host.add_virtual_file(r"C:\Temp\alias.bin", b"next")
        .unwrap();

    assert_eq!(
        host.virtual_file(r"C:\Temp\source.bin"),
        Some(b"next".as_slice())
    );
    assert_eq!(
        host.virtual_file(r"C:\Temp\alias.bin"),
        Some(b"next".as_slice())
    );
    assert_eq!(
        host.virtual_file_attributes(r"C:\Temp\source.bin"),
        Some(attributes)
    );
    assert_eq!(
        host.virtual_file_timestamps(r"C:\Temp\source.bin"),
        host.virtual_file_timestamps(r"C:\Temp\alias.bin")
    );
    assert_eq!(host.virtual_file_mode(r"C:\Temp\source.bin"), Some(0o640));
    assert_eq!(host.retained_file_count, 1);
    assert_eq!(host.retained_file_bytes, 4);
    assert!(matches!(
        host.create_hard_link(r"C:\Temp\source.bin", r"C:\Temp\alias.bin"),
        Err(HostError::AlreadyExists)
    ));
    assert!(!host
        .create_hard_link(r"C:\Temp\missing.bin", r"C:\Temp\missing-link.bin")
        .unwrap());
}

#[test]
fn hard_links_require_search_access_before_resolving_paths() {
    for mut host in [
        VirtualHost::linux(AnalysisLimits::default()),
        VirtualHost::macos(AnalysisLimits::default()),
    ] {
        host.add_virtual_file("/tmp/source", b"source").unwrap();
        host.add_virtual_file("/tmp/private/existing", b"existing")
            .unwrap();
        host.set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();

        for source in ["/tmp/private/existing", "/tmp/private/missing"] {
            assert!(matches!(
                host.create_hard_link(source, "/tmp/link"),
                Err(HostError::AccessDenied)
            ));
        }
        for destination in ["/tmp/private/existing", "/tmp/private/missing"] {
            assert!(matches!(
                host.create_hard_link("/tmp/source", destination),
                Err(HostError::AccessDenied)
            ));
        }
        assert!(host.virtual_file("/tmp/link").is_none());
        assert_eq!(
            host.virtual_file("/tmp/private/existing"),
            Some(b"existing".as_slice())
        );
    }
}

#[test]
fn linux_hard_links_preserve_open_handles_until_the_last_unlink() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    let file_id = host.virtual_file_id("/tmp/source").unwrap();
    let reader = host.open_virtual_file_read("/tmp/source").unwrap().unwrap();
    let writer = host
        .open_virtual_file_write("/tmp/source", true)
        .unwrap()
        .unwrap();

    assert!(host.create_hard_link("/tmp/source", "/tmp/alias").unwrap());
    assert_eq!(host.virtual_file_id("/tmp/alias"), Some(file_id));
    assert!(host.remove_virtual_file("/tmp/source"));
    assert_eq!(
        host.read_virtual_file_handle(reader, 4).unwrap(),
        Some(b"data".to_vec())
    );
    assert!(host.write_virtual_file_handle(writer, b"!").unwrap());
    assert_eq!(host.virtual_file("/tmp/alias"), Some(b"data!".as_slice()));

    assert!(host.remove_virtual_file("/tmp/alias"));
    assert!(host.write_virtual_file_handle(writer, b"?").unwrap());
    assert!(host.virtual_file("/tmp/alias").is_none());
    assert_eq!(host.unlinked_file_writes().len(), 1);
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"data!?".to_vec())
    );
    assert!(host.close_virtual_file_handle(reader));
    assert!(host.close_virtual_file_write_handle(writer));
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn linux_hard_links_keep_path_case_and_reject_existing_destinations() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/Case", b"one").unwrap();
    host.add_virtual_file("/tmp/case", b"two").unwrap();

    assert!(host.create_hard_link("/tmp/Case", "/tmp/link").unwrap());
    assert_ne!(
        host.virtual_file_id("/tmp/link"),
        host.virtual_file_id("/tmp/case")
    );
    assert_eq!(host.virtual_file("/tmp/link"), Some(b"one".as_slice()));
    assert!(host.set_virtual_file_mode("/tmp/Case", 0).unwrap());
    assert!(host
        .create_hard_link("/tmp/Case", "/tmp/no-read-permission")
        .unwrap());
    assert!(host.set_virtual_directory_mode("/tmp", 0o555).unwrap());
    assert!(matches!(
        host.create_hard_link("/tmp/Case", "/tmp/denied"),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.create_hard_link("/tmp/Case", "/tmp/case"),
        Err(HostError::AlreadyExists)
    ));
    assert!(!host.create_hard_link("/tmp/Case", "/missing/link").unwrap());
}

#[test]
fn hard_linking_a_baseline_file_promotes_it_for_snapshot_reporting() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let size = host.virtual_file_size("/etc/os-release").unwrap();

    assert!(host
        .create_hard_link("/etc/os-release", "/tmp/os-release-link")
        .unwrap());

    assert_eq!(host.retained_file_count, 1);
    assert_eq!(host.retained_file_bytes, size);
    let snapshot = host.snapshot();
    assert!(snapshot
        .virtual_files
        .iter()
        .any(|file| file.path == "/etc/os-release"));
    assert!(snapshot
        .virtual_files
        .iter()
        .any(|file| file.path == "/tmp/os-release-link"));
}

#[test]
fn hard_linking_a_baseline_file_obeys_file_promotion_limits() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });

    assert!(matches!(
        host.create_hard_link("/etc/os-release", "/tmp/os-release-link"),
        Err(HostError::FileLimit)
    ));
    assert_eq!(host.virtual_file_id("/tmp/os-release-link"), None);
    assert_eq!(host.retained_file_count, 0);
    assert!(host.snapshot().virtual_files.is_empty());
}

#[test]
fn hard_link_entry_limit_is_bounded_and_unlink_frees_a_slot() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_hard_links: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    let volume_before = host.virtual_volume();

    assert!(host
        .create_hard_link("/tmp/source", "/tmp/first-link")
        .unwrap());
    assert!(matches!(
        host.create_hard_link("/tmp/source", "/tmp/over-limit"),
        Err(HostError::HardLinkLimit)
    ));
    assert_eq!(host.virtual_file_id("/tmp/over-limit"), None);
    assert_eq!(host.virtual_volume(), volume_before);
    assert_eq!(host.retained_file_count, 1);

    assert!(host.remove_virtual_file("/tmp/first-link"));
    assert!(host
        .create_hard_link("/tmp/source", "/tmp/next-link")
        .unwrap());
}

#[test]
fn replacing_a_hard_link_with_a_move_frees_an_entry_slot() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_hard_links: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/target", b"old").unwrap();
    assert!(host
        .create_hard_link("/tmp/target", "/tmp/target-link")
        .unwrap());
    host.add_virtual_file("/tmp/source", b"new").unwrap();

    assert!(host
        .move_file("/tmp/source", "/tmp/target-link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.file_ids_by_path.len() - host.file_links_by_id.len(), 0);
    assert!(host
        .create_hard_link("/tmp/target", "/tmp/replacement-link")
        .unwrap());
}

#[test]
fn hard_link_entry_limit_does_not_promote_baseline_content() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_hard_links: 0,
        ..AnalysisLimits::default()
    });

    assert!(matches!(
        host.create_hard_link("/etc/os-release", "/tmp/os-release-link"),
        Err(HostError::HardLinkLimit)
    ));
    assert_eq!(host.virtual_file_id("/tmp/os-release-link"), None);
    assert_eq!(host.retained_file_count, 0);
    assert_eq!(host.retained_file_bytes, 0);
    assert!(host.snapshot().virtual_files.is_empty());
}

#[test]
fn moves_update_only_the_renamed_hard_link_and_replace_one_target_link() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"src").unwrap();
    host.add_virtual_file("/tmp/target", b"dst").unwrap();
    assert!(host
        .create_hard_link("/tmp/target", "/tmp/target-link")
        .unwrap());
    assert!(host
        .create_hard_link("/tmp/source", "/tmp/source-link")
        .unwrap());
    let source_id = host.virtual_file_id("/tmp/source").unwrap();
    let target_id = host.virtual_file_id("/tmp/target").unwrap();
    let volume_before = host.virtual_volume();
    let count_before = host.retained_file_count;

    assert!(host
        .move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_file_id("/tmp/source"), None);
    assert_eq!(host.virtual_file_id("/tmp/source-link"), Some(source_id));
    assert_eq!(host.virtual_file_id("/tmp/target"), Some(source_id));
    assert_eq!(host.virtual_file_id("/tmp/target-link"), Some(target_id));
    assert_eq!(
        host.virtual_file("/tmp/target-link"),
        Some(b"dst".as_slice())
    );
    assert_eq!(host.virtual_file("/tmp/target"), Some(b"src".as_slice()));
    assert_eq!(host.retained_file_count, count_before);
    assert_eq!(host.virtual_volume(), volume_before);
}

#[test]
fn moving_a_hard_link_to_a_script_extension_runs_destination_inspection() {
    let bytes = include_bytes!("../../script-signature-inspector/tests/fixtures/valid-ascii.ps1");
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source.tmp", bytes).unwrap();
    assert!(host
        .create_hard_link("/tmp/source.tmp", "/tmp/source-alias")
        .unwrap());

    assert!(host
        .move_file("/tmp/source.tmp", "/tmp/script.ps1", Engine::Runbox, 0)
        .unwrap());

    let snapshot = host.snapshot();
    assert_eq!(snapshot.script_signatures.len(), 1);
    let expected_sha256 = sha256_hex(bytes);
    assert!(snapshot.virtual_files.iter().any(|file| {
        file.path == "/tmp/script.ps1"
            && file.script_signature_sha256.as_deref() == Some(expected_sha256.as_str())
    }));
    assert!(snapshot.virtual_files.iter().any(|file| {
        file.path == "/tmp/source-alias"
            && file.script_signature_sha256.as_deref() == Some(expected_sha256.as_str())
    }));
}

#[test]
fn linked_move_evidence_exhaustion_retains_displaced_target_reference() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/source", b"src").unwrap();
    assert!(host
        .create_hard_link("/tmp/source", "/tmp/source-alias")
        .unwrap());
    host.add_virtual_file("/tmp/target", b"old").unwrap();
    let target_handle = host.open_virtual_file_read("/tmp/target").unwrap().unwrap();

    assert!(matches!(
        host.move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0),
        Err(HostError::EvidenceLimit)
    ));

    assert_eq!(host.displaced_files().len(), 1);
    assert!(!host.displaced_files()[0].move_completed);
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"old".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(target_handle, 3).unwrap(),
        Some(b"old".to_vec())
    );
    assert_eq!(host.virtual_file("/tmp/target"), Some(b"old".as_slice()));
}

#[test]
fn failed_linked_move_does_not_create_destination_parent_directories() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    assert!(host
        .create_hard_link("/tmp/source", "/tmp/source-alias")
        .unwrap());
    let source_id = host.virtual_file_id("/tmp/source");
    host.limits.max_artifact_bytes = 3;
    let directories_before = host.virtual_directory_paths();

    assert!(matches!(
        host.move_file(
            "/tmp/source",
            "/tmp/new-parent/child/moved",
            Engine::Runbox,
            0
        ),
        Err(HostError::DiskFull)
    ));

    assert_eq!(host.virtual_directory_paths(), directories_before);
    assert_eq!(host.virtual_file_id("/tmp/source"), source_id);
    assert_eq!(host.virtual_file_id("/tmp/source-alias"), source_id);
    assert_eq!(host.virtual_file_id("/tmp/new-parent/child/moved"), None);
    assert_eq!(host.virtual_file("/tmp/source"), Some(b"data".as_slice()));
}

#[test]
fn moving_a_canonical_hard_link_updates_its_display_path() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/z-source", b"data").unwrap();
    let file_id = host.virtual_file_id("/tmp/z-source").unwrap();
    assert!(host
        .create_hard_link("/tmp/z-source", "/tmp/y-alias")
        .unwrap());

    assert!(host
        .move_file("/tmp/z-source", "/tmp/a-alias", Engine::Runbox, 0)
        .unwrap());

    assert_eq!(host.virtual_file_id("/tmp/a-alias"), Some(file_id));
    assert_eq!(host.virtual_file_id("/tmp/y-alias"), Some(file_id));
    assert_eq!(host.virtual_file_id("/tmp/z-source"), None);
    assert_eq!(
        host.virtual_file_display_path("/tmp/a-alias"),
        Some("/tmp/a-alias")
    );
    assert_eq!(host.virtual_file("/tmp/a-alias"), Some(b"data".as_slice()));
    assert_eq!(host.virtual_file("/tmp/y-alias"), Some(b"data".as_slice()));
}

#[test]
fn moving_a_single_file_over_a_hard_link_preserves_the_other_target_name() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/target", b"old").unwrap();
    assert!(host
        .create_hard_link("/tmp/target", "/tmp/target-link")
        .unwrap());
    host.add_virtual_file("/tmp/source", b"new").unwrap();
    let source_id = host.virtual_file_id("/tmp/source").unwrap();
    let target_id = host.virtual_file_id("/tmp/target").unwrap();
    let volume_before = host.virtual_volume();

    assert!(host
        .move_file("/tmp/source", "/tmp/target-link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_file_id("/tmp/source"), None);
    assert_eq!(host.virtual_file_id("/tmp/target-link"), Some(source_id));
    assert_eq!(host.virtual_file_id("/tmp/target"), Some(target_id));
    assert_eq!(host.virtual_file("/tmp/target"), Some(b"old".as_slice()));
    assert_eq!(
        host.virtual_file("/tmp/target-link"),
        Some(b"new".as_slice())
    );
    assert_eq!(host.virtual_volume(), volume_before);
}

#[test]
fn moves_replace_without_spare_capacity_and_keep_source_metadata() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 2,
        max_total_virtual_file_bytes: 5,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    host.add_virtual_file(r"C:\b", b"xy").unwrap();
    host.register_executable(r"C:\a", Engine::Runbox, 0)
        .unwrap();
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert!(host.virtual_file(r"C:\a").is_none());
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"abc".as_slice()));
    assert!(host.is_executable(r"C:\b"));
    assert!(host.deleted_files().is_empty());
    host.add_virtual_file(r"C:\c", b"xy").unwrap();
    assert!(host.move_file(r"C:\b", r"c:\B", Engine::Runbox, 0).unwrap());
    assert_eq!(host.virtual_file_display_path(r"C:\b"), Some(r"C:\B"));
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"abc".as_slice()));
}

#[test]
fn failed_move_of_baseline_file_preserves_source_and_destination() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 1,
        max_total_virtual_file_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/b", b"xy").unwrap();
    let source = host.virtual_file("/etc/os-release").unwrap().to_vec();
    assert!(matches!(
        host.move_file("/etc/os-release", "/tmp/b", Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.virtual_file("/etc/os-release"),
        Some(source.as_slice())
    );
    assert_eq!(host.virtual_file("/tmp/b"), Some(b"xy".as_slice()));
    assert!(host.deleted_files().is_empty());
}

#[test]
fn same_path_move_does_not_promote_or_rewrite_a_baseline_file() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 0,
        max_total_virtual_file_bytes: 0,
        ..AnalysisLimits::default()
    });
    let original = host.virtual_file("/etc/os-release").unwrap().to_vec();
    let original_volume = host.virtual_volume();
    assert!(host
        .move_file("/etc/os-release", "/etc/os-release", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file("/etc/os-release"),
        Some(original.as_slice())
    );
    assert_eq!(host.virtual_volume(), original_volume);
    assert!(host.deleted_files().is_empty());
    assert!(host.snapshot().virtual_files.is_empty());
}

#[test]
fn virtual_volume_capacity_tracks_writes_moves_and_deletions() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 5,
        ..AnalysisLimits::default()
    });
    assert_eq!(host.virtual_volume().used_bytes, 0);
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    host.add_virtual_file(r"C:\b", b"xy").unwrap();
    assert_eq!(host.virtual_volume().available_bytes(), 0);
    assert!(matches!(
        host.write_file(r"C:\b", b"z", true, Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"xy".as_slice()));
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert_eq!(host.virtual_volume().used_bytes, 3);
    assert!(host.delete_file(r"C:\b", Engine::Runbox, 0));
    assert_eq!(host.virtual_volume().used_bytes, 0);
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"abc".to_vec()));
}

#[test]
fn virtual_volume_accounts_for_baseline_files() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_volume_bytes: 0,
        ..AnalysisLimits::default()
    });
    let baseline_len = u64::try_from(host.virtual_file("/etc/os-release").unwrap().len()).unwrap();
    let initial_used = host.virtual_volume().used_bytes;
    assert!(initial_used >= baseline_len);
    assert!(matches!(
        host.add_virtual_file("/tmp/a", b"x"),
        Err(HostError::DiskFull)
    ));
    assert!(host.delete_file("/etc/os-release", Engine::Runbox, 0));
    assert_eq!(
        host.virtual_volume().used_bytes,
        initial_used - baseline_len
    );
}

#[test]
fn virtual_volume_accepts_capacities_larger_than_wasm_address_space() {
    let capacity = 8 * 1024 * 1024 * 1024_u64;
    let host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: capacity,
        ..AnalysisLimits::default()
    });
    assert_eq!(host.virtual_volume().capacity_bytes, capacity);
}

#[test]
fn virtual_file_identity_survives_moves_but_not_recreation() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"one").unwrap();
    host.add_virtual_file(r"C:\b", b"two").unwrap();
    let source = host.virtual_file_id(r"C:\a").unwrap();
    let target = host.virtual_file_id(r"C:\b").unwrap();
    assert_ne!(source, target);
    host.add_virtual_file(r"C:\a", b"updated").unwrap();
    assert_eq!(host.virtual_file_id(r"C:\a"), Some(source));
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert_eq!(host.virtual_file_id(r"C:\b"), Some(source));
    assert_eq!(host.virtual_file_id(r"C:\a"), None);
    host.add_virtual_file(r"C:\a", b"new").unwrap();
    assert_ne!(host.virtual_file_id(r"C:\a"), Some(source));
    assert_ne!(host.virtual_file_id(r"C:\a"), Some(target));
    let recreated = host.virtual_file_id(r"C:\a").unwrap();
    host.add_virtual_file(r"C:\c", b"new").unwrap();
    assert!(host.finish_file_move(r"C:\a", r"C:\c", Engine::Runbox, 0));
    assert_eq!(host.virtual_file_id(r"C:\c"), Some(recreated));
}

#[test]
fn read_handles_survive_moves_deletion_and_path_reuse() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"abcdef").unwrap();
    let first = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let second = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    assert_eq!(
        host.read_virtual_file_handle(first, 2).unwrap(),
        Some(b"ab".to_vec())
    );
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert_eq!(
        host.read_virtual_file_handle(first, 2).unwrap(),
        Some(b"cd".to_vec())
    );
    assert!(host.delete_file(r"C:\b", Engine::Runbox, 0));
    host.add_virtual_file(r"C:\b", b"replacement").unwrap();
    assert_eq!(
        host.read_virtual_file_handle(first, 9).unwrap(),
        Some(b"ef".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(second, 9).unwrap(),
        Some(b"abcdef".to_vec())
    );
    assert!(host.seek_virtual_file_handle(first, 1));
    assert_eq!(
        host.read_virtual_file_handle(first, 2).unwrap(),
        Some(b"bc".to_vec())
    );
    assert!(host.seek_virtual_file_handle(first, usize::MAX));
    assert_eq!(
        host.read_virtual_file_handle(first, 1).unwrap(),
        Some(Vec::new())
    );
    assert!(host.close_virtual_file_handle(first));
    assert!(!host.close_virtual_file_handle(first));
    assert!(host.close_virtual_file_handle(second));
    assert!(host.read_virtual_file_handle(first, 1).unwrap().is_none());
}

#[test]
fn cloned_hosts_keep_independent_handle_positions_and_content() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"abcdef").unwrap();
    let handle = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    assert_eq!(
        host.read_virtual_file_handle(handle, 2).unwrap(),
        Some(b"ab".to_vec())
    );
    let mut cloned = host.clone();
    host.add_virtual_file(r"C:\a", b"XYZ").unwrap();
    assert_eq!(
        host.read_virtual_file_handle(handle, 5).unwrap(),
        Some(b"Z".to_vec())
    );
    assert_eq!(
        cloned.read_virtual_file_handle(handle, 5).unwrap(),
        Some(b"cdef".to_vec())
    );
}

#[test]
fn handles_from_another_host_cannot_access_or_close_local_files() {
    let mut first = VirtualHost::new(AnalysisLimits::default());
    let mut second = VirtualHost::new(AnalysisLimits::default());
    first.add_virtual_file(r"C:\a", b"first").unwrap();
    second.add_virtual_file(r"C:\a", b"second").unwrap();
    let foreign_read = first.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let foreign_write = first
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    let local_read = second.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let local_write = second
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert_eq!(
        second.read_virtual_file_handle(foreign_read, 3).unwrap(),
        None
    );
    assert!(!second.seek_virtual_file_handle(foreign_read, 0));
    assert!(!second.close_virtual_file_handle(foreign_read));
    assert!(!second
        .write_virtual_file_handle(foreign_write, b"x")
        .unwrap());
    assert!(!second.seek_virtual_file_write_handle(foreign_write, 0));
    assert!(!second.close_virtual_file_write_handle(foreign_write));
    assert_eq!(
        second.read_virtual_file_handle(local_read, 6).unwrap(),
        Some(b"second".to_vec())
    );
    assert!(second.write_virtual_file_handle(local_write, b"S").unwrap());
    assert_eq!(second.virtual_file(r"C:\a"), Some(b"Second".as_slice()));
}

#[test]
fn handles_opened_after_cloning_are_not_shared_between_hosts() {
    let mut first = VirtualHost::new(AnalysisLimits::default());
    first.add_virtual_file(r"C:\a", b"first").unwrap();
    let mut second = first.clone();
    second.add_virtual_file(r"C:\a", b"second").unwrap();
    let first_handle = first.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let second_handle = second.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    assert_eq!(
        second.read_virtual_file_handle(first_handle, 3).unwrap(),
        None
    );
    assert_eq!(
        second.read_virtual_file_handle(second_handle, 6).unwrap(),
        Some(b"second".to_vec())
    );
}

#[test]
fn write_handles_follow_moves_and_preserve_unlinked_writes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"abcdef").unwrap();
    let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.seek_virtual_file_write_handle(writer, 2));
    assert!(host.write_virtual_file_handle(writer, b"XY").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abXYef".as_slice()));
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert!(host.write_virtual_file_handle(writer, b"!").unwrap());
    assert!(host.delete_file(r"C:\b", Engine::Runbox, 0));
    assert!(host.write_virtual_file_handle(writer, b"?").unwrap());
    assert_eq!(
        host.read_virtual_file_handle(reader, 20).unwrap(),
        Some(b"abXY!?".to_vec())
    );
    assert_eq!(host.virtual_volume().used_bytes, 0);
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"abXY!?".to_vec())
    );
    assert!(host.close_virtual_file_write_handle(writer));
    assert!(host.close_virtual_file_handle(reader));
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"abXY!?".to_vec())
    );
}

#[test]
fn read_write_handle_shares_position_and_survives_moves() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcd").unwrap();
    let lease =
        Host::lease_virtual_file_read_write(&mut host, r"C:\a", false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    let handle = lease.handle();
    assert_eq!(Host::virtual_write_handle_size(&host, handle), Some(4));
    assert_eq!(
        Host::read_virtual_file_write_handle(&mut host, handle, 2).unwrap(),
        Some(b"ab".to_vec())
    );
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert!(host.write_virtual_file_handle(handle, b"Z").unwrap());
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"abZd".as_slice()));
    assert_eq!(
        Host::read_virtual_file_write_handle(&mut host, handle, 2).unwrap(),
        Some(b"d".to_vec())
    );
    assert!(host.delete_file(r"C:\b", Engine::Runbox, 0));
    assert_eq!(Host::virtual_write_handle_size(&host, handle), Some(4));
    assert!(host.seek_virtual_file_write_handle(handle, 0));
    assert_eq!(
        Host::read_virtual_file_write_handle(&mut host, handle, 10).unwrap(),
        Some(b"abZd".to_vec())
    );
    assert_eq!(host.open_virtual_file_count(), Some(1));
}

#[test]
fn read_write_handle_failed_read_preserves_position() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcd").unwrap();
    let lease =
        Host::lease_virtual_file_read_write(&mut host, r"C:\a", false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        Host::read_virtual_file_write_handle(&mut host, lease.handle(), 2),
        Err(HostError::MemoryLimit)
    ));
    drop(reservation);
    assert_eq!(
        Host::read_virtual_file_write_handle(&mut host, lease.handle(), 2).unwrap(),
        Some(b"ab".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn read_write_handle_requires_both_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/a", b"abc").unwrap();
    host.set_virtual_file_mode("/tmp/a", 0o222).unwrap();
    assert!(matches!(
        Host::lease_virtual_file_read_write(&mut host, "/tmp/a", false, false, Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    let write_only = host
        .open_virtual_file_write("/tmp/a", false)
        .unwrap()
        .unwrap();
    assert!(matches!(
        Host::read_virtual_file_write_handle(&mut host, write_only, 1),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn read_write_handle_limit_does_not_truncate_file() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"data").unwrap();
    let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    assert!(matches!(
        Host::lease_virtual_file_read_write(&mut host, r"C:\a", true, false, Engine::Runbox, 0),
        Err(HostError::FileHandleLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"data".as_slice()));
    assert!(host.close_virtual_file_handle(reader));
}

#[test]
fn write_handle_resize_tracks_file_identity_and_unlinked_evidence() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"abcdef").unwrap();
    let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.seek_virtual_file_write_handle(writer, 5));
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert!(host.set_virtual_file_write_handle_len(writer, 2).unwrap());
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"ab".as_slice()));
    let mut other = VirtualHost::new(AnalysisLimits::default());
    other.add_virtual_file(r"C:\b", b"other").unwrap();
    assert!(!other.set_virtual_file_write_handle_len(writer, 0).unwrap());
    assert_eq!(other.virtual_file(r"C:\b"), Some(b"other".as_slice()));
    assert!(host.write_virtual_file_handle(writer, b"Z").unwrap());
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"ab\0\0\0Z".as_slice()));
    assert!(host.delete_file(r"C:\b", Engine::Runbox, 0));
    assert!(host.set_virtual_file_write_handle_len(writer, 3).unwrap());
    assert_eq!(
        host.read_virtual_file_handle(reader, 10).unwrap(),
        Some(b"ab\0".to_vec())
    );
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"ab\0".to_vec())
    );
    assert!(host.close_virtual_file_write_handle(writer));
    assert!(!host.set_virtual_file_write_handle_len(writer, 0).unwrap());
}

#[test]
fn failed_handle_resize_preserves_content_and_position() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.seek_virtual_file_write_handle(writer, 1));
    assert!(matches!(
        host.set_virtual_file_write_handle_len(writer, 5),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abc".as_slice()));
    assert!(host.write_virtual_file_handle(writer, b"Z").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"aZc".as_slice()));
}

#[test]
fn handle_resize_respects_memory_and_evidence_limits() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        max_total_evidence_bytes: 4,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.set_virtual_file_write_handle_len(writer, 5),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abc".as_slice()));
    drop(reservation);
    assert!(host.set_virtual_file_write_handle_len(writer, 5).unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abc\0\0".as_slice()));
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 4,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    assert!(matches!(
        host.set_virtual_file_write_handle_len(writer, 2),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"ab".to_vec())
    );
}

#[test]
fn write_handles_append_and_fill_sparse_gaps_without_extending_empty_writes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"ab").unwrap();
    let positioned = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    let append = host
        .open_virtual_file_write(r"C:\a", true)
        .unwrap()
        .unwrap();
    assert!(host.seek_virtual_file_write_handle(positioned, 5));
    assert!(host.write_virtual_file_handle(positioned, b"").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"ab".as_slice()));
    assert!(host.write_virtual_file_handle(positioned, b"x").unwrap());
    assert!(host.seek_virtual_file_write_handle(append, 0));
    assert!(host.write_virtual_file_handle(append, b"y").unwrap());
    assert!(host.write_virtual_file_handle(positioned, b"z").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"ab\0\0\0xz".as_slice()));
}

#[test]
fn read_and_write_handles_share_the_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 2,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(matches!(
        host.open_virtual_file_write(r"C:\a", false),
        Err(HostError::FileHandleLimit)
    ));
    assert!(matches!(
        host.open_virtual_file_read(r"C:\a"),
        Err(HostError::FileHandleLimit)
    ));
    assert!(host.close_virtual_file_handle(reader));
    assert!(host.open_virtual_file_read(r"C:\a").unwrap().is_some());
    assert!(host.close_virtual_file_write_handle(writer));
}

#[test]
fn failed_positioned_writes_do_not_modify_live_files_or_advance_handles() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 4,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.seek_virtual_file_write_handle(writer, 2));
    assert!(matches!(
        host.write_virtual_file_handle(writer, b"xyz"),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abc".as_slice()));
    assert!(host.write_virtual_file_handle(writer, b"x").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abx".as_slice()));
}

#[test]
fn positioned_write_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.seek_virtual_file_write_handle(writer, 4));
    let limits_before = host.snapshot().limits_reached;
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.write_virtual_file_handle(writer, b"x"),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abc".as_slice()));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    drop(reservation);
    assert!(host.write_virtual_file_handle(writer, b"x").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"abc\0x".as_slice()));
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    assert!(host.seek_virtual_file_write_handle(writer, 0));
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.write_virtual_file_handle(writer, b"Q"),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.unlinked_file_writes().is_empty());
    drop(reservation);
    assert!(host.write_virtual_file_handle(writer, b"Q").unwrap());
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"Qbc\0x".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn positioned_writes_account_for_source_chunk_decompression() {
    for unlinked in [false, true] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(2048),
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\a", &[b'x'; 1024]).unwrap();
        let writer = host
            .open_virtual_file_write(r"C:\a", false)
            .unwrap()
            .unwrap();
        if unlinked {
            assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
            assert_eq!(host.deleted_file_content(1).unwrap().unwrap().len(), 1024);
        }
        let before = host.snapshot().limits_reached;
        let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
        assert!(matches!(
            host.write_virtual_file_handle(writer, b"z"),
            Err(HostError::MemoryLimit)
        ));
        assert_eq!(host.snapshot().limits_reached, before + 1);
        if unlinked {
            assert!(host.unlinked_file_writes().is_empty());
        } else {
            assert_eq!(host.virtual_file(r"C:\a").unwrap(), &[b'x'; 1024]);
        }
        drop(reservation);
        assert!(host.write_virtual_file_handle(writer, b"z").unwrap());
        let data = if unlinked {
            host.unlinked_file_write_content(1).unwrap().unwrap()
        } else {
            host.virtual_file(r"C:\a").unwrap().to_vec()
        };
        assert_eq!(data[0], b'z');
        assert!(data[1..].iter().all(|byte| *byte == b'x'));
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn host_file_handle_reads_report_memory_limit_consistently() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.txt", b"data").unwrap();
    let lease =
        Host::lease_virtual_file_read(&mut host, r"C:\target.txt", false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    assert!(matches!(
        Host::read_virtual_file_handle(&mut host, lease.handle, 1),
        Err(HostError::MemoryLimit)
    ));
}

#[test]
fn recursive_directory_deletion_propagates_staging_memory_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\dir\file.txt", b"abcde").unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.try_delete_directory(r"C:\dir", true, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(!host.delete_directory(r"C:\dir", true, Engine::Runbox, 0));
    assert_eq!(
        host.virtual_file(r"C:\dir\file.txt"),
        Some(b"abcde".as_slice())
    );
    assert!(host.directory_exists(r"C:\dir"));
    assert!(host.deleted_files().is_empty());
    drop(held);
    assert!(host
        .try_delete_directory(r"C:\dir", true, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.deleted_file_content(1).unwrap(),
        Some(b"abcde".to_vec())
    );

    let mut partial = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    partial.add_virtual_file(r"C:\dir\a", b"one").unwrap();
    partial.add_virtual_file(r"C:\dir\b", b"large").unwrap();
    assert!(matches!(
        partial.try_delete_directory(r"C:\dir", true, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(partial.directory_exists(r"C:\dir"));
    assert!(partial.virtual_file(r"C:\dir\a").is_none());
    assert_eq!(partial.virtual_file(r"C:\dir\b"), Some(b"large".as_slice()));
    assert_eq!(
        partial.deleted_file_content(1).unwrap(),
        Some(b"one".to_vec())
    );
}

#[test]
fn virtual_inspection_staging_respects_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    let mut binary = minimal_elf64();
    binary.resize(1024, b'x');
    host.add_virtual_file(r"C:\target.bin", &binary).unwrap();
    host.add_virtual_file(r"C:\target.ps1", &vec![b'x'; 1024])
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(host
        .inspect_virtual_binary(r"C:\target.bin", Engine::Runbox, 0)
        .is_none());
    assert!(host
        .inspect_virtual_script_signature(r"C:\target.ps1", Engine::Runbox, 0)
        .is_none());
    assert_eq!(host.snapshot().limits_reached, limits_before + 2);
    drop(held);
    assert!(host
        .inspect_virtual_binary(r"C:\target.bin", Engine::Runbox, 0)
        .is_some());
    assert!(host
        .inspect_virtual_script_signature(r"C:\target.ps1", Engine::Runbox, 0)
        .is_some());
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn executable_registration_inspection_respects_memory_budget() {
    let data = minimal_elf64();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(data.len()),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.bin", &data).unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(matches!(
        host.register_executable(r"C:\target.bin", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    assert!(!host.is_executable(r"C:\target.bin"));
    assert_eq!(host.virtual_file(r"C:\target.bin"), Some(data.as_slice()));
    drop(held);
    host.register_executable(r"C:\target.bin", Engine::Runbox, 0)
        .unwrap();
    assert!(host.is_executable(r"C:\target.bin"));
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    host.add_virtual_file(r"C:\plain.txt", b"plain").unwrap();
    let held = host.memory_budget().unwrap().reserve(data.len()).unwrap();
    host.register_executable(r"C:\plain.txt", Engine::Runbox, 0)
        .unwrap();
    assert!(host.is_executable(r"C:\plain.txt"));
    drop(held);
}

#[test]
fn executable_registration_accounts_for_compressed_chunks() {
    let mut data = minimal_elf64();
    data.resize(1024, b'x');
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.bin", &data).unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.register_executable(r"C:\target.bin", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(!host.is_executable(r"C:\target.bin"));
    drop(held);
    host.register_executable(r"C:\target.bin", Engine::Runbox, 0)
        .unwrap();
    assert!(host.is_executable(r"C:\target.bin"));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn append_inspection_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.ps1", b"ab").unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(matches!(
        host.write_file(r"C:\target.ps1", b"cd", true, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    assert_eq!(host.virtual_file(r"C:\target.ps1"), Some(b"ab".as_slice()));
    drop(held);
    host.write_file(r"C:\target.ps1", b"cd", true, Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.virtual_file(r"C:\target.ps1"),
        Some(b"abcd".as_slice())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn append_inspection_accounts_for_compressed_chunks() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2050),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.ps1", &vec![b'x'; 1024])
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.write_file(r"C:\target.ps1", b"yz", true, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\target.ps1").unwrap(), &[b'x'; 1024]);
    drop(held);
    host.write_file(r"C:\target.ps1", b"yz", true, Engine::Runbox, 0)
        .unwrap();
    let mut expected = vec![b'x'; 1024];
    expected.extend_from_slice(b"yz");
    assert_eq!(
        host.virtual_file(r"C:\target.ps1"),
        Some(expected.as_slice())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn inspectable_replacement_reuses_input_without_staging() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.ps1", b"first").unwrap();
    host.write_file(r"C:\target.ps1", b"second", false, Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.virtual_file(r"C:\target.ps1"),
        Some(b"second".as_slice())
    );
}

#[test]
fn delete_file_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.txt", b"old!!").unwrap();
    let reader = host
        .open_virtual_file_read(r"C:\target.txt")
        .unwrap()
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(matches!(
        host.try_delete_file(r"C:\target.txt", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(!host.delete_file(r"C:\target.txt", Engine::Runbox, 0));
    assert!(!host.delete_file_force(r"C:\target.txt", Engine::Runbox, 0));
    assert_eq!(host.snapshot().limits_reached, limits_before + 3);
    assert_eq!(
        host.virtual_file(r"C:\target.txt"),
        Some(b"old!!".as_slice())
    );
    assert!(host.deleted_files().is_empty());
    drop(held);
    assert!(host
        .try_delete_file(r"C:\target.txt", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.deleted_file_content(1).unwrap(),
        Some(b"old!!".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(reader, 5).unwrap(),
        Some(b"old!!".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn delete_file_staging_accounts_for_compressed_chunks() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\target.txt", &vec![b'x'; 1024])
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.try_delete_file(r"C:\target.txt", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.virtual_file(r"C:\target.txt").is_some());
    assert!(host.deleted_files().is_empty());
    drop(held);
    assert!(host.delete_file(r"C:\target.txt", Engine::Runbox, 0));
    assert_eq!(
        host.deleted_file_content(1).unwrap(),
        Some(vec![b'x'; 1024])
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_move_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(10),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source.txt", b"equal").unwrap();
    host.add_virtual_file(r"C:\target.txt", b"equal").unwrap();
    let reader = host
        .open_virtual_file_read(r"C:\target.txt")
        .unwrap()
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(!host.finish_file_move(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    assert_eq!(
        host.virtual_file(r"C:\source.txt"),
        Some(b"equal".as_slice())
    );
    assert_eq!(
        host.virtual_file(r"C:\target.txt"),
        Some(b"equal".as_slice())
    );
    assert!(host.displaced_files().is_empty());
    drop(held);
    assert!(host.finish_file_move(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0));
    assert_eq!(
        host.read_virtual_file_handle(reader, 5).unwrap(),
        Some(b"equal".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn legacy_move_comparison_accounts_for_compressed_chunks() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(3072),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source.txt", &vec![b'x'; 1024])
        .unwrap();
    host.add_virtual_file(r"C:\target.txt", &vec![b'x'; 1024])
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(!host.finish_file_move(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0));
    assert!(host.virtual_file(r"C:\source.txt").is_some());
    assert!(host.virtual_file(r"C:\target.txt").is_some());
    assert!(host.displaced_files().is_empty());
    drop(held);
    assert!(host.finish_file_move(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn move_displaced_file_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source.txt", b"new").unwrap();
    host.add_virtual_file(r"C:\target.txt", b"old!!").unwrap();
    let reader = host
        .open_virtual_file_read(r"C:\target.txt")
        .unwrap()
        .unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(matches!(
        host.move_file(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    assert_eq!(host.virtual_file(r"C:\source.txt"), Some(b"new".as_slice()));
    assert_eq!(
        host.virtual_file(r"C:\target.txt"),
        Some(b"old!!".as_slice())
    );
    assert!(host.displaced_files().is_empty());
    drop(held);
    assert!(host
        .move_file(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"old!!".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(reader, 5).unwrap(),
        Some(b"old!!".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn move_displaced_compressed_file_accounts_for_decompression() {
    let mut compressed = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    compressed
        .add_virtual_file(r"C:\source.txt", b"new")
        .unwrap();
    compressed
        .add_virtual_file(r"C:\target.txt", &vec![b'x'; 1024])
        .unwrap();
    let reader = compressed
        .open_virtual_file_read(r"C:\target.txt")
        .unwrap()
        .unwrap();
    let held = compressed.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        compressed.move_file(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(
        compressed.virtual_file(r"C:\source.txt"),
        Some(b"new".as_slice())
    );
    assert_eq!(
        compressed.virtual_file(r"C:\target.txt"),
        Some(vec![b'x'; 1024].as_slice())
    );
    assert!(compressed.displaced_files().is_empty());
    drop(held);
    assert!(compressed
        .move_file(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        compressed.read_virtual_file_handle(reader, 1024).unwrap(),
        Some(vec![b'x'; 1024])
    );
    assert_eq!(compressed.memory_budget().unwrap().used(), 0);
}

#[test]
fn move_displaced_file_and_inspection_share_memory_budget() {
    let mut inspected = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(10),
        ..AnalysisLimits::default()
    });
    inspected
        .add_virtual_file(r"C:\source.tmp", b"new!!")
        .unwrap();
    inspected
        .add_virtual_file(r"C:\target.ps1", b"old!!")
        .unwrap();
    inspected.open_virtual_file_read(r"C:\target.ps1").unwrap();
    let held = inspected.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        inspected.move_file(r"C:\source.tmp", r"C:\target.ps1", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(
        inspected.virtual_file(r"C:\source.tmp"),
        Some(b"new!!".as_slice())
    );
    assert_eq!(
        inspected.virtual_file(r"C:\target.ps1"),
        Some(b"old!!".as_slice())
    );
    assert!(inspected.displaced_files().is_empty());
    drop(held);
    assert!(inspected
        .move_file(r"C:\source.tmp", r"C:\target.ps1", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(inspected.memory_budget().unwrap().used(), 0);
}

#[test]
fn move_inspection_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source.tmp", b"abcde").unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    let limits_before = host.snapshot().limits_reached;
    assert!(matches!(
        host.move_file(r"C:\source.tmp", r"C:\target.ps1", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    assert_eq!(
        host.virtual_file(r"C:\source.tmp"),
        Some(b"abcde".as_slice())
    );
    assert!(host.virtual_file(r"C:\target.ps1").is_none());
    drop(held);
    assert!(host
        .move_file(r"C:\source.tmp", r"C:\target.ps1", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    host.add_virtual_file(r"C:\other.tmp", b"abcde").unwrap();
    let held = host.memory_budget().unwrap().reserve(5).unwrap();
    assert!(host
        .move_file(r"C:\other.tmp", r"C:\other.txt", Engine::Runbox, 0)
        .unwrap());
    drop(held);

    let mut compressed = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    compressed
        .add_virtual_file(r"C:\source.tmp", &vec![b'x'; 1024])
        .unwrap();
    let held = compressed.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        compressed.move_file(r"C:\source.tmp", r"C:\target.ps1", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(compressed.virtual_file(r"C:\target.ps1").is_none());
    drop(held);
    assert!(compressed
        .move_file(r"C:\source.tmp", r"C:\target.ps1", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(compressed.memory_budget().unwrap().used(), 0);
}

#[test]
fn live_file_range_reads_respect_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcde").unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.virtual_file_content_range(r"C:\a", 0, usize::MAX),
        Err(content::ContentStoreError::MemoryLimit)
    ));
    assert_eq!(
        host.virtual_file_content_range(r"C:\missing", 0, 100)
            .unwrap(),
        None
    );
    drop(held);
    assert_eq!(
        host.virtual_file_content_range(r"C:\a", 0, 100).unwrap(),
        Some(b"abcde".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    let mut compressed = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1025),
        ..AnalysisLimits::default()
    });
    compressed
        .add_virtual_file(r"C:\a", &vec![b'x'; 1024])
        .unwrap();
    let held = compressed.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        compressed.virtual_file_content_range(r"C:\a", 0, 1),
        Err(content::ContentStoreError::MemoryLimit)
    ));
    drop(held);
    assert_eq!(
        compressed
            .virtual_file_content_range(r"C:\a", 0, 1)
            .unwrap(),
        Some(b"x".to_vec())
    );
    assert_eq!(compressed.memory_budget().unwrap().used(), 0);
}

#[test]
fn file_reads_account_for_buffer_and_chunk_decompression() {
    for (size, limit) in [
        (5, 5),
        (1024, 2048),
        (content::CHUNK_SIZE, 2 * content::CHUNK_SIZE),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(limit),
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        let bytes = vec![b'x'; size];
        host.add_virtual_file(r"C:\a", &bytes).unwrap();
        let timestamps = host.virtual_file_timestamps(r"C:\a");
        let limits_before = host.snapshot().limits_reached;
        let held = host.memory_budget().unwrap().reserve(1).unwrap();
        assert!(matches!(
            host.try_read_file(r"C:\a", Engine::Runbox, 0),
            Err(HostError::MemoryLimit)
        ));
        assert_eq!(host.snapshot().limits_reached, limits_before + 1);
        assert_eq!(host.virtual_file_timestamps(r"C:\a"), timestamps);
        drop(held);
        assert_eq!(
            host.try_read_file(r"C:\a", Engine::Runbox, 0).unwrap(),
            Some(bytes)
        );
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\empty", b"").unwrap();
    assert_eq!(
        host.try_read_file(r"C:\empty", Engine::Runbox, 0).unwrap(),
        Some(vec![])
    );
    assert_eq!(
        host.try_read_file(r"C:\missing", Engine::Runbox, 0)
            .unwrap(),
        None
    );
}

#[test]
fn file_handle_read_buffers_respect_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcde").unwrap();
    let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let limits_before = host.snapshot().limits_reached;
    let timestamps_before = host.virtual_file_timestamps(r"C:\a");
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.read_virtual_file_handle(reader, 5),
        Err(content::ContentStoreError::MemoryLimit)
    ));
    assert_eq!(host.snapshot().limits_reached, limits_before + 1);
    assert_eq!(host.virtual_file_timestamps(r"C:\a"), timestamps_before);
    drop(reservation);
    assert_eq!(
        host.read_virtual_file_handle(reader, 5).unwrap(),
        Some(b"abcde".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);

    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    assert!(host.seek_virtual_file_handle(reader, 0));
    let reservation = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.read_virtual_file_handle(reader, 20),
        Err(content::ContentStoreError::MemoryLimit)
    ));
    drop(reservation);
    assert_eq!(
        host.read_virtual_file_handle(reader, 20).unwrap(),
        Some(b"abcde".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    let reservation = host.memory_budget().unwrap().reserve(5).unwrap();
    assert_eq!(
        host.read_virtual_file_handle(reader, 20).unwrap(),
        Some(vec![])
    );
    drop(reservation);
}

#[test]
fn file_handle_reads_account_for_chunk_decompression() {
    for (size, unlinked) in [
        (1024, false),
        (content::CHUNK_SIZE, false),
        (1024, true),
        (content::CHUNK_SIZE, true),
    ] {
        let mut host = VirtualHost::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(size * 2),
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        host.add_virtual_file(r"C:\a", &vec![b'x'; size]).unwrap();
        let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
        if unlinked {
            assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
            assert_eq!(host.deleted_file_content(1).unwrap().unwrap().len(), size);
        }
        let limits_before = host.snapshot().limits_reached;
        let reservation = host.memory_budget().unwrap().reserve(size).unwrap();
        assert!(matches!(
            host.read_virtual_file_handle(reader, 1),
            Err(content::ContentStoreError::MemoryLimit)
        ));
        assert_eq!(host.snapshot().limits_reached, limits_before + 1);
        drop(reservation);
        assert_eq!(
            host.read_virtual_file_handle(reader, 1).unwrap(),
            Some(b"x".to_vec())
        );
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut state = 0x1234_5678_u32;
    let bytes = (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect::<Vec<_>>();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\raw", &bytes).unwrap();
    let reader = host.open_virtual_file_read(r"C:\raw").unwrap().unwrap();
    assert_eq!(
        host.read_virtual_file_handle(reader, 1).unwrap(),
        Some(vec![bytes[0]])
    );

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(content::CHUNK_SIZE + 2),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\chunks", &vec![b'x'; content::CHUNK_SIZE * 2])
        .unwrap();
    let reader = host.open_virtual_file_read(r"C:\chunks").unwrap().unwrap();
    assert!(host.seek_virtual_file_handle(reader, content::CHUNK_SIZE - 1));
    assert_eq!(
        host.read_virtual_file_handle(reader, 2).unwrap(),
        Some(b"xx".to_vec())
    );
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn write_handle_to_displaced_file_does_not_change_replacement() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"source").unwrap();
    host.add_virtual_file(r"C:\b", b"target").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\b", false)
        .unwrap()
        .unwrap();
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert!(host.write_virtual_file_handle(writer, b"T").unwrap());
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"source".as_slice()));
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"target".to_vec())
    );
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"Target".to_vec())
    );
    assert!(host.deleted_files().is_empty());
}

#[test]
fn unlinked_writes_retain_each_complete_version_at_evidence_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 8,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let writer = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    host.add_virtual_file(r"C:\a", b"new").unwrap();
    assert!(host.write_virtual_file_handle(writer, b"x").unwrap());
    assert!(matches!(
        host.write_virtual_file_handle(writer, b"y"),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"new".as_slice()));
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"abc".to_vec()));
    assert_eq!(host.unlinked_file_writes().len(), 2);
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"xbc".to_vec())
    );
    assert_eq!(
        host.unlinked_file_write_content(2).unwrap(),
        Some(b"xyc".to_vec())
    );
    assert_eq!(
        host.unlinked_file_write_content_range(2, 1, 1).unwrap(),
        Some(b"y".to_vec())
    );
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn read_handles_keep_replaced_destination_content() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"source").unwrap();
    host.add_virtual_file(r"C:\b", b"target").unwrap();
    let source = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let target = host.open_virtual_file_read(r"C:\b").unwrap().unwrap();
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert_eq!(
        host.read_virtual_file_handle(source, 20).unwrap(),
        Some(b"source".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(target, 20).unwrap(),
        Some(b"target".to_vec())
    );
    assert!(host.deleted_files().is_empty());
    assert_eq!(host.virtual_volume().used_bytes, 6);
    assert!(host.close_virtual_file_handle(target));
    assert!(host.orphaned_file_content.is_empty());
    assert_eq!(host.displaced_files()[0].path, r"c:\b");
    assert!(host.displaced_files()[0].move_completed);
    assert_eq!(
        host.displaced_file_content_range(1, 0, usize::MAX).unwrap(),
        Some(b"target".to_vec())
    );
}

#[test]
fn open_target_evidence_limit_stops_move_without_losing_files() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"source").unwrap();
    host.add_virtual_file(r"C:\b", b"old").unwrap();
    let handle = host.open_virtual_file_read(r"C:\b").unwrap().unwrap();
    assert!(matches!(
        host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"source".as_slice()));
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"old".as_slice()));
    assert_eq!(
        host.read_virtual_file_handle(handle, 8).unwrap(),
        Some(b"old".to_vec())
    );
    assert_eq!(host.displaced_files().len(), 1);
    assert!(!host.displaced_files()[0].move_completed);
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"old".to_vec())
    );
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn legacy_move_retains_triggering_target_evidence_when_budget_fills() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"old").unwrap();
    host.add_virtual_file(r"C:\b", b"old").unwrap();
    let handle = host.open_virtual_file_read(r"C:\b").unwrap().unwrap();
    assert!(!host.finish_file_move(r"C:\a", r"C:\b", Engine::Runbox, 0));
    assert!(!host.displaced_files()[0].move_completed);
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"old".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(handle, 3).unwrap(),
        Some(b"old".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\a"), Some(b"old".as_slice()));
    assert_eq!(host.virtual_file(r"C:\b"), Some(b"old".as_slice()));
}

#[test]
fn legacy_finish_move_preserves_both_open_file_identities() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"same").unwrap();
    host.add_virtual_file(r"C:\b", b"same").unwrap();
    let source = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let target = host.open_virtual_file_read(r"C:\b").unwrap().unwrap();
    assert!(host.finish_file_move(r"C:\a", r"C:\b", Engine::Runbox, 0));
    assert_eq!(
        host.read_virtual_file_handle(source, 5).unwrap(),
        Some(b"same".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(target, 5).unwrap(),
        Some(b"same".to_vec())
    );
    assert_eq!(host.displaced_files().len(), 1);
}

#[test]
fn legacy_move_preserves_source_executable_status() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"same").unwrap();
    host.add_virtual_file(r"C:\b", b"same").unwrap();
    host.register_executable(r"C:\a", Engine::Runbox, 0)
        .unwrap();
    assert!(host.finish_file_move(r"C:\a", r"C:\b", Engine::Runbox, 0));
    assert!(host.is_executable(r"C:\b"));
    host.add_virtual_file(r"C:\c", b"same").unwrap();
    assert!(host.finish_file_move(r"C:\c", r"C:\b", Engine::Runbox, 0));
    assert!(!host.is_executable(r"C:\b"));
}

#[test]
fn file_attributes_follow_identity_through_writes_moves_and_deletion() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let attributes = VirtualFileAttributes {
        read_only: true,
        hidden: true,
        system: false,
        archive: true,
    };
    assert!(!host
        .set_virtual_file_attributes(r"C:\missing", attributes)
        .unwrap());
    host.add_virtual_file(r"C:\a", b"first").unwrap();
    host.add_virtual_file(r"C:\a", b"same").unwrap();
    assert!(host
        .set_virtual_file_attributes(r"C:\a", attributes)
        .unwrap());
    assert_eq!(host.virtual_file_attributes(r"C:\a"), Some(attributes));
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    host.add_virtual_file(r"C:\c", b"same").unwrap();
    assert!(host.finish_file_move(r"C:\b", r"C:\c", Engine::Runbox, 0));
    assert_eq!(host.virtual_file_attributes(r"C:\c"), Some(attributes));
    assert!(host.delete_file_force(r"C:\c", Engine::Runbox, 0));
    assert_eq!(host.deleted_files()[0].attributes, attributes);
    host.add_virtual_file(r"C:\c", b"new").unwrap();
    assert_eq!(
        host.virtual_file_attributes(r"C:\c"),
        Some(VirtualFileAttributes::default())
    );
}

#[test]
fn windows_readonly_rejects_new_writes_and_write_handles() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"original").unwrap();
    host.set_virtual_file_attributes(
        r"C:\a",
        VirtualFileAttributes {
            read_only: true,
            ..VirtualFileAttributes::default()
        },
    )
    .unwrap();
    assert!(host.add_virtual_file(r"C:\a", b"new").is_err());
    assert!(host
        .write_file(r"C:\a", b"new", true, Engine::Runbox, 0)
        .is_err());
    assert!(host.open_virtual_file_write(r"C:\a", false).is_err());
    assert!(host
        .lease_virtual_file_write(r"C:\a", false, false, false, Engine::Runbox, 0)
        .is_err());
    assert!(host
        .lease_virtual_file_write(r"C:\a", false, true, true, Engine::Runbox, 0)
        .is_err());
    let reader = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    assert_eq!(
        host.read_virtual_file_handle(reader, 8).unwrap(),
        Some(b"original".to_vec())
    );
    assert!(host.close_virtual_file_handle(reader));
    assert_eq!(host.virtual_file(r"C:\a"), Some(&b"original"[..]));
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn write_handles_opened_before_readonly_remain_writable() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let append = host
        .open_virtual_file_write(r"C:\a", true)
        .unwrap()
        .unwrap();
    let positioned = host
        .open_virtual_file_write(r"C:\a", false)
        .unwrap()
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\a",
        VirtualFileAttributes {
            read_only: true,
            ..VirtualFileAttributes::default()
        },
    )
    .unwrap();
    assert!(host.write_virtual_file_handle(append, b"d").unwrap());
    assert!(host.write_virtual_file_handle(positioned, b"z").unwrap());
    assert_eq!(host.virtual_file(r"C:\a"), Some(&b"zbcd"[..]));
}

#[test]
fn posix_writes_ignore_windows_readonly_attribute() {
    for mut host in [
        VirtualHost::linux(AnalysisLimits::default()),
        VirtualHost::macos(AnalysisLimits::default()),
    ] {
        host.add_virtual_file("/tmp/a", b"old").unwrap();
        host.set_virtual_file_attributes(
            "/tmp/a",
            VirtualFileAttributes {
                read_only: true,
                ..VirtualFileAttributes::default()
            },
        )
        .unwrap();
        host.add_virtual_file("/tmp/a", b"new").unwrap();
        assert_eq!(host.virtual_file("/tmp/a"), Some(&b"new"[..]));
    }
}

#[test]
fn windows_readonly_move_destination_cannot_be_replaced() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"source").unwrap();
    host.add_virtual_file(r"C:\target", b"target").unwrap();
    host.set_virtual_file_attributes(
        r"C:\target",
        VirtualFileAttributes {
            read_only: true,
            ..VirtualFileAttributes::default()
        },
    )
    .unwrap();
    assert!(matches!(
        host.move_file(r"C:\source", r"C:\target", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert_eq!(host.virtual_file(r"C:\source"), Some(&b"source"[..]));
    assert_eq!(host.virtual_file(r"C:\target"), Some(&b"target"[..]));
    assert!(host
        .move_file(r"C:\target", r"c:\TARGET", Engine::Runbox, 0)
        .unwrap());

    host.add_virtual_file(r"C:\equal", b"target").unwrap();
    assert!(!host.finish_file_move(r"C:\equal", r"C:\target", Engine::Runbox, 0));
    assert_eq!(host.virtual_file(r"C:\equal"), Some(&b"target"[..]));
    assert_eq!(host.virtual_file(r"C:\target"), Some(&b"target"[..]));
}

#[test]
fn readonly_deletion_preserves_file_and_parent_directories() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\dir\sub\file", b"evidence")
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\dir\sub\file",
        VirtualFileAttributes {
            read_only: true,
            ..VirtualFileAttributes::default()
        },
    )
    .unwrap();
    assert!(!host.delete_file(r"C:\dir\sub\file", Engine::Runbox, 0));
    assert!(!host.delete_directory(r"C:\dir", true, Engine::Runbox, 0));
    assert!(host.directory_exists(r"C:\dir\sub"));
    assert_eq!(
        host.virtual_file(r"C:\dir\sub\file"),
        Some(&b"evidence"[..])
    );
    assert!(host.deleted_files().is_empty());
}

#[test]
fn file_attribute_changes_respect_baseline_promotion_limits() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    let attributes = VirtualFileAttributes {
        hidden: true,
        ..VirtualFileAttributes::default()
    };
    assert!(host
        .set_virtual_file_attributes("/etc/os-release", VirtualFileAttributes::default())
        .unwrap());
    assert!(matches!(
        host.set_virtual_file_attributes("/etc/os-release", attributes),
        Err(HostError::FileLimit)
    ));
    assert_eq!(
        host.virtual_file_attributes("/etc/os-release"),
        Some(VirtualFileAttributes::default())
    );
    assert!(host.snapshot().virtual_files.is_empty());

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_virtual_file_bytes: 0,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.set_virtual_file_attributes("/etc/os-release", attributes),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.virtual_file_attributes("/etc/os-release"),
        Some(VirtualFileAttributes::default())
    );
}

#[test]
fn displaced_file_evidence_preserves_target_attributes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let attributes = VirtualFileAttributes {
        hidden: true,
        ..VirtualFileAttributes::default()
    };
    host.add_virtual_file(r"C:\a", b"source").unwrap();
    host.add_virtual_file(r"C:\b", b"target").unwrap();
    host.set_virtual_file_attributes(r"C:\b", attributes)
        .unwrap();
    let _handle = host.open_virtual_file_read(r"C:\b").unwrap().unwrap();
    assert!(host.move_file(r"C:\a", r"C:\b", Engine::Runbox, 0).unwrap());
    assert_eq!(host.displaced_files()[0].attributes, attributes);
    assert_eq!(
        host.virtual_file_attributes(r"C:\b"),
        Some(VirtualFileAttributes::default())
    );
}

#[test]
fn attribute_change_trace_records_each_resulting_flag_and_origin() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\a", b"data").unwrap();
    let attributes = VirtualFileAttributes {
        read_only: true,
        hidden: false,
        system: true,
        archive: false,
    };
    assert!(host
        .set_virtual_file_attributes_from(r"C:\a", attributes, Engine::Cmd, 7)
        .unwrap());
    let snapshot = host.snapshot();
    let event = snapshot.trace.last().unwrap();
    assert_eq!(event.engine, Engine::Cmd);
    assert_eq!(event.depth, 7);
    assert_eq!(
        event.data.get("read_only").map(String::as_str),
        Some("true")
    );
    assert_eq!(event.data.get("hidden").map(String::as_str), Some("false"));
    assert_eq!(event.data.get("system").map(String::as_str), Some("true"));
    assert_eq!(event.data.get("archive").map(String::as_str), Some("false"));
}

#[test]
fn directory_attributes_are_independent_and_reset_after_recreation() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Parent\Child").unwrap();
    let attributes = VirtualDirectoryAttributes {
        hidden: true,
        system: true,
        ..VirtualDirectoryAttributes::default()
    };
    assert!(!host
        .set_virtual_directory_attributes(r"C:\missing", attributes)
        .unwrap());
    assert!(host
        .set_virtual_directory_attributes(r"c:\PARENT\CHILD", attributes)
        .unwrap());
    assert_eq!(
        host.virtual_directory_attributes(r"C:\Parent\Child"),
        Some(attributes)
    );
    assert_eq!(
        host.virtual_directory_attributes(r"C:\Parent"),
        Some(VirtualDirectoryAttributes::default())
    );
    assert!(host.remove_virtual_directory(r"C:\Parent\Child", false));
    host.add_virtual_directory(r"C:\Parent\Child").unwrap();
    assert_eq!(
        host.virtual_directory_attributes(r"C:\Parent\Child"),
        Some(VirtualDirectoryAttributes::default())
    );
}

#[test]
fn directory_modes_are_independent_and_reset_after_recreation() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/parent/child").unwrap();
    assert_eq!(host.virtual_directory_mode("/tmp/parent"), Some(0o755));
    assert_eq!(
        host.virtual_directory_mode("/tmp/parent/child"),
        Some(0o755)
    );
    assert!(!host
        .set_virtual_directory_mode("/tmp/missing", 0o700)
        .unwrap());
    assert!(host
        .set_virtual_directory_mode_from("/tmp/parent/child", 0o1750, Engine::Bash, 3)
        .unwrap());
    assert_eq!(host.virtual_directory_mode("/tmp/parent"), Some(0o755));
    assert_eq!(
        host.virtual_directory_mode("/tmp/parent/child"),
        Some(0o1750)
    );
    let cloned = host.clone();
    assert_eq!(
        cloned.virtual_directory_mode("/tmp/parent/child"),
        Some(0o1750)
    );
    let snapshot = host.snapshot();
    let event = snapshot.trace.last().unwrap();
    assert_eq!(event.engine, Engine::Bash);
    assert_eq!(event.depth, 3);
    assert_eq!(event.data.get("mode").map(String::as_str), Some("1750"));
    assert!(matches!(
        host.set_virtual_directory_mode("/tmp/parent/child", 0o10000),
        Err(HostError::InvalidFileMode)
    ));
    assert!(host.remove_virtual_directory("/tmp/parent/child", false));
    host.add_virtual_directory("/tmp/parent/child").unwrap();
    assert_eq!(
        host.virtual_directory_mode("/tmp/parent/child"),
        Some(0o755)
    );
}

#[test]
fn posix_mode_changes_require_searchable_ancestors() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/private/file", b"evidence")
            .unwrap();
        host.add_virtual_directory("/tmp/private/child").unwrap();
        host.set_virtual_directory_mode("/tmp/private", 0o400)
            .unwrap();
        assert!(matches!(
            host.set_virtual_file_mode("/tmp/private/file", 0o777),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.set_virtual_directory_mode("/tmp/private/child", 0o777),
            Err(HostError::AccessDenied)
        ));
        assert_eq!(host.virtual_file_mode("/tmp/private/file"), Some(0o644));
        assert_eq!(
            host.virtual_directory_mode("/tmp/private/child"),
            Some(0o755)
        );
    }
}

#[test]
fn posix_directory_removal_checks_parent_and_recursive_permissions() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_directory("/tmp/locked/empty").unwrap();
        host.set_virtual_directory_mode("/tmp/locked", 0o500)
            .unwrap();
        assert!(!host.delete_directory("/tmp/locked/empty", false, Engine::Bash, 0));
        assert!(host.directory_exists("/tmp/locked/empty"));

        host.set_virtual_directory_mode("/tmp/locked", 0o700)
            .unwrap();
        host.add_virtual_directory("/tmp/locked/empty/nested")
            .unwrap();
        host.set_virtual_directory_mode("/tmp/locked/empty", 0o500)
            .unwrap();
        assert!(!host.delete_directory("/tmp/locked/empty", true, Engine::Bash, 0));
        assert!(host.directory_exists("/tmp/locked/empty"));
        assert!(host.directory_exists("/tmp/locked/empty/nested"));
    }
}

#[test]
fn posix_directory_creation_requires_parent_write_and_search() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        for mode in [0o500, 0o600] {
            let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
            host.add_virtual_directory("/tmp/no-create").unwrap();
            host.set_virtual_directory_mode("/tmp/no-create", mode)
                .unwrap();
            assert!(matches!(
                host.add_virtual_directory("/tmp/no-create/nested/child"),
                Err(HostError::AccessDenied)
            ));
            assert!(!host.directory_exists("/tmp/no-create/nested"));
            assert!(!host.directory_exists("/tmp/no-create/nested/child"));
        }
    }
}

#[test]
fn posix_file_unlink_requires_parent_write_and_search_even_when_forced() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        for mode in [0o500, 0o600] {
            let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
            host.add_virtual_file("/tmp/no-delete/file", b"evidence")
                .unwrap();
            host.set_virtual_file_mode("/tmp/no-delete/file", 0o400)
                .unwrap();
            host.set_virtual_directory_mode("/tmp/no-delete", mode)
                .unwrap();
            assert!(matches!(
                host.try_delete_file("/tmp/no-delete/file", Engine::Bash, 0),
                Err(HostError::AccessDenied)
            ));
            assert!(!host.delete_file("/tmp/no-delete/file", Engine::Bash, 0));
            assert!(!host.delete_file_force("/tmp/no-delete/file", Engine::Bash, 0));
            assert_eq!(
                host.virtual_file("/tmp/no-delete/file"),
                Some(&b"evidence"[..])
            );
            assert!(host.deleted_files().is_empty());
            host.set_virtual_directory_mode("/tmp/no-delete", 0o700)
                .unwrap();
            assert!(host.delete_file("/tmp/no-delete/file", Engine::Bash, 0));
            assert_eq!(host.deleted_files().len(), 1);
        }
    }
}

#[test]
fn posix_move_requires_write_permission_on_both_parent_directories() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        for denied in ["/tmp/from", "/tmp/to"] {
            let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
            host.add_virtual_file("/tmp/from/file", b"source").unwrap();
            host.add_virtual_file("/tmp/to/file", b"source").unwrap();
            host.set_virtual_directory_mode(denied, 0o500).unwrap();
            assert!(matches!(
                host.move_file("/tmp/from/file", "/tmp/to/file", Engine::Bash, 0),
                Err(HostError::AccessDenied)
            ));
            assert_eq!(host.virtual_file("/tmp/from/file"), Some(&b"source"[..]));
            assert_eq!(host.virtual_file("/tmp/to/file"), Some(&b"source"[..]));
            assert!(!host.finish_file_move("/tmp/from/file", "/tmp/to/file", Engine::Bash, 0));
            assert!(host.deleted_files().is_empty());
        }
    }
}

#[test]
fn posix_move_does_not_require_read_permission_on_the_file() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/unreadable-source", b"secret")
            .unwrap();
        host.set_virtual_file_mode("/tmp/unreadable-source", 0o200)
            .unwrap();
        assert!(host
            .move_file(
                "/tmp/unreadable-source",
                "/tmp/unreadable-target",
                Engine::Bash,
                0
            )
            .unwrap());
        assert!(host.virtual_file("/tmp/unreadable-source").is_none());
        assert_eq!(
            host.virtual_file("/tmp/unreadable-target"),
            Some(&b"secret"[..])
        );
        assert_eq!(
            host.virtual_file_mode("/tmp/unreadable-target"),
            Some(0o200)
        );
    }
}

#[test]
fn posix_directory_write_permission_controls_file_creation_not_existing_file_writes() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/no-create/existing", b"before")
            .unwrap();
        host.set_virtual_directory_mode("/tmp/no-create", 0o500)
            .unwrap();
        assert!(matches!(
            host.open_virtual_file_write("/tmp/no-create/missing", false),
            Ok(None)
        ));
        for path in ["/tmp/no-create/new", "/tmp/no-create/nested/new"] {
            assert!(matches!(
                host.write_file(path, b"x", false, Engine::Bash, 0),
                Err(HostError::AccessDenied)
            ));
            assert!(host.virtual_file(path).is_none());
        }
        host.write_file("/tmp/no-create/existing", b"after", false, Engine::Bash, 0)
            .unwrap();
        assert_eq!(
            host.virtual_file("/tmp/no-create/existing"),
            Some(&b"after"[..])
        );
    }
}

#[test]
fn posix_search_checks_directories_before_parent_components() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_directory("/tmp/locked").unwrap();
        host.add_virtual_file("/tmp/data", b"evidence").unwrap();
        host.set_virtual_directory_mode("/tmp/locked", 0o400)
            .unwrap();
        let path = "/tmp/locked/../data";
        assert!(!host.can_search_path(path));
        assert!(matches!(
            host.try_read_file(path, Engine::Bash, 0),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.write_file(path, b"changed", false, Engine::Bash, 0),
            Err(HostError::AccessDenied)
        ));
        assert_eq!(host.virtual_file("/tmp/data"), Some(&b"evidence"[..]));
        assert_eq!(
            host.try_read_file("/tmp/data", Engine::Bash, 0).unwrap(),
            Some(b"evidence".to_vec())
        );
    }
}

#[test]
fn posix_directory_attribute_writes_require_parent_search_permission() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_directory("/tmp/private/nested").unwrap();
        host.add_virtual_directory("/tmp/outside").unwrap();
        host.set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        let attributes = VirtualDirectoryAttributes {
            hidden: true,
            ..VirtualDirectoryAttributes::default()
        };
        for path in [
            "/tmp/private/nested",
            "/tmp/private/missing",
            "/tmp/private/../outside",
        ] {
            assert!(
                matches!(
                    host.set_virtual_directory_attributes(path, attributes),
                    Err(HostError::AccessDenied)
                ),
                "{platform:?}: {path}"
            );
        }
        assert_eq!(
            host.virtual_directory_attributes("/tmp/private/nested"),
            Some(VirtualDirectoryAttributes::default())
        );
        assert_eq!(
            host.virtual_directory_attributes("/tmp/outside"),
            Some(VirtualDirectoryAttributes::default())
        );
        host.set_virtual_directory_mode("/tmp/private", 0o700)
            .unwrap();
        assert!(host
            .set_virtual_directory_attributes("/tmp/private/nested", attributes)
            .unwrap());
        assert_eq!(
            host.virtual_directory_attributes("/tmp/private/nested"),
            Some(attributes)
        );
    }
}

#[test]
fn posix_file_attribute_writes_require_directory_search_permission() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/private/file", b"data").unwrap();
        host.add_virtual_file("/tmp/outside", b"outside").unwrap();
        host.set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        let attributes = VirtualFileAttributes {
            hidden: true,
            ..VirtualFileAttributes::default()
        };
        for path in [
            "/tmp/private/file",
            "/tmp/private/missing",
            "/tmp/private/../outside",
        ] {
            assert!(
                matches!(
                    host.set_virtual_file_attributes(path, attributes),
                    Err(HostError::AccessDenied)
                ),
                "{platform:?}: {path}"
            );
        }
        assert_eq!(
            host.virtual_file_attributes("/tmp/private/file"),
            Some(VirtualFileAttributes::default())
        );
        assert_eq!(
            host.virtual_file_attributes("/tmp/outside"),
            Some(VirtualFileAttributes::default())
        );
        host.set_virtual_directory_mode("/tmp/private", 0o700)
            .unwrap();
        assert!(host
            .set_virtual_file_attributes("/tmp/private/file", attributes)
            .unwrap());
        assert_eq!(
            host.virtual_file_attributes("/tmp/private/file"),
            Some(attributes)
        );
    }
}

#[test]
fn posix_directory_search_permission_blocks_new_path_access_not_open_handles() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/private/nested/file", b"secret")
            .unwrap();
        let reader = host
            .open_virtual_file_read("/tmp/private/nested/file")
            .unwrap()
            .unwrap();
        let writer = host
            .open_virtual_file_write("/tmp/private/nested/file", true)
            .unwrap()
            .unwrap();
        host.set_virtual_directory_mode("/tmp/private", 0o600)
            .unwrap();
        for path in ["/tmp/private/nested/file", "/tmp/private/nested/missing"] {
            assert!(matches!(
                host.try_read_file(path, Engine::Bash, 0),
                Err(HostError::AccessDenied)
            ));
            assert!(matches!(
                host.write_file(path, b"x", false, Engine::Bash, 0),
                Err(HostError::AccessDenied)
            ));
            assert!(matches!(
                host.open_virtual_file_read(path),
                Err(HostError::AccessDenied)
            ));
        }
        assert_eq!(
            host.read_virtual_file_handle(reader, 6).unwrap(),
            Some(b"secret".to_vec())
        );
        assert!(host.write_virtual_file_handle(writer, b"!").unwrap());
        assert_eq!(
            host.virtual_file("/tmp/private/nested/file"),
            Some(&b"secret!"[..])
        );
    }
}

#[test]
fn posix_file_read_mode_blocks_new_reads_but_preserves_open_handles_and_evidence() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/mode-read-test", b"secret")
            .unwrap();
        let handle = host
            .open_virtual_file_read("/tmp/mode-read-test")
            .unwrap()
            .unwrap();
        host.set_virtual_file_mode("/tmp/mode-read-test", 0o200)
            .unwrap();
        assert!(matches!(
            host.open_virtual_file_read("/tmp/mode-read-test"),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.try_read_file("/tmp/mode-read-test", Engine::Bash, 0),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.try_read_file("/tmp/missing-read-test", Engine::Bash, 0),
            Ok(None)
        ));
        assert_eq!(host.read_file("/tmp/mode-read-test", Engine::Bash, 0), None);
        assert_eq!(
            host.read_virtual_file_handle(handle, 6).unwrap(),
            Some(b"secret".to_vec())
        );
        assert_eq!(
            host.virtual_file("/tmp/mode-read-test"),
            Some(&b"secret"[..])
        );
    }
}

#[test]
fn posix_file_write_mode_blocks_new_writes_but_not_existing_handles_or_unlink() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/mode-test", b"original")
            .unwrap();
        let handle = host
            .open_virtual_file_write("/tmp/mode-test", false)
            .unwrap()
            .unwrap();
        host.set_virtual_file_mode("/tmp/mode-test", 0o444).unwrap();
        assert!(matches!(
            host.write_file("/tmp/mode-test", b"denied", false, Engine::Bash, 0),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.open_virtual_file_write("/tmp/mode-test", false),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.lease_virtual_file_write("/tmp/mode-test", true, false, false, Engine::Bash, 0,),
            Err(HostError::AccessDenied)
        ));
        assert_eq!(host.virtual_file("/tmp/mode-test"), Some(&b"original"[..]));
        assert!(host.write_virtual_file_handle(handle, b"changed").unwrap());
        assert_eq!(host.virtual_file("/tmp/mode-test"), Some(&b"changedl"[..]));
        assert!(host.remove_virtual_file("/tmp/mode-test"));
    }
}

#[test]
fn file_modes_follow_files_and_update_executable_status() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/a", b"data").unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/a"), Some(0o644));
    assert!(host.set_virtual_file_mode("/tmp/a", 0o750).unwrap());
    assert!(host.is_executable("/tmp/a"));
    host.add_virtual_file("/tmp/a", b"new").unwrap();
    assert!(host
        .move_file("/tmp/a", "/tmp/b", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_file_mode("/tmp/b"), Some(0o750));
    assert!(host.set_virtual_file_mode("/tmp/b", 0o640).unwrap());
    assert!(!host.is_executable("/tmp/b"));
    assert!(matches!(
        host.set_virtual_file_mode("/tmp/b", 0o10000),
        Err(HostError::InvalidFileMode)
    ));
    assert_eq!(host.virtual_file_mode("/tmp/b"), Some(0o640));
    host.register_executable("/tmp/b", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.virtual_file_mode("/tmp/b"), Some(0o751));
    host.add_virtual_file("/tmp/c", b"new").unwrap();
    assert!(host.finish_file_move("/tmp/b", "/tmp/c", Engine::Runbox, 0));
    assert_eq!(host.virtual_file_mode("/tmp/c"), Some(0o751));
    assert!(host.delete_file("/tmp/c", Engine::Runbox, 0));
    assert_eq!(host.deleted_files()[0].posix_mode, Some(0o751));
}

#[test]
fn file_mode_changes_respect_baseline_limits() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.set_virtual_file_mode("/etc/os-release", 0o600),
        Err(HostError::FileLimit)
    ));
    assert_eq!(host.virtual_file_mode("/etc/os-release"), Some(0o644));
}

#[test]
fn read_handle_limit_and_exhausted_deletion_keep_evidence_queryable() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_open_virtual_files: 1,
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abc").unwrap();
    let handle = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    assert!(matches!(
        host.open_virtual_file_read(r"C:\a"),
        Err(HostError::FileHandleLimit)
    ));
    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    assert_eq!(host.virtual_volume().used_bytes, 0);
    assert_eq!(
        host.read_virtual_file_handle(handle, 5).unwrap(),
        Some(b"abc".to_vec())
    );
    assert!(host.close_virtual_file_handle(handle));
    assert_eq!(host.deleted_file_content(1).unwrap(), Some(b"abc".to_vec()));
}

#[test]
fn windows_paths_preserve_creation_case_and_parent_spelling() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\MiXeD\Sub").unwrap();
    host.add_virtual_file(r"c:\mixed\sUB\Notes.TXT", b"first")
        .unwrap();
    host.add_virtual_file(r"C:\MIXED\sub\notes.txt", b"second")
        .unwrap();

    assert_eq!(
        host.virtual_directory_display_path(r"c:\MIXED\SUB"),
        Some(r"C:\MiXeD\Sub")
    );
    assert_eq!(
        host.virtual_file_display_path(r"C:\mixed\sub\NOTES.txt"),
        Some(r"C:\MiXeD\Sub\Notes.TXT")
    );
    assert_eq!(
        host.virtual_file(r"c:\MIXED\sub\notes.TXT"),
        Some(b"second".as_slice())
    );
    assert!(host.finish_file_move(
        r"c:\mixed\sub\notes.txt",
        r"C:\MIXED\SUB\NOTES.txt",
        Engine::Runbox,
        0,
    ));
    assert_eq!(
        host.virtual_file_display_path(r"c:\mixed\sub\notes.txt"),
        Some(r"C:\MiXeD\Sub\NOTES.txt")
    );
    assert!(host.deleted_files().is_empty());
}

#[test]
fn posix_paths_remain_case_sensitive_and_preserve_relative_parents() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("../Work/Note", b"one").unwrap();
    host.add_virtual_file("../work/note", b"two").unwrap();
    assert_eq!(
        host.virtual_directory_display_path("../Work"),
        Some("../Work")
    );
    assert_eq!(
        host.virtual_file_display_path("../Work/Note"),
        Some("../Work/Note")
    );
    assert_eq!(
        host.virtual_file_display_path("../work/note"),
        Some("../work/note")
    );
    assert_eq!(host.virtual_file_display_path("../WORK/note"), None);
}

#[test]
fn live_files_are_compressed_and_support_borrowed_and_ranged_reads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<VirtualHost>();

    let mut host = VirtualHost::new(AnalysisLimits::default());
    let bytes = vec![b'x'; content::CHUNK_SIZE + 8192];
    host.add_virtual_file(r"C:\large", &bytes).unwrap();
    let file = &host.files[&host.normalize_path(r"C:\large")];
    assert!(file.content.stored_bytes() < bytes.len() / 4);
    assert!(file.borrowed_bytes.get().is_none());
    assert_eq!(
        host.virtual_file_content_range(r"C:\large", content::CHUNK_SIZE - 3, 10)
            .unwrap(),
        Some(vec![b'x'; 10])
    );
    assert!(file.borrowed_bytes.get().is_none());
    assert_eq!(host.virtual_file(r"C:\large"), Some(bytes.as_slice()));
    assert!(file.borrowed_bytes.get().is_some());

    let cloned = host.clone();
    assert!(cloned.files[&cloned.normalize_path(r"C:\large")]
        .borrowed_bytes
        .get()
        .is_none());
    host.write_file(r"C:\large", b"tail", true, Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.virtual_file_content_range(r"C:\large", bytes.len(), 10)
            .unwrap(),
        Some(b"tail".to_vec())
    );
    assert_eq!(cloned.virtual_file(r"C:\large"), Some(bytes.as_slice()));
    assert_eq!(
        host.virtual_file(r"C:\large").unwrap().len(),
        bytes.len() + 4
    );
    assert_eq!(
        host.virtual_file_content_range(r"C:\missing", 0, 1)
            .unwrap(),
        None
    );
}

#[test]
fn replacing_and_deleting_live_files_reclaims_obsolete_chunks() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for value in 1..=4 {
        host.add_virtual_file(r"C:\large", &vec![value; content::CHUNK_SIZE])
            .unwrap();
        assert_eq!(host.live_chunks.len(), 1);
    }
    host.add_virtual_file(r"C:\copy", &vec![4; content::CHUNK_SIZE])
        .unwrap();
    assert_eq!(host.live_chunks.len(), 1);
    assert!(host.remove_virtual_file(r"C:\large"));
    assert_eq!(host.live_chunks.len(), 1);
    assert!(host.remove_virtual_file(r"C:\copy"));
    assert_eq!(host.live_chunks.len(), 0);
}

#[test]
fn finish_move_checks_destinations_and_preserves_same_path_aliases() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\source", b"source").unwrap();
    host.add_virtual_file(r"C:\Temp\other", b"other").unwrap();

    assert!(!host.finish_file_move(r"C:\Temp\source", r"C:\Temp\missing", Engine::Runbox, 0));
    assert!(!host.finish_file_move(r"C:\Temp\source", r"C:\Temp\other", Engine::Runbox, 0));
    assert!(host.finish_file_move(r"C:\Temp\source", r"c:\temp\SOURCE", Engine::Runbox, 0));
    assert_eq!(
        host.virtual_file(r"C:\Temp\source"),
        Some(b"source".as_slice())
    );
    assert!(host.deleted_files().is_empty());
}

#[test]
fn virtual_host_enumerates_and_removes_provider_state() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_environment("Demo", "safe");
    host.write_registry(r"HKCU\Software\Demo\Name", "safe", Engine::PowerShell, 0);
    host.write_registry(r"HKCU\Software\Demo2\Name", "other", Engine::PowerShell, 0);

    assert!(host
        .environment_entries()
        .contains(&("demo".into(), "safe".into())));
    assert_eq!(
        host.list_registry(r"hkcu\software\demo", Engine::PowerShell, 0),
        [(r"hkcu\software\demo\name".into(), "safe".into())]
    );
    assert!(host.remove_environment("DEMO"));
    assert_eq!(
        host.delete_registry(r"HKCU\Software\Demo", true, Engine::PowerShell, 0),
        1
    );
    assert!(host.environment("demo").is_none());
    assert!(host
        .read_registry(r"HKCU\Software\Demo\Name", Engine::PowerShell, 0)
        .is_none());
    assert_eq!(
        host.read_registry(r"HKCU\Software\Demo2\Name", Engine::PowerShell, 0),
        Some("other".into())
    );
}
#[test]
fn attribute_setters_reject_file_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"").unwrap();
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let file_before = host.virtual_file_attributes("/tmp/file");
    let directory_before = host.virtual_directory_attributes("/tmp/dir");
    let changed = VirtualFileAttributes {
        hidden: true,
        ..Default::default()
    };
    assert!(matches!(
        host.set_virtual_file_attributes("/tmp/parent/../file", changed),
        Err(HostError::NotDirectory)
    ));
    assert!(matches!(
        host.set_virtual_directory_attributes("/tmp/parent/../dir", changed),
        Err(HostError::NotDirectory)
    ));
    assert_eq!(host.virtual_file_attributes("/tmp/file"), file_before);
    assert_eq!(
        host.virtual_directory_attributes("/tmp/dir"),
        directory_before
    );
}

#[test]
fn mode_setters_reject_file_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"").unwrap();
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let file_before = host.virtual_file_mode("/tmp/file");
    let directory_before = host.virtual_directory_mode("/tmp/dir");
    assert!(matches!(
        host.set_virtual_file_mode("/tmp/parent/../file", 0o700),
        Err(HostError::NotDirectory)
    ));
    assert!(matches!(
        host.set_virtual_directory_mode("/tmp/parent/../dir", 0o700),
        Err(HostError::NotDirectory)
    ));
    assert_eq!(host.virtual_file_mode("/tmp/file"), file_before);
    assert_eq!(host.virtual_directory_mode("/tmp/dir"), directory_before);
}

#[test]
fn timestamp_setters_reject_file_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"").unwrap();
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let timestamps = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    let file_before = host.virtual_file_timestamps("/tmp/file");
    let directory_before = host.virtual_directory_timestamps("/tmp/dir");
    assert!(matches!(
        host.set_virtual_file_timestamps("/tmp/parent/../file", timestamps),
        Err(HostError::NotDirectory)
    ));
    assert!(matches!(
        host.set_virtual_directory_timestamps("/tmp/parent/../dir", timestamps),
        Err(HostError::NotDirectory)
    ));
    assert_eq!(host.virtual_file_timestamps("/tmp/file"), file_before);
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/dir"),
        directory_before
    );
}

#[test]
fn file_and_directory_deletion_report_file_parent_components() {
    for (mut host, parent, file, directory, invalid_file, invalid_directory) in [
        (
            VirtualHost::linux(AnalysisLimits::default()),
            "/tmp/parent",
            "/tmp/file",
            "/tmp/dir",
            "/tmp/parent/../file",
            "/tmp/parent/../dir",
        ),
        (
            VirtualHost::new(AnalysisLimits::default()),
            r"C:\Temp\parent",
            r"C:\Temp\file",
            r"C:\Temp\dir",
            r"C:\Temp\parent\..\file",
            r"C:\Temp\parent\..\dir",
        ),
    ] {
        host.add_virtual_file(parent, b"parent").unwrap();
        host.add_virtual_file(file, b"file").unwrap();
        host.add_virtual_directory(directory).unwrap();
        assert!(matches!(
            host.try_delete_file(invalid_file, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(!host.delete_file(invalid_file, Engine::Runbox, 0));
        assert!(!host.delete_file_force(invalid_file, Engine::Runbox, 0));
        assert!(matches!(
            host.try_delete_directory(invalid_directory, true, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(!host.delete_directory(invalid_directory, true, Engine::Runbox, 0));
        assert_eq!(host.virtual_file(file), Some(&b"file"[..]));
        assert!(host.directory_exists(directory));
    }
}

#[test]
fn directory_access_reports_file_parent_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"parent").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let before = host.virtual_directory_timestamps("/tmp/dir");
    for path in ["/tmp/parent/child", "/tmp/parent/../dir"] {
        assert!(matches!(
            host.check_directory_access(path, true, true),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.access_directory_for_read(path, true),
            Err(HostError::NotDirectory)
        ));
    }
    assert_eq!(host.virtual_directory_timestamps("/tmp/dir"), before);
    assert!(matches!(
        host.check_directory_access("/tmp/missing", true, true),
        Ok(false)
    ));
    let mut windows = VirtualHost::new(AnalysisLimits::default());
    windows
        .add_virtual_file(r"C:\Temp\parent", b"parent")
        .unwrap();
    assert!(matches!(
        windows.check_directory_access(r"C:\Temp\parent\child", true, true),
        Err(HostError::NotDirectory)
    ));
    assert!(matches!(
        windows.access_directory_for_read(r"C:\Temp\parent\child", true),
        Err(HostError::NotDirectory)
    ));
}

#[test]
fn direct_file_handles_report_file_parent_components() {
    for (mut host, parent, target, invalid) in [
        (
            VirtualHost::linux(AnalysisLimits {
                max_open_virtual_files: 1,
                ..AnalysisLimits::default()
            }),
            "/tmp/parent",
            "/tmp/target",
            "/tmp/parent/../target",
        ),
        (
            VirtualHost::new(AnalysisLimits {
                max_open_virtual_files: 1,
                ..AnalysisLimits::default()
            }),
            r"C:\Temp\parent",
            r"C:\Temp\target",
            r"C:\Temp\parent\child",
        ),
    ] {
        host.add_virtual_file(parent, b"parent").unwrap();
        host.add_virtual_file(target, b"target").unwrap();
        assert!(matches!(
            host.open_virtual_file_read(invalid),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.open_virtual_file_write(invalid, false),
            Err(HostError::NotDirectory)
        ));
        let handle = host.open_virtual_file_read(target).unwrap().unwrap();
        assert_eq!(
            host.read_virtual_file_handle(handle, 6).unwrap(),
            Some(b"target".to_vec())
        );
    }
}

#[test]
fn file_timestamps_follow_reads_writes_and_moves() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/clock", b"first").unwrap();
    let now = host.virtual_time().unix_millis;
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    assert!(host
        .set_virtual_file_timestamps("/tmp/clock", original)
        .unwrap());
    assert_eq!(
        host.try_read_file("/tmp/clock", Engine::Runbox, 0).unwrap(),
        Some(b"first".to_vec())
    );
    assert_eq!(
        host.virtual_file_timestamps("/tmp/clock"),
        Some(VirtualTimestamps {
            accessed_millis: now,
            ..original
        })
    );
    host.write_file("/tmp/clock", b"!", true, Engine::Runbox, 0)
        .unwrap();
    let updated = VirtualTimestamps {
        created_millis: 10,
        modified_millis: now,
        accessed_millis: now,
    };
    assert_eq!(host.virtual_file_timestamps("/tmp/clock"), Some(updated));
    assert!(host
        .move_file("/tmp/clock", "/tmp/moved-clock", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file_timestamps("/tmp/moved-clock"),
        Some(updated)
    );
    assert_eq!(
        host.snapshot()
            .virtual_files
            .iter()
            .find(|file| file.path == "/tmp/moved-clock")
            .unwrap()
            .timestamps,
        updated
    );
    assert!(host.delete_file("/tmp/moved-clock", Engine::Runbox, 0));
    assert_eq!(host.deleted_files().last().unwrap().timestamps, updated);
}

#[test]
fn file_handle_timestamps_follow_identity_and_failed_writes_do_not_change_them() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/clock", b"first").unwrap();
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_file_timestamps("/tmp/clock", original)
        .unwrap();
    let reader = host.open_virtual_file_read("/tmp/clock").unwrap().unwrap();
    let writer = host
        .open_virtual_file_write("/tmp/clock", false)
        .unwrap()
        .unwrap();
    assert!(host
        .move_file("/tmp/clock", "/tmp/moved-clock", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.read_virtual_file_handle(reader, 1).unwrap(),
        Some(b"f".to_vec())
    );
    let now = host.virtual_time().unix_millis;
    assert_eq!(
        host.virtual_file_timestamps("/tmp/moved-clock"),
        Some(VirtualTimestamps {
            accessed_millis: now,
            ..original
        })
    );
    assert!(host.write_virtual_file_handle(writer, b"z").unwrap());
    let updated = VirtualTimestamps {
        created_millis: 10,
        accessed_millis: now,
        modified_millis: now,
    };
    assert_eq!(
        host.virtual_file_timestamps("/tmp/moved-clock"),
        Some(updated)
    );
    host.set_virtual_file_mode("/tmp/moved-clock", 0).unwrap();
    assert!(matches!(
        host.write_file("/tmp/moved-clock", b"failure", false, Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert_eq!(
        host.virtual_file_timestamps("/tmp/moved-clock"),
        Some(updated)
    );
}

#[test]
fn setting_file_timestamps_checks_search_and_baseline_limits() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    let before = host.virtual_file_timestamps("/etc/os-release").unwrap();
    let changed = VirtualTimestamps {
        modified_millis: before.modified_millis - 1,
        ..before
    };
    assert!(matches!(
        host.set_virtual_file_timestamps("/etc/os-release", changed),
        Err(HostError::FileLimit)
    ));
    assert_eq!(
        host.virtual_file_timestamps("/etc/os-release"),
        Some(before)
    );

    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/clock", b"first").unwrap();
    host.set_virtual_directory_mode("/tmp", 0).unwrap();
    assert!(matches!(
        host.set_virtual_file_timestamps("/tmp/clock", changed),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn changed_baseline_directory_timestamps_are_present_in_snapshots() {
    let mut profile = RunboxProfile::linux();
    profile.clock = ClockSource::Host;
    let mut host = VirtualHost::from_profile(profile);
    assert!(!host
        .snapshot()
        .virtual_directories
        .iter()
        .any(|entry| entry.path == "/tmp"));
    host.write_file("/tmp/new", b"data", false, Engine::Runbox, 0)
        .unwrap();
    let snapshot = host.snapshot();
    let directory = snapshot
        .virtual_directories
        .iter()
        .find(|entry| entry.path == "/tmp")
        .expect("changed baseline directory must be reported");
    assert_eq!(
        Some(directory.timestamps),
        host.virtual_directory_timestamps("/tmp")
    );
    let mut profile = RunboxProfile::linux();
    profile.clock = ClockSource::Host;
    let mut host = VirtualHost::from_profile(profile);
    assert!(host.access_directory_for_read("/tmp", false).unwrap());
    assert!(host
        .snapshot()
        .virtual_directories
        .iter()
        .any(|entry| entry.path == "/tmp"));
}

#[test]
fn executable_registration_respects_parent_directory_access() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/locked/existing", b"data")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    assert!(matches!(
        host.register_executable("/tmp/locked/new", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert!(host.virtual_file("/tmp/locked/new").is_none());
    host.register_executable("/tmp/locked/existing", Engine::Runbox, 0)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0o600)
        .unwrap();
    assert!(matches!(
        host.register_executable("/tmp/locked/existing", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.register_executable("/tmp/locked/new", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn rejected_executable_registration_does_not_create_parent_directories() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp", original)
        .unwrap();
    assert!(matches!(
        host.register_executable("/tmp/new/path/file", Engine::Runbox, 0),
        Err(HostError::FileLimit)
    ));
    assert!(!host.directory_exists("/tmp/new"));
    assert!(!host.directory_exists("/tmp/new/path"));
    assert_eq!(host.virtual_directory_timestamps("/tmp"), Some(original));
}

#[test]
fn registering_new_executable_updates_parent_modification_time() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    host.register_executable("/tmp/clock-dir/file", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(VirtualTimestamps {
            modified_millis: host.virtual_time().unix_millis,
            ..original
        })
    );
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    host.register_executable("/tmp/clock-dir/file", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(original)
    );
}

#[test]
fn removing_directory_updates_parent_modification_time_only_on_success() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir/child").unwrap();
    host.add_virtual_file("/tmp/clock-dir/child/file", b"data")
        .unwrap();
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    assert!(!host.delete_directory("/tmp/clock-dir/child", false, Engine::Runbox, 0));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(original)
    );
    assert!(host.delete_directory("/tmp/clock-dir/child", true, Engine::Runbox, 0));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(VirtualTimestamps {
            modified_millis: host.virtual_time().unix_millis,
            ..original
        })
    );
}

#[test]
fn creating_directories_updates_each_parent_modification_time() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    host.add_virtual_directory("/tmp/clock-dir/nested/child")
        .unwrap();
    let updated = VirtualTimestamps {
        modified_millis: host.virtual_time().unix_millis,
        ..original
    };
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(updated)
    );
    host.set_virtual_directory_timestamps("/tmp/clock-dir/nested", original)
        .unwrap();
    host.add_virtual_directory("/tmp/clock-dir/nested/child")
        .unwrap();
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir/nested"),
        Some(original)
    );
    host.add_virtual_directory("/tmp/clock-dir/nested/second")
        .unwrap();
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir/nested"),
        Some(updated)
    );
}

#[test]
fn moving_file_updates_both_parent_directory_modification_times() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/from").unwrap();
    host.add_virtual_directory("/tmp/to").unwrap();
    host.add_virtual_file("/tmp/from/file", b"data").unwrap();
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    for path in ["/tmp/from", "/tmp/to"] {
        host.set_virtual_directory_timestamps(path, original)
            .unwrap();
    }
    assert!(host
        .move_file("/tmp/from/file", "/tmp/from/file", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/from"),
        Some(original)
    );
    assert!(host
        .move_file("/tmp/from/file", "/tmp/to/file", Engine::Runbox, 0)
        .unwrap());
    let updated = VirtualTimestamps {
        modified_millis: host.virtual_time().unix_millis,
        ..original
    };
    for path in ["/tmp/from", "/tmp/to"] {
        assert_eq!(host.virtual_directory_timestamps(path), Some(updated));
    }

    host.add_virtual_file("/tmp/from/file", b"data").unwrap();
    for path in ["/tmp/from", "/tmp/to"] {
        host.set_virtual_directory_timestamps(path, original)
            .unwrap();
    }
    assert!(host.finish_file_move("/tmp/to/file", "/tmp/from/file", Engine::Runbox, 0));
    for path in ["/tmp/from", "/tmp/to"] {
        assert_eq!(host.virtual_directory_timestamps(path), Some(updated));
    }
}

#[test]
fn removing_file_updates_parent_directory_modification_time() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    host.add_virtual_file("/tmp/clock-dir/file", b"data")
        .unwrap();
    let original = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_directory_timestamps("/tmp/clock-dir", original)
        .unwrap();
    assert!(!host.delete_file("/tmp/clock-dir/missing", Engine::Runbox, 0));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(original)
    );
    assert!(host.delete_file("/tmp/clock-dir/file", Engine::Runbox, 0));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(VirtualTimestamps {
            modified_millis: host.virtual_time().unix_millis,
            ..original
        })
    );
}

#[test]
fn creating_file_updates_parent_directory_modification_time() {
    for (mut host, directory, file) in [
        (
            VirtualHost::linux(AnalysisLimits::default()),
            "/tmp/clock-dir",
            "/tmp/clock-dir/file",
        ),
        (
            VirtualHost::new(AnalysisLimits::default()),
            r"c:\clock-dir",
            r"c:\clock-dir\file",
        ),
    ] {
        host.add_virtual_directory(directory).unwrap();
        let original = VirtualTimestamps {
            created_millis: 10,
            modified_millis: 20,
            accessed_millis: 30,
        };
        host.set_virtual_directory_timestamps(directory, original)
            .unwrap();
        let now = host.virtual_time().unix_millis;
        host.write_file(file, b"data", false, Engine::Runbox, 0)
            .unwrap();
        assert_eq!(
            host.virtual_directory_timestamps(directory),
            Some(VirtualTimestamps {
                modified_millis: now,
                ..original
            })
        );
        host.set_virtual_directory_timestamps(directory, original)
            .unwrap();
        host.write_file(file, b"more", false, Engine::Runbox, 0)
            .unwrap();
        assert_eq!(host.virtual_directory_timestamps(directory), Some(original));
        assert!(host
            .write_file(directory, b"bad", false, Engine::Runbox, 0)
            .is_err());
        assert_eq!(host.virtual_directory_timestamps(directory), Some(original));
    }
}

#[test]
fn directory_timestamps_are_recorded_and_reset_after_recreation() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    let now = host.virtual_time().unix_millis;
    let custom = VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    assert!(host
        .set_virtual_directory_timestamps("/tmp/clock-dir", custom)
        .unwrap());
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(custom)
    );
    assert_eq!(
        host.snapshot()
            .virtual_directories
            .iter()
            .find(|directory| directory.path == "/tmp/clock-dir")
            .unwrap()
            .timestamps,
        custom
    );
    assert!(host.delete_directory("/tmp/clock-dir", false, Engine::Runbox, 0));
    host.add_virtual_directory("/tmp/clock-dir").unwrap();
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/clock-dir"),
        Some(VirtualTimestamps {
            created_millis: now,
            modified_millis: now,
            accessed_millis: now,
        })
    );
}

#[test]
fn files_and_directories_cannot_share_the_same_path() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/directory").unwrap();
    host.add_virtual_file("/tmp/file", b"unchanged").unwrap();
    assert!(matches!(
        host.write_file("/tmp/directory", b"data", false, Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert!(matches!(
        host.create_directory("/tmp/file", Engine::Runbox, 0),
        Err(HostError::AlreadyExists)
    ));
    assert!(matches!(
        host.move_file("/tmp/file", "/tmp/directory", Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert!(matches!(
        host.register_executable("/tmp/directory", Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert_eq!(host.virtual_file("/tmp/directory"), None);
    assert!(!host.directory_exists("/tmp/file"));
    assert_eq!(
        host.virtual_file("/tmp/file"),
        Some(b"unchanged".as_slice())
    );
}

#[test]
fn file_components_cannot_be_traversed_as_directories() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"file").unwrap();
    host.add_virtual_file("/tmp/victim", b"victim").unwrap();
    for path in ["/tmp/file/child", "/tmp/file/../victim"] {
        assert!(matches!(
            host.write_file(path, b"bad", false, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.try_read_file(path, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.create_directory(path, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.register_executable(path, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.move_file("/tmp/victim", path, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.move_file(path, "/tmp/victim", Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.lease_virtual_file_read(path, false, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
    }
    assert_eq!(host.virtual_file("/tmp/victim"), Some(b"victim".as_slice()));
    assert!(!host.directory_exists("/tmp/file"));

    let mut windows = VirtualHost::new(AnalysisLimits::default());
    windows.add_virtual_file(r"C:\test-file", b"file").unwrap();
    for path in [r"C:\test-file\child", r"c:/TEST-FILE/../victim"] {
        assert!(matches!(
            windows.write_file(path, b"bad", false, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            windows.try_read_file(path, Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
    }
    assert!(!windows.directory_exists(r"C:\test-file"));
}
#[test]
fn snapshots_preserve_file_and_directory_modes_and_attributes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let attributes = VirtualFileAttributes {
        read_only: true,
        hidden: true,
        ..VirtualFileAttributes::default()
    };
    host.set_virtual_file_mode("/tmp/file", 0o640).unwrap();
    host.set_virtual_directory_mode("/tmp/dir", 0o750).unwrap();
    host.set_virtual_file_attributes("/tmp/file", attributes)
        .unwrap();
    host.set_virtual_directory_attributes("/tmp/dir", attributes)
        .unwrap();
    let snapshot = host.snapshot();
    let file = snapshot
        .virtual_files
        .iter()
        .find(|file| file.path == "/tmp/file")
        .unwrap();
    let directory = snapshot
        .virtual_directories
        .iter()
        .find(|directory| directory.path == "/tmp/dir")
        .unwrap();
    assert_eq!(file.attributes, attributes);
    assert_eq!(file.posix_mode, Some(0o640));
    assert_eq!(directory.attributes, attributes);
    assert_eq!(directory.posix_mode, Some(0o750));
}
