use super::*;

#[test]
fn directory_move_inspects_binary_modified_through_handle() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_binary_inspections: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/tree/file", b"no").unwrap();
    let handle = host
        .open_virtual_file_write("/tmp/tree/file", false)
        .unwrap()
        .unwrap();
    let data = minimal_elf64();
    host.write_virtual_file_handle(handle, &data).unwrap();
    assert!(host.snapshot().binary_inspections.is_empty());
    host.limits.max_binary_inspections = 1;
    assert!(host
        .move_directory("/tmp/tree", "/tmp/moved", Engine::Runbox, 0)
        .unwrap());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.binary_inspections.len(), 1);
    assert!(snapshot.binary_inspections[0]
        .sources
        .iter()
        .any(|source| source.name == "/tmp/moved/file"));
    assert_eq!(host.virtual_file("/tmp/moved/file"), Some(data.as_slice()));
    assert!(host.close_virtual_file_write_handle(handle));
}

#[test]
fn directory_move_inspects_previously_uninspected_hard_link() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\outside.tmp", b"script").unwrap();
    host.add_virtual_directory(r"C:\tree").unwrap();
    host.create_hard_link(r"C:\outside.tmp", r"C:\tree\file.ps1")
        .unwrap();
    assert!(host.snapshot().script_signatures.is_empty());
    assert!(host
        .move_directory(r"C:\tree", r"C:\moved", Engine::Runbox, 0)
        .unwrap());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.script_signatures.len(), 1);
    assert!(snapshot.script_signatures[0]
        .sources
        .iter()
        .any(|source| source.name == r"c:\moved\file.ps1"));
    let digest = sha256_hex(b"script");
    for path in [r"C:\outside.tmp", r"C:\moved\file.ps1"] {
        assert!(snapshot.virtual_files.iter().any(|file| {
            file.path.eq_ignore_ascii_case(path)
                && file.script_signature_sha256.as_deref() == Some(digest.as_str())
        }));
    }
}

#[test]
fn directory_move_reuses_cached_binary_inspection_for_destination() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let data = minimal_elf64();
    host.add_virtual_file("/tmp/tree/binary", &data).unwrap();
    assert_eq!(host.snapshot().binary_inspections.len(), 1);
    assert!(host
        .move_directory("/tmp/tree", "/tmp/moved", Engine::Runbox, 0)
        .unwrap());
    let snapshot = host.snapshot();
    assert_eq!(
        host.virtual_file("/tmp/moved/binary"),
        Some(data.as_slice())
    );
    assert_eq!(snapshot.binary_inspections.len(), 1);
    assert!(snapshot.binary_inspections[0]
        .sources
        .iter()
        .any(|source| source.name == "/tmp/moved/binary"));
    assert!(snapshot.virtual_files.iter().any(|file| {
        file.path == "/tmp/moved/binary"
            && file.binary_inspection_sha256.as_deref() == Some(sha256_hex(&data).as_str())
    }));
}

#[test]
fn directory_move_promotes_baseline_files_without_copying() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let original = host.virtual_file("/etc/os-release").unwrap().to_vec();
    assert!(host.snapshot().virtual_files.is_empty());
    assert!(host
        .move_directory("/etc", "/renamed", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file("/renamed/os-release"),
        Some(original.as_slice())
    );
    assert!(host.virtual_file("/etc/os-release").is_none());
    assert!(host
        .snapshot()
        .virtual_files
        .iter()
        .any(|file| file.path == "/renamed/os-release" && !file.truncated));
}

#[test]
fn directory_move_baseline_promotion_checks_total_budget_atomically() {
    let defaults = VirtualHost::linux(AnalysisLimits::default());
    let largest = ["/etc/os-release", "/etc/passwd", "/etc/hosts"]
        .into_iter()
        .map(|path| defaults.virtual_file(path).unwrap().len())
        .max()
        .unwrap();
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_virtual_file_bytes: largest,
        ..AnalysisLimits::default()
    });
    let original = host.virtual_file("/etc/os-release").unwrap().to_vec();
    assert!(matches!(
        host.move_directory("/etc", "/renamed", Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.virtual_file("/etc/os-release"),
        Some(original.as_slice())
    );
    assert!(!host.directory_exists("/renamed"));
    assert!(host.snapshot().virtual_files.is_empty());
}

#[test]
fn directory_move_baseline_promotion_checks_entry_and_artifact_limits() {
    for (limits, expected) in [
        (
            AnalysisLimits {
                max_virtual_files: 2,
                ..AnalysisLimits::default()
            },
            "entries",
        ),
        (
            AnalysisLimits {
                max_artifact_bytes: 1,
                ..AnalysisLimits::default()
            },
            "artifact",
        ),
    ] {
        let mut host = VirtualHost::linux(limits);
        let result = host.move_directory("/etc", "/renamed", Engine::Runbox, 0);
        match expected {
            "entries" => assert!(matches!(result, Err(HostError::FileLimit))),
            _ => assert!(matches!(result, Err(HostError::DiskFull))),
        }
        assert!(host.virtual_file("/etc/os-release").is_some());
        assert!(!host.directory_exists("/renamed"));
        assert!(host.snapshot().virtual_files.is_empty());
    }
}

#[test]
fn directory_file_move_staging_failure_preserves_entire_tree() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1024),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source\file", b"data").unwrap();
    let held = host.memory_budget().unwrap().reserve(824).unwrap();
    assert!(matches!(
        host.move_directory(r"C:\source", r"C:\destination", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.virtual_file(r"C:\source\file"), Some(&b"data"[..]));
    assert!(!host.directory_exists(r"C:\destination"));
    drop(held);
    assert!(host
        .move_directory(r"C:\source", r"C:\destination", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file(r"C:\destination\file"),
        Some(&b"data"[..])
    );
}

#[test]
fn empty_directory_move_respects_memory_limit_without_mutation() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory(r"C:\source\child").unwrap();
    assert!(matches!(
        host.move_directory(r"C:\source", r"C:\destination", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.directory_exists(r"C:\source"));
    assert!(host.directory_exists(r"C:\source\child"));
    assert!(!host.directory_exists(r"C:\destination"));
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
fn closed_move_replacement_staging_respects_shared_memory_budget() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source.txt", b"new").unwrap();
    host.add_virtual_file(r"C:\target.txt", b"old!!").unwrap();
    let held = host.memory_budget().unwrap().reserve(1).unwrap();
    assert!(matches!(
        host.move_file(r"C:\source.txt", r"C:\target.txt", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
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
fn reserved_path_reads_hold_memory_for_files_and_streams() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        max_trace_events: 8,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcde").unwrap();
    let (bytes, reservation) =
        Host::try_read_file_reserved(&mut host, r"C:\a::$DATA", Engine::Cmd, 2)
            .unwrap()
            .unwrap();
    assert_eq!(bytes, b"abcde");
    assert_eq!(host.memory_budget().unwrap().used(), bytes.capacity());
    assert!(matches!(
        Host::try_read_file_reserved(&mut host, r"C:\a", Engine::Cmd, 2),
        Err(HostError::MemoryLimit)
    ));
    drop(bytes);
    drop(reservation);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert_eq!(
        Host::try_read_file(&mut host, r"C:\a", Engine::Cmd, 2).unwrap(),
        Some(b"abcde".to_vec())
    );
    assert!(
        Host::try_read_file_reserved(&mut host, r"C:\missing", Engine::Cmd, 2)
            .unwrap()
            .is_none()
    );
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::FileRead
            && event.engine == Engine::Cmd
            && event.depth == 2));

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(512),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"").unwrap();
    host.set_alternate_stream(r"C:\a", "note", b"xyz", Engine::Runbox, 0)
        .unwrap();
    let baseline = host.memory_budget().unwrap().used();
    let (bytes, reservation) =
        Host::try_read_file_reserved(&mut host, r"C:\a:note", Engine::Cmd, 3)
            .unwrap()
            .unwrap();
    assert_eq!(bytes, b"xyz");
    assert_eq!(
        host.memory_budget().unwrap().used(),
        baseline + bytes.capacity()
    );
    drop(bytes);
    drop(reservation);
    assert_eq!(host.memory_budget().unwrap().used(), baseline);
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::FileRead
            && event.engine == Engine::Cmd
            && event.depth == 3
            && event.data.get("name").is_some_and(|name| name == "note")));
}

#[test]
fn reserved_file_handle_reads_hold_memory_until_released() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcde").unwrap();
    let first = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let second = host.open_virtual_file_read(r"C:\a").unwrap().unwrap();
    let (bytes, reservation) = Host::read_virtual_file_handle_reserved(&mut host, first, 3)
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"abc");
    assert_eq!(host.memory_budget().unwrap().used(), bytes.capacity());
    assert!(matches!(
        Host::read_virtual_file_handle_reserved(&mut host, second, 3),
        Err(HostError::MemoryLimit)
    ));
    drop(bytes);
    drop(reservation);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    let (bytes, reservation) = Host::read_virtual_file_handle_reserved(&mut host, second, 3)
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"abc");
    assert_eq!(host.memory_budget().unwrap().used(), bytes.capacity());
    drop(bytes);
    drop(reservation);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert!(host.seek_virtual_file_handle(second, 5));
    let (bytes, reservation) = Host::read_virtual_file_handle_reserved(&mut host, second, 3)
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty());
    drop(reservation);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn reserved_read_write_handle_reads_hold_memory_until_released() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(5),
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\a", b"abcde").unwrap();
    let write_only =
        Host::lease_virtual_file_write(&mut host, r"C:\a", false, false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    assert!(matches!(
        Host::read_virtual_file_write_handle_reserved(&mut host, write_only.handle(), 1),
        Err(HostError::AccessDenied)
    ));
    let first =
        Host::lease_virtual_file_read_write(&mut host, r"C:\a", false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    let second =
        Host::lease_virtual_file_read_write(&mut host, r"C:\a", false, false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    let (bytes, reservation) =
        Host::read_virtual_file_write_handle_reserved(&mut host, first.handle(), 3)
            .unwrap()
            .unwrap();
    assert_eq!(bytes, b"abc");
    assert_eq!(host.memory_budget().unwrap().used(), bytes.capacity());
    assert!(matches!(
        Host::read_virtual_file_write_handle_reserved(&mut host, second.handle(), 3),
        Err(HostError::MemoryLimit)
    ));
    drop(bytes);
    drop(reservation);
    assert!(host.delete_file(r"C:\a", Engine::Runbox, 0));
    let (bytes, reservation) =
        Host::read_virtual_file_write_handle_reserved(&mut host, second.handle(), 3)
            .unwrap()
            .unwrap();
    assert_eq!(bytes, b"abc");
    assert_eq!(host.memory_budget().unwrap().used(), bytes.capacity());
    drop(bytes);
    drop(reservation);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert_eq!(
        Host::read_virtual_file_write_handle(&mut host, second.handle(), 2).unwrap(),
        Some(b"de".to_vec())
    );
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
