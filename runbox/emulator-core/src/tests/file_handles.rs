use super::*;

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
fn open_write_handles_survive_parent_permission_changes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private/file", b"before")
        .unwrap();
    let writer = host
        .open_virtual_file_write("/tmp/private/file", false)
        .unwrap()
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0).unwrap();
    assert!(host.write_virtual_file_handle(writer, b"X").unwrap());
    assert_eq!(
        host.virtual_file("/tmp/private/file"),
        Some(b"Xefore".as_slice())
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
