use super::*;

#[test]
fn ordinary_file_reads_resolve_windows_stream_paths() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"stream", Engine::Runbox, 0)
        .unwrap();
    for path in [r"C:\file:name", r"C:\file:NAME:$DATA"] {
        assert_eq!(
            host.try_read_file(path, Engine::Cmd, 3).unwrap(),
            Some(b"stream".to_vec())
        );
        assert_eq!(host.virtual_file_size(path), Some(6));
    }
    assert_eq!(
        host.try_read_file(r"C:\file::$DATA", Engine::Cmd, 3)
            .unwrap(),
        Some(b"base".to_vec())
    );
    assert_eq!(host.virtual_file_size(r"C:\file::$DATA"), Some(4));
    assert!(matches!(
        host.try_read_file(r"C:\file:name:$INDEX_ALLOCATION", Engine::Cmd, 3),
        Err(HostError::InvalidAlternateStreamName)
    ));
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::FileRead
            && event.engine == Engine::Cmd
            && event.data.get("name").is_some_and(|name| name == "NAME")));
}

#[test]
fn posix_file_reads_preserve_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file:name", b"posix").unwrap();
    assert_eq!(
        host.try_read_file("/tmp/file:name", Engine::Bash, 0)
            .unwrap(),
        Some(b"posix".to_vec())
    );
    assert_eq!(host.virtual_file_size("/tmp/file:name"), Some(5));
}

#[test]
fn ordinary_file_writes_target_named_and_default_windows_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.write_file(r"C:\file:name", b"left", false, Engine::Cmd, 0)
        .unwrap();
    host.write_file(r"C:\file:NAME:$DATA", b"right", true, Engine::Cmd, 0)
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"leftright".to_vec())
    );
    assert!(host
        .snapshot()
        .virtual_files
        .iter()
        .all(|file| file.path != r"c:\file:name"));
    host.write_file(r"C:\file::$DATA", b"new", false, Engine::Cmd, 0)
        .unwrap();
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"new"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"leftright".to_vec())
    );
}

#[test]
fn stream_path_writes_reject_missing_owners_and_failed_appends_without_mutation() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    assert!(matches!(
        host.write_file(r"C:\missing:name", b"x", false, Engine::Cmd, 0),
        Err(HostError::NotFound)
    ));
    host.write_file(r"C:\file:name", b"12", false, Engine::Cmd, 0)
        .unwrap();
    assert!(matches!(
        host.write_file(r"C:\file:name", b"3", true, Engine::Cmd, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"12".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
}

#[test]
fn posix_file_writes_preserve_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.write_file("/tmp/file:name", b"posix", false, Engine::Bash, 0)
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/file:name"), Some(&b"posix"[..]));
}

#[test]
fn stream_path_append_memory_exhaustion_preserves_content() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(130),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.write_file(r"C:\file:name", &[b'a'; 48], false, Engine::Cmd, 0)
        .unwrap();
    let used = host.memory_budget().unwrap().used();
    assert!(matches!(
        host.write_file(r"C:\file:name", &[b'b'; 48], true, Engine::Cmd, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.memory_budget().unwrap().used(), used);
    assert_eq!(host.artifact_content(1).unwrap(), Some(vec![b'a'; 48]));
    assert_eq!(
        host.alternate_stream_size(r"C:\file", "name").unwrap(),
        Some(48)
    );
}

#[test]
fn deleting_named_stream_paths_preserves_owner_and_evidence() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    assert!(host
        .try_delete_file(r"C:\file:NAME:$DATA", Engine::Cmd, 0)
        .unwrap());
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        None
    );
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"value".to_vec()));
    assert!(matches!(
        host.try_delete_file(r"C:\file::$DATA", Engine::Cmd, 0),
        Err(HostError::UnsupportedOperation)
    ));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
}

#[test]
fn forced_stream_path_deletion_honors_file_readonly_attributes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    host.set_virtual_file_attributes(
        r"C:\file",
        VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        host.try_delete_file(r"C:\file:name", Engine::Cmd, 0),
        Err(HostError::AccessDenied)
    ));
    assert!(host.delete_file_force(r"C:\file:name", Engine::Cmd, 0));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
}

#[test]
fn posix_file_deletion_preserves_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file:name", b"posix").unwrap();
    assert!(host
        .try_delete_file("/tmp/file:name", Engine::Bash, 0)
        .unwrap());
    assert_eq!(host.virtual_file("/tmp/file:name"), None);
}

#[test]
fn named_stream_handle_requests_fail_without_mutation_or_panic() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    assert!(matches!(
        Host::lease_virtual_file_write(
            &mut host,
            r"C:\file:name",
            false,
            true,
            true,
            Engine::Runbox,
            0
        ),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        Host::lease_virtual_file_read(&mut host, r"C:\file:name", true, Engine::Runbox, 0),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        Host::lease_virtual_file_read_write(
            &mut host,
            r"C:\file:name",
            true,
            true,
            Engine::Runbox,
            0
        ),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        host.open_virtual_file_read(r"C:\file:name"),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        host.open_virtual_file_write(r"C:\file:name", false),
        Err(HostError::UnsupportedOperation)
    ));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        None
    );
    assert_eq!(host.open_virtual_file_count(), Some(0));
}

#[test]
fn default_stream_handles_open_the_owning_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    let lease =
        Host::lease_virtual_file_read(&mut host, r"C:\file::$DATA", false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    assert_eq!(
        Host::read_virtual_file_handle(&mut host, lease.handle(), 4).unwrap(),
        Some(b"base".to_vec())
    );
    let write = Host::lease_virtual_file_read_write(
        &mut host,
        r"C:\file::$DATA",
        false,
        false,
        Engine::Runbox,
        0,
    )
    .unwrap()
    .unwrap();
    assert!(
        Host::write_virtual_file_handle(&mut host, write.handle(), b"next", Engine::Runbox, 0)
            .unwrap()
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"next"[..]));
    let new = Host::lease_virtual_file_write(
        &mut host,
        r"C:\new::$DATA",
        false,
        false,
        true,
        Engine::Runbox,
        0,
    )
    .unwrap()
    .unwrap();
    assert!(
        Host::write_virtual_file_handle(&mut host, new.handle(), b"new", Engine::Runbox, 0)
            .unwrap()
    );
    assert_eq!(host.virtual_file(r"C:\new"), Some(&b"new"[..]));
}

#[test]
fn posix_handles_preserve_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file:name", b"posix").unwrap();
    let lease =
        Host::lease_virtual_file_read(&mut host, "/tmp/file:name", false, Engine::Runbox, 0)
            .unwrap()
            .unwrap();
    assert_eq!(
        Host::read_virtual_file_handle(&mut host, lease.handle(), 5).unwrap(),
        Some(b"posix".to_vec())
    );
}

#[test]
fn exclusive_stream_creation_targets_stream_not_literal_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    assert_eq!(
        host.create_empty_file_exclusive(r"C:\file:name", Engine::Runbox, 0)
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(Vec::new())
    );
    host.set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.create_empty_file_exclusive(r"C:\file:NAME:$DATA", Engine::Runbox, 0)
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"value".to_vec())
    );
    assert!(matches!(
        host.create_empty_file_exclusive(r"C:\missing:name", Engine::Runbox, 0),
        Err(HostError::NotFound)
    ));
    assert_eq!(
        host.create_empty_file_exclusive(r"C:\file::$DATA", Engine::Runbox, 0)
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        host.create_empty_file_exclusive(r"C:\new::$DATA", Engine::Runbox, 0)
            .unwrap(),
        Some(true)
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(host.virtual_file(r"C:\new"), Some(&b""[..]));
    assert!(host
        .snapshot()
        .virtual_files
        .iter()
        .all(|file| !file.path.contains(":name")));
    host.set_virtual_file_attributes(
        r"C:\file",
        VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        host.create_empty_file_exclusive(r"C:\file:name", Engine::Runbox, 0)
            .unwrap(),
        Some(false)
    );
    assert!(matches!(
        host.create_empty_file_exclusive(r"C:\file:other", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn posix_exclusive_creation_preserves_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    assert_eq!(
        host.create_empty_file_exclusive("/tmp/file:name", Engine::Runbox, 0)
            .unwrap(),
        Some(true)
    );
    assert_eq!(host.virtual_file("/tmp/file:name"), Some(&b""[..]));
}

#[test]
fn move_stream_paths_do_not_move_or_replace_owners() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"source").unwrap();
    host.add_virtual_file(r"C:\target", b"target").unwrap();
    host.set_alternate_stream(r"C:\target", "name", b"stream", Engine::Runbox, 0)
        .unwrap();
    for (source, destination) in [
        (r"C:\source", r"C:\target:name"),
        (r"C:\target:name", r"C:\source"),
        (r"C:\source::$DATA", r"C:\target"),
        (r"C:\source", r"C:\target::$DATA"),
    ] {
        assert!(matches!(
            host.move_file(source, destination, Engine::Runbox, 0),
            Err(HostError::UnsupportedOperation)
        ));
        assert!(!host.finish_file_move(source, destination, Engine::Runbox, 0));
    }
    assert_eq!(host.virtual_file(r"C:\source"), Some(&b"source"[..]));
    assert_eq!(host.virtual_file(r"C:\target"), Some(&b"target"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\target", "name").unwrap(),
        Some(b"stream".to_vec())
    );
}

#[test]
fn posix_moves_preserve_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source:name", b"posix").unwrap();
    assert!(host
        .move_file("/tmp/source:name", "/tmp/target:name", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_file("/tmp/target:name"), Some(&b"posix"[..]));
}

#[test]
fn links_cannot_create_windows_stream_paths_as_directory_entries() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    for (source, destination) in [
        (r"C:\file", r"C:\file:name"),
        (r"C:\file:name", r"C:\other"),
        (r"C:\file", r"C:\file::$DATA"),
    ] {
        assert!(matches!(
            host.create_hard_link(source, destination),
            Err(HostError::UnsupportedOperation)
        ));
    }
    assert!(matches!(
        host.create_symbolic_link(r"C:\file", r"C:\file:name"),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        host.create_file_symbolic_link(r"C:\file", r"C:\file::$DATA"),
        Err(HostError::UnsupportedOperation)
    ));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert!(host.symbolic_link_target(r"C:\file:name").is_none());
}

#[test]
fn posix_links_preserve_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file:name", b"base").unwrap();
    assert!(host
        .create_hard_link("/tmp/file:name", "/tmp/hard:name")
        .unwrap());
    assert!(host
        .create_symbolic_link("/tmp/file:name", "/tmp/link:name")
        .unwrap());
    assert_eq!(host.virtual_file("/tmp/hard:name"), Some(&b"base"[..]));
    assert_eq!(
        host.symbolic_link_target("/tmp/link:name"),
        Some("/tmp/file:name")
    );
}

#[test]
fn directory_creation_rejects_windows_stream_paths() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\dir").unwrap();
    assert!(matches!(
        host.create_directory(r"C:\dir:name", Engine::Runbox, 0),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        host.add_virtual_directory(r"C:\dir::$DATA"),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(host.directory_exists(r"C:\dir"));
    assert!(!host.directory_exists(r"C:\dir:name"));
}

#[test]
fn posix_directory_creation_preserves_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/dir:name").unwrap();
    assert!(host.directory_exists("/tmp/dir:name"));
}

#[test]
fn executable_registration_does_not_create_literal_stream_paths() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    assert!(matches!(
        host.register_executable(r"C:\file:name", Engine::Runbox, 0),
        Err(HostError::UnsupportedOperation)
    ));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert!(host
        .snapshot()
        .virtual_files
        .iter()
        .all(|file| !file.path.contains(":name")));
    host.register_executable(r"C:\file::$DATA", Engine::Runbox, 0)
        .unwrap();
    assert!(host.virtual_file_mode(r"C:\file").unwrap() & 0o111 != 0);
}

#[test]
fn posix_executable_registration_preserves_literal_colon_names() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.register_executable("/tmp/file:name", Engine::Runbox, 0)
        .unwrap();
    assert!(host.virtual_file_mode("/tmp/file:name").unwrap() & 0o111 != 0);
}

#[test]
fn symbolic_links_to_windows_stream_paths_are_rejected() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"before", Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        host.create_symbolic_link(r"C:\file:name", r"C:\link"),
        Err(HostError::UnsupportedOperation)
    ));
    assert!(matches!(
        host.create_file_symbolic_link(r"C:\file::$DATA", r"C:\link"),
        Err(HostError::UnsupportedOperation)
    ));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"before".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert!(host.symbolic_link_target(r"C:\link").is_none());
}

#[test]
fn named_stream_operations_are_available_through_host_trait_objects() {
    let mut virtual_host = VirtualHost::new(AnalysisLimits::default());
    virtual_host.add_virtual_file(r"C:\file", b"").unwrap();
    let host: &mut dyn Host = &mut virtual_host;
    assert!(host
        .set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.list_alternate_streams(r"C:\file").unwrap(),
        Some(vec!["name".into()])
    );
    assert_eq!(
        host.alternate_stream_size(r"C:\file", "NAME").unwrap(),
        Some(5)
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "NAME").unwrap(),
        Some(b"value".to_vec())
    );
    assert!(host
        .remove_alternate_stream(r"C:\file", "name", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        None
    );
    assert_eq!(
        host.alternate_stream_size(r"C:\file", "name").unwrap(),
        None
    );
    let mut linux = VirtualHost::linux(AnalysisLimits::default());
    let host: &mut dyn Host = &mut linux;
    assert!(matches!(
        host.list_alternate_streams("/tmp"),
        Err(HostError::UnsupportedPlatform)
    ));
}

#[test]
fn host_trait_named_stream_reads_keep_memory_reserved() {
    let retained = crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "name".len();
    let mut virtual_host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + 5),
        ..AnalysisLimits::default()
    });
    virtual_host.add_virtual_file(r"C:\file", b"").unwrap();
    virtual_host
        .set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let host: &mut dyn Host = &mut virtual_host;
    let (bytes, reservation) = host
        .read_alternate_stream_reserved(r"C:\file", "NAME", 0)
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"value");
    assert_eq!(host.memory_budget().unwrap().used(), retained + 5);
    assert!(matches!(
        host.read_alternate_stream_reserved(r"C:\file", "name", 0),
        Err(HostError::MemoryLimit)
    ));
    drop((bytes, reservation));
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn named_streams_preserve_case_and_remain_distinct_from_attributes() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_extended_attribute(r"C:\file", "DATA", b"attribute", Engine::Runbox, 0)
        .unwrap();
    host.set_alternate_stream(r"C:\file", "Data", &[0, 0xff], Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.read_alternate_stream(r"c:\FILE", "data").unwrap(),
        Some(vec![0, 0xff])
    );
    assert_eq!(
        host.read_extended_attribute(r"C:\file", "DATA").unwrap(),
        Some(b"attribute".to_vec())
    );
    host.set_alternate_stream(r"C:\file", "dAtA", b"replacement", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.list_alternate_streams(r"C:\file").unwrap(),
        Some(vec!["Data".into()])
    );
    assert_eq!(
        host.list_alternate_streams_accounted(r"C:\file", 0)
            .unwrap()
            .unwrap()
            .as_slice(),
        ["Data"]
    );
    let snapshot = host.snapshot();
    let file = snapshot
        .virtual_files
        .iter()
        .find(|file| file.path == r"c:\file")
        .unwrap();
    assert_eq!(file.alternate_streams.len(), 1);
    assert_eq!(file.alternate_streams[0].name, "Data");
    assert_eq!(file.alternate_streams[0].size, 11);
    let id = file.alternate_streams[0].artifact_id;
    assert_eq!(
        snapshot.artifacts[id - 1].kind,
        ArtifactKind::AlternateDataStream
    );
    assert_eq!(
        host.artifact_content(id).unwrap(),
        Some(b"replacement".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert!(host
        .remove_alternate_stream(r"C:\file", "DATA", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.artifact_content(id).unwrap(),
        Some(b"replacement".to_vec())
    );
    assert!(host
        .list_alternate_streams(r"C:\file")
        .unwrap()
        .unwrap()
        .is_empty());
}

#[test]
fn writing_default_stream_preserves_named_streams_and_quota() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(r"C:\file", "stream", b"12", Engine::Runbox, 0)
        .unwrap();
    host.write_file(r"C:\file", b"x", false, Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.retained_file_bytes, 3);
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "stream").unwrap(),
        Some(b"12".to_vec())
    );
    assert!(matches!(
        host.write_file(r"C:\file", b"abcde", false, Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"x"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "stream").unwrap(),
        Some(b"12".to_vec())
    );
}

#[test]
fn named_streams_share_hard_link_identity_and_follow_moves() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"src").unwrap();
    host.add_virtual_file(r"C:\target", b"dest").unwrap();
    host.set_alternate_stream(r"C:\source", "source", b"12", Engine::Runbox, 0)
        .unwrap();
    host.set_alternate_stream(r"C:\target", "target", b"345", Engine::Runbox, 0)
        .unwrap();
    host.create_hard_link(r"C:\source", r"C:\alias").unwrap();
    let initial_volume = host.virtual_volume().used_bytes;
    assert!(host
        .move_file(r"C:\source", r"C:\target", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.retained_file_bytes, 5);
    assert_eq!(host.virtual_volume().used_bytes, initial_volume - 7);
    for path in [r"C:\target", r"C:\alias"] {
        assert_eq!(
            host.read_alternate_stream(path, "SOURCE").unwrap(),
            Some(b"12".to_vec())
        );
        assert_eq!(host.read_alternate_stream(path, "target").unwrap(), None);
    }
    assert_eq!(host.artifact_content(2).unwrap(), Some(b"345".to_vec()));
    assert!(host.delete_file(r"C:\target", Engine::Runbox, 0));
    assert_eq!(host.retained_file_bytes, 5);
    assert!(host.delete_file(r"C:\alias", Engine::Runbox, 0));
    assert_eq!(host.retained_file_bytes, 0);
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"12".to_vec()));
}

#[test]
fn replacing_hard_linked_file_preserves_other_links_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"src").unwrap();
    host.add_virtual_file(r"C:\target", b"dst").unwrap();
    host.set_alternate_stream(r"C:\source", "source", b"12", Engine::Runbox, 0)
        .unwrap();
    host.set_alternate_stream(r"C:\target", "target", b"345", Engine::Runbox, 0)
        .unwrap();
    host.create_hard_link(r"C:\target", r"C:\alias").unwrap();
    let volume = host.virtual_volume().used_bytes;
    let metadata = host.memory_budget().unwrap().used();
    assert!(host
        .move_file(r"C:\source", r"C:\target", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_volume().used_bytes, volume);
    assert_eq!(host.memory_budget().unwrap().used(), metadata);
    assert_eq!(
        host.read_alternate_stream(r"C:\target", "source").unwrap(),
        Some(b"12".to_vec())
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\alias", "target").unwrap(),
        Some(b"345".to_vec())
    );
    assert!(host.delete_file(r"C:\alias", Engine::Runbox, 0));
    assert_eq!(host.virtual_volume().used_bytes, volume - 6);
    assert!(host.delete_file(r"C:\target", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn cloned_hosts_keep_independent_named_streams_and_accounting() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let used = host.memory_budget().unwrap().used();
    let mut cloned = host.clone();
    assert!(cloned
        .remove_alternate_stream(r"C:\file", "name", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(cloned.memory_budget().unwrap().used(), 0);
    assert_eq!(host.memory_budget().unwrap().used(), used);
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"value".to_vec())
    );
}

#[test]
fn replacing_file_with_symlink_releases_stream_capacity() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let metadata = host.memory_budget().unwrap().used();
    host.create_symbolic_link("missing", r"C:\link").unwrap();
    let volume = host.virtual_volume().used_bytes;
    let both = host.memory_budget().unwrap().used();
    assert!(host
        .move_file(r"C:\link", r"C:\file", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget().unwrap().used(), both - metadata);
    assert_eq!(host.virtual_volume().used_bytes, volume - 5);
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"value".to_vec()));
}

#[test]
fn named_streams_follow_windows_file_and_directory_links() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\tree\file", b"data").unwrap();
    host.create_symbolic_link(r"C:\tree\file", r"C:\file-link")
        .unwrap();
    host.create_junction(r"C:\tree", r"C:\tree-link").unwrap();
    host.set_alternate_stream(r"C:\file-link", "metadata", b"value", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.read_alternate_stream(r"C:\tree-link\file", "METADATA")
            .unwrap(),
        Some(b"value".to_vec())
    );
    host.set_alternate_stream(r"C:\tree-link", "directory", b"d", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.read_alternate_stream(r"C:\tree", "directory").unwrap(),
        Some(b"d".to_vec())
    );
}

#[test]
fn directory_streams_release_capacity_on_recursive_removal() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\dir\child").unwrap();
    host.set_alternate_stream(r"C:\dir", "a", b"12", Engine::Runbox, 0)
        .unwrap();
    host.set_alternate_stream(r"C:\dir\child", "b", b"345", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.retained_file_bytes, 5);
    let snapshot = host.snapshot();
    assert_eq!(
        snapshot
            .virtual_directories
            .iter()
            .find(|entry| entry.path == r"c:\dir")
            .unwrap()
            .alternate_streams[0]
            .name,
        "a"
    );
    assert!(host.delete_directory(r"C:\dir", true, Engine::Runbox, 0));
    assert_eq!(host.retained_file_bytes, 0);
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"12".to_vec()));
    assert_eq!(host.artifact_content(2).unwrap(), Some(b"345".to_vec()));
}

#[test]
fn named_streams_enforce_quotas_and_readonly_without_partial_writes() {
    let baseline = VirtualHost::new(AnalysisLimits::default())
        .virtual_volume()
        .used_bytes;
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_virtual_file_bytes: 6,
        max_virtual_volume_bytes: baseline + 6,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"data").unwrap();
    host.set_alternate_stream(r"C:\file", "stream", b"12", Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        host.set_alternate_stream(r"C:\file", "stream", b"123", Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "stream").unwrap(),
        Some(b"12".to_vec())
    );
    assert_eq!(host.virtual_volume().used_bytes, baseline + 6);
    host.set_virtual_file_attributes(
        r"C:\file",
        VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        host.set_alternate_stream(r"C:\file", "stream", b"x", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.remove_alternate_stream(r"C:\file", "stream", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "stream").unwrap(),
        Some(b"12".to_vec())
    );
}

#[test]
fn named_stream_writes_promote_baseline_files_and_respect_entry_limit() {
    let path = r"C:\Windows\System32\cmd.exe";
    let mut limited = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 0,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        limited.set_alternate_stream(path, "name", b"value", Engine::Runbox, 0),
        Err(HostError::FileLimit)
    ));
    assert!(limited.snapshot().virtual_files.is_empty());
    assert!(limited.snapshot().artifacts.is_empty());

    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_alternate_stream(path, "name", b"value", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.retained_file_count, 1);
    assert_eq!(host.retained_file_bytes, 5);
    assert_eq!(
        host.snapshot().virtual_files[0].alternate_streams[0].name,
        "name"
    );
}

#[test]
fn named_stream_evidence_exhaustion_retains_triggering_value() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    assert!(host
        .set_alternate_stream(r"C:\file", "data", b"long", Engine::Runbox, 0)
        .unwrap());
    assert!(matches!(
        host.check_analysis_limit(),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"long".to_vec()));
    assert_eq!(
        host.snapshot().virtual_files[0].alternate_streams[0].size,
        4
    );
}

#[test]
fn named_stream_names_platform_and_reservations_are_checked() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"").unwrap();
    for name in ["", "a:b", r"a\b", "a/b", "a\0b"] {
        assert!(matches!(
            host.set_alternate_stream(r"C:\file", name, b"value", Engine::Runbox, 0),
            Err(HostError::InvalidAlternateStreamName)
        ));
    }
    assert!(!host
        .set_alternate_stream(r"C:\missing", "a", b"value", Engine::Runbox, 0)
        .unwrap());
    host.set_alternate_stream(r"C:\file", "Name", b"value", Engine::Runbox, 0)
        .unwrap();
    let retained = host.memory_budget().unwrap().used();
    let value = host
        .read_alternate_stream_accounted(r"C:\file", "name", 0)
        .unwrap()
        .unwrap();
    assert_eq!(value.as_slice(), b"value");
    assert_eq!(host.memory_budget().unwrap().used(), retained + 5);
    drop(value);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
    assert!(host
        .remove_alternate_stream(r"C:\file", "NAME", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget().unwrap().used(), 0);
    let mut linux = VirtualHost::linux(AnalysisLimits::default());
    assert!(matches!(
        linux.list_alternate_streams("/tmp/file"),
        Err(HostError::UnsupportedPlatform)
    ));
    assert!(matches!(
        linux.set_alternate_stream("/tmp/file", "name", b"value", Engine::Runbox, 0),
        Err(HostError::UnsupportedPlatform)
    ));
}

#[test]
fn named_streams_follow_windows_file_access_rules() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.set_virtual_file_mode(r"C:\file", 0).unwrap();
    host.set_alternate_stream(r"C:\file", "stream", b"data", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "stream").unwrap(),
        Some(b"data".to_vec())
    );
    assert!(host
        .remove_alternate_stream(r"C:\file", "stream", Engine::Runbox, 0)
        .unwrap());
}

#[test]
fn named_stream_reads_share_and_release_the_memory_budget() {
    let retained = crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "name".len();
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + 5),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let value = host
        .read_alternate_stream_accounted(r"C:\file", "NAME", 0)
        .unwrap()
        .unwrap();
    assert_eq!(host.memory_budget().unwrap().used(), retained + 5);
    assert!(matches!(
        host.read_alternate_stream_accounted(r"C:\file", "name", 0),
        Err(HostError::MemoryLimit)
    ));
    drop(value);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}

#[test]
fn legacy_finish_move_transfers_named_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"data").unwrap();
    host.add_virtual_file(r"C:\target", b"data").unwrap();
    host.set_alternate_stream(r"C:\source", "source", b"12", Engine::Runbox, 0)
        .unwrap();
    let source_memory = host.memory_budget().unwrap().used();
    host.set_alternate_stream(r"C:\target", "target", b"345", Engine::Runbox, 0)
        .unwrap();
    let volume = host.virtual_volume().used_bytes;
    assert!(host.finish_file_move(r"C:\source", r"C:\target", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), source_memory);
    assert_eq!(host.retained_file_bytes, 6);
    assert_eq!(host.virtual_volume().used_bytes, volume - 7);
    assert_eq!(
        host.read_alternate_stream(r"C:\target", "source").unwrap(),
        Some(b"12".to_vec())
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\target", "target").unwrap(),
        None
    );
}
