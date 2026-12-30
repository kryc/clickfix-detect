use super::*;

#[test]
fn new_files_and_directories_obey_current_process_umask() {
    for mut host in [
        VirtualHost::linux(AnalysisLimits::default()),
        VirtualHost::macos(AnalysisLimits::default()),
    ] {
        assert!(host.set_creation_umask(0o077));
        host.add_virtual_file("/tmp/new/file", b"data").unwrap();
        assert_eq!(host.virtual_file_mode("/tmp/new/file"), Some(0o600));
        assert_eq!(host.virtual_directory_mode("/tmp/new"), Some(0o700));
        host.add_virtual_directory("/tmp/directory").unwrap();
        assert_eq!(host.virtual_directory_mode("/tmp/directory"), Some(0o700));

        assert!(host.set_creation_umask(0));
        host.add_virtual_file("/tmp/new/file", b"changed").unwrap();
        assert_eq!(host.virtual_file_mode("/tmp/new/file"), Some(0o600));
        host.add_virtual_file("/tmp/new/other", b"").unwrap();
        assert_eq!(host.virtual_file_mode("/tmp/new/other"), Some(0o666));

        assert!(host.set_creation_umask(0o777));
        assert!(matches!(
            host.add_virtual_file("/tmp/locked/child", b"data"),
            Err(HostError::AccessDenied)
        ));
        assert_eq!(host.virtual_directory_mode("/tmp/locked"), Some(0));
        assert_eq!(host.virtual_file("/tmp/locked/child"), None);
    }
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
fn posix_reads_do_not_skip_missing_directories_before_parent_components() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/data", b"evidence").unwrap();
        let path = "/tmp/missing/../data";
        assert_eq!(host.try_read_file(path, Engine::Bash, 0).unwrap(), None);
        assert!(host.open_virtual_file_read(path).unwrap().is_none());
        for create in [false, true] {
            assert!(host
                .lease_virtual_file_read(path, create, Engine::Bash, 0)
                .unwrap()
                .is_none());
        }
        assert_eq!(
            host.try_read_file("/tmp/./data", Engine::Bash, 0).unwrap(),
            Some(b"evidence".to_vec())
        );
        host.add_virtual_directory("/tmp/present").unwrap();
        assert_eq!(
            host.try_read_file("/tmp/present/../data", Engine::Bash, 0)
                .unwrap(),
            Some(b"evidence".to_vec())
        );
        assert!(matches!(
            host.try_read_file("/tmp/data/../data", Engine::Bash, 0),
            Err(HostError::NotDirectory)
        ));
        host.set_virtual_directory_mode("/tmp/present", 0o400)
            .unwrap();
        assert!(matches!(
            host.try_read_file("/tmp/present/../data", Engine::Bash, 0),
            Err(HostError::AccessDenied)
        ));
        assert!(matches!(
            host.open_virtual_file_read("/tmp/present/missing/../data"),
            Err(HostError::AccessDenied)
        ));
        assert_eq!(
            host.try_read_file("/tmp/missing/../present/../data", Engine::Bash, 0)
                .unwrap(),
            None
        );
    }
}

#[test]
fn legacy_move_does_not_skip_missing_posix_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/source", b"evidence").unwrap();
        host.add_virtual_file("/tmp/destination", b"evidence")
            .unwrap();
        for (source, destination) in [
            ("/tmp/missing/../source", "/tmp/destination"),
            ("/tmp/source", "/tmp/missing/../destination"),
            ("/tmp/source", "/tmp/missing/../source"),
        ] {
            assert!(!host.finish_file_move(source, destination, Engine::Bash, 0));
            assert_eq!(host.virtual_file("/tmp/source"), Some(&b"evidence"[..]));
            assert_eq!(
                host.virtual_file("/tmp/destination"),
                Some(&b"evidence"[..])
            );
        }
        host.add_virtual_directory("/tmp/present").unwrap();
        assert!(host.finish_file_move(
            "/tmp/present/../source",
            "/tmp/destination",
            Engine::Bash,
            0,
        ));
        assert!(host.virtual_file("/tmp/source").is_none());
        assert_eq!(
            host.virtual_file("/tmp/destination"),
            Some(&b"evidence"[..])
        );
    }
}

#[test]
fn posix_existing_file_operations_do_not_skip_missing_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/data", b"evidence").unwrap();
        let path = "/tmp/missing/../data";
        assert!(host.open_virtual_file_write(path, false).unwrap().is_none());
        for create in [false, true] {
            assert!(host
                .lease_virtual_file_write(path, false, true, create, Engine::Bash, 0)
                .unwrap()
                .is_none());
            assert!(host
                .lease_virtual_file_read_write(path, true, create, Engine::Bash, 0)
                .unwrap()
                .is_none());
        }
        assert!(!host.try_delete_file(path, Engine::Bash, 0).unwrap());
        assert!(!host.move_file(path, "/tmp/moved", Engine::Bash, 0).unwrap());
        assert!(!host
            .move_file("/tmp/data", "/tmp/missing/../moved", Engine::Bash, 0)
            .unwrap());
        assert!(!host.create_hard_link(path, "/tmp/alias").unwrap());
        assert!(!host
            .create_hard_link("/tmp/data", "/tmp/missing/../alias")
            .unwrap());
        assert_eq!(host.virtual_file("/tmp/data"), Some(&b"evidence"[..]));
        assert!(host.virtual_file("/tmp/moved").is_none());
        assert!(host.virtual_file("/tmp/alias").is_none());
        host.add_virtual_directory("/tmp/present").unwrap();
        assert!(host
            .create_hard_link("/tmp/present/../data", "/tmp/alias")
            .unwrap());
        assert!(host
            .try_delete_file("/tmp/present/../alias", Engine::Bash, 0)
            .unwrap());
        assert_eq!(host.virtual_file("/tmp/data"), Some(&b"evidence"[..]));
        host.set_virtual_directory_mode("/tmp/present", 0o400)
            .unwrap();
        assert!(matches!(
            host.try_delete_file("/tmp/present/missing/../data", Engine::Bash, 0),
            Err(HostError::AccessDenied)
        ));
        assert!(!host
            .try_delete_file("/tmp/missing/../present/../data", Engine::Bash, 0)
            .unwrap());
    }
}

#[test]
fn posix_metadata_lookups_do_not_skip_missing_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/data", b"evidence").unwrap();
        host.add_virtual_directory("/tmp/directory").unwrap();
        let file = "/tmp/missing/../data";
        let directory = "/tmp/missing/../directory";
        assert_eq!(host.virtual_file_size(file), None);
        assert_eq!(host.file_attributes(file), None);
        assert_eq!(host.file_mode(file), None);
        assert_eq!(host.file_timestamps(file), None);
        assert_eq!(host.directory_attributes(directory), None);
        assert_eq!(host.directory_mode(directory), None);
        assert_eq!(host.directory_timestamps(directory), None);
        assert_eq!(host.virtual_file("/tmp/data"), Some(&b"evidence"[..]));
        host.add_virtual_directory("/tmp/present").unwrap();
        assert_eq!(host.virtual_file_size("/tmp/present/../data"), Some(8));
        assert!(host
            .directory_timestamps("/tmp/present/../directory")
            .is_some());
    }
}

#[test]
fn posix_metadata_updates_do_not_skip_missing_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/data", b"evidence").unwrap();
        host.add_virtual_directory("/tmp/directory").unwrap();
        let file_path = "/tmp/missing/../data";
        let directory_path = "/tmp/missing/../directory";
        let timestamps = VirtualTimestamps::at(123);
        let original_file_time = host.virtual_file_timestamps("/tmp/data");
        let original_directory_time = host.virtual_directory_timestamps("/tmp/directory");
        assert!(!host
            .set_virtual_file_timestamps(file_path, timestamps)
            .unwrap());
        assert!(!host.set_virtual_file_mode(file_path, 0o600).unwrap());
        assert!(!host
            .set_virtual_file_attributes(
                file_path,
                VirtualFileAttributes {
                    hidden: true,
                    ..VirtualFileAttributes::default()
                },
            )
            .unwrap());
        assert!(!host
            .set_virtual_directory_timestamps(directory_path, timestamps)
            .unwrap());
        assert!(!host
            .set_virtual_directory_mode(directory_path, 0o700)
            .unwrap());
        assert!(!host
            .set_virtual_directory_attributes(
                directory_path,
                VirtualDirectoryAttributes {
                    hidden: true,
                    ..VirtualDirectoryAttributes::default()
                },
            )
            .unwrap());
        assert_eq!(
            host.virtual_file_timestamps("/tmp/data"),
            original_file_time
        );
        assert_eq!(
            host.virtual_directory_timestamps("/tmp/directory"),
            original_directory_time
        );
        assert_eq!(host.virtual_file_mode("/tmp/data"), Some(0o644));
        assert_eq!(host.virtual_directory_mode("/tmp/directory"), Some(0o755));
        host.add_virtual_directory("/tmp/present").unwrap();
        assert!(host
            .set_virtual_file_timestamps("/tmp/present/../data", timestamps)
            .unwrap());
        assert_eq!(host.virtual_file_timestamps("/tmp/data"), Some(timestamps));
    }
}

#[test]
fn posix_creation_does_not_skip_missing_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        assert!(matches!(
            host.add_virtual_directory("/tmp/missing/../fresh"),
            Err(HostError::NotFound)
        ));
        assert!(matches!(
            host.create_empty_file_exclusive("/tmp/missing/../fresh", Engine::Runbox, 0),
            Err(HostError::NotFound)
        ));
        assert!(matches!(
            host.add_virtual_executable("/tmp/missing/../fresh"),
            Err(HostError::NotFound)
        ));
        assert!(!host.directory_exists("/tmp/fresh"));
        assert!(host.virtual_file("/tmp/fresh").is_none());
    }
}

#[test]
fn posix_directory_operations_do_not_skip_missing_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/tree/file", b"evidence")
            .unwrap();
        let path = "/tmp/missing/../tree";
        assert!(matches!(
            host.check_path_search(path),
            Err(HostError::NotFound)
        ));
        assert!(!host.can_search_path(path));
        assert!(!host.directory_exists(path));
        assert!(!host.check_directory_access(path, true, true).unwrap());
        assert!(!host
            .try_delete_directory(path, true, Engine::Bash, 0)
            .unwrap());
        assert_eq!(host.virtual_file("/tmp/tree/file"), Some(&b"evidence"[..]));
        host.add_virtual_directory("/tmp/present").unwrap();
        assert!(host.directory_exists("/tmp/present/../tree"));
        assert!(host
            .try_delete_directory("/tmp/present/../tree", true, Engine::Bash, 0)
            .unwrap());
        assert!(host.virtual_file("/tmp/tree/file").is_none());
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
