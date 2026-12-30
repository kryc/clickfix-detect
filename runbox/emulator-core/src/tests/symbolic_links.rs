use super::*;

#[test]
fn directory_move_preserves_typed_and_relative_symbolic_links() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\tree").unwrap();
    host.create_directory_symbolic_link(r"C:\missing", r"C:\tree\directory")
        .unwrap();
    host.create_junction(r"C:\tree", r"C:\tree\junction")
        .unwrap();
    let before = host.memory_budget.used();
    assert!(host
        .move_directory(r"C:\tree", r"C:\longer", Engine::Runbox, 0)
        .unwrap());
    assert!(host.is_directory_symbolic_link(r"C:\longer\directory"));
    assert!(host.is_junction(r"C:\longer\junction"));
    assert_eq!(
        host.symbolic_link_target(r"C:\longer\directory"),
        Some(r"C:\missing")
    );
    assert_eq!(
        host.memory_budget.used(),
        before + 4 * (r"C:\longer".len() - r"C:\tree".len())
    );
    host.try_delete_directory(r"C:\longer\directory", false, Engine::Runbox, 0)
        .unwrap();
    host.try_delete_directory(r"C:\longer\junction", false, Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.memory_budget.used(), 0);

    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/sub/file", b"data")
        .unwrap();
    host.create_symbolic_link("file", "/tmp/tree/sub/link")
        .unwrap();
    assert!(host
        .move_directory("/tmp/tree", "/tmp/new", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.symbolic_link_target("/tmp/new/sub/link"), Some("file"));
    assert_eq!(host.virtual_file("/tmp/new/sub/link"), Some(&b"data"[..]));
}

#[test]
fn directory_link_move_memory_failure_preserves_tree() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory(r"C:\source").unwrap();
    host.create_directory_symbolic_link(r"C:\missing", r"C:\source\link")
        .unwrap();
    let before = host.memory_budget.used();
    let held = host.memory_budget.reserve(2048 - before - 240).unwrap();
    assert!(matches!(
        host.move_directory(r"C:\source", r"C:\destination", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.directory_exists(r"C:\source"));
    assert!(host.is_directory_symbolic_link(r"C:\source\link"));
    assert!(!host.directory_exists(r"C:\destination"));
    drop(held);
    assert_eq!(host.memory_budget.used(), before);
    assert!(host
        .move_directory(r"C:\source", r"C:\destination", Engine::Runbox, 0)
        .unwrap());
    assert!(host.is_directory_symbolic_link(r"C:\destination\link"));
}

#[test]
fn symbolic_link_replacement_reclaims_displaced_file_chunks() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", &vec![7; crate::content::CHUNK_SIZE])
        .unwrap();
    assert_eq!(host.live_chunks.len(), 1);
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    assert!(host
        .move_file("/tmp/link", "/tmp/file", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.live_chunks.len(), 0);
    assert_eq!(
        host.displaced_file_content(1).unwrap().unwrap().len(),
        crate::content::CHUNK_SIZE
    );
}

#[test]
fn directory_metadata_follows_final_and_parent_symbolic_links() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real/child").unwrap();
    host.create_symbolic_link("real", "/tmp/link").unwrap();
    host.create_symbolic_link("real/child", "/tmp/child-link")
        .unwrap();
    let timestamps = VirtualTimestamps {
        created_millis: 100,
        accessed_millis: 200,
        modified_millis: 300,
    };
    let attributes = VirtualDirectoryAttributes {
        hidden: true,
        ..VirtualDirectoryAttributes::default()
    };
    assert!(host
        .set_virtual_directory_timestamps("/tmp/child-link", timestamps)
        .unwrap());
    assert!(host
        .set_virtual_directory_mode("/tmp/link/child", 0o750)
        .unwrap());
    assert!(host
        .set_virtual_directory_attributes("/tmp/child-link", attributes)
        .unwrap());
    assert_eq!(
        host.directory_timestamps("/tmp/child-link"),
        Some(timestamps)
    );
    assert_eq!(host.directory_mode("/tmp/link/child"), Some(0o750));
    assert_eq!(
        host.directory_attributes("/tmp/child-link"),
        Some(attributes)
    );
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/real/child"),
        Some(timestamps)
    );
    assert_eq!(host.virtual_directory_mode("/tmp/real/child"), Some(0o750));
    assert_eq!(
        host.virtual_directory_attributes("/tmp/real/child"),
        Some(attributes)
    );
    assert_eq!(
        host.directory_mode("/tmp/link/child/.."),
        host.directory_mode("/tmp/real")
    );
    host.set_virtual_directory_mode("/tmp/real", 0o600).unwrap();
    assert!(matches!(
        host.set_virtual_directory_mode("/tmp/link/child", 0o700),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.set_virtual_directory_timestamps("/tmp/child-link", timestamps),
        Err(HostError::AccessDenied)
    ));
    assert_eq!(host.virtual_directory_mode("/tmp/real/child"), Some(0o750));
}

#[test]
fn directory_access_follows_symbolic_links_and_updates_target_time() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_directory("/tmp/real/child").unwrap();
        host.create_symbolic_link("real", "/tmp/link").unwrap();
        let original = VirtualTimestamps {
            created_millis: 100,
            accessed_millis: 200,
            modified_millis: 300,
        };
        host.set_virtual_directory_timestamps("/tmp/real/child", original)
            .unwrap();
        assert!(host
            .check_directory_access("/tmp/link", true, true)
            .unwrap());
        assert!(host
            .access_directory_for_read("/tmp/link/child", true)
            .unwrap());
        let updated = host
            .virtual_directory_timestamps("/tmp/real/child")
            .unwrap();
        assert_eq!(updated.created_millis, original.created_millis);
        assert_eq!(updated.modified_millis, original.modified_millis);
        assert_eq!(updated.accessed_millis, host.virtual_time().unix_millis);
        host.set_virtual_directory_mode("/tmp/real/child", 0o300)
            .unwrap();
        assert!(matches!(
            host.check_directory_access("/tmp/link/child", true, true),
            Err(HostError::AccessDenied)
        ));
        assert!(host
            .check_directory_access("/tmp/link/child", false, true)
            .unwrap());
        host.create_symbolic_link("missing", "/tmp/dangling")
            .unwrap();
        assert!(!host
            .access_directory_for_read("/tmp/dangling", true)
            .unwrap());
        host.create_symbolic_link("loop", "/tmp/loop").unwrap();
        assert!(matches!(
            host.check_directory_access("/tmp/loop", true, true),
            Err(HostError::TooManySymbolicLinks)
        ));
    }
}

#[test]
fn directory_removal_follows_linked_parents_but_not_final_links() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real/child").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    assert!(matches!(
        host.try_delete_directory("/tmp/link", false, Engine::Bash, 0),
        Err(HostError::NotDirectory)
    ));
    assert!(matches!(
        host.try_delete_directory("/tmp/link", true, Engine::Bash, 0),
        Err(HostError::NotDirectory)
    ));
    assert!(host
        .try_delete_directory("/tmp/link/child", false, Engine::Bash, 0)
        .unwrap());
    assert!(!host.directory_exists("/tmp/real/child"));
    assert!(host.directory_exists("/tmp/real"));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
    assert!(matches!(
        host.try_delete_directory("/tmp/link/", false, Engine::Bash, 0),
        Err(HostError::NotDirectory)
    ));
    assert!(host.directory_exists("/tmp/real"));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
}

#[test]
fn macos_directory_removal_follows_final_link_with_trailing_separator() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    assert!(host
        .try_delete_directory("/tmp/link/", false, Engine::Bash, 0)
        .unwrap());
    assert!(!host.directory_exists("/tmp/real"));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/tmp/real"));
}

#[test]
fn directory_removal_rejects_final_dot_components() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real/child").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    for path in ["/tmp/real/.", "/tmp/link/.", "/tmp/real/child/.."] {
        assert!(
            !host
                .try_delete_directory(path, true, Engine::Bash, 0)
                .unwrap(),
            "{path}"
        );
        assert!(host.directory_exists("/tmp/real/child"), "{path}");
    }
}

#[test]
fn directory_removal_reports_files_as_not_directories() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"content").unwrap();
    host.create_symbolic_link("/tmp/file", "/tmp/link").unwrap();
    for path in ["/tmp/file", "/tmp/link/"] {
        assert!(matches!(
            host.try_delete_directory(path, false, Engine::Bash, 0),
            Err(HostError::NotDirectory)
        ));
        assert_eq!(
            host.virtual_file_content_range("/tmp/file", 0, 7).unwrap(),
            Some(b"content".to_vec())
        );
    }
}

#[test]
fn directory_creation_respects_symbolic_link_entries_and_parents() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/link").unwrap();
    host.create_symbolic_link("/tmp/absent", "/tmp/dangling")
        .unwrap();
    assert!(matches!(
        host.add_virtual_directory("/tmp/link"),
        Err(HostError::AlreadyExists)
    ));
    assert!(!host.directories.contains_key("/tmp/link"));
    host.add_virtual_directory("/tmp/link/new").unwrap();
    assert!(host.directories.contains_key("/tmp/real/new"));
    assert!(!host.directories.contains_key("/tmp/link"));
    assert!(matches!(
        host.add_virtual_directory("/tmp/dangling/new"),
        Err(HostError::NotFound)
    ));
    assert!(!host.directories.contains_key("/tmp/dangling"));
    assert!(!host.directories.contains_key("/tmp/absent"));
}

#[test]
fn symbolic_links_share_file_and_entry_quotas_and_release_them_on_unlink() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 1,
        max_total_virtual_file_bytes: 5,
        ..AnalysisLimits::default()
    });
    assert!(host.create_symbolic_link("12345", "/tmp/link").unwrap());
    assert_eq!(host.retained_file_bytes, 5);
    let used_with_link = host.volume_used_bytes;
    assert!(matches!(
        host.write_file("/tmp/file", b"", false, Engine::Runbox, 0),
        Err(HostError::FileLimit)
    ));
    assert!(matches!(
        host.create_symbolic_link("x", "/tmp/second"),
        Err(HostError::FileLimit)
    ));

    assert!(host
        .try_delete_file("/tmp/link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.retained_file_bytes, 0);
    assert_eq!(host.volume_used_bytes, used_with_link - 5);
    host.write_file("/tmp/file", b"", false, Engine::Runbox, 0)
        .unwrap();
}

#[test]
fn symbolic_link_targets_obey_per_entry_and_aggregate_byte_limits() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_artifact_bytes: 4,
        max_total_virtual_file_bytes: 5,
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_symbolic_link("12345", "/tmp/too-large"),
        Err(HostError::DiskFull)
    ));
    assert!(host.create_symbolic_link("1234", "/tmp/one").unwrap());
    assert!(matches!(
        host.create_symbolic_link("ab", "/tmp/two"),
        Err(HostError::DiskFull)
    ));
    assert!(host.try_delete_file("/tmp/one", Engine::Runbox, 0).unwrap());
    assert!(host.create_symbolic_link("ab", "/tmp/two").unwrap());
    assert_eq!(host.retained_file_bytes, 2);
}

#[test]
fn symbolic_link_target_allocation_checks_accounted_memory_limit() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(3),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_symbolic_link("four", "/tmp/link"),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.symbolic_links.is_empty());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn symbolic_link_path_and_index_consume_accounted_memory() {
    let path = "/tmp/link";
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(path.len()),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_symbolic_link("x", path),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.symbolic_link_target(path).is_none());
    assert_eq!(host.memory_budget.used(), 0);

    let exact = path.len() + 1 + std::mem::size_of::<(u64, usize)>();
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(exact),
        ..AnalysisLimits::default()
    });
    assert!(host.create_symbolic_link("x", path).unwrap());
    assert_eq!(host.memory_budget.used(), exact);
    assert!(host.try_delete_file(path, Engine::Runbox, 0).unwrap());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn symbolic_link_move_checks_path_growth_against_memory_budget() {
    let source = "/tmp/a";
    let destination = "/tmp/a-longer-name";
    let initial = source.len() + 1 + std::mem::size_of::<(u64, usize)>();
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(initial),
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("x", source).unwrap();
    assert!(matches!(
        host.move_file(source, destination, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.symbolic_link_target(source), Some("x"));
    assert!(host.symbolic_link_target(destination).is_none());
    assert_eq!(host.memory_budget.used(), initial);
    assert!(matches!(
        host.move_file(source, "/tmp/b", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.symbolic_link_target(source), Some("x"));

    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(initial + "/tmp/b".len()),
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("x", source).unwrap();
    assert!(host.move_file(source, "/tmp", Engine::Runbox, 0).is_err());
    assert!(host.move_file(source, "/tmp/b", Engine::Runbox, 0).unwrap());
    assert!(host.move_file("/tmp/b", "/a", Engine::Runbox, 0).unwrap());
    assert_eq!(
        host.memory_budget.used(),
        "/a".len() + 1 + std::mem::size_of::<(u64, usize)>()
    );
    assert!(host.try_delete_file("/a", Engine::Runbox, 0).unwrap());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn symbolic_link_target_memory_is_retained_and_cloned_per_host() {
    let first_bytes = 4 + "/tmp/first".len() + std::mem::size_of::<(u64, usize)>();
    let second_bytes = 4 + "/tmp/second".len() + std::mem::size_of::<(u64, usize)>();
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(second_bytes),
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("four", "/tmp/first").unwrap();
    assert_eq!(host.memory_budget.used(), first_bytes);
    assert!(matches!(
        host.create_symbolic_link("more", "/tmp/second"),
        Err(HostError::MemoryLimit)
    ));

    let mut cloned = host.clone();
    assert_eq!(cloned.memory_budget.used(), first_bytes);
    assert!(host
        .try_delete_file("/tmp/first", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget.used(), 0);
    assert_eq!(cloned.memory_budget.used(), first_bytes);
    assert_eq!(cloned.symbolic_link_target("/tmp/first"), Some("four"));
    assert!(cloned
        .try_delete_file("/tmp/first", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(cloned.memory_budget.used(), 0);
    cloned.create_symbolic_link("more", "/tmp/second").unwrap();
    assert_eq!(cloned.memory_budget.used(), second_bytes);
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn removed_symbolic_link_targets_are_retained_under_the_evidence_budget() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 3,
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("triggering target", "/tmp/first")
        .unwrap();
    host.create_symbolic_link("later", "/tmp/second").unwrap();

    assert!(host
        .try_delete_file("/tmp/first", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.deleted_symbolic_links().len(), 1);
    assert_eq!(
        host.deleted_symbolic_link_content(1).unwrap(),
        Some(b"triggering target".to_vec())
    );
    assert_eq!(
        host.snapshot().deleted_symbolic_links[0].target,
        "triggering target"
    );
    assert!(host.snapshot().trace.is_empty());
    assert!(matches!(
        host.check_analysis_limit(),
        Err(HostError::EvidenceLimit)
    ));
    assert!(!host
        .try_delete_file("/tmp/second", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.symbolic_link_target("/tmp/second"), Some("later"));
    assert!(host
        .snapshot()
        .warnings
        .iter()
        .any(|warning| warning == "evidence budget exhausted"));

    let mut recursive = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 2,
        ..AnalysisLimits::default()
    });
    recursive.add_virtual_directory("/tmp/tree").unwrap();
    recursive
        .create_symbolic_link("long target", "/tmp/tree/link")
        .unwrap();
    assert!(!recursive
        .try_delete_directory("/tmp/tree", true, Engine::Runbox, 0)
        .unwrap());
    assert!(recursive.directory_exists("/tmp/tree"));
    assert_eq!(
        recursive.deleted_symbolic_link_content(1).unwrap(),
        Some(b"long target".to_vec())
    );
}

#[test]
fn recursive_directory_removal_unlinks_nested_symbolic_links_and_releases_quota() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/tree/nested").unwrap();
    let volume_before_link = host.volume_used_bytes;
    host.create_symbolic_link("/missing", "/tmp/tree/nested/link")
        .unwrap();
    assert!(host
        .try_delete_directory("/tmp/tree", true, Engine::Runbox, 0)
        .unwrap());
    assert!(host.symbolic_links.is_empty());
    assert_eq!(host.retained_file_bytes, 0);
    assert_eq!(host.volume_used_bytes, volume_before_link);
}

#[test]
fn hard_links_cannot_replace_symbolic_link_entries() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    host.create_symbolic_link("/missing", "/tmp/link").unwrap();
    assert!(matches!(
        host.create_hard_link("/tmp/source", "/tmp/link"),
        Err(HostError::AlreadyExists)
    ));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("/missing"));
}

#[test]
fn move_symbolic_link_over_file_preserves_evidence_and_open_handles() {
    for hard_linked in [false, true] {
        for exhausted in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_total_evidence_bytes: if exhausted { 3 } else { 4 },
                ..AnalysisLimits::default()
            });
            host.add_virtual_file("/tmp/file", b"old").unwrap();
            if hard_linked {
                host.create_hard_link("/tmp/file", "/tmp/alias").unwrap();
            }
            host.create_symbolic_link("missing", "/tmp/link").unwrap();
            let reader = host.open_virtual_file_read("/tmp/file").unwrap().unwrap();
            let volume_before = host.virtual_volume().used_bytes;
            let retained_before = host.retained_file_bytes;
            let result = host.move_file("/tmp/link", "/tmp/file", Engine::Runbox, 0);
            if exhausted {
                assert!(matches!(result, Err(HostError::EvidenceLimit)));
                assert_eq!(host.symbolic_link_target("/tmp/link"), Some("missing"));
                assert_eq!(host.virtual_file("/tmp/file"), Some(b"old".as_slice()));
            } else {
                assert!(result.unwrap());
                assert!(host.symbolic_link_target("/tmp/link").is_none());
                assert_eq!(host.symbolic_link_target("/tmp/file"), Some("missing"));
            }
            assert_eq!(host.displaced_files().len(), 1);
            assert_eq!(host.displaced_files()[0].move_completed, !exhausted);
            assert_eq!(
                host.displaced_file_content(1).unwrap(),
                Some(b"old".to_vec())
            );
            assert_eq!(
                host.read_virtual_file_handle(reader, 3).unwrap(),
                Some(b"old".to_vec())
            );
            if hard_linked {
                assert_eq!(host.virtual_file("/tmp/alias"), Some(b"old".as_slice()));
            }
            let removed_bytes = if exhausted || hard_linked { 0 } else { 3 };
            assert_eq!(
                host.virtual_volume().used_bytes,
                volume_before - u64::try_from(removed_bytes).unwrap()
            );
            assert_eq!(host.retained_file_bytes, retained_before - removed_bytes);
        }
    }
}

#[test]
fn move_symbolic_link_over_noncanonical_hard_link_keeps_remaining_file() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"old").unwrap();
    host.create_hard_link("/tmp/file", "/tmp/alias").unwrap();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let file_id = host.virtual_file_id("/tmp/file");
    let writer = host
        .open_virtual_file_write("/tmp/alias", false)
        .unwrap()
        .unwrap();
    assert!(host
        .move_file("/tmp/link", "/tmp/alias", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_file_id("/tmp/file"), file_id);
    assert_eq!(host.symbolic_link_target("/tmp/alias"), Some("missing"));
    assert!(host.write_virtual_file_handle(writer, b"N").unwrap());
    assert_eq!(host.virtual_file("/tmp/file"), Some(b"Nld".as_slice()));
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(b"old".to_vec())
    );
}

#[test]
fn move_symbolic_link_over_open_file_retains_later_unlinked_writes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"old").unwrap();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let writer = host
        .open_virtual_file_write("/tmp/file", false)
        .unwrap()
        .unwrap();
    assert!(host
        .move_file("/tmp/link", "/tmp/file", Engine::Runbox, 0)
        .unwrap());
    assert!(host.write_virtual_file_handle(writer, b"N").unwrap());
    assert_eq!(
        host.unlinked_file_write_content(1).unwrap(),
        Some(b"Nld".to_vec())
    );
    assert_eq!(host.symbolic_link_target("/tmp/file"), Some("missing"));
}

#[test]
fn move_symbolic_link_over_file_is_atomic_when_evidence_staging_exceeds_memory() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(100),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", &[b'x'; 1024]).unwrap();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let before = host.memory_budget.used();
    assert!(matches!(
        host.move_file("/tmp/link", "/tmp/file", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("missing"));
    assert_eq!(
        host.virtual_file("/tmp/file"),
        Some([b'x'; 1024].as_slice())
    );
    assert!(host.displaced_files().is_empty());
    assert_eq!(host.memory_budget.used(), before);
}

#[test]
fn move_symbolic_link_replaces_another_link_without_following_targets() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.create_symbolic_link("source-target", "/tmp/source")
        .unwrap();
    host.create_symbolic_link("destination-target", "/tmp/destination")
        .unwrap();
    let before = host.virtual_volume().used_bytes;
    assert!(host
        .move_file("/tmp/source", "/tmp/destination", Engine::Runbox, 0)
        .unwrap());
    assert!(host.symbolic_link_target("/tmp/source").is_none());
    assert_eq!(
        host.symbolic_link_target("/tmp/destination"),
        Some("source-target")
    );
    assert_eq!(
        host.displaced_symbolic_link_content(1).unwrap(),
        Some(b"destination-target".to_vec())
    );
    assert_eq!(
        host.displaced_symbolic_link_content_range(1, 0, 11)
            .unwrap(),
        Some(b"destination".to_vec())
    );
    assert!(host.displaced_symbolic_links()[0].move_completed);
    assert_eq!(
        host.virtual_volume().used_bytes,
        before - "destination-target".len() as u64
    );
    let snapshot = host.snapshot();
    assert_eq!(
        snapshot.displaced_symbolic_links[0].target,
        "destination-target"
    );
    assert!(snapshot.deleted_symbolic_links.is_empty());
}

#[test]
fn regular_file_move_does_not_double_count_existing_symbolic_links() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 3,
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    host.add_virtual_file("/tmp/source", b"one").unwrap();
    assert!(host
        .move_file("/tmp/source", "/tmp/destination", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.retained_file_count, 1);
    host.add_virtual_file("/tmp/second", b"two").unwrap();
    assert_eq!(host.retained_virtual_entry_count(), 3);
}

#[test]
fn move_regular_file_over_symbolic_link_retains_link_evidence() {
    for hard_linked in [false, true] {
        for exhausted in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_total_evidence_bytes: if exhausted { 3 } else { 4 },
                ..AnalysisLimits::default()
            });
            host.add_virtual_file("/tmp/source", b"new").unwrap();
            if hard_linked {
                host.create_hard_link("/tmp/source", "/tmp/alias").unwrap();
            }
            host.create_symbolic_link("old", "/tmp/destination")
                .unwrap();
            let source_id = host.virtual_file_id("/tmp/source");
            let volume = host.virtual_volume().used_bytes;
            let result = host.move_file("/tmp/source", "/tmp/destination", Engine::Runbox, 0);
            if exhausted {
                assert!(matches!(result, Err(HostError::EvidenceLimit)));
                assert_eq!(host.virtual_file_id("/tmp/source"), source_id);
                assert_eq!(host.symbolic_link_target("/tmp/destination"), Some("old"));
                assert_eq!(host.virtual_volume().used_bytes, volume);
            } else {
                assert!(result.unwrap());
                assert!(host.symbolic_link_target("/tmp/destination").is_none());
                assert_eq!(host.virtual_file_id("/tmp/destination"), source_id);
                assert_eq!(
                    host.virtual_file("/tmp/destination"),
                    Some(b"new".as_slice())
                );
                assert_eq!(host.virtual_volume().used_bytes, volume - 3);
                assert_eq!(host.virtual_file_id("/tmp/source"), None);
            }
            if hard_linked {
                assert_eq!(host.virtual_file_id("/tmp/alias"), source_id);
            }
            assert_eq!(
                host.displaced_symbolic_link_content(1).unwrap(),
                Some(b"old".to_vec())
            );
            assert_eq!(
                host.displaced_symbolic_links()[0].move_completed,
                !exhausted
            );
        }
    }
}

#[test]
fn move_baseline_file_over_link_reuses_full_entry_quota() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    let original = host.virtual_file("/etc/os-release").unwrap().to_vec();
    host.create_symbolic_link("missing", "/tmp/destination")
        .unwrap();
    assert!(host
        .move_file("/etc/os-release", "/tmp/destination", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file("/tmp/destination"),
        Some(original.as_slice())
    );
    assert_eq!(host.retained_file_count, 1);
    assert_eq!(host.retained_virtual_entry_count(), 1);
}

#[test]
fn move_file_over_link_does_not_modify_link_referent() {
    for hard_linked in [false, true] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/source", b"new").unwrap();
        host.add_virtual_file("/tmp/referent", b"old").unwrap();
        if hard_linked {
            host.create_hard_link("/tmp/source", "/tmp/alias").unwrap();
        }
        host.create_symbolic_link("/tmp/referent", "/tmp/link")
            .unwrap();
        assert!(host
            .move_file("/tmp/source", "/tmp/link", Engine::Runbox, 0)
            .unwrap());
        assert_eq!(host.virtual_file("/tmp/link"), Some(b"new".as_slice()));
        assert_eq!(host.virtual_file("/tmp/referent"), Some(b"old".as_slice()));
        assert_eq!(
            host.displaced_symbolic_link_content(1).unwrap(),
            Some(b"/tmp/referent".to_vec())
        );
    }
}

#[test]
fn move_file_over_link_stops_before_replacement_on_memory_exhaustion() {
    for hard_linked in [false, true] {
        let mut host = VirtualHost::linux(AnalysisLimits {
            max_accounted_memory_bytes: Some(100),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/source", &[b'x'; 1024]).unwrap();
        if hard_linked {
            host.create_hard_link("/tmp/source", "/tmp/alias").unwrap();
        }
        host.create_symbolic_link("old", "/tmp/destination.ps1")
            .unwrap();
        let before = host.memory_budget.used();
        assert!(matches!(
            host.move_file("/tmp/source", "/tmp/destination.ps1", Engine::Runbox, 0),
            Err(HostError::MemoryLimit)
        ));
        assert_eq!(
            host.symbolic_link_target("/tmp/destination.ps1"),
            Some("old")
        );
        assert_eq!(
            host.virtual_file("/tmp/source"),
            Some([b'x'; 1024].as_slice())
        );
        assert!(host.displaced_symbolic_links().is_empty());
        assert_eq!(host.memory_budget.used(), before);
    }
}

#[test]
fn move_symbolic_link_stops_before_replacing_link_when_evidence_is_exhausted() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("first", "/tmp/source").unwrap();
    host.create_symbolic_link("old", "/tmp/destination")
        .unwrap();
    let volume = host.virtual_volume().used_bytes;
    let memory = host.memory_budget.used();
    assert!(matches!(
        host.move_file("/tmp/source", "/tmp/destination", Engine::Runbox, 0),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(host.symbolic_link_target("/tmp/source"), Some("first"));
    assert_eq!(host.symbolic_link_target("/tmp/destination"), Some("old"));
    assert_eq!(host.virtual_volume().used_bytes, volume);
    assert_eq!(host.memory_budget.used(), memory);
    assert_eq!(
        host.displaced_symbolic_link_content(1).unwrap(),
        Some(b"old".to_vec())
    );
    assert!(!host.displaced_symbolic_links()[0].move_completed);
    let snapshot = host.snapshot();
    assert_eq!(snapshot.displaced_symbolic_links[0].target, "old");
    assert!(!snapshot.displaced_symbolic_links[0].metadata.move_completed);
    assert!(snapshot.deleted_symbolic_links.is_empty());
}

#[test]
fn move_symbolic_link_preserves_target_and_resource_accounting() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/from").unwrap();
    host.add_virtual_directory("/tmp/to").unwrap();
    host.create_symbolic_link("../missing", "/tmp/from/link")
        .unwrap();
    host.create_symbolic_link("/tmp/from", "/tmp/source-parent")
        .unwrap();
    host.create_symbolic_link("/tmp/to", "/tmp/destination-parent")
        .unwrap();
    let bytes = host.retained_file_bytes;
    let volume = host.volume_used_bytes;
    let memory = host.memory_budget.used();
    assert!(host
        .move_file(
            "/tmp/source-parent/link",
            "/tmp/destination-parent/new",
            Engine::Runbox,
            0
        )
        .unwrap());
    assert_eq!(host.symbolic_link_target("/tmp/to/new"), Some("../missing"));
    assert!(host.symbolic_link_target("/tmp/from/link").is_none());
    assert_eq!(host.retained_file_bytes, bytes);
    assert_eq!(host.volume_used_bytes, volume);
    assert_eq!(
        host.memory_budget.used(),
        memory - "/tmp/from/link".len() + "/tmp/to/new".len()
    );
    assert!(host.deleted_symbolic_links().is_empty());
}

#[test]
fn move_symbolic_link_checks_destinations_and_permissions() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    host.create_symbolic_link("other", "/tmp/occupied").unwrap();
    assert!(host
        .move_file("/tmp/link", "/tmp/link", Engine::Runbox, 0)
        .unwrap());
    assert!(matches!(
        host.move_file("/tmp/link", "/tmp/locked", Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert!(!host
        .move_file("/tmp/link", "/tmp/missing/new", Engine::Runbox, 0)
        .unwrap());
    assert!(!host
        .move_file("/tmp/link", "/tmp/new/", Engine::Runbox, 0)
        .unwrap());
    host.set_virtual_directory_mode("/tmp/locked", 0o500)
        .unwrap();
    assert!(matches!(
        host.move_file("/tmp/link", "/tmp/locked/new", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert_eq!(host.symbolic_link_target("/tmp/link"), Some("missing"));
    assert_eq!(host.symbolic_link_target("/tmp/occupied"), Some("other"));
    assert_eq!(host.virtual_file("/tmp/file"), Some(b"data".as_slice()));
}

#[test]
fn moved_relative_link_resolves_from_its_new_parent() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/from").unwrap();
    host.add_virtual_directory("/tmp/deeper/to").unwrap();
    host.add_virtual_file("/tmp/target", b"old").unwrap();
    host.add_virtual_file("/tmp/deeper/target", b"new").unwrap();
    host.create_symbolic_link("../target", "/tmp/from/link")
        .unwrap();
    assert_eq!(
        host.try_read_file("/tmp/from/link", Engine::Runbox, 0)
            .unwrap(),
        Some(b"old".to_vec())
    );
    assert!(host
        .move_file("/tmp/from/link", "/tmp/deeper/to/link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.try_read_file("/tmp/deeper/to/link", Engine::Runbox, 0)
            .unwrap(),
        Some(b"new".to_vec())
    );
}

#[test]
fn hard_links_resolve_intermediate_links_and_leave_final_source_links_unlinked() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.add_virtual_file("/tmp/real/source", b"data").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/source-parent")
        .unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/destination-parent")
        .unwrap();

    assert!(host
        .create_hard_link("/tmp/source-parent/source", "/tmp/destination-parent/alias")
        .unwrap());
    assert_eq!(
        host.virtual_file_id("/tmp/real/alias"),
        host.virtual_file_id("/tmp/real/source")
    );
    assert_eq!(
        host.virtual_file("/tmp/destination-parent/alias"),
        Some(b"data".as_slice())
    );
    assert!(!host
        .file_ids_by_path
        .contains_key("/tmp/destination-parent/alias"));

    host.create_symbolic_link("/tmp/real/source", "/tmp/final-link")
        .unwrap();
    assert!(!host
        .create_hard_link("/tmp/final-link", "/tmp/final-hard-link")
        .unwrap());
    assert!(host.symbolic_link_target("/tmp/final-link").is_some());
    assert!(host.virtual_file("/tmp/final-hard-link").is_none());
}

#[test]
fn no_follow_unlink_does_not_remove_links_with_directory_traversal_suffixes() {
    for suffix in ["/", "/."] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/file", b"target file").unwrap();
        host.add_virtual_directory("/tmp/directory").unwrap();
        host.create_symbolic_link("/tmp/file", "/tmp/file-link")
            .unwrap();
        host.create_symbolic_link("/tmp/directory", "/tmp/directory-link")
            .unwrap();

        assert!(matches!(
            host.try_delete_file(&format!("/tmp/file-link{suffix}"), Engine::Runbox, 0),
            Err(HostError::NotDirectory)
        ));
        assert!(matches!(
            host.try_delete_file(&format!("/tmp/directory-link{suffix}"), Engine::Runbox, 0),
            Err(HostError::IsDirectory)
        ));
        assert!(host.is_symbolic_link("/tmp/file-link"));
        assert!(host.is_symbolic_link("/tmp/directory-link"));
        assert!(!host.is_symbolic_link(&format!("/tmp/file-link{suffix}")));
        assert!(!host.is_symbolic_link(&format!("/tmp/directory-link{suffix}")));
        assert_eq!(
            host.virtual_file("/tmp/file"),
            Some(b"target file".as_slice())
        );
        assert!(host.directory_exists("/tmp/directory"));
    }
}

#[test]
fn symbolic_link_snapshot_retains_targets_when_trace_is_disabled() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_trace_events: 0,
        ..AnalysisLimits::default()
    });
    host.create_symbolic_link("../missing/target", "/tmp/link")
        .unwrap();
    let snapshot = host.snapshot();
    assert!(snapshot.trace.is_empty());
    assert_eq!(
        snapshot.virtual_symbolic_links,
        [VirtualSymbolicLinkSnapshot {
            path: "/tmp/link".into(),
            target: "../missing/target".into(),
        }]
    );
}

#[test]
fn traversal_before_dotdot_checks_missing_paths_after_symlink_expansion() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/missing/victim", b"unreachable")
        .unwrap();
    host.create_symbolic_link("../missing/dir", "/tmp/link")
        .unwrap();
    assert_eq!(
        host.try_read_file("/tmp/link/../victim", Engine::Bash, 0)
            .unwrap(),
        None
    );
}

#[test]
fn traversal_before_dotdot_checks_search_permission_after_symlink_expansion() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/private/child").unwrap();
    host.add_virtual_file("/tmp/private/victim", b"unreachable")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private/child", 0o600)
        .unwrap();
    host.create_symbolic_link("private/child", "/tmp/link")
        .unwrap();
    assert!(matches!(
        host.try_read_file("/tmp/link/../victim", Engine::Bash, 0),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn windows_symbolic_links_junctions_resolve_move_and_delete() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp\Real").unwrap();
    host.add_virtual_file(r"C:\Temp\Real\child.txt", b"child")
        .unwrap();

    assert!(host
        .create_symbolic_link(r"C:\Temp\Real\child.txt", r"C:\Temp\file-link")
        .unwrap());
    assert_eq!(
        host.symbolic_link_target(r"C:\Temp\file-link"),
        Some(r"C:\Temp\Real\child.txt")
    );
    assert!(host.is_symbolic_link(r"C:\Temp\file-link"));
    assert_eq!(
        host.try_read_file(r"C:\Temp\file-link", Engine::Runbox, 0)
            .unwrap(),
        Some(b"child".to_vec())
    );

    assert!(host
        .create_junction(r"C:\Temp\Real", r"C:\Temp\Junction")
        .unwrap());
    assert!(host.is_junction(r"C:\Temp\Junction"));
    assert_eq!(
        host.resolve_symbolic_links(r"C:\Temp\Junction\child.txt")
            .unwrap(),
        r"C:\Temp\Real\child.txt"
    );
    assert_eq!(
        host.try_read_file(r"C:\Temp\Junction\child.txt", Engine::Runbox, 0)
            .unwrap(),
        Some(b"child".to_vec())
    );

    assert!(host
        .move_file(r"C:\Temp\Junction", r"C:\Temp\Moved", Engine::Runbox, 0)
        .unwrap());
    assert!(!host.is_junction(r"C:\Temp\Junction"));
    assert!(host.is_junction(r"C:\Temp\Moved"));
    assert_eq!(
        host.try_read_file(r"C:\Temp\Moved\child.txt", Engine::Runbox, 0)
            .unwrap(),
        Some(b"child".to_vec())
    );
    assert!(host
        .try_delete_directory(r"C:\Temp\Moved", false, Engine::Runbox, 0)
        .unwrap());
    assert!(!host.is_junction(r"C:\Temp\Moved"));

    assert!(host.delete_file(r"C:\Temp\file-link", Engine::Runbox, 0));
    assert!(!host.is_symbolic_link(r"C:\Temp\file-link"));
    assert_eq!(
        host.try_read_file(r"C:\Temp\Real\child.txt", Engine::Runbox, 0)
            .unwrap(),
        Some(b"child".to_vec())
    );
}

#[test]
fn windows_directory_symbolic_links_are_distinct_and_can_dangle() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp\real").unwrap();
    host.add_virtual_directory(r"C:\Temp\other\real").unwrap();
    host.add_virtual_file(r"C:\Temp\real\item", b"first")
        .unwrap();
    host.add_virtual_file(r"C:\Temp\other\real\item", b"second")
        .unwrap();
    assert!(host
        .create_directory_symbolic_link("real", r"C:\Temp\link")
        .unwrap());
    assert!(host.is_directory_symbolic_link(r"C:\Temp\link"));
    assert!(!host.is_junction(r"C:\Temp\link"));
    assert_eq!(
        host.try_read_file(r"C:\Temp\link\item", Engine::Runbox, 0)
            .unwrap(),
        Some(b"first".to_vec())
    );
    assert!(matches!(
        host.try_delete_file(r"C:\Temp\link", Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert!(host
        .move_file(r"C:\Temp\link", r"C:\Temp\other\link", Engine::Runbox, 0)
        .unwrap());
    assert!(host.is_directory_symbolic_link(r"C:\Temp\other\link"));
    assert_eq!(
        host.try_read_file(r"C:\Temp\other\link\item", Engine::Runbox, 0)
            .unwrap(),
        Some(b"second".to_vec())
    );
    assert!(host
        .try_delete_directory(r"C:\Temp\other\link", false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file(r"C:\Temp\other\real\item"),
        Some(&b"second"[..])
    );
    assert!(host
        .create_directory_symbolic_link("missing", r"C:\Temp\dangling")
        .unwrap());
    assert!(host
        .try_delete_directory(r"C:\Temp\dangling", false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.deleted_symbolic_link_content(2).unwrap(),
        Some(b"missing".to_vec())
    );
}

#[test]
fn windows_directory_link_type_storage_respects_memory_limits() {
    let path = r"c:\users\analysis\link";
    let index = crate::links::SYMBOLIC_LINK_INDEX_BYTES;
    let typed = crate::links::TYPED_LINK_ENTRY_BYTES;
    let size = "missing".len() + 2 * path.len() + index + typed;
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size - 1),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_directory_symbolic_link("missing", path),
        Err(HostError::MemoryLimit)
    ));
    assert!(!host.is_directory_symbolic_link(path));
    assert_eq!(host.memory_budget.used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size),
        ..AnalysisLimits::default()
    });
    assert!(host
        .create_directory_symbolic_link("missing", path)
        .unwrap());
    assert_eq!(host.memory_budget.used(), size);
    let destination = r"c:\users\analysis\moved";
    assert!(matches!(
        host.move_file(path, destination, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.is_directory_symbolic_link(path));
    assert!(!host.is_directory_symbolic_link(destination));
    assert_eq!(host.memory_budget.used(), size);
    assert!(host
        .try_delete_directory(path, false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget.used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size + 2 * destination.len()),
        ..AnalysisLimits::default()
    });
    assert!(host
        .create_directory_symbolic_link("missing", path)
        .unwrap());
    assert!(host
        .move_file(path, destination, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.memory_budget.used(),
        "missing".len() + 2 * destination.len() + index + typed
    );
    assert!(host
        .try_delete_directory(destination, false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn windows_directory_link_to_file_cannot_be_read_as_a_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"value").unwrap();
    assert!(host
        .create_directory_symbolic_link("file", r"C:\Temp\link")
        .unwrap());
    assert!(matches!(
        host.try_read_file(r"C:\Temp\link", Engine::Runbox, 0),
        Err(HostError::NotDirectory) | Ok(None)
    ));
    assert!(host
        .try_delete_directory(r"C:\Temp\link", false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.virtual_file(r"C:\Temp\file"), Some(&b"value"[..]));
}

#[test]
fn windows_file_links_enforce_target_type_and_keep_relative_targets_when_moved() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\real", b"first").unwrap();
    host.add_virtual_file(r"C:\Temp\other\real", b"second")
        .unwrap();
    host.add_virtual_directory(r"C:\Temp\directory").unwrap();
    assert!(host
        .create_file_symbolic_link("real", r"C:\Temp\link")
        .unwrap());
    assert_eq!(
        host.try_read_file(r"C:\Temp\link", Engine::Runbox, 0)
            .unwrap(),
        Some(b"first".to_vec())
    );
    assert!(host
        .move_file(r"C:\Temp\link", r"C:\Temp\other\link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.try_read_file(r"C:\Temp\other\link", Engine::Runbox, 0)
            .unwrap(),
        Some(b"second".to_vec())
    );
    assert!(matches!(
        host.try_delete_directory(r"C:\Temp\other\link", false, Engine::Runbox, 0),
        Err(HostError::NotDirectory)
    ));
    assert!(host
        .try_delete_file(r"C:\Temp\other\link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file(r"C:\Temp\other\real"),
        Some(&b"second"[..])
    );

    assert!(host
        .create_file_symbolic_link("directory", r"C:\Temp\bad")
        .unwrap());
    assert!(matches!(
        host.try_read_file(r"C:\Temp\bad", Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert!(matches!(
        host.try_read_file(r"C:\Temp\bad\child", Engine::Runbox, 0),
        Err(HostError::IsDirectory)
    ));
    assert!(host
        .try_delete_file(r"C:\Temp\bad", Engine::Runbox, 0)
        .unwrap());
    assert!(host
        .create_file_symbolic_link("missing", r"C:\Temp\dangling")
        .unwrap());
    assert!(host
        .try_delete_file(r"C:\Temp\dangling", Engine::Runbox, 0)
        .unwrap());
}

#[test]
fn windows_file_link_type_storage_is_accounted_and_released() {
    let path = r"c:\users\analysis\link";
    let index = crate::links::SYMBOLIC_LINK_INDEX_BYTES;
    let typed = crate::links::TYPED_LINK_ENTRY_BYTES;
    let size = "missing".len() + 2 * path.len() + index + typed;
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size - 1),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_file_symbolic_link("missing", path),
        Err(HostError::MemoryLimit)
    ));
    assert!(!host.is_symbolic_link(path));
    assert_eq!(host.memory_budget.used(), 0);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size),
        ..AnalysisLimits::default()
    });
    assert!(host.create_file_symbolic_link("missing", path).unwrap());
    assert_eq!(host.memory_budget.used(), size);
    assert!(host.try_delete_file(path, Engine::Runbox, 0).unwrap());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn windows_junction_type_storage_is_accounted_across_creation_move_and_delete() {
    let path = r"c:\users\analysis\link";
    let target = r"C:\Users\analysis";
    let size = target.len()
        + 2 * path.len()
        + crate::links::SYMBOLIC_LINK_INDEX_BYTES
        + crate::links::TYPED_LINK_ENTRY_BYTES;
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size - 1),
        ..AnalysisLimits::default()
    });
    assert!(matches!(
        host.create_junction(target, path),
        Err(HostError::MemoryLimit)
    ));
    assert!(!host.is_junction(path));
    assert_eq!(host.memory_budget.used(), 0);

    let destination = r"c:\users\analysis\moved";
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size),
        ..AnalysisLimits::default()
    });
    assert!(host.create_junction(target, path).unwrap());
    assert!(matches!(
        host.move_file(path, destination, Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.is_junction(path));
    assert!(!host.is_junction(destination));
    assert_eq!(host.memory_budget.used(), size);

    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(size + 2 * destination.len()),
        ..AnalysisLimits::default()
    });
    assert!(host.create_junction(target, path).unwrap());
    assert_eq!(host.memory_budget.used(), size);
    assert!(host
        .move_file(path, destination, Engine::Runbox, 0)
        .unwrap());
    assert!(host.is_junction(destination));
    assert_eq!(
        host.memory_budget.used(),
        target.len()
            + 2 * destination.len()
            + crate::links::SYMBOLIC_LINK_INDEX_BYTES
            + crate::links::TYPED_LINK_ENTRY_BYTES
    );
    assert!(host
        .try_delete_directory(destination, false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn replacing_a_junction_releases_its_type_storage() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let target = r"C:\Users\analysis";
    let destination = r"c:\users\analysis\junction";
    let source = r"c:\users\analysis\link";
    assert!(host.create_junction(target, destination).unwrap());
    assert!(host.create_file_symbolic_link("missing", source).unwrap());
    assert!(host
        .move_file(source, destination, Engine::Runbox, 0)
        .unwrap());
    assert!(!host.is_junction(destination));
    assert_eq!(
        host.memory_budget.used(),
        "missing".len()
            + 2 * destination.len()
            + crate::links::SYMBOLIC_LINK_INDEX_BYTES
            + crate::links::TYPED_LINK_ENTRY_BYTES
    );
    assert!(host
        .try_delete_file(destination, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget.used(), 0);
}

#[test]
fn windows_relative_junction_target_remains_anchored_when_moved() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\from\target\child", b"original")
        .unwrap();
    host.add_virtual_file(r"C:\Temp\to\target\child", b"other")
        .unwrap();
    assert!(host
        .create_junction("target", r"C:\Temp\from\junction")
        .unwrap());
    assert!(host
        .move_file(
            r"C:\Temp\from\junction",
            r"C:\Temp\to\junction",
            Engine::Runbox,
            0
        )
        .unwrap());
    assert_eq!(
        host.try_read_file(r"C:\Temp\to\junction\child", Engine::Runbox, 0)
            .unwrap(),
        Some(b"original".to_vec())
    );
    assert_eq!(
        host.symbolic_link_target(r"C:\Temp\to\junction"),
        Some(r"C:\Temp\from\target")
    );
    assert!(host
        .try_delete_directory(r"C:\Temp\to\junction", false, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.deleted_symbolic_link_content(1).unwrap(),
        Some(br"C:\Temp\from\target".to_vec())
    );
}

#[test]
fn windows_relative_symbolic_link_target_remains_relative_when_moved() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\from\target", b"original")
        .unwrap();
    host.add_virtual_file(r"C:\Temp\to\target", b"other")
        .unwrap();
    assert!(host
        .create_symbolic_link("target", r"C:\Temp\from\link")
        .unwrap());
    assert!(host
        .move_file(r"C:\Temp\from\link", r"C:\Temp\to\link", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.try_read_file(r"C:\Temp\to\link", Engine::Runbox, 0)
            .unwrap(),
        Some(b"other".to_vec())
    );
    assert_eq!(
        host.symbolic_link_target(r"C:\Temp\to\link"),
        Some("target")
    );
}

#[test]
fn windows_junction_creation_trace_keeps_type_and_requested_target() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp\from\target").unwrap();
    assert!(Host::create_junction(
        &mut host,
        "target",
        r"C:\Temp\from\junction",
        Engine::Cmd,
        2
    )
    .unwrap());
    let event = host
        .trace_events()
        .iter()
        .find(|event| event.data.get("path").map(String::as_str) == Some(r"c:\temp\from\junction"))
        .unwrap();
    assert_eq!(event.kind, EventKind::FileWrite);
    assert_eq!(event.engine, Engine::Cmd);
    assert_eq!(event.depth, 2);
    assert_eq!(
        event.data.get("entry_type").map(String::as_str),
        Some("junction")
    );
    assert_eq!(event.data.get("target").map(String::as_str), Some("target"));
    assert_eq!(
        event.data.get("absolute_target").map(String::as_str),
        Some(r"C:\Temp\from\target")
    );
}

#[test]
fn windows_junction_anchors_to_resolved_parent_and_accounts_for_absolute_target() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp\real\target").unwrap();
    assert!(host
        .create_junction(r"C:\Temp\real", r"C:\Temp\alias")
        .unwrap());
    assert!(host
        .create_junction("target", r"C:\Temp\alias\inner")
        .unwrap());
    assert_eq!(
        host.symbolic_link_target(r"C:\Temp\real\inner"),
        Some(r"C:\Temp\real\target")
    );

    let mut limited = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 10,
        ..AnalysisLimits::default()
    });
    limited
        .add_virtual_directory(r"C:\Temp\real\target")
        .unwrap();
    assert!(matches!(
        limited.create_junction("target", r"C:\Temp\real\junction"),
        Err(HostError::DiskFull)
    ));
    assert!(!limited.is_junction(r"C:\Temp\real\junction"));
}

#[test]
fn windows_junction_requires_directory_loop_and_limits_are_bounded() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 3,
        max_artifact_bytes: 16,
        max_total_virtual_file_bytes: 32,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Temp\file.txt", b"file").unwrap();
    assert!(!host
        .create_junction(r"C:\Temp\file.txt", r"C:\Temp\bad-junction")
        .unwrap());
    assert!(!host
        .create_junction(r"C:\Temp\missing", r"C:\Temp\missing-junction")
        .unwrap());

    assert!(host
        .create_symbolic_link("loop-b", r"c:\temp\loop-a")
        .unwrap());
    assert!(host
        .create_symbolic_link("loop-a", r"c:\temp\loop-b")
        .unwrap());
    assert!(matches!(
        host.resolve_symbolic_links(r"c:\temp\loop-a"),
        Err(HostError::TooManySymbolicLinks)
    ));

    assert!(matches!(
        host.create_symbolic_link("one", r"c:\temp\link-one"),
        Err(HostError::FileLimit)
    ));
}

#[test]
fn windows_moving_and_deleting_file_links_preserves_target_evidence() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\temp\target", b"data").unwrap();
    assert!(host
        .create_symbolic_link("target", r"c:\temp\source")
        .unwrap());
    assert!(host
        .create_symbolic_link("old-target", r"c:\temp\destination")
        .unwrap());
    assert!(host
        .move_file(r"c:\temp\source", r"c:\temp\destination", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.displaced_symbolic_link_content(1).unwrap(),
        Some(b"old-target".to_vec())
    );
    assert!(host.delete_file(r"c:\temp\destination", Engine::Runbox, 0));
    assert_eq!(
        host.deleted_symbolic_link_content(1).unwrap(),
        Some(b"target".to_vec())
    );
    assert_eq!(
        host.virtual_file(r"c:\temp\target"),
        Some(b"data".as_slice())
    );
}

#[test]
fn windows_hard_links_through_junction_share_identity_and_keep_target_on_removal() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"c:\temp\real").unwrap();
    host.add_virtual_file(r"c:\temp\real\source", b"data")
        .unwrap();
    assert!(host
        .create_junction(r"c:\temp\real", r"c:\temp\junction")
        .unwrap());
    assert!(host
        .create_hard_link(r"c:\temp\junction\source", r"c:\temp\alias")
        .unwrap());
    assert_eq!(
        host.virtual_file_id(r"c:\temp\real\source"),
        host.virtual_file_id(r"c:\temp\alias")
    );
    assert!(host
        .try_delete_directory(r"c:\temp\junction", true, Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.virtual_file(r"c:\temp\alias"),
        Some(b"data".as_slice())
    );
    assert_eq!(
        host.virtual_file(r"c:\temp\real\source"),
        Some(b"data".as_slice())
    );
    assert_eq!(
        host.deleted_symbolic_link_content(1).unwrap(),
        Some(br"c:\temp\real".to_vec())
    );
}

#[test]
fn windows_link_resolution_checks_parent_before_dotdot() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"c:\temp\real").unwrap();
    host.add_virtual_file(r"c:\temp\real\file", b"not a directory")
        .unwrap();
    assert!(host
        .create_junction(r"c:\temp\real", r"c:\temp\junction")
        .unwrap());
    assert!(matches!(
        host.try_read_file(r"c:\temp\junction\file\..\victim", Engine::Runbox, 0),
        Err(HostError::NotDirectory)
    ));
}

#[test]
fn windows_resolved_link_dotdot_stays_within_unc_share_root() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp").unwrap();
    host.add_virtual_directory(r"\\server\share\dir").unwrap();
    host.add_virtual_file(r"\\server\share\child", b"inside")
        .unwrap();
    assert!(host
        .create_symbolic_link(r"\\server\share\dir", r"C:\Temp\unc-link")
        .unwrap());

    assert_eq!(
        host.resolve_symbolic_links(r"C:\Temp\unc-link\..\..\..\child")
            .unwrap(),
        r"\\server\share\child"
    );
    assert_eq!(
        host.try_read_file(r"C:\Temp\unc-link\..\..\..\child", Engine::Runbox, 0)
            .unwrap(),
        Some(b"inside".to_vec())
    );
    assert!(host
        .create_symbolic_link(r"\\server\share\..\..\child", r"C:\Temp\unc-target")
        .unwrap());
    assert_eq!(
        host.resolve_symbolic_links(r"C:\Temp\unc-target").unwrap(),
        r"\\server\share\child"
    );
}

#[test]
fn windows_resolved_link_dotdot_stays_within_drive_root() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp\real").unwrap();
    assert!(host
        .create_junction(r"C:\Temp\real", r"C:\Temp\drive-link")
        .unwrap());
    assert_eq!(
        host.resolve_symbolic_links(r"C:\Temp\drive-link\..\..\..\..\child")
            .unwrap(),
        r"C:\child"
    );
    host.add_virtual_directory(r"\\server\share\dir").unwrap();
    assert!(host
        .create_symbolic_link(r"\\server\share\dir", r"C:\Temp\unc-link")
        .unwrap());
    assert!(host
        .create_symbolic_link(r"C:\Temp\real", r"\\server\share\dir\drive-link")
        .unwrap());
    assert_eq!(
        host.resolve_symbolic_links(r"C:\Temp\unc-link\drive-link\..\..\..\..\child")
            .unwrap(),
        r"C:\child"
    );
}

#[test]
fn windows_delete_nested_junction_through_parent_junction_preserves_targets() {
    for recurse in [false, true] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        host.add_virtual_directory(r"C:\Temp\real").unwrap();
        host.add_virtual_file(r"C:\Temp\target\child", b"data")
            .unwrap();
        assert!(host
            .create_junction(r"C:\Temp\target", r"C:\Temp\real\inner")
            .unwrap());
        assert!(host
            .create_junction(r"C:\Temp\real", r"C:\Temp\outer")
            .unwrap());

        assert!(host
            .try_delete_directory(r"c:\temp\OUTER\INNER", recurse, Engine::Runbox, 0)
            .unwrap());
        assert!(host.is_junction(r"C:\Temp\outer"));
        assert!(!host.is_junction(r"C:\Temp\real\inner"));
        assert_eq!(
            host.virtual_file(r"C:\Temp\target\child"),
            Some(b"data".as_slice())
        );
        assert_eq!(
            host.deleted_symbolic_link_content(1).unwrap(),
            Some(br"C:\Temp\target".to_vec())
        );
    }
}

#[test]
fn windows_directory_junction_is_not_deleted_as_a_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"c:\temp\real").unwrap();
    assert!(host
        .create_junction(r"c:\temp\real", r"c:\temp\junction")
        .unwrap());
    assert!(!host.delete_file(r"c:\temp\junction", Engine::Runbox, 0));
    assert!(host.is_junction(r"c:\temp\junction"));
    assert!(host
        .try_delete_directory(r"c:\temp\junction", false, Engine::Runbox, 0)
        .unwrap());
    assert!(host.directory_exists(r"c:\temp\real"));
}

#[test]
fn traversal_checks_link_parent_search_permission_before_following() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/denied").unwrap();
    host.add_virtual_file("/public/file", b"unreachable")
        .unwrap();
    host.create_symbolic_link("/public/file", "/tmp/denied/link")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/denied", 0o600)
        .unwrap();
    assert!(matches!(
        host.try_read_file("/tmp/denied/link", Engine::Bash, 0),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn traversal_before_dotdot_rejects_file_components_after_symlink_expansion() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/missing/file", b"not a directory")
        .unwrap();
    host.create_symbolic_link("../missing/file", "/tmp/link")
        .unwrap();
    assert!(matches!(
        host.try_read_file("/tmp/link/../victim", Engine::Bash, 0),
        Err(HostError::NotDirectory)
    ));
}

#[test]
fn moves_resolve_intermediate_links_without_creating_shadow_entries() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/real").unwrap();
    host.create_symbolic_link("/tmp/real", "/tmp/parent")
        .unwrap();
    host.create_symbolic_link("/tmp/absent", "/tmp/dangling")
        .unwrap();
    host.write_file("/tmp/source", b"data", false, Engine::Runbox, 0)
        .unwrap();

    assert!(!host
        .move_file("/tmp/source", "/tmp/dangling/file", Engine::Runbox, 0)
        .unwrap());
    assert!(host.virtual_file("/tmp/source").is_some());
    assert!(!host.directories.contains_key("/tmp/dangling"));

    assert!(host
        .move_file("/tmp/source", "/tmp/parent/file", Engine::Runbox, 0)
        .unwrap());
    assert!(!host.directories.contains_key("/tmp/parent"));
    assert_eq!(
        host.virtual_file("/tmp/real/file"),
        Some(b"data".as_slice())
    );

    assert!(host
        .move_file("/tmp/parent/file", "/tmp/back", Engine::Runbox, 0)
        .unwrap());
    assert!(host.virtual_file("/tmp/real/file").is_none());
    assert_eq!(host.virtual_file("/tmp/back"), Some(b"data".as_slice()));
}

#[test]
fn deep_link_index_stays_bounded_across_create_delete_and_reuse() {
    let parent = format!("/tmp{}", "/d".repeat(64));
    let first = format!("{parent}/first");
    let second = format!("{parent}/second");
    let index_bytes = std::mem::size_of::<(u64, usize)>();
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(6 + first.len() + second.len() + 2 * index_bytes),
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory(&parent).unwrap();

    for _ in 0..3 {
        for path in [&first, &second] {
            assert!(host.create_symbolic_link("abc", path).unwrap());
        }
        assert_eq!(host.symbolic_link_index.len(), 2);
        assert!(matches!(
            host.create_symbolic_link("x", &format!("{parent}/third")),
            Err(HostError::MemoryLimit)
        ));
        assert_eq!(host.symbolic_link_index.len(), 2);

        let cloned = host.clone();
        for path in [&first, &second] {
            assert!(host.try_delete_file(path, Engine::Runbox, 0).unwrap());
        }
        assert_eq!(host.symbolic_link_index.len(), 0);
        assert_eq!(host.memory_budget.used(), 0);
        assert_eq!(cloned.symbolic_link_index.len(), 2);
        assert_eq!(cloned.symbolic_link_target(&first), Some("abc"));
    }
}

#[test]
fn deep_symbolic_link_index_is_stack_safe() {
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            let path = "/d".repeat(100_000);
            let mut index = links::SymbolicLinkIndex::default();
            index.insert(&path);
            let cloned = index.clone();
            index.remove(&path);
            drop(cloned);

            let mut host = VirtualHost::linux(AnalysisLimits::default());
            host.symbolic_links.insert(path.clone(), "/target".into());
            host.symbolic_link_index.insert(&path);
            let cloned = host.clone();
            assert_eq!(
                cloned.resolve_symbolic_link_path(&path, true).unwrap(),
                "/target"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
#[ignore = "manual resolver scaling benchmark"]
fn symbolic_link_resolver_scaling_benchmark() {
    use std::hint::black_box;
    use std::time::{Duration, Instant};

    const ITERATIONS: usize = 200;
    for depth in [128, 256, 512, 1024, 2048] {
        let link_path = format!("/{}", vec!["segment"; depth].join("/"));
        let empty_host = VirtualHost::linux(AnalysisLimits::default());
        let mut no_link_elapsed = Duration::ZERO;
        for _ in 0..ITERATIONS {
            let started = Instant::now();
            let resolved = empty_host
                .resolve_symbolic_link_path(black_box(&link_path), true)
                .unwrap();
            no_link_elapsed += started.elapsed();
            black_box(resolved);
        }
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        let parent_path = link_path.rsplit_once('/').unwrap().0;
        let now = host.virtual_time().unix_millis;
        let mut current = String::new();
        for component in parent_path.split('/').filter(|part| !part.is_empty()) {
            current.push('/');
            current.push_str(component);
            let key = host.normalize_path(&current);
            host.directories.insert(
                key,
                VirtualDirectory {
                    baseline: false,
                    display_path: current.clone(),
                    attributes: VirtualDirectoryAttributes::default(),
                    extended_attributes: BTreeMap::new(),
                    alternate_streams: BTreeMap::new(),
                    posix_mode: 0o755,
                    timestamps: VirtualTimestamps::at(now),
                },
            );
        }
        host.symbolic_links
            .insert(link_path.clone(), "target".into());
        host.symbolic_link_index.insert(&link_path);
        let mut elapsed = Duration::ZERO;
        for _ in 0..ITERATIONS {
            let started = Instant::now();
            let resolved = host
                .resolve_symbolic_link_path(black_box(&link_path), true)
                .unwrap();
            elapsed += started.elapsed();
            black_box(resolved);
        }
        println!(
            "components={depth} iterations={ITERATIONS} no_links_us={} with_link_us={}",
            no_link_elapsed.as_micros(),
            elapsed.as_micros(),
        );
    }
}
