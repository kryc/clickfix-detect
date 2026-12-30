use super::*;

#[test]
fn directory_tree_move_preserves_nested_modes_and_sibling_boundaries() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/tree/locked").unwrap();
    host.add_virtual_directory("/tmp/tree-other/kept").unwrap();
    host.set_virtual_directory_mode("/tmp/tree/locked", 0)
        .unwrap();
    host.set_extended_attribute("/tmp/tree", "user.name", b"value", Engine::Runbox, 0)
        .unwrap();
    assert!(host
        .move_directory("/tmp/tree", "/tmp/moved", Engine::Runbox, 0)
        .unwrap());
    assert!(!host.directory_exists("/tmp/tree"));
    assert!(host.directory_exists("/tmp/tree-other/kept"));
    assert!(!host.can_search_path("/tmp/moved/locked/file"));
    assert!(host
        .set_virtual_directory_mode("/tmp/moved/locked", 0o700)
        .unwrap());
    assert!(host.can_search_path("/tmp/moved/locked/file"));
    assert_eq!(
        host.read_extended_attribute("/tmp/moved", "user.name")
            .unwrap(),
        Some(b"value".to_vec())
    );
}

#[test]
fn empty_directory_move_preserves_posix_metadata_and_attributes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/source").unwrap();
    host.set_virtual_directory_mode("/tmp/source", 0o710)
        .unwrap();
    host.set_extended_attribute("/tmp/source", "user.name", b"value", Engine::Runbox, 0)
        .unwrap();
    let timestamps = host.virtual_directory_timestamps("/tmp/source");
    assert!(host
        .move_directory("/tmp/source", "/tmp/destination", Engine::Runbox, 0)
        .unwrap());
    assert!(!host.directory_exists("/tmp/source"));
    assert_eq!(host.virtual_directory_mode("/tmp/destination"), Some(0o710));
    assert_eq!(
        host.virtual_directory_timestamps("/tmp/destination"),
        timestamps
    );
    assert_eq!(
        host.read_extended_attribute("/tmp/destination", "user.name")
            .unwrap(),
        Some(b"value".to_vec())
    );
}

#[test]
fn extended_attributes_do_not_traverse_missing_posix_parents() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/file", b"data").unwrap();
        host.add_virtual_directory("/tmp/directory").unwrap();
        for (path, target) in [
            ("/tmp/missing/../file", "/tmp/file"),
            ("/tmp/missing/../directory", "/tmp/directory"),
        ] {
            host.set_extended_attribute(target, "user.test", b"before", Engine::Runbox, 0)
                .unwrap();
            assert!(host.list_extended_attributes(path).unwrap().is_none());
            assert!(host
                .list_extended_attributes_accounted(path, 0)
                .unwrap()
                .is_none());
            assert!(host
                .read_extended_attribute(path, "user.test")
                .unwrap()
                .is_none());
            assert!(!host
                .set_extended_attribute(path, "user.test", b"changed", Engine::Runbox, 0)
                .unwrap());
            assert!(!host
                .remove_extended_attribute(path, "user.test", Engine::Runbox, 0)
                .unwrap());
            assert_eq!(
                host.read_extended_attribute(target, "user.test").unwrap(),
                Some(b"before".to_vec())
            );
        }
    }
}

#[test]
fn extended_attributes_follow_symbolic_links_to_files_and_directories() {
    for platform in [HostPlatform::Linux, HostPlatform::MacOs] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        host.add_virtual_file("/tmp/tree/file", b"data").unwrap();
        host.create_symbolic_link("tree/file", "/tmp/file-link")
            .unwrap();
        host.create_symbolic_link("tree", "/tmp/tree-link").unwrap();
        for (link, target) in [
            ("/tmp/file-link", "/tmp/tree/file"),
            ("/tmp/tree-link/file", "/tmp/tree/file"),
            ("/tmp/tree-link", "/tmp/tree"),
        ] {
            assert!(host
                .set_extended_attribute(link, "user.test", b"value", Engine::Runbox, 0)
                .unwrap());
            assert_eq!(
                host.read_extended_attribute(target, "user.test").unwrap(),
                Some(b"value".to_vec())
            );
            assert_eq!(
                host.list_extended_attributes(link).unwrap(),
                Some(vec!["user.test".to_owned()])
            );
            assert_eq!(
                host.list_extended_attributes_accounted(link, 0)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                &["user.test"]
            );
            assert!(host
                .remove_extended_attribute(link, "user.test", Engine::Runbox, 0)
                .unwrap());
            assert_eq!(
                host.read_extended_attribute(target, "user.test").unwrap(),
                None
            );
        }
        host.create_symbolic_link("missing", "/tmp/dangling")
            .unwrap();
        assert_eq!(
            host.list_extended_attributes("/tmp/dangling").unwrap(),
            None
        );
        assert!(!host
            .set_extended_attribute("/tmp/dangling", "user.test", b"x", Engine::Runbox, 0)
            .unwrap());
    }
}

#[test]
fn extended_attribute_symlink_resolution_enforces_search_and_detects_loops() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/links").unwrap();
    host.create_symbolic_link("../private/file", "/tmp/links/file")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o600)
        .unwrap();
    assert!(matches!(
        host.set_extended_attribute("/tmp/links/file", "x", b"v", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.list_extended_attributes("/tmp/links/file"),
        Err(HostError::AccessDenied)
    ));
    host.set_virtual_directory_mode("/tmp/private", 0o700)
        .unwrap();
    host.set_virtual_directory_mode("/tmp/links", 0o600)
        .unwrap();
    assert!(matches!(
        host.read_extended_attribute("/tmp/links/file", "x"),
        Err(HostError::AccessDenied)
    ));
    host.create_symbolic_link("loop-b", "/tmp/loop-a").unwrap();
    host.create_symbolic_link("loop-a", "/tmp/loop-b").unwrap();
    assert!(matches!(
        host.list_extended_attributes("/tmp/loop-a"),
        Err(HostError::TooManySymbolicLinks)
    ));
}

#[test]
fn extended_attribute_names_respect_and_release_memory_budget() {
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"").unwrap();
    assert!(matches!(
        host.set_extended_attribute("/tmp/file", "user.name", b"", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert!(host
        .list_extended_attributes("/tmp/file")
        .unwrap()
        .unwrap()
        .is_empty());

    let needed = crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "name".len();
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(needed),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.set_extended_attribute("/tmp/file", "name", b"", Engine::Runbox, 0)
        .unwrap();
    host.set_extended_attribute("/tmp/file", "name", b"", Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        host.set_extended_attribute("/tmp/file", "more", b"", Engine::Runbox, 0),
        Err(HostError::MemoryLimit)
    ));
    assert_eq!(
        host.list_extended_attributes("/tmp/file").unwrap().unwrap(),
        ["name"]
    );
    assert!(host
        .remove_extended_attribute("/tmp/file", "name", Engine::Runbox, 0)
        .unwrap());
    host.set_extended_attribute("/tmp/file", "more", b"", Engine::Runbox, 0)
        .unwrap();
}

#[test]
fn extended_attribute_metadata_tracks_links_moves_and_host_clones() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.set_extended_attribute("/tmp/file", "name", b"", Engine::Runbox, 0)
        .unwrap();
    let used = host.memory_budget().unwrap().used();
    assert!(used >= crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "name".len());
    host.set_extended_attribute("/tmp/file", "name", b"", Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.memory_budget().unwrap().used(), used);
    let mut cloned = host.clone();
    assert_eq!(cloned.memory_budget().unwrap().used(), used);
    assert!(cloned
        .remove_extended_attribute("/tmp/file", "name", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(cloned.memory_budget().unwrap().used(), 0);
    assert_eq!(host.memory_budget().unwrap().used(), used);
    host.create_hard_link("/tmp/file", "/tmp/alias").unwrap();
    assert!(host.delete_file("/tmp/file", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), used);
    assert!(host
        .move_file("/tmp/alias", "/tmp/moved", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget().unwrap().used(), used);
    assert!(host.delete_file("/tmp/moved", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn extended_attribute_metadata_releases_on_replacement_and_recursive_removal() {
    for hard_linked in [false, true] {
        let mut host = VirtualHost::macos(AnalysisLimits::default());
        host.add_virtual_file("/tmp/source", b"").unwrap();
        host.add_virtual_file("/tmp/target", b"").unwrap();
        host.set_extended_attribute("/tmp/source", "source", b"", Engine::Runbox, 0)
            .unwrap();
        let source_used = host.memory_budget().unwrap().used();
        host.set_extended_attribute("/tmp/target", "target", b"", Engine::Runbox, 0)
            .unwrap();
        let both_used = host.memory_budget().unwrap().used();
        if hard_linked {
            host.create_hard_link("/tmp/target", "/tmp/alias").unwrap();
        }
        assert!(host
            .move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0)
            .unwrap());
        assert_eq!(
            host.memory_budget().unwrap().used(),
            if hard_linked { both_used } else { source_used }
        );
        if hard_linked {
            assert!(host.delete_file("/tmp/alias", Engine::Runbox, 0));
            assert_eq!(host.memory_budget().unwrap().used(), source_used);
        }
        assert!(host.delete_file("/tmp/target", Engine::Runbox, 0));
        assert_eq!(host.memory_budget().unwrap().used(), 0);
    }

    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/dir/child").unwrap();
    host.set_extended_attribute("/tmp/dir", "a", b"", Engine::Runbox, 0)
        .unwrap();
    host.set_extended_attribute("/tmp/dir/child", "b", b"", Engine::Runbox, 0)
        .unwrap();
    assert!(host.memory_budget().unwrap().used() > 0);
    assert!(host.delete_directory("/tmp/dir", true, Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn extended_attribute_metadata_releases_when_symbolic_link_replaces_file() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.set_extended_attribute("/tmp/file", "name", b"", Engine::Runbox, 0)
        .unwrap();
    let metadata = host.memory_budget().unwrap().used();
    host.create_symbolic_link("missing", "/tmp/link").unwrap();
    let both = host.memory_budget().unwrap().used();
    assert!(host
        .move_file("/tmp/link", "/tmp/file", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.memory_budget().unwrap().used(), both - metadata);
    assert!(host.delete_file("/tmp/file", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), 0);
}

#[test]
fn attributes_follow_hard_links_and_keep_removed_values_as_evidence() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.create_hard_link("/tmp/file", "/tmp/alias").unwrap();
    let baseline_volume = host.virtual_volume().used_bytes;
    assert!(host
        .set_extended_attribute("/tmp/file", "user.test", b"value", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(
        host.read_extended_attribute("/tmp/alias", "user.test")
            .unwrap(),
        Some(b"value".to_vec())
    );
    assert_eq!(host.retained_file_bytes, 9);
    assert_eq!(host.virtual_volume().used_bytes, baseline_volume + 5);
    let snapshot = host.snapshot();
    let linked = snapshot
        .virtual_files
        .iter()
        .filter(|file| file.path == "/tmp/file" || file.path == "/tmp/alias")
        .collect::<Vec<_>>();
    assert_eq!(linked.len(), 2);
    for file in linked {
        assert_eq!(file.extended_attributes.len(), 1);
        assert_eq!(file.extended_attributes[0].name, "user.test");
        assert_eq!(file.extended_attributes[0].artifact_id, 1);
        assert_eq!(file.extended_attributes[0].size, 5);
    }
    assert!(host.delete_file("/tmp/file", Engine::Runbox, 0));
    assert_eq!(host.retained_file_bytes, 9);
    assert!(host.delete_file("/tmp/alias", Engine::Runbox, 0));
    assert_eq!(host.retained_file_bytes, 0);
    assert_eq!(host.virtual_volume().used_bytes, baseline_volume - 4);
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"value".to_vec()));
}

#[test]
fn extended_attribute_replacement_and_directory_removal_release_capacity() {
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory("/tmp/dir/child").unwrap();
    assert!(host
        .set_extended_attribute("/tmp/dir", "a", b"1234", Engine::Runbox, 0)
        .unwrap());
    assert!(matches!(
        host.set_extended_attribute("/tmp/dir/child", "b", b"123", Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert!(host
        .set_extended_attribute("/tmp/dir", "a", b"1", Engine::Runbox, 0)
        .unwrap());
    assert!(host
        .set_extended_attribute("/tmp/dir/child", "b", b"123", Engine::Runbox, 0)
        .unwrap());
    assert_eq!(host.retained_file_bytes, 4);
    assert!(host.delete_directory("/tmp/dir", true, Engine::Runbox, 0));
    assert_eq!(host.retained_file_bytes, 0);
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"1234".to_vec()));
    assert_eq!(host.artifact_content(2).unwrap(), Some(b"1".to_vec()));
    assert_eq!(host.artifact_content(3).unwrap(), Some(b"123".to_vec()));
}

#[test]
fn moves_preserve_source_attributes_and_release_replaced_attributes() {
    for hard_linked in [false, true] {
        let mut host = VirtualHost::macos(AnalysisLimits::default());
        host.add_virtual_file("/tmp/source", b"src").unwrap();
        host.add_virtual_file("/tmp/target", b"dest").unwrap();
        host.set_extended_attribute("/tmp/source", "source", b"12", Engine::Runbox, 0)
            .unwrap();
        host.set_extended_attribute("/tmp/target", "target", b"345", Engine::Runbox, 0)
            .unwrap();
        if hard_linked {
            host.create_hard_link("/tmp/source", "/tmp/alias").unwrap();
        }
        let initial_volume = host.virtual_volume().used_bytes;
        assert!(host
            .move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0)
            .unwrap());
        assert_eq!(host.retained_file_bytes, 5);
        assert_eq!(host.virtual_volume().used_bytes, initial_volume - 7);
        assert_eq!(
            host.read_extended_attribute("/tmp/target", "source")
                .unwrap(),
            Some(b"12".to_vec())
        );
        assert_eq!(
            host.read_extended_attribute("/tmp/target", "target")
                .unwrap(),
            None
        );
        if hard_linked {
            assert_eq!(
                host.read_extended_attribute("/tmp/alias", "source")
                    .unwrap(),
                Some(b"12".to_vec())
            );
        }
        assert_eq!(host.artifact_content(2).unwrap(), Some(b"345".to_vec()));
    }
}

#[test]
fn exhausting_evidence_retains_the_triggering_attribute() {
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_total_evidence_bytes: 3,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    assert!(host
        .set_extended_attribute("/tmp/file", "a", b"long", Engine::Runbox, 0)
        .unwrap());
    assert!(matches!(
        host.check_analysis_limit(),
        Err(HostError::EvidenceLimit)
    ));
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"long".to_vec()));
}

#[test]
fn attributes_enforce_access_and_volume_capacity_without_partial_writes() {
    let baseline = VirtualHost::macos(AnalysisLimits::default())
        .virtual_volume()
        .used_bytes;
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_virtual_volume_bytes: baseline + 7,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    host.set_extended_attribute("/tmp/file", "a", b"123", Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        host.set_extended_attribute("/tmp/file", "a", b"1234", Engine::Runbox, 0),
        Err(HostError::DiskFull)
    ));
    assert_eq!(
        host.read_extended_attribute("/tmp/file", "a").unwrap(),
        Some(b"123".to_vec())
    );
    assert_eq!(host.virtual_volume().used_bytes, baseline + 7);
    host.set_virtual_file_mode("/tmp/file", 0o000).unwrap();
    assert!(matches!(
        host.read_extended_attribute("/tmp/file", "a"),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.list_extended_attributes("/tmp/file"),
        Err(HostError::AccessDenied)
    ));
    assert!(matches!(
        host.remove_extended_attribute("/tmp/file", "a", Engine::Runbox, 0),
        Err(HostError::AccessDenied)
    ));
}

#[test]
fn legacy_finish_move_transfers_attributes_and_releases_replaced_values() {
    let mut host = VirtualHost::macos(AnalysisLimits::default());
    host.add_virtual_file("/tmp/source", b"data").unwrap();
    host.add_virtual_file("/tmp/target", b"data").unwrap();
    host.set_extended_attribute("/tmp/source", "source", b"12", Engine::Runbox, 0)
        .unwrap();
    let source_memory = host.memory_budget().unwrap().used();
    host.set_extended_attribute("/tmp/target", "target", b"345", Engine::Runbox, 0)
        .unwrap();
    let initial_volume = host.virtual_volume().used_bytes;
    assert!(host.finish_file_move("/tmp/source", "/tmp/target", Engine::Runbox, 0));
    assert_eq!(host.memory_budget().unwrap().used(), source_memory);
    assert_eq!(host.retained_file_bytes, 6);
    assert_eq!(host.virtual_volume().used_bytes, initial_volume - 7);
    assert_eq!(
        host.read_extended_attribute("/tmp/target", "source")
            .unwrap(),
        Some(b"12".to_vec())
    );
    assert_eq!(
        host.read_extended_attribute("/tmp/target", "target")
            .unwrap(),
        None
    );
}

#[test]
fn attributes_do_not_change_when_artifact_capacity_is_exhausted() {
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_artifacts: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"data").unwrap();
    let volume = host.virtual_volume().used_bytes;
    assert!(matches!(
        host.set_extended_attribute("/tmp/file", "a", b"value", Engine::Runbox, 0),
        Err(HostError::ArtifactLimit)
    ));
    assert!(host
        .list_extended_attributes("/tmp/file")
        .unwrap()
        .unwrap()
        .is_empty());
    assert_eq!(host.retained_file_bytes, 4);
    assert_eq!(host.virtual_volume().used_bytes, volume);
    assert!(host.snapshot().limits_reached > 0);
}

#[test]
fn accounted_attribute_names_hold_and_release_their_budget() {
    let needed = std::mem::size_of::<String>() + "name".len();
    let retained = crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "name".len();
    for (limit, succeeds) in [(needed - 1, false), (needed, true)] {
        let mut host = VirtualHost::macos(AnalysisLimits {
            max_accounted_memory_bytes: Some(retained + limit),
            ..AnalysisLimits::default()
        });
        host.add_virtual_file("/tmp/file", b"").unwrap();
        host.set_extended_attribute("/tmp/file", "name", b"", Engine::Runbox, 0)
            .unwrap();
        let result = host.list_extended_attributes_accounted("/tmp/file", 0);
        if succeeds {
            let names = result.unwrap().unwrap();
            assert_eq!(names.as_slice(), ["name"]);
            assert_eq!(host.memory_budget().unwrap().used(), retained + needed);
            drop(names);
            assert_eq!(host.memory_budget().unwrap().used(), retained);
        } else {
            assert!(matches!(result, Err(HostError::MemoryLimit)));
            assert_eq!(host.memory_budget().unwrap().used(), retained);
        }
    }
}

#[test]
fn extended_attribute_reads_respect_accounted_memory() {
    let retained = crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "a".len();
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + 2),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.set_extended_attribute("/tmp/file", "a", b"123", Engine::Runbox, 0)
        .unwrap();
    assert!(matches!(
        host.read_extended_attribute("/tmp/file", "a"),
        Err(HostError::MemoryLimit)
    ));
    assert!(host.snapshot().limits_reached > 0);
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"123".to_vec()));
}

#[test]
fn accounted_attribute_values_hold_and_release_their_budget() {
    let retained = crate::extended_attributes::ATTRIBUTE_ENTRY_BYTES + "a".len();
    let mut host = VirtualHost::macos(AnalysisLimits {
        max_accounted_memory_bytes: Some(retained + 3),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/file", b"").unwrap();
    host.set_extended_attribute("/tmp/file", "a", b"123", Engine::Runbox, 0)
        .unwrap();
    let value = host
        .read_extended_attribute_accounted("/tmp/file", "a", 0)
        .unwrap()
        .unwrap();
    assert_eq!(value.as_slice(), b"123");
    assert_eq!(host.memory_budget().unwrap().used(), retained + 3);
    assert!(matches!(
        host.read_extended_attribute_accounted("/tmp/file", "a", 7),
        Err(HostError::MemoryLimit)
    ));
    assert!(host
        .snapshot()
        .trace
        .iter()
        .any(|event| event.kind == EventKind::LimitReached && event.depth == 7));
    assert_eq!(host.memory_budget().unwrap().used(), retained + 3);
    drop(value);
    assert_eq!(host.memory_budget().unwrap().used(), retained);
}
