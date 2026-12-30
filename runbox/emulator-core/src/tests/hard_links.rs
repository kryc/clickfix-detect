use super::*;

#[test]
fn directory_move_preserves_hard_links_inside_and_outside_the_tree() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/tree").unwrap();
    host.add_virtual_file("/tmp/outside", b"first").unwrap();
    assert!(host
        .create_hard_link("/tmp/outside", "/tmp/tree/a")
        .unwrap());
    assert!(host
        .create_hard_link("/tmp/outside", "/tmp/tree/b")
        .unwrap());
    host.add_virtual_file("/tmp/tree/c", b"second").unwrap();
    assert!(host.create_hard_link("/tmp/tree/c", "/tmp/other").unwrap());
    assert!(host
        .move_directory("/tmp/tree", "/tmp/moved", Engine::Runbox, 0)
        .unwrap());
    host.write_file("/tmp/moved/a", b"!", true, Engine::Runbox, 0)
        .unwrap();
    host.write_file("/tmp/other", b"?", true, Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.virtual_file("/tmp/outside"), Some(&b"first!"[..]));
    assert_eq!(host.virtual_file("/tmp/moved/b"), Some(&b"first!"[..]));
    assert_eq!(host.virtual_file("/tmp/moved/c"), Some(&b"second?"[..]));
    assert_eq!(host.virtual_file("/tmp/other"), Some(&b"second?"[..]));
    assert!(!host.directory_exists("/tmp/tree"));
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
fn move_retains_closed_replacement_evidence_with_or_without_hard_links() {
    for source_linked in [false, true] {
        for target_linked in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits::default());
            host.add_virtual_file("/tmp/source", b"new").unwrap();
            host.add_virtual_file("/tmp/target", b"old").unwrap();
            if source_linked {
                host.create_hard_link("/tmp/source", "/tmp/source-alias")
                    .unwrap();
            }
            if target_linked {
                host.create_hard_link("/tmp/target", "/tmp/target-alias")
                    .unwrap();
            }
            assert!(host
                .move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0)
                .unwrap());
            assert_eq!(host.virtual_file("/tmp/target"), Some(b"new".as_slice()));
            assert_eq!(host.displaced_files().len(), 1);
            assert!(host.displaced_files()[0].move_completed);
            assert_eq!(host.displaced_files()[0].path, "/tmp/target");
            assert_eq!(
                host.displaced_file_content(1).unwrap(),
                Some(b"old".to_vec())
            );
            if target_linked {
                assert_eq!(
                    host.virtual_file("/tmp/target-alias"),
                    Some(b"old".as_slice())
                );
            }
        }
    }
}

#[test]
fn move_stops_before_replacing_a_closed_file_when_evidence_is_exhausted() {
    for source_linked in [false, true] {
        for target_linked in [false, true] {
            let mut host = VirtualHost::linux(AnalysisLimits {
                max_total_evidence_bytes: 3,
                ..AnalysisLimits::default()
            });
            host.add_virtual_file("/tmp/source", b"new").unwrap();
            host.add_virtual_file("/tmp/target", b"old").unwrap();
            if source_linked {
                host.create_hard_link("/tmp/source", "/tmp/source-alias")
                    .unwrap();
            }
            if target_linked {
                host.create_hard_link("/tmp/target", "/tmp/target-alias")
                    .unwrap();
            }
            assert!(matches!(
                host.move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0),
                Err(HostError::EvidenceLimit)
            ));
            assert_eq!(host.virtual_file("/tmp/source"), Some(b"new".as_slice()));
            assert_eq!(host.virtual_file("/tmp/target"), Some(b"old".as_slice()));
            assert_eq!(host.displaced_files().len(), 1);
            assert!(!host.displaced_files()[0].move_completed);
            assert_eq!(
                host.displaced_file_content(1).unwrap(),
                Some(b"old".to_vec())
            );
        }
    }
}

#[test]
fn finish_move_retains_closed_destination_and_stops_before_evidence_exhaustion() {
    for source_linked in [false, true] {
        for target_linked in [false, true] {
            for exhausted in [false, true] {
                let mut host = VirtualHost::linux(AnalysisLimits {
                    max_total_evidence_bytes: if exhausted { 3 } else { 4 },
                    ..AnalysisLimits::default()
                });
                host.add_virtual_file("/tmp/source", b"new").unwrap();
                host.add_virtual_file("/tmp/target", b"new").unwrap();
                if source_linked {
                    host.create_hard_link("/tmp/source", "/tmp/source-alias")
                        .unwrap();
                }
                if target_linked {
                    host.create_hard_link("/tmp/target", "/tmp/target-alias")
                        .unwrap();
                }
                assert_eq!(
                    host.finish_file_move("/tmp/source", "/tmp/target", Engine::Runbox, 0),
                    !exhausted
                );
                assert_eq!(
                    host.virtual_file("/tmp/source"),
                    exhausted.then_some(b"new".as_slice())
                );
                assert_eq!(host.virtual_file("/tmp/target"), Some(b"new".as_slice()));
                assert_eq!(host.displaced_files().len(), 1);
                assert_eq!(host.displaced_files()[0].move_completed, !exhausted);
                assert_eq!(
                    host.displaced_file_content(1).unwrap(),
                    Some(b"new".to_vec())
                );
            }
        }
    }
}

#[test]
fn snapshots_report_binary_removed_files_without_losing_retained_bytes() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/deleted", &[0xff, 0x00])
        .unwrap();
    host.add_virtual_file("/tmp/source", b"new").unwrap();
    host.add_virtual_file("/tmp/target", &[0xfe, 0x01]).unwrap();
    assert!(host
        .try_delete_file("/tmp/deleted", Engine::Runbox, 0)
        .unwrap());
    assert!(host
        .move_file("/tmp/source", "/tmp/target", Engine::Runbox, 0)
        .unwrap());
    let snapshot = host.snapshot();
    assert_eq!(snapshot.deleted_files[0].metadata.size, 2);
    assert!(snapshot.deleted_files[0].text.is_none());
    assert_eq!(snapshot.displaced_files[0].metadata.size, 2);
    assert!(snapshot.displaced_files[0].text.is_none());
    assert_eq!(
        host.deleted_file_content(1).unwrap(),
        Some(vec![0xff, 0x00])
    );
    assert_eq!(
        host.displaced_file_content(1).unwrap(),
        Some(vec![0xfe, 0x01])
    );
}

#[test]
fn moving_a_hard_link_to_a_script_extension_runs_destination_inspection() {
    let bytes =
        include_bytes!("../../../script-signature-inspector/tests/fixtures/valid-ascii.ps1");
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
