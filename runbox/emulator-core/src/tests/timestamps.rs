use super::*;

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
