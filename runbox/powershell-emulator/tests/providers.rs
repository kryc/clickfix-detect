use base64::Engine as _;
use emulator_core::{AnalysisLimits, EventKind, Host, VirtualHost};
use powershell_emulator::{PowerShellEmulator, Value};

mod support;

use support::HostWithoutFileSize;

fn run(emulator: &mut PowerShellEmulator, host: &mut VirtualHost, script: &str) -> Option<Value> {
    emulator.emulate(script, host, 0).unwrap().last_value
}

#[test]
fn copy_item_preserves_file_streams_but_not_directory_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\tree").unwrap();
    host.add_virtual_file(r"C:\tree\file", b"base").unwrap();
    host.set_alternate_stream(
        r"C:\tree",
        "dir",
        b"directory",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    host.set_alternate_stream(
        r"C:\tree\file",
        "Zone.Identifier",
        b"file",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"Copy-Item 'C:\tree' 'C:\copy' -Recurse",
    );
    assert_eq!(host.virtual_file(r"C:\copy\file"), Some(&b"base"[..]));
    assert_eq!(host.read_alternate_stream(r"C:\copy", "dir").unwrap(), None);
    assert_eq!(
        host.read_alternate_stream(r"C:\copy\file", "zone.identifier")
            .unwrap(),
        Some(b"file".to_vec())
    );
}

#[test]
fn copy_item_replaces_destination_streams_without_changing_source() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"source").unwrap();
    host.add_virtual_file(r"C:\dest", b"old").unwrap();
    host.set_alternate_stream(
        r"C:\source",
        "new",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    host.set_alternate_stream(
        r"C:\dest",
        "old",
        b"stale",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(&mut emulator, &mut host, r"Copy-Item 'C:\source' 'C:\dest'");
    assert_eq!(
        host.read_alternate_stream(r"C:\source", "new").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\dest", "new").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(host.read_alternate_stream(r"C:\dest", "old").unwrap(), None);
}

#[test]
fn copy_item_stream_paths_and_hard_link_aliases_preserve_contents() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"base").unwrap();
    host.add_virtual_file(r"C:\dest", b"other").unwrap();
    host.set_alternate_stream(
        r"C:\source",
        "named",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    assert!(host.create_hard_link(r"C:\source", r"C:\alias").unwrap());
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"Copy-Item 'C:\source:named' 'C:\dest:copied'",
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\dest", "copied").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\dest"), Some(&b"other"[..]));
    run(
        &mut emulator,
        &mut host,
        r"Copy-Item 'C:\source' 'C:\alias'",
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\source", "named").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\source"), Some(&b"base"[..]));
}

#[test]
fn copy_item_reports_stream_capacity_failure_without_losing_source() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_virtual_file_bytes: 7,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\source", b"x").unwrap();
    host.set_alternate_stream(
        r"C:\source",
        "named",
        b"12345",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let result =
        PowerShellEmulator::new().emulate(r"Copy-Item 'C:\source' 'C:\dest'", &mut host, 0);
    assert!(result.is_err());
    assert_eq!(host.virtual_file(r"C:\source"), Some(&b"x"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\source", "named").unwrap(),
        Some(b"12345".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\dest"), Some(&b"x"[..]));
}

#[test]
fn dotnet_file_copy_preserves_alternate_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\source", b"base").unwrap();
    host.add_virtual_file(r"C:\dest", b"old").unwrap();
    host.set_alternate_stream(
        r"C:\source",
        "named",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    host.set_alternate_stream(
        r"C:\dest",
        "stale",
        b"old",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"[IO.File]::Copy('C:\source', 'C:\dest', $true)",
    );
    assert_eq!(host.virtual_file(r"C:\dest"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\dest", "named").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\dest", "stale").unwrap(),
        None
    );
}

#[test]
fn move_item_preserves_directory_alternate_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\tree\nested").unwrap();
    host.set_alternate_stream(r"C:\tree", "root", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    host.set_alternate_stream(
        r"C:\tree\nested",
        "child",
        b"two",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Move-Item 'C:\tree' 'C:\moved' -Recurse",
    );
    assert!(!host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.read_alternate_stream(r"C:\moved", "root").unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\moved\nested", "child")
            .unwrap(),
        Some(b"two".to_vec())
    );
}

#[test]
fn move_item_moves_directory_without_recurse_switch() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\tree\nested\file", b"contents")
        .unwrap();
    host.set_alternate_stream(
        r"C:\tree",
        "name",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Move-Item 'C:\tree' 'C:\moved'",
    );
    assert!(!host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.virtual_file(r"C:\moved\nested\file"),
        Some(&b"contents"[..])
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\moved", "name").unwrap(),
        Some(b"stream".to_vec())
    );
    let snapshot = host.snapshot();
    assert!(snapshot.observables.iter().any(|observable| {
        observable.kind == emulator_core::ObservableKind::FilePath
            && observable.value == r"c:\moved\nested\file"
            && observable.source.contains("directory move")
    }));
    assert!(!snapshot.trace.iter().any(|event| {
        event.kind == EventKind::FileWrite
            && event
                .data
                .get("path")
                .is_some_and(|path| path == r"c:\moved\nested\file")
    }));
}

#[test]
fn move_item_moves_directory_and_dangling_links_without_following_them() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\target\file", b"contents")
        .unwrap();
    assert!(host
        .create_directory_symbolic_link(r"C:\target", r"C:\directory-link")
        .unwrap());
    assert!(host
        .create_symbolic_link(r"C:\missing", r"C:\dangling-link")
        .unwrap());
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Move-Item 'C:\directory-link' 'C:\moved-directory-link'; Move-Item 'C:\dangling-link' 'C:\moved-dangling-link'",
    );
    assert_eq!(
        host.symbolic_link_target(r"C:\moved-directory-link"),
        Some(r"C:\target")
    );
    assert!(host.is_directory_symbolic_link(r"C:\moved-directory-link"));
    assert_eq!(
        host.symbolic_link_target(r"C:\moved-dangling-link"),
        Some(r"C:\missing")
    );
    assert!(!host.is_symbolic_link(r"C:\directory-link"));
    assert!(!host.is_symbolic_link(r"C:\dangling-link"));
    assert_eq!(host.virtual_file(r"C:\target\file"), Some(&b"contents"[..]));
}

#[test]
fn move_item_directory_collision_preserves_both_trees() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\tree\file", b"source").unwrap();
    host.add_virtual_file(r"C:\dest\tree\file", b"destination")
        .unwrap();
    host.set_alternate_stream(
        r"C:\dest\tree",
        "existing",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let result = run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"try { Move-Item 'C:\tree' 'C:\dest' -Recurse -ErrorAction Stop } catch { 'caught' }",
    );
    assert_eq!(result, Some(Value::String("caught".into())));
    assert_eq!(host.virtual_file(r"C:\tree\file"), Some(&b"source"[..]));
    assert_eq!(
        host.virtual_file(r"C:\dest\tree\file"),
        Some(&b"destination"[..])
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\dest\tree", "existing")
            .unwrap(),
        Some(b"stream".to_vec())
    );
}

#[test]
fn move_item_directory_rejects_file_and_dangling_link_destinations() {
    for link in [false, true] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        host.add_virtual_file(r"C:\tree\file", b"source").unwrap();
        if link {
            assert!(host
                .create_symbolic_link(r"C:\missing", r"C:\destination")
                .unwrap());
        } else {
            host.add_virtual_file(r"C:\destination", b"destination")
                .unwrap();
        }
        let result = run(
            &mut PowerShellEmulator::new(),
            &mut host,
            r"try { Move-Item 'C:\tree' 'C:\destination' -Recurse -ErrorAction Stop } catch { 'caught' }",
        );
        assert_eq!(result, Some(Value::String("caught".into())));
        assert_eq!(host.virtual_file(r"C:\tree\file"), Some(&b"source"[..]));
        if link {
            assert_eq!(
                host.symbolic_link_target(r"C:\destination"),
                Some(r"C:\missing")
            );
        } else {
            assert_eq!(
                host.virtual_file(r"C:\destination"),
                Some(&b"destination"[..])
            );
        }
    }
}

#[test]
fn move_item_directory_at_full_capacity_preserves_contents_and_streams() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 6,
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory(r"C:\tree").unwrap();
    host.set_alternate_stream(
        r"C:\tree",
        "name",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item 'C:\tree' 'C:\moved'", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert!(!host.directory_exists(r"C:\tree"));
    assert!(host.directory_exists(r"C:\moved"));
    assert_eq!(
        host.read_alternate_stream(r"C:\moved", "name").unwrap(),
        Some(b"stream".to_vec())
    );
}

#[test]
fn move_item_empty_directory_tree_at_full_capacity_preserves_streams() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 6,
        max_total_virtual_file_bytes: 6,
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory(r"C:\tree\nested").unwrap();
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    host.set_alternate_stream(
        r"C:\tree\nested",
        "name",
        b"two",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item 'C:\tree' 'C:\moved'", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert!(!host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.read_alternate_stream(r"C:\moved", "name").unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\moved\nested", "name")
            .unwrap(),
        Some(b"two".to_vec())
    );
}

#[test]
fn move_item_file_tree_at_full_capacity_preserves_file_identity_and_streams() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 14,
        max_total_virtual_file_bytes: 14,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\nested\file", b"contents")
        .unwrap();
    assert!(host
        .create_hard_link(r"C:\tree\nested\file", r"C:\alias")
        .unwrap());
    let reader = host
        .open_virtual_file_read(r"C:\tree\nested\file")
        .unwrap()
        .unwrap();
    host.set_alternate_stream(
        r"C:\tree",
        "name",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item 'C:\tree' 'C:\moved'", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert!(!host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.virtual_file(r"C:\moved\nested\file"),
        Some(&b"contents"[..])
    );
    assert_eq!(
        host.read_virtual_file_handle(reader, 100).unwrap(),
        Some(b"contents".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\alias"), Some(&b"contents"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\moved", "name").unwrap(),
        Some(b"stream".to_vec())
    );
}

#[test]
fn move_item_updates_cached_nested_directory_paths() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"New-Item 'C:\tree\nested' -ItemType Directory",
    );
    run(&mut emulator, &mut host, r"Move-Item 'C:\tree' 'C:\moved'");
    run(
        &mut emulator,
        &mut host,
        r"New-Item 'C:\tree' -ItemType Directory",
    );
    let old = emulator
        .emulate(r"Get-ChildItem 'C:\tree' -Recurse -Name", &mut host, 0)
        .unwrap();
    assert!(!old.stdout.iter().any(|name| name == "nested"));
    emulator.drain_stdout();
    let moved = emulator
        .emulate(r"Get-ChildItem 'C:\moved' -Recurse -Name", &mut host, 0)
        .unwrap();
    assert!(moved.stdout.iter().any(|name| name == "nested"));
}

#[test]
fn move_item_tree_with_many_hard_links_at_file_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_files: 1,
        max_virtual_volume_bytes: 7,
        max_total_virtual_file_bytes: 7,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\file", b"data").unwrap();
    host.create_hard_link(r"C:\tree\file", r"C:\tree\alias")
        .unwrap();
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item C:\tree C:\moved", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        host.virtual_file_id(r"C:\moved\file"),
        host.virtual_file_id(r"C:\moved\alias")
    );
    assert_eq!(host.virtual_file(r"C:\moved\alias"), Some(&b"data"[..]));
}

#[test]
fn move_item_reuses_shared_inspection_without_staging_file_bytes() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 8195,
        max_total_virtual_file_bytes: 8195,
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    let bytes = vec![b'x'; 4096];
    host.add_virtual_file(r"C:\inspected.ps1", &bytes).unwrap();
    host.add_virtual_file(r"C:\source.tmp", &bytes).unwrap();
    host.add_virtual_directory(r"C:\tree").unwrap();
    host.create_hard_link(r"C:\source.tmp", r"C:\tree\file.ps1")
        .unwrap();
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item C:\tree C:\moved", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        host.virtual_file(r"C:\moved\file.ps1"),
        Some(bytes.as_slice())
    );
    let snapshot = host.snapshot();
    assert!(snapshot.script_signatures[0]
        .sources
        .iter()
        .any(|source| source.name == r"c:\moved\file.ps1"));
    let digest = &snapshot.script_signatures[0].sha256;
    for path in [r"c:\source.tmp", r"c:\moved\file.ps1"] {
        assert!(snapshot.virtual_files.iter().any(|file| {
            file.path.eq_ignore_ascii_case(path)
                && file.script_signature_sha256.as_ref() == Some(digest)
        }));
    }
}

#[test]
fn move_item_uncached_script_tree_at_full_capacity() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 7,
        max_total_virtual_file_bytes: 7,
        max_script_signature_inspections: 0,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\file.ps1", b"test").unwrap();
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item C:\tree C:\moved", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(host.virtual_file(r"C:\moved\file.ps1"), Some(&b"test"[..]));
    assert!(host.snapshot().script_signatures.is_empty());
}

#[test]
fn move_item_inspected_script_tree_at_full_capacity() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 7,
        max_total_virtual_file_bytes: 7,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\file.ps1", b"test").unwrap();
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    assert_eq!(host.snapshot().script_signatures.len(), 1);
    let result = PowerShellEmulator::new().emulate(r"Move-Item C:\tree C:\moved", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(host.virtual_file(r"C:\moved\file.ps1"), Some(&b"test"[..]));
    assert!(host.snapshot().script_signatures[0]
        .sources
        .iter()
        .any(|source| source.name == r"c:\moved\file.ps1"));
}

#[test]
fn move_item_tree_with_symbolic_link_at_full_capacity() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 13,
        max_total_virtual_file_bytes: 13,
        ..AnalysisLimits::default()
    });
    host.add_virtual_directory(r"C:\tree").unwrap();
    assert!(host
        .create_symbolic_link(r"C:\missing", r"C:\tree\link")
        .unwrap());
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    let result = PowerShellEmulator::new().emulate(r"Move-Item 'C:\tree' 'C:\moved'", &mut host, 0);
    assert!(result.is_ok(), "{result:?}");
    assert!(!host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.symbolic_link_target(r"C:\moved\link"),
        Some(r"C:\missing")
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\moved", "name").unwrap(),
        Some(b"one".to_vec())
    );
}

#[test]
fn move_item_stream_capacity_failure_retains_source_directory() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_total_virtual_file_bytes: 4109,
        max_script_signature_inspections: 0,
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\file.ps1", &vec![b'x'; 4096])
        .unwrap();
    assert!(host
        .create_symbolic_link(r"C:\missing", r"C:\tree\link")
        .unwrap());
    host.set_alternate_stream(r"C:\tree", "name", b"one", emulator_core::Engine::Runbox, 0)
        .unwrap();
    let result =
        PowerShellEmulator::new().emulate(r"Move-Item 'C:\tree' 'C:\moved' -Recurse", &mut host, 0);
    assert!(result.is_err());
    assert!(host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.read_alternate_stream(r"C:\tree", "name").unwrap(),
        Some(b"one".to_vec())
    );
}

#[test]
fn move_item_tree_staging_memory_limit_does_not_create_partial_destination() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_script_signature_inspections: 0,
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    let data = vec![b'x'; 4096];
    host.add_virtual_file(r"C:\tree\file.ps1", &data).unwrap();

    let result = PowerShellEmulator::new().emulate(
        r"Move-Item 'C:\tree' 'C:\moved' -ErrorAction Stop",
        &mut host,
        0,
    );

    assert!(result.is_err(), "{result:?}");
    assert_eq!(
        host.virtual_file(r"C:\tree\file.ps1"),
        Some(data.as_slice())
    );
    assert!(!host.directory_exists(r"C:\moved"));
    assert!(host.virtual_file(r"C:\moved\file.ps1").is_none());
}

#[test]
fn move_item_posix_tree_with_inaccessible_subtree_does_not_partially_move() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/available/file.txt", b"available")
        .unwrap();
    host.add_virtual_file("/tmp/tree/private/secret.txt", b"private")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/tree/private", 0o300)
        .unwrap();

    let mut emulator = PowerShellEmulator::new();
    let result = emulator.emulate("Move-Item '/tmp/tree' '/tmp/moved'", &mut host, 0);

    assert!(result.is_ok(), "{result:?}");
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert!(host.directory_exists("/tmp/tree"));
    assert_eq!(
        host.virtual_file("/tmp/tree/available/file.txt"),
        Some(b"available".as_slice())
    );
    assert_eq!(
        host.virtual_file("/tmp/tree/private/secret.txt"),
        Some(b"private".as_slice())
    );
    assert!(!host.directory_exists("/tmp/moved"));
}

#[test]
fn get_file_hash_reports_access_denied_for_unreadable_files() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/private.txt", b"private")
        .unwrap();
    host.set_virtual_file_mode("/tmp/private.txt", 0).unwrap();

    let result = PowerShellEmulator::new().emulate(
        "Get-FileHash -Path '/tmp/private.txt' -ErrorAction Stop",
        &mut host,
        0,
    );

    assert!(result.is_err(), "{result:?}");
}

#[test]
fn rename_item_moves_directories_and_their_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\tree\nested\file", b"file")
        .unwrap();
    host.set_alternate_stream(
        r"C:\tree",
        "name",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    assert!(host
        .create_symbolic_link(r"C:\target", r"C:\tree\nested\link")
        .unwrap());
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Rename-Item 'C:\tree' 'renamed'",
    );
    assert!(!host.directory_exists(r"C:\tree"));
    assert_eq!(
        host.virtual_file(r"C:\renamed\nested\file"),
        Some(&b"file"[..])
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\renamed", "name").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(
        host.symbolic_link_target(r"C:\renamed\nested\link"),
        Some(r"C:\target")
    );
}

#[test]
fn rename_item_does_not_replace_existing_directory() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\tree\file", b"source").unwrap();
    host.add_virtual_file(r"C:\existing\file", b"dest").unwrap();
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Rename-Item 'C:\tree' 'existing'",
    );
    assert_eq!(host.virtual_file(r"C:\tree\file"), Some(&b"source"[..]));
    assert_eq!(host.virtual_file(r"C:\existing\file"), Some(&b"dest"[..]));
}

#[test]
fn rename_item_updates_directory_case_without_moving_contents() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_virtual_volume_bytes: 14,
        max_total_virtual_file_bytes: 14,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\Tree\Nested\File", b"contents")
        .unwrap();
    assert!(host
        .create_hard_link(r"C:\Tree\Nested\File", r"C:\alias")
        .unwrap());
    let reader = host
        .open_virtual_file_read(r"C:\Tree\Nested\File")
        .unwrap()
        .unwrap();
    host.set_alternate_stream(
        r"C:\Tree",
        "name",
        b"stream",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Rename-Item 'C:\Tree' 'TREE'",
    );
    assert_eq!(
        host.virtual_directory_display_path(r"C:\tree\nested"),
        Some(r"C:\TREE\Nested")
    );
    assert_eq!(
        host.virtual_file_display_path(r"C:\tree\nested\file"),
        Some(r"C:\TREE\Nested\File")
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\TREE", "name").unwrap(),
        Some(b"stream".to_vec())
    );
    assert_eq!(
        host.read_virtual_file_handle(reader, 100).unwrap(),
        Some(b"contents".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\alias"), Some(&b"contents"[..]));
    assert_eq!(
        host.virtual_file_display_path(r"C:\alias"),
        Some(r"C:\alias")
    );
}

#[test]
fn host_rejects_linked_tree_move_when_inspection_staging_cannot_fit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_script_signature_inspections: 0,
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\file.ps1", &vec![b'x'; 4096])
        .unwrap();
    assert!(host
        .create_symbolic_link(r"C:\missing", r"C:\tree\link")
        .unwrap());
    assert!(matches!(
        host.move_directory(r"C:\tree", r"C:\other", emulator_core::Engine::Runbox, 0),
        Err(emulator_core::HostError::MemoryLimit)
    ));
    assert_eq!(
        host.virtual_file(r"C:\tree\file.ps1"),
        Some(&vec![b'x'; 4096][..])
    );
    assert!(!host.directory_exists(r"C:\other"));
}

#[test]
fn host_rejects_directory_move_when_inspection_staging_cannot_fit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_script_signature_inspections: 0,
        max_accounted_memory_bytes: Some(2048),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\tree\script.ps1", &vec![b'x'; 4096])
        .unwrap();
    assert!(matches!(
        host.move_directory(r"C:\tree", r"C:\other", emulator_core::Engine::Runbox, 0),
        Err(emulator_core::HostError::MemoryLimit)
    ));
    assert_eq!(
        host.virtual_file(r"C:\tree\script.ps1"),
        Some(&vec![b'x'; 4096][..])
    );
    assert!(!host.directory_exists(r"C:\other"));
}

#[test]
fn empty_directory_move_checks_destination_and_volume() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\source").unwrap();
    host.add_virtual_file(r"C:\target", b"keep").unwrap();
    assert!(matches!(
        host.move_directory(r"C:\source", r"C:\target", emulator_core::Engine::Runbox, 0),
        Err(emulator_core::HostError::AlreadyExists)
    ));
    assert!(matches!(
        host.move_directory(r"C:\source", r"D:\target", emulator_core::Engine::Runbox, 0),
        Err(emulator_core::HostError::UnsupportedOperation)
    ));
    assert!(host.directory_exists(r"C:\source"));
    assert_eq!(host.virtual_file(r"C:\target"), Some(&b"keep"[..]));
}

#[test]
fn rename_item_does_not_replace_existing_files_or_links() {
    for link in [false, true] {
        let mut host = VirtualHost::new(AnalysisLimits::default());
        host.add_virtual_file(r"C:\source", b"source").unwrap();
        if link {
            assert!(host
                .create_symbolic_link(r"C:\missing", r"C:\destination")
                .unwrap());
        } else {
            host.add_virtual_file(r"C:\destination", b"destination")
                .unwrap();
        }
        let result = run(
            &mut PowerShellEmulator::new(),
            &mut host,
            r"try { Rename-Item 'C:\source' 'destination' -ErrorAction Stop } catch { 'caught' }",
        );
        assert_eq!(result, Some(Value::String("caught".into())));
        assert_eq!(host.virtual_file(r"C:\source"), Some(&b"source"[..]));
        if link {
            assert_eq!(
                host.symbolic_link_target(r"C:\destination"),
                Some(r"C:\missing")
            );
        } else {
            assert_eq!(
                host.virtual_file(r"C:\destination"),
                Some(&b"destination"[..])
            );
        }
    }
}

#[test]
fn rename_item_allows_a_case_only_file_rename() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\old.txt", b"contents").unwrap();
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Rename-Item 'C:\old.txt' 'OLD.txt'",
    );
    assert_eq!(
        host.virtual_file_display_path(r"C:\old.txt"),
        Some(r"C:\OLD.txt")
    );
    assert_eq!(host.virtual_file(r"C:\old.txt"), Some(&b"contents"[..]));
}

#[test]
fn rename_item_moves_directory_symlinks_without_touching_targets() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\tree\file", b"source").unwrap();
    assert!(host
        .create_directory_symbolic_link(r"C:\tree", r"C:\link")
        .unwrap());
    run(
        &mut PowerShellEmulator::new(),
        &mut host,
        r"Rename-Item 'C:\link' 'renamed'",
    );
    assert!(host.symbolic_link_target(r"C:\link").is_none());
    assert!(host.symbolic_link_target(r"C:\renamed").is_some());
    assert_eq!(host.virtual_file(r"C:\tree\file"), Some(&b"source"[..]));
}

#[test]
fn get_content_reads_named_stream_not_default_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"default").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "Zone.Identifier",
        b"first\r\nsecond\r\n",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Get-Content -Stream 'zone.identifier' 'C:\file' -Raw"
        ),
        Some(Value::String("first\r\nsecond\r\n".into()))
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"$stream = 'Zone.Identifier'; Get-Content 'C:\file' -Stream $stream -Tail 1"
        ),
        Some(Value::Array(vec![Value::String("second".into())]))
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"default"[..]));
}

#[test]
fn get_content_missing_named_stream_obeys_error_action() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"default").unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"try { Get-Content 'C:\file' -Stream absent -ErrorAction Stop } catch { Write-Output 'caught' }"
        ),
        Some(Value::String("caught".into()))
    );
}

#[test]
fn get_content_reports_unsupported_and_invalid_named_streams() {
    let mut emulator = PowerShellEmulator::new();
    let mut linux = VirtualHost::linux(AnalysisLimits::default());
    linux.add_virtual_file("/tmp/file", b"default").unwrap();
    assert_eq!(
        run(
            &mut emulator,
            &mut linux,
            "try { Get-Content '/tmp/file' -Stream name -ErrorAction Stop } catch { Write-Output 'unsupported' }"
        ),
        Some(Value::String("unsupported".into()))
    );
    let mut windows = VirtualHost::new(AnalysisLimits::default());
    windows.add_virtual_file(r"C:\file", b"default").unwrap();
    assert_eq!(
        run(
            &mut emulator,
            &mut windows,
            r"try { Get-Content 'C:\file' -Stream 'bad:name' -ErrorAction Stop } catch { Write-Output 'invalid' }"
        ),
        Some(Value::String("invalid".into()))
    );
}

#[test]
fn set_and_add_content_write_named_stream_without_changing_default_file() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"default").unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"$name = 'Data'; Set-Content -Stream $name -Path 'C:\file' -Value 'left' -NoNewline; Add-Content -Path 'C:\file' -Stream data -Value 'right' -NoNewline",
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "DATA").unwrap(),
        Some(b"leftright".to_vec())
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"default"[..]));
}

#[test]
fn named_stream_writes_report_missing_owners_without_creating_files() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"try { Set-Content -Path 'C:\missing' -Stream name -Value data -ErrorAction Stop } catch { Write-Output 'caught' }"
        ),
        Some(Value::String("caught".into()))
    );
    assert_eq!(host.virtual_file(r"C:\missing"), None);
}

#[test]
fn named_stream_writes_preserve_encoding_and_honor_access_errors() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"default").unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"Set-Content 'C:\file' -Stream name -Value left -Encoding UTF8 -NoNewline; Add-Content 'C:\file' -Stream name -Value right -Encoding UTF8 -NoNewline",
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"\xef\xbb\xbfleftright".to_vec())
    );
    host.set_virtual_file_attributes(
        r"C:\file",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Set-Content 'C:\file' -Stream name -Value changed; Write-Output after"
        ),
        Some(Value::String("after".into()))
    );
    assert!(emulator
        .drain_stderr()
        .iter()
        .any(|entry| entry.contains("access denied")));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"\xef\xbb\xbfleftright".to_vec())
    );
}

#[test]
fn named_stream_append_rejects_insufficient_memory_without_mutation() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(160),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "name",
        &[b'a'; 48],
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    let result = emulator.emulate(
        &format!(
            "Add-Content 'C:\\file' -Stream name -Value '{}' -NoNewline",
            "b".repeat(48)
        ),
        &mut host,
        0,
    );
    assert!(matches!(
        result,
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(vec![b'a'; 48])
    );
}

#[test]
fn named_stream_write_limits_and_unsupported_commands_preserve_files() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_artifact_bytes: 5,
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "name",
        b"1234",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert!(matches!(
        emulator.emulate(
            r"Add-Content 'C:\file' -Stream name -Value xx -NoNewline",
            &mut host,
            0
        ),
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::DiskFull
        ))
    ));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"1234".to_vec())
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"try { Out-File -FilePath 'C:\file' -Stream name -InputObject value -ErrorAction Stop } catch { Write-Output caught }"
        ),
        Some(Value::String("caught".into()))
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    let mut linux = VirtualHost::linux(AnalysisLimits::default());
    linux.add_virtual_file("/tmp/file", b"base").unwrap();
    assert_eq!(
        run(
            &mut emulator,
            &mut linux,
            "try { Set-Content '/tmp/file' -Stream name -Value value -ErrorAction Stop } catch { Write-Output caught }"
        ),
        Some(Value::String("caught".into()))
    );
    assert_eq!(linux.virtual_file("/tmp/file"), Some(&b"base"[..]));
}

#[test]
fn remove_item_stream_removes_only_the_named_stream() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "first",
        b"one",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "second",
        b"two",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"$name = 'FIRST'; Remove-Item -Stream $name -Path 'C:\file'",
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "first").unwrap(),
        None
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "second").unwrap(),
        Some(b"two".to_vec())
    );
    assert_eq!(host.artifact_content(1).unwrap(), Some(b"one".to_vec()));
}

#[test]
fn remove_item_missing_stream_honors_error_action() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"try { Remove-Item 'C:\file' -Stream missing -ErrorAction Stop } catch { Write-Output caught }"
        ),
        Some(Value::String("caught".into()))
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
}

#[test]
fn remove_item_stream_rejects_recursive_and_nonfilesystem_targets() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\dir").unwrap();
    host.set_alternate_stream(
        r"C:\dir",
        "name",
        b"value",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"Remove-Item 'C:\dir' -Stream name -Recurse -ErrorAction SilentlyContinue",
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\dir", "name").unwrap(),
        Some(b"value".to_vec())
    );
    run(
        &mut emulator,
        &mut host,
        r"Remove-Item 'C:\dir' -Stream name",
    );
    assert!(host.directory_exists(r"C:\dir"));
    assert_eq!(host.read_alternate_stream(r"C:\dir", "name").unwrap(), None);
    host.set_environment("KEEP", "value");
    run(
        &mut emulator,
        &mut host,
        r"Remove-Item 'Env:\KEEP' -Stream name -ErrorAction SilentlyContinue",
    );
    assert_eq!(host.environment("KEEP"), Some("value"));
}

#[test]
fn clear_content_stream_preserves_owner_and_requires_no_content_read() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(160),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "name",
        &[b'a'; 512],
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"Clear-Content 'C:\file' -Stream name",
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(Vec::new())
    );
    assert_eq!(host.artifact_content(1).unwrap(), Some(vec![b'a'; 512]));
}

#[test]
fn clear_content_missing_stream_reports_error_without_changing_owner() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"try { Clear-Content 'C:\file' -Stream missing -ErrorAction Stop } catch { Write-Output caught }"
        ),
        Some(Value::String("caught".into()))
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
}

#[test]
fn clear_content_stream_honors_access_and_provider_boundaries() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "name",
        b"value",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    host.set_virtual_file_attributes(
        r"C:\file",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    run(
        &mut emulator,
        &mut host,
        r"Clear-Content 'C:\file' -Stream name -ErrorAction SilentlyContinue",
    );
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "name").unwrap(),
        Some(b"value".to_vec())
    );
    host.set_environment("KEEP", "value");
    run(
        &mut emulator,
        &mut host,
        r"Clear-Content 'Env:\KEEP' -Stream name -ErrorAction SilentlyContinue",
    );
    assert_eq!(host.environment("KEEP"), Some("value"));
}

#[test]
fn get_item_stream_reports_named_stream_metadata() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "Zone.Identifier",
        b"value",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    let Some(Value::Array(streams)) = run(
        &mut emulator,
        &mut host,
        r"Get-Item 'C:\file' -Stream 'zone.*'",
    ) else {
        panic!("expected stream metadata");
    };
    assert_eq!(streams.len(), 1);
    let Value::Map(stream) = &streams[0] else {
        panic!("expected stream object")
    };
    assert_eq!(
        stream.get("Stream"),
        Some(&Value::String("Zone.Identifier".into()))
    );
    assert_eq!(stream.get("Length"), Some(&Value::Number(5)));
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"base"[..]));
}

#[test]
fn get_item_missing_stream_honors_error_action() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"try { Get-Item 'C:\file' -Stream missing -ErrorAction Stop } catch { Write-Output caught }"
        ),
        Some(Value::String("caught".into()))
    );
}

#[test]
fn get_item_stream_wildcard_includes_default_and_directory_streams() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"base").unwrap();
    host.add_virtual_directory(r"C:\dir").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "Named",
        b"abc",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    host.set_alternate_stream(
        r"C:\dir",
        "Directory",
        b"d",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    let Some(Value::Array(streams)) =
        run(&mut emulator, &mut host, r"Get-Item 'C:\file' -Stream '*'")
    else {
        panic!("expected stream metadata")
    };
    let names = streams
        .iter()
        .filter_map(|value| match value {
            Value::Map(map) => map.get("Stream"),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            &Value::String(":$DATA".into()),
            &Value::String("Named".into())
        ]
    );
    let Some(Value::Array(streams)) =
        run(&mut emulator, &mut host, r"Get-Item 'C:\dir' -Stream '*'")
    else {
        panic!("expected directory stream metadata")
    };
    assert_eq!(streams.len(), 1);
}

#[test]
fn get_item_stream_name_staging_respects_memory_limit() {
    let mut host = VirtualHost::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(130),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file(r"C:\file", b"").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        &"n".repeat(40),
        b"",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert!(matches!(
        emulator.emulate(r"Get-Item 'C:\file' -Stream '*'", &mut host, 0),
        Err(powershell_emulator::PowerShellError::Host(
            emulator_core::HostError::MemoryLimit
        ))
    ));
}

#[test]
fn powershell_content_commands_accept_default_stream_selector() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file", b"before").unwrap();
    host.set_alternate_stream(
        r"C:\file",
        "named",
        b"kept",
        emulator_core::Engine::Runbox,
        0,
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Get-Content 'C:\file' -Stream ':$DATA' -Raw"
        ),
        Some(Value::String("before".into()))
    );
    run(
        &mut emulator,
        &mut host,
        r"Set-Content 'C:\file' -Stream ':$DATA' -Value 'new' -NoNewline; Add-Content 'C:\file' -Stream ':$DATA' -Value 'text' -NoNewline",
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b"newtext"[..]));
    run(
        &mut emulator,
        &mut host,
        r"Clear-Content 'C:\file' -Stream ':$DATA'",
    );
    assert_eq!(host.virtual_file(r"C:\file"), Some(&b""[..]));
    assert_eq!(
        host.read_alternate_stream(r"C:\file", "named").unwrap(),
        Some(b"kept".to_vec())
    );
}

#[test]
fn default_stream_selector_is_not_available_on_non_windows_hosts() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/file", b"base").unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            "try { Set-Content '/tmp/file' -Stream ':$DATA' -Value changed -ErrorAction Stop } catch { Write-Output caught }"
        ),
        Some(Value::String("caught".into()))
    );
    assert_eq!(host.virtual_file("/tmp/file"), Some(&b"base"[..]));
}

#[test]
fn content_stream_selectors_reject_nonfilesystem_providers() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_environment("KEEP", "value");
    let mut emulator = PowerShellEmulator::new();
    for command in [
        r"Get-Content 'Env:\KEEP' -Stream ':$DATA'",
        r"Set-Content 'Env:\KEEP' -Stream ':$DATA' -Value changed",
        r"Clear-Content 'Env:\KEEP' -Stream ':$DATA'",
    ] {
        assert_eq!(
            run(
                &mut emulator,
                &mut host,
                &format!("try {{ {command} -ErrorAction Stop }} catch {{ Write-Output caught }}")
            ),
            Some(Value::String("caught".into())),
            "{command}"
        );
        assert_eq!(host.environment("KEEP"), Some("value"));
    }
}

#[test]
fn filesystem_provider_uses_unc_paths_as_absolute_paths() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"\\Server\Share\Folder")
        .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Set-Content '\\Server\Share\Folder\..\Note.txt' 'data' -NoNewline; Get-Content '\\Server\Share\Note.txt' -Raw"
        ),
        Some(Value::String("data".into()))
    );
    assert_eq!(
        host.virtual_file(r"\\server\share\note.txt"),
        Some(&b"data"[..])
    );
    assert_eq!(
        host.virtual_file(r"C:\Users\analysis\Server\Share\Note.txt"),
        None
    );
}

#[test]
fn filesystem_provider_parent_location_stays_inside_unc_share() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"\\Server\Share\Note.txt", b"data")
        .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Set-Location '\\Server\Share'; Set-Location ..; Get-Content 'Note.txt' -Raw"
        ),
        Some(Value::String("data".into()))
    );
}

#[test]
fn temporary_files_do_not_replace_existing_files_or_directories() {
    for (mut host, directory, first, second, expected) in [
        (
            VirtualHost::new(AnalysisLimits::default()),
            r"C:\Temp",
            r"C:\Temp\emulator-0001.tmp",
            r"C:\Temp\emulator-0002.tmp",
            r"c:\temp\emulator-0003.tmp",
        ),
        (
            VirtualHost::linux(AnalysisLimits::default()),
            "/tmp",
            "/tmp/emulator-0001.tmp",
            "/tmp/emulator-0002.tmp",
            "/tmp/emulator-0003.tmp",
        ),
        (
            VirtualHost::macos(AnalysisLimits::default()),
            "/tmp",
            "/tmp/emulator-0001.tmp",
            "/tmp/emulator-0002.tmp",
            "/tmp/emulator-0003.tmp",
        ),
    ] {
        host.set_environment("TEMP", directory);
        host.set_environment("TMPDIR", directory);
        host.add_virtual_file(first, b"preserve").unwrap();
        host.add_virtual_directory(second).unwrap();
        let mut emulator = PowerShellEmulator::new();
        let item = run(&mut emulator, &mut host, "New-TemporaryFile").unwrap();
        assert_eq!(property(&item, "FullName"), &Value::String(expected.into()));
        assert_eq!(host.virtual_file(first), Some(b"preserve".as_slice()));
        assert!(host.directory_exists(second));
        assert_eq!(host.virtual_file(expected), Some(b"".as_slice()));
    }
}

#[test]
fn temporary_file_collisions_consume_the_execution_budget() {
    let limits = AnalysisLimits {
        max_steps: 20,
        ..AnalysisLimits::default()
    };
    let mut host = VirtualHost::linux(limits);
    for number in 1..=25 {
        host.add_virtual_file(&format!("/tmp/emulator-{number:04}.tmp"), b"keep")
            .unwrap();
    }
    let error = PowerShellEmulator::new()
        .emulate("New-TemporaryFile", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::StepLimit)
    ));
    for number in 1..=25 {
        assert_eq!(
            host.virtual_file(&format!("/tmp/emulator-{number:04}.tmp")),
            Some(b"keep".as_slice())
        );
    }
}

#[test]
fn recursive_copy_and_move_do_not_skip_missing_posix_parents() {
    for command in ["Copy-Item", "Move-Item"] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/tree/file", b"evidence")
            .unwrap();
        let mut emulator = PowerShellEmulator::new();
        let script =
            format!("{command} '/tmp/missing/../tree' '/tmp/copied' -Recurse; 'continued'");
        assert_eq!(
            run(&mut emulator, &mut host, &script),
            Some(Value::String("continued".into()))
        );
        assert!(emulator.drain_stderr()[0].contains("not found"));
        assert_eq!(host.virtual_file("/tmp/tree/file"), Some(&b"evidence"[..]));
        assert!(host.virtual_file("/tmp/copied/file").is_none());
        let script = format!(
            "try {{ {command} '/tmp/missing/../tree' '/tmp/copied' -Recurse -ErrorAction Stop }} catch {{ 'caught' }}"
        );
        assert_eq!(
            run(&mut emulator, &mut host, &script),
            Some(Value::String("caught".into()))
        );
    }
    for command in ["Copy-Item", "Move-Item"] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/source", b"evidence").unwrap();
        let mut emulator = PowerShellEmulator::new();
        let script = format!("{command} '/tmp/source' '/tmp/missing/../copied'; 'continued'");
        assert_eq!(
            run(&mut emulator, &mut host, &script),
            Some(Value::String("continued".into()))
        );
        assert!(emulator.drain_stderr()[0].contains("not found"));
        assert_eq!(host.virtual_file("/tmp/source"), Some(&b"evidence"[..]));
        assert!(host.virtual_file("/tmp/copied").is_none());
    }
}

#[test]
fn content_writes_report_missing_traversed_parent_without_stopping_the_script() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/data", b"before").unwrap();
    let mut emulator = PowerShellEmulator::new();
    for command in ["Set-Content", "Add-Content"] {
        let script = format!("{command} '/tmp/missing/../data' 'changed'; 'continued'");
        assert_eq!(
            run(&mut emulator, &mut host, &script),
            Some(Value::String("continued".into()))
        );
        assert!(emulator.drain_stderr()[0].contains("path not found"));
        assert_eq!(host.virtual_file("/tmp/data"), Some(b"before".as_slice()));
    }
    let error = emulator
        .emulate(
            "Set-Content '/tmp/missing/../data' 'changed' -ErrorAction Stop",
            &mut host,
            0,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Evaluation(_)
    ));
}

#[test]
fn clear_content_requires_an_existing_file_without_read_permission() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let mut emulator = PowerShellEmulator::new();
    run(&mut emulator, &mut host, "Clear-Content '/tmp/missing'");
    assert_eq!(host.virtual_file("/tmp/missing"), None);
    assert!(emulator.drain_stderr()[0].contains("path not found"));

    host.add_virtual_file("/tmp/write-only", b"before").unwrap();
    host.set_virtual_file_mode("/tmp/write-only", 0o200)
        .unwrap();
    run(&mut emulator, &mut host, "Clear-Content '/tmp/write-only'");
    assert_eq!(host.virtual_file("/tmp/write-only"), Some(b"".as_slice()));

    run(&mut emulator, &mut host, "Clear-Content '/tmp'");
    assert!(emulator.drain_stderr()[0].contains("directory"));
    assert!(emulator
        .emulate(
            "Clear-Content '/tmp/missing' -ErrorAction Stop",
            &mut host,
            0
        )
        .is_err());
}

#[test]
fn clear_content_reports_denied_writes_and_honors_error_action() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/readonly", b"before").unwrap();
    host.set_virtual_file_mode("/tmp/readonly", 0o400).unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            "Clear-Content '/tmp/readonly'; 'continued'"
        ),
        Some(Value::String("continued".into()))
    );
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(
        host.virtual_file("/tmp/readonly"),
        Some(b"before".as_slice())
    );
    assert!(emulator
        .emulate(
            "Clear-Content '/tmp/readonly' -ErrorAction Stop",
            &mut host,
            0
        )
        .is_err());
    host.add_virtual_file("/tmp/private/file", b"before")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/private", 0o600)
        .unwrap();
    run(
        &mut emulator,
        &mut host,
        "Clear-Content '/tmp/private/file'",
    );
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(
        host.virtual_file("/tmp/private/file"),
        Some(b"before".as_slice())
    );

    let mut windows = VirtualHost::new(AnalysisLimits::default());
    windows.add_virtual_file(r"C:\readonly", b"before").unwrap();
    windows
        .set_virtual_file_attributes(
            r"C:\readonly",
            emulator_core::VirtualFileAttributes {
                read_only: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut powershell = PowerShellEmulator::new();
    run(
        &mut powershell,
        &mut windows,
        r"Clear-Content 'C:\readonly'",
    );
    assert!(powershell.drain_stderr()[0].contains("access denied"));
    assert_eq!(
        windows.virtual_file(r"C:\readonly"),
        Some(b"before".as_slice())
    );
}

#[test]
fn temporary_files_use_posix_tmpdir_and_separators() {
    for mut host in [
        VirtualHost::linux(AnalysisLimits::default()),
        VirtualHost::macos(AnalysisLimits::default()),
    ] {
        host.set_environment("TMPDIR", "/tmp/custom/");
        let mut emulator = PowerShellEmulator::new();
        let item = run(&mut emulator, &mut host, "New-TemporaryFile").unwrap();
        assert_eq!(
            property(&item, "FullName"),
            &Value::String("/tmp/custom/emulator-0001.tmp".into())
        );
        assert_eq!(
            host.virtual_file("/tmp/custom/emulator-0001.tmp"),
            Some(b"".as_slice())
        );
        host.set_environment("TMPDIR", "/");
        let item = run(&mut emulator, &mut host, "New-TemporaryFile").unwrap();
        assert_eq!(
            property(&item, "FullName"),
            &Value::String("/emulator-0002.tmp".into())
        );
        host.set_environment("TMPDIR", "");
        let item = run(&mut emulator, &mut host, "New-TemporaryFile").unwrap();
        assert_eq!(
            property(&item, "FullName"),
            &Value::String("/tmp/emulator-0003.tmp".into())
        );
    }
}

#[test]
fn powershell_posix_paths_check_search_before_parent_components() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/data", b"private").unwrap();
    assert!(host.set_virtual_directory_mode("/tmp/locked", 0).unwrap());
    assert_eq!(
        run(&mut emulator, &mut host, "Test-Path '/tmp/locked/../data'"),
        Some(Value::Bool(false))
    );
    emulator
        .emulate("Get-Content '/tmp/locked/../data'", &mut host, 0)
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("access denied"));
}

#[test]
fn powershell_file_content_preserves_posix_paths() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"/tmp/Mixed Case\name", b"data")
        .unwrap();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Get-Content '/tmp/Mixed Case\name'"
        ),
        Some(Value::Array(vec![Value::String("data".into())]))
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Test-Path '/tmp/Mixed Case\name'"
        ),
        Some(Value::Bool(true))
    );
    let mut emulator = PowerShellEmulator::new();
    emulator.set_current_directory("/tmp");
    assert_eq!(
        run(&mut emulator, &mut host, r"Test-Path 'Mixed Case\name'"),
        Some(Value::Bool(true))
    );
}

#[test]
fn readonly_deletion_requires_force() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\file.txt", b"data").unwrap();
    host.set_virtual_file_attributes(
        r"C:\file.txt",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert!(matches!(
        run(&mut emulator, &mut host, r"Remove-Item C:\file.txt"),
        Some(Value::Bool(false))
    ));
    assert_eq!(host.virtual_file(r"C:\file.txt"), Some(&b"data"[..]));
    assert!(matches!(
        run(&mut emulator, &mut host, r"Remove-Item C:\file.txt -Force"),
        Some(Value::Bool(true))
    ));
    assert!(host.virtual_file(r"C:\file.txt").is_none());
    assert!(host.deleted_files()[0].attributes.read_only);
}

#[test]
fn readonly_deletion_preserves_parent_during_recursive_removal() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\dir\sub\file", b"data").unwrap();
    host.set_virtual_file_attributes(
        r"C:\dir\sub\file",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut emulator = PowerShellEmulator::new();
    assert!(matches!(
        run(&mut emulator, &mut host, r"Remove-Item C:\dir -Recurse"),
        Some(Value::Bool(false))
    ));
    assert!(host.directory_exists(r"C:\dir\sub"));
    assert_eq!(host.virtual_file(r"C:\dir\sub\file"), Some(&b"data"[..]));
    assert!(matches!(
        run(
            &mut emulator,
            &mut host,
            r"Remove-Item C:\dir -Recurse -Force"
        ),
        Some(Value::Bool(true))
    ));
    assert!(!host.directory_exists(r"C:\dir"));
}

fn property<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Map(properties) = value else {
        panic!("expected a property map, got {value:?}");
    };
    properties
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map_or_else(
            || panic!("missing property {name} in {value:?}"),
            |(_, value)| value,
        )
}

#[test]
fn explicitly_set_starting_directory_updates_pwd_and_relative_paths() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\work\data", b"from work")
        .unwrap();
    emulator.set_current_directory(r"C:\work");
    assert_eq!(
        run(&mut emulator, &mut host, "$PWD"),
        Some(Value::String(r"c:\work".into()))
    );
    assert_eq!(
        run(&mut emulator, &mut host, "Get-Content data"),
        Some(Value::Array(vec![Value::String("from work".into())]))
    );
}

#[test]
fn models_files_directories_metadata_content_and_locations() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(
        &mut emulator,
        &mut host,
        r#"Set-Content "C:\Users\analysis\demo.txt" "safe" -NoNewline"#,
    );
    let item = run(
        &mut emulator,
        &mut host,
        r"Get-Item C:\Users\analysis\demo.txt",
    )
    .unwrap();
    assert_eq!(property(&item, "Name"), &Value::String("demo.txt".into()));
    assert_eq!(property(&item, "Extension"), &Value::String(".txt".into()));
    assert_eq!(property(&item, "Length"), &Value::Number(4));
    assert_eq!(
        property(&item, "DirectoryName"),
        &Value::String(r"c:\users\analysis".into())
    );
    run(
        &mut emulator,
        &mut host,
        r#"Set-Item C:\Users\analysis\demo.txt "changed""#,
    );
    let item = run(
        &mut emulator,
        &mut host,
        r"Get-Item C:\Users\analysis\demo.txt",
    )
    .unwrap();
    assert_eq!(property(&item, "Length"), &Value::Number(7));

    run(
        &mut emulator,
        &mut host,
        r"New-Item C:\Users\analysis\Reports -ItemType Directory",
    );
    let children = run(
        &mut emulator,
        &mut host,
        r"Get-ChildItem C:\Users\analysis -Directory",
    )
    .unwrap();
    assert!(matches!(
        children,
        Value::Array(values)
            if values.iter().any(|value| property(value, "Name") == &Value::String("reports".into()))
    ));

    run(
        &mut emulator,
        &mut host,
        r"Clear-Content C:\Users\analysis\demo.txt",
    );
    assert_eq!(
        host.snapshot()
            .virtual_files
            .iter()
            .find(|file| file.path.ends_with("demo.txt"))
            .map(|file| file.size),
        Some(0)
    );

    let first_temp = run(&mut emulator, &mut host, "New-TemporaryFile").unwrap();
    let second_temp = run(&mut emulator, &mut host, "New-TemporaryFile").unwrap();
    assert_ne!(
        property(&first_temp, "FullName"),
        property(&second_temp, "FullName")
    );

    run(
        &mut emulator,
        &mut host,
        r"Push-Location C:\Users\analysis\Reports",
    );
    let location = run(&mut emulator, &mut host, "Get-Location").unwrap();
    assert_eq!(
        property(&location, "Path"),
        &Value::String(r"c:\users\analysis\reports".into())
    );
    run(&mut emulator, &mut host, "Pop-Location");
    let location = run(&mut emulator, &mut host, "Get-Location").unwrap();
    assert_eq!(
        property(&location, "Path"),
        &Value::String(r"C:\Users\analysis".into())
    );
    assert!(matches!(
        run(
            &mut emulator,
            &mut host,
            r"Remove-Item C:\Users\analysis\demo.txt"
        ),
        Some(Value::Bool(true))
    ));
}

#[test]
fn mkdir_and_md_create_relative_directories_for_ls() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(&mut emulator, &mut host, "mkdir demo");
    let children = run(&mut emulator, &mut host, "ls -Name").unwrap();
    assert!(matches!(
        children,
        Value::Array(values) if values.contains(&Value::String("demo".into()))
    ));

    run(&mut emulator, &mut host, "cd demo");
    run(&mut emulator, &mut host, "md child");
    let children = run(&mut emulator, &mut host, "dir -Name").unwrap();
    assert_eq!(children, Value::Array(vec![Value::String("child".into())]));
}

#[test]
fn models_environment_variable_alias_and_function_providers() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(&mut emulator, &mut host, "Set-Item Env:DEMO safe");
    let environment = run(&mut emulator, &mut host, "Get-Item Env:DEMO").unwrap();
    assert_eq!(
        property(&environment, "Value"),
        &Value::String("safe".into())
    );
    let environment_children = run(&mut emulator, &mut host, "Get-ChildItem Env:").unwrap();
    assert!(matches!(
        environment_children,
        Value::Array(values)
            if values.iter().any(|value| property(value, "Name") == &Value::String("demo".into()))
    ));

    run(&mut emulator, &mut host, "Set-Item Variable:answer 42");
    let variable = run(&mut emulator, &mut host, "Get-Item Variable:answer").unwrap();
    assert_eq!(property(&variable, "Value"), &Value::Number(42));

    run(&mut emulator, &mut host, "Set-Item Alias:say write-output");
    run(
        &mut emulator,
        &mut host,
        r#"Set-Item Function:greet { Write-Output "hello" }"#,
    );
    run(&mut emulator, &mut host, "greet");
    assert!(emulator
        .emulate("say done", &mut host, 0)
        .unwrap()
        .stdout
        .ends_with(&["hello".into(), "done".into()]));
    for (provider, expected) in [
        ("Variable:", "answer"),
        ("Alias:", "say"),
        ("Function:", "greet"),
    ] {
        let children = run(
            &mut emulator,
            &mut host,
            &format!("Get-ChildItem {provider}"),
        )
        .unwrap();
        assert!(matches!(
            children,
            Value::Array(values)
                if values.iter().any(|value| property(value, "Name") == &Value::String(expected.into()))
        ));
    }
    assert!(matches!(
        run(&mut emulator, &mut host, "Remove-Item Env:DEMO"),
        Some(Value::Bool(true))
    ));
    assert!(host.environment("DEMO").is_none());
}

#[test]
fn models_registry_items_and_properties() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(
        &mut emulator,
        &mut host,
        r"New-Item HKCU:\Software\ProviderDemo -ItemType RegistryKey",
    );
    run(
        &mut emulator,
        &mut host,
        r"Set-ItemProperty HKCU:\Software\ProviderDemo -Name Marker -Value safe",
    );
    let property_value = run(
        &mut emulator,
        &mut host,
        r"Get-ItemProperty HKCU:\Software\ProviderDemo -Name Marker",
    )
    .unwrap();
    assert_eq!(
        property(&property_value, "Marker"),
        &Value::String("safe".into())
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r"Get-ItemPropertyValue HKCU:\Software\ProviderDemo -Name Marker"
        ),
        Some(Value::String("safe".into()))
    );

    let children = run(&mut emulator, &mut host, r"Get-ChildItem HKCU:\Software").unwrap();
    assert!(matches!(
        children,
        Value::Array(values)
            if values.iter().any(|value| property(value, "Name") == &Value::String("providerdemo".into()))
    ));

    assert!(matches!(
        run(
            &mut emulator,
            &mut host,
            r"Remove-ItemProperty HKCU:\Software\ProviderDemo -Name Marker"
        ),
        Some(Value::Bool(true))
    ));
    assert!(host
        .read_registry(
            r"HKCU\Software\ProviderDemo\Marker",
            emulator_core::Engine::PowerShell,
            0
        )
        .is_none());

    run(
        &mut emulator,
        &mut host,
        r"New-Item HKLM:\Software\ProviderDemo -ItemType RegistryKey",
    );
    let machine_children = run(&mut emulator, &mut host, r"Get-ChildItem HKLM:\Software").unwrap();
    assert!(matches!(
        machine_children,
        Value::Array(values)
            if values.iter().any(|value| property(value, "Name") == &Value::String("providerdemo".into()))
    ));
}

#[test]
fn filters_and_recursively_manages_virtual_directories() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    for directory in [r"C:\Users\analysis\Tree", r"C:\Users\analysis\Tree\Nested"] {
        run(
            &mut emulator,
            &mut host,
            &format!(r#"New-Item "{directory}" -ItemType Directory"#),
        );
    }
    for (path, value) in [
        (r"C:\Users\analysis\Tree\keep.txt", "one"),
        (r"C:\Users\analysis\Tree\skip.txt", "two"),
        (r"C:\Users\analysis\Tree\Nested\deep.txt", "three"),
        (r"C:\Users\analysis\Tree\Nested\other.log", "four"),
    ] {
        run(
            &mut emulator,
            &mut host,
            &format!(r#"Set-Content "{path}" "{value}" -NoNewline"#),
        );
    }

    let files = run(
        &mut emulator,
        &mut host,
        r#"Get-ChildItem "C:\Users\analysis\Tree" -Recurse -File -Filter "*.txt" -Include "*.txt" -Exclude "skip*""#,
    )
    .unwrap();
    assert!(matches!(
        files,
        Value::Array(values)
            if values.len() == 2
                && values.iter().any(|value| property(value, "Name") == &Value::String("keep.txt".into()))
                && values.iter().any(|value| property(value, "Name") == &Value::String("deep.txt".into()))
    ));

    run(
        &mut emulator,
        &mut host,
        r#"Copy-Item "C:\Users\analysis\Tree" "C:\Users\analysis\Copied" -Recurse"#,
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\Copied\Nested\deep.txt" -Raw"#
        ),
        Some(Value::String("three".into()))
    );
    run(
        &mut emulator,
        &mut host,
        r#"Move-Item "C:\Users\analysis\Copied" "C:\Users\analysis\Moved" -Recurse"#,
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\Moved\keep.txt" -Raw"#
        ),
        Some(Value::String("one".into()))
    );
    assert!(matches!(
        run(
            &mut emulator,
            &mut host,
            r#"Remove-Item "C:\Users\analysis\Moved" -Recurse"#
        ),
        Some(Value::Bool(true))
    ));
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\Moved\keep.txt" -Raw"#
        ),
        Some(Value::Null)
    );
}

#[test]
fn append_to_write_only_files_does_not_insert_a_bom() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = r"c:\users\analysis\write-only.txt";
    host.add_virtual_file(path, b"existing").unwrap();
    host.set_virtual_file_mode(path, 0o200).unwrap();

    run(
        &mut emulator,
        &mut host,
        r#"Add-Content "c:\users\analysis\write-only.txt" "X" -Encoding UTF8 -NoNewline"#,
    );
    assert_eq!(host.virtual_file(path), Some(b"existingX".as_slice()));

    run(
        &mut emulator,
        &mut host,
        r#"Write-Output "Y" >> "c:\users\analysis\write-only.txt""#,
    );
    assert_eq!(
        host.virtual_file(path),
        Some(b"existingXY\0\r\0\n\0".as_slice())
    );

    let empty_path = r"c:\users\analysis\empty.txt";
    host.add_virtual_file(empty_path, b"").unwrap();
    host.set_virtual_file_mode(empty_path, 0o200).unwrap();
    run(
        &mut emulator,
        &mut host,
        r#"Add-Content "c:\users\analysis\empty.txt" "X" -Encoding UTF8 -NoNewline"#,
    );
    assert_eq!(
        host.virtual_file(empty_path),
        Some(b"\xef\xbb\xbfX".as_slice())
    );
}

#[test]
fn powershell_posix_recursive_remove_checks_parent_traversal() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.add_virtual_file("/tmp/ordinary", b"file").unwrap();
    assert!(host.set_virtual_directory_mode("/tmp/locked", 0).unwrap());
    for path in ["/tmp/locked/../tree", "/tmp/ordinary/../tree"] {
        emulator
            .emulate(
                &format!("Remove-Item '{path}' -Recurse -Force"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(host.virtual_file("/tmp/tree/file"), Some(&b"data"[..]));
        assert!(host.directory_exists("/tmp/tree"));
    }
}

#[test]
fn powershell_posix_recursive_transfers_check_destination_traversal() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/file", b"data").unwrap();
    host.add_virtual_directory("/tmp/locked").unwrap();
    assert!(host.set_virtual_directory_mode("/tmp/locked", 0).unwrap());
    for command in ["Copy-Item", "Move-Item"] {
        let mut emulator = PowerShellEmulator::new();
        let script = format!(
            "try {{ {command} '/tmp/tree' '/tmp/locked/../copy' -Recurse -ErrorAction Stop }} catch {{ Write-Output caught }}"
        );
        let output = emulator.emulate(&script, &mut host, 0).unwrap();
        assert_eq!(output.stdout, ["caught"]);
        assert!(host.virtual_file("/tmp/copy/file").is_none());
        assert_eq!(host.virtual_file("/tmp/tree/file"), Some(&b"data"[..]));
    }
}

#[test]
fn powershell_posix_recursive_remove_keeps_literal_backslash_sibling() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/file", b"inside").unwrap();
    host.add_virtual_file(r"/tmp/tree\keep", b"outside")
        .unwrap();
    host.add_virtual_file("/tmp/tree-other/file", b"sibling")
        .unwrap();
    emulator
        .emulate("Remove-Item '/tmp/tree' -Recurse", &mut host, 0)
        .unwrap();
    assert!(host.virtual_file("/tmp/tree/file").is_none());
    assert_eq!(host.virtual_file(r"/tmp/tree\keep"), Some(&b"outside"[..]));
    assert_eq!(
        host.virtual_file("/tmp/tree-other/file"),
        Some(&b"sibling"[..])
    );
}

#[test]
fn powershell_posix_recursive_copy_preserves_paths_and_boundaries() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"/tmp/tree/Sub/Mixed Case\name", b"data")
        .unwrap();
    host.add_virtual_file("/tmp/tree-other/unrelated", b"other")
        .unwrap();
    host.add_virtual_directory("/tmp/destination").unwrap();
    emulator
        .emulate(
            "Copy-Item '/tmp/tree' '/tmp/destination' -Recurse",
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr().is_empty());
    assert_eq!(
        host.virtual_file(r"/tmp/destination/tree/Sub/Mixed Case\name"),
        Some(&b"data"[..])
    );
    assert!(host
        .virtual_file("/tmp/destination/tree-other/unrelated")
        .is_none());
}

#[test]
fn recursive_copy_preserves_nonwritable_directory_mode_after_copying_contents() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/locked/file.txt", b"data")
        .unwrap();
    assert!(host
        .set_virtual_directory_mode("/tmp/tree/locked", 0o500)
        .unwrap());
    emulator
        .emulate(
            r#"Copy-Item "/tmp/tree" "/tmp/copy" -Recurse"#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr().is_empty());
    assert_eq!(
        host.virtual_file("/tmp/copy/locked/file.txt"),
        Some(&b"data"[..])
    );
    assert_eq!(host.virtual_directory_mode("/tmp/copy/locked"), Some(0o500));
}

#[test]
fn recursive_copy_skips_unreadable_source_directories_and_move_is_atomic() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/open/visible.txt", b"open")
        .unwrap();
    host.add_virtual_file("/tmp/tree/locked/secret.txt", b"secret")
        .unwrap();
    assert!(host
        .set_virtual_directory_mode("/tmp/tree/locked", 0o100)
        .unwrap());
    for (command, destination) in [("Copy-Item", "/tmp/copy"), ("Move-Item", "/tmp/move")] {
        let mut emulator = PowerShellEmulator::new();
        let stopping = format!(
            r#"try {{ {command} "/tmp/tree" "{destination}" -Recurse -ErrorAction Stop }} catch {{ Write-Output caught }}"#
        );
        let result = emulator.emulate(&stopping, &mut host, 0).unwrap();
        assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
        emulator.drain_stdout();
        let script = format!(r#"{command} "/tmp/tree" "{destination}" -Recurse"#);
        emulator.emulate(&script, &mut host, 0).unwrap();
        assert!(emulator.drain_stderr()[0].contains("access denied"));
        if command == "Copy-Item" {
            assert_eq!(
                host.virtual_file(&format!("{destination}/open/visible.txt")),
                Some(&b"open"[..])
            );
            assert!(host
                .virtual_file(&format!("{destination}/locked/secret.txt"))
                .is_none());
        } else {
            assert!(!host.directory_exists(destination));
            assert_eq!(
                host.virtual_file("/tmp/tree/open/visible.txt"),
                Some(&b"open"[..])
            );
        }
        assert_eq!(
            host.virtual_file("/tmp/tree/locked/secret.txt"),
            Some(&b"secret"[..])
        );
    }
}

#[test]
fn powershell_posix_listing_preserves_names_and_boundaries() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"/tmp/tree/sub/Mixed Case\name", b"data")
        .unwrap();
    host.add_virtual_file("/tmp/tree-other/unrelated", b"data")
        .unwrap();
    let result = emulator
        .emulate("Get-ChildItem '/tmp/tree' -Recurse -Name", &mut host, 0)
        .unwrap();
    assert!(result.stdout.iter().any(|name| name == r"Mixed Case\name"));
    assert!(!result.stdout.iter().any(|name| name == "unrelated"));
}

#[test]
fn powershell_posix_listing_follows_linked_directory_roots() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/sub/file.txt", b"data")
        .unwrap();
    host.add_virtual_file("/tmp/tree-other/unrelated", b"data")
        .unwrap();
    host.create_symbolic_link("tree", "/tmp/link").unwrap();
    for path in ["/tmp/link", "/tmp/link/sub/.."] {
        let result = emulator
            .emulate(
                &format!("Get-ChildItem '{path}' -Recurse -Name"),
                &mut host,
                0,
            )
            .unwrap();
        assert!(
            result.stdout.iter().any(|name| name == "file.txt"),
            "{path}"
        );
        assert!(
            !result.stdout.iter().any(|name| name == "unrelated"),
            "{path}"
        );
        emulator.drain_stdout();
    }
    let result = emulator
        .emulate(
            "$items = Get-ChildItem '/tmp/link/sub'; $items.FullName",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["/tmp/link/sub/file.txt"]);
    emulator.drain_stdout();
    host.set_virtual_directory_mode("/tmp/tree/sub", 0o100)
        .unwrap();
    let result = emulator
        .emulate(
            "try { Get-ChildItem '/tmp/link' -Recurse -ErrorAction Stop } catch { 'caught' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn powershell_posix_listing_includes_symlinks_without_recursing_through_them() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/local.txt", b"local")
        .unwrap();
    host.add_virtual_file("/tmp/outside/secret.txt", b"outside")
        .unwrap();
    host.create_symbolic_link("../outside", "/tmp/tree/dir-link")
        .unwrap();
    host.create_symbolic_link("local.txt", "/tmp/tree/file-link")
        .unwrap();
    host.create_symbolic_link("missing", "/tmp/tree/dangling")
        .unwrap();
    host.create_symbolic_link("tree", "/tmp/alias").unwrap();
    for path in ["/tmp/tree", "/tmp/alias"] {
        let result = emulator
            .emulate(
                &format!("Get-ChildItem '{path}' -Recurse -Name"),
                &mut host,
                0,
            )
            .unwrap();
        for name in ["local.txt", "dir-link", "file-link", "dangling"] {
            assert!(
                result.stdout.iter().any(|entry| entry == name),
                "{path}: {name}"
            );
        }
        assert!(!result.stdout.iter().any(|entry| entry == "secret.txt"));
        emulator.drain_stdout();
    }
    host.set_virtual_directory_mode("/tmp/outside", 0o000)
        .unwrap();
    let result = emulator
        .emulate(
            "Get-ChildItem '/tmp/tree' -Recurse -Directory -Name",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["dir-link"]);
    assert!(emulator.drain_stderr().is_empty());
}

#[test]
fn recursive_get_childitem_skips_unreadable_directories() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/tree/open/visible.txt", b"open")
        .unwrap();
    host.add_virtual_file("/tmp/tree/locked/secret.txt", b"secret")
        .unwrap();
    assert!(host
        .set_virtual_directory_mode("/tmp/tree/locked", 0o100)
        .unwrap());
    let result = emulator
        .emulate(r#"Get-ChildItem "/tmp/tree" -Recurse -Name"#, &mut host, 0)
        .unwrap();
    assert!(result.stdout.iter().any(|line| line == "visible.txt"));
    assert!(!result.stdout.iter().any(|line| line == "secret.txt"));
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    let result = emulator
        .emulate(
            r#"try { Get-ChildItem "/tmp/tree" -Recurse -ErrorAction Stop } catch { Write-Output caught }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn get_childitem_reports_unreadable_directory_and_honors_error_action() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/locked/secret.txt", b"secret")
        .unwrap();
    assert!(host
        .set_virtual_directory_mode("/tmp/locked", 0o100)
        .unwrap());
    let result = emulator
        .emulate(
            r#"Get-ChildItem "/tmp/locked" -Name; Write-Output after"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    let result = emulator
        .emulate(
            r#"try { Get-ChildItem "/tmp/locked" -ErrorAction Stop } catch { Write-Output caught }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn get_childitem_reports_file_parent_and_honors_error_action() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/parent", b"parent").unwrap();
    host.add_virtual_directory("/tmp/dir").unwrap();
    let result = emulator
        .emulate(
            r#"Get-ChildItem "/tmp/parent/../dir"; Write-Output after"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("not a directory"));
    let result = emulator
        .emulate(
            r#"try { Get-ChildItem "/tmp/parent/../dir" -ErrorAction Stop } catch { Write-Output caught }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn get_childitem_propagates_size_fallback_read_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize::new(inner);
    let error = PowerShellEmulator::new()
        .emulate(r"Get-ChildItem C:\Temp", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::MemoryLimit)
    ));
}

#[test]
fn get_item_propagates_size_fallback_read_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize::new(inner);
    let error = PowerShellEmulator::new()
        .emulate(r"Get-Item C:\Temp\listed.txt", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::MemoryLimit)
    ));
}

#[test]
fn chmod_propagates_file_existence_fallback_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize::new(inner);
    let error = emulator_core::permissions::apply_to_path(
        &mut host,
        r"C:\Temp\listed.txt",
        "755",
        emulator_core::Engine::Bash,
        0,
    )
    .unwrap_err();
    assert!(matches!(error, emulator_core::HostError::MemoryLimit));
}

#[test]
fn test_path_propagates_size_fallback_read_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize::new(inner);
    assert_eq!(host.virtual_file_size(r"C:\Temp\listed.txt"), None);
    assert!(!host.directory_exists(r"C:\Temp\listed.txt"));
    assert_eq!(
        host.read_file(r"C:\Temp\listed.txt", emulator_core::Engine::PowerShell, 0),
        None
    );
    let error = PowerShellEmulator::new()
        .emulate(r"Test-Path 'C:\Temp\listed.txt'", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::MemoryLimit)
    ));
}

#[test]
fn rename_item_propagates_size_fallback_read_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize::new(inner);
    let error = PowerShellEmulator::new()
        .emulate(
            r"Rename-Item 'C:\Temp\listed.txt' renamed.txt",
            &mut host,
            0,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::MemoryLimit)
    ));
}

#[test]
fn filesystem_metadata_commands_do_not_read_file_contents() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = r"c:\users\analysis\metadata.txt";
    host.add_virtual_file(path, b"private").unwrap();
    host.set_virtual_file_mode(path, 0).unwrap();
    let original = emulator_core::VirtualTimestamps {
        created_millis: 10,
        modified_millis: 20,
        accessed_millis: 30,
    };
    host.set_virtual_file_timestamps(path, original).unwrap();
    let item = run(
        &mut emulator,
        &mut host,
        r#"Get-Item "c:\users\analysis\metadata.txt""#,
    )
    .expect("metadata is accessible without file-read permission");
    assert_eq!(property(&item, "Length"), &Value::Number(7));
    let children = run(
        &mut emulator,
        &mut host,
        r#"Get-ChildItem "c:\users\analysis""#,
    )
    .expect("directory listing");
    assert!(
        matches!(children, Value::Array(values) if values.iter().any(|value|
        property(value, "Name") == &Value::String("metadata.txt".into())
            && property(value, "Length") == &Value::Number(7)))
    );
    assert_eq!(host.virtual_file_timestamps(path), Some(original));
}

#[test]
fn new_item_reports_invalid_path_without_aborting() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"parent").unwrap();
    for command in [
        r#"New-Item -ItemType Directory -Path "c:\file\child""#,
        r#"New-Item -ItemType File -Path "c:\file\child""#,
    ] {
        let result = emulator
            .emulate(&format!("{command}; Write-Output after"), &mut host, 0)
            .unwrap_or_else(|error| panic!("{command}: {error}"));
        assert_eq!(result.stdout.last().map(String::as_str), Some("after"));
        assert!(
            emulator.drain_stderr()[0].contains("not a directory"),
            "{command}"
        );
        let result = emulator
            .emulate(
                &format!("try {{ {command} -ErrorAction Stop }} catch {{ Write-Output caught }}"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
    }
}

#[test]
fn failed_new_directory_does_not_create_provider_state() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"parent").unwrap();
    emulator
        .emulate(
            r#"New-Item -ItemType Directory -Path "c:\file\child""#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("not a directory"));
    assert_eq!(
        run(&mut emulator, &mut host, r#"Test-Path "c:\file\child""#),
        Some(Value::Bool(false))
    );
    assert!(!host.directory_exists(r"c:\file\child"));
    assert_eq!(
        run(&mut emulator, &mut host, r#"Get-Item "c:\file\child""#),
        None
    );
    assert!(host.delete_file(r"c:\file", emulator_core::Engine::Runbox, 0));
    assert_eq!(
        run(&mut emulator, &mut host, r#"Test-Path "c:\file\child""#),
        Some(Value::Bool(false))
    );
}

#[test]
fn recursive_copy_and_move_report_file_valued_destination_parent() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"parent").unwrap();
    host.add_virtual_file(r"c:\tree\child", b"source").unwrap();
    for command in ["Copy-Item", "Move-Item"] {
        let mut emulator = PowerShellEmulator::new();
        let script = format!(r#"{command} "c:\tree" "c:\file\dest" -Recurse; Write-Output after"#);
        let result = emulator
            .emulate(&script, &mut host, 0)
            .unwrap_or_else(|error| panic!("{command}: {error}"));
        assert_eq!(result.stdout, ["after"], "{command}");
        assert!(
            emulator.drain_stderr()[0].contains("not a directory"),
            "{command}"
        );
        let script = format!(
            r#"try {{ {command} "c:\tree" "c:\file\dest" -Recurse -ErrorAction Stop }} catch {{ Write-Output caught }}"#
        );
        let result = emulator.emulate(&script, &mut host, 0).unwrap();
        assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
        assert_eq!(host.virtual_file(r"c:\tree\child"), Some(&b"source"[..]));
        assert_eq!(host.virtual_file(r"c:\file"), Some(&b"parent"[..]));
    }
}

#[test]
fn content_writes_report_file_valued_parent_components() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"parent").unwrap();
    for command in [
        r#"Set-Content "c:\file\child" data"#,
        r#"Add-Content "c:\file\child" data"#,
        r#"Out-File -FilePath "c:\file\child" -InputObject data"#,
    ] {
        let mut emulator = PowerShellEmulator::new();
        let result = emulator
            .emulate(&format!("{command}; Write-Output after"), &mut host, 0)
            .unwrap_or_else(|error| panic!("{command}: {error}"));
        assert_eq!(result.stdout, ["after"], "{command}");
        assert!(
            emulator.drain_stderr()[0].contains("not a directory"),
            "{command}"
        );
        let result = emulator
            .emulate(
                &format!("try {{ {command} -ErrorAction Stop }} catch {{ Write-Output caught }}"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
    }
    assert_eq!(host.virtual_file(r"c:\file"), Some(&b"parent"[..]));
}

#[test]
fn move_item_reports_file_valued_destination_parent() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"parent").unwrap();
    host.add_virtual_file(r"c:\source", b"source").unwrap();
    let command = r#"Move-Item "c:\source" "c:\file\child""#;
    let result = emulator
        .emulate(&format!("{command}; Write-Output after"), &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("not a directory"));
    let result = emulator
        .emulate(
            &format!("try {{ {command} -ErrorAction Stop }} catch {{ Write-Output caught }}"),
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
    assert_eq!(host.virtual_file(r"c:\source"), Some(&b"source"[..]));
    assert_eq!(host.virtual_file(r"c:\file"), Some(&b"parent"[..]));
}

#[test]
fn copy_item_reports_file_valued_parent_components() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"unchanged").unwrap();
    host.add_virtual_file(r"c:\source", b"source").unwrap();
    for command in [
        r#"Copy-Item "c:\file\child" "c:\dest""#,
        r#"Copy-Item "c:\source" "c:\file\child""#,
    ] {
        let mut emulator = PowerShellEmulator::new();
        let result = emulator
            .emulate(&format!("{command}; Write-Output after"), &mut host, 0)
            .unwrap_or_else(|error| panic!("{command}: {error}"));
        assert_eq!(result.stdout, ["after"], "{command}");
        assert!(
            emulator.drain_stderr()[0].contains("not a directory"),
            "{command}"
        );
        let result = emulator
            .emulate(
                &format!("try {{ {command} -ErrorAction Stop }} catch {{ Write-Output caught }}"),
                &mut host,
                0,
            )
            .unwrap();
        assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
    }
    assert_eq!(host.virtual_file(r"c:\file"), Some(&b"unchanged"[..]));
    assert!(host.virtual_file(r"c:\dest").is_none());
}

#[test]
fn content_reads_report_file_valued_parent_components() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"c:\file", b"unchanged").unwrap();
    for command in [
        r#"Get-Content "c:\file\child""#,
        r#"Import-Csv "c:\file\child""#,
        r#"Format-Hex -Path "c:\file\child""#,
        r#"Select-String -Path "c:\file\child" -Pattern "x""#,
    ] {
        let mut emulator = PowerShellEmulator::new();
        let output = emulator
            .emulate(&format!("{command}; Write-Output after"), &mut host, 0)
            .unwrap_or_else(|error| panic!("{command}: {error}"));
        assert_eq!(output.stdout, ["after"], "{command}");
        assert!(
            emulator.drain_stderr()[0].contains("not a directory"),
            "{command}"
        );
    }
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            r#"try { Get-Content "c:\file\child" -ErrorAction Stop } catch { Write-Output caught }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
    emulator
        .emulate(
            r#"Get-Content "c:\file\child" -ErrorAction SilentlyContinue"#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr().is_empty());
}

#[test]
fn get_content_reports_denied_and_missing_files() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = r"c:\users\analysis\private.txt";
    host.add_virtual_file(path, b"private").unwrap();
    host.set_virtual_file_mode(path, 0o000).unwrap();
    let result = emulator
        .emulate(
            r#"Get-Content "c:\users\analysis\private.txt"; Write-Output "after""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(host.virtual_file(path), Some(b"private".as_slice()));

    emulator
        .emulate(
            r#"Get-Content "c:\users\analysis\missing.txt""#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("not found"));
    emulator
        .emulate(
            r#"Get-Content "c:\users\analysis\private.txt" -ErrorAction SilentlyContinue"#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr().is_empty());

    let result = emulator
        .emulate(
            r#"try { Get-Content "c:\users\analysis\private.txt" -ErrorAction Stop } catch { Write-Output "caught" }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn test_path_uses_metadata_without_reading_file_contents() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = "/tmp/private.txt";
    host.add_virtual_file(path, b"private").unwrap();
    host.set_virtual_file_mode(path, 0).unwrap();
    assert_eq!(
        run(&mut emulator, &mut host, r#"Test-Path "/tmp/private.txt""#),
        Some(Value::Bool(true))
    );
    assert_eq!(
        run(&mut emulator, &mut host, r#"Test-Path "/tmp""#),
        Some(Value::Bool(true))
    );
    assert_eq!(
        run(&mut emulator, &mut host, r#"Test-Path "/tmp/missing.txt""#),
        Some(Value::Bool(false))
    );
    host.add_virtual_file("/private/hidden.txt", b"hidden")
        .unwrap();
    host.set_virtual_directory_mode("/private", 0o600).unwrap();
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Test-Path "/private/hidden.txt""#
        ),
        Some(Value::Bool(false))
    );
}

#[test]
fn move_item_does_not_require_file_read_permission() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let source = r"c:\users\analysis\private.txt";
    let destination = r"c:\users\analysis\moved.txt";
    host.add_virtual_file(source, b"private").unwrap();
    host.set_virtual_file_mode(source, 0).unwrap();
    run(
        &mut emulator,
        &mut host,
        r#"Move-Item "c:\users\analysis\private.txt" "c:\users\analysis\moved.txt""#,
    );
    assert_eq!(host.virtual_file(source), None);
    assert_eq!(host.virtual_file(destination), Some(b"private".as_slice()));
    assert_eq!(host.virtual_file_mode(destination), Some(0));
}

#[test]
fn dotnet_path_combine_and_filename_use_host_platform() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            [IO.Path]::Combine('/tmp/base/', 'one\name')
            [IO.Path]::Combine('/tmp/base', '/other', 'child')
            [IO.Path]::GetFileName('/tmp/one\name')
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [r"/tmp/base/one\name", "/other/child", r"one\name"]
    );

    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            [IO.Path]::Combine('C:\base\', 'child')
            [IO.Path]::Combine('C:\base', 'D:\other', 'child')
            [IO.Path]::Combine('C:', 'child')
            [IO.Path]::GetFileName('C:\folder\file.txt')
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [r"C:\base\child", r"D:\other\child", "C:child", "file.txt"]
    );
}

#[test]
fn dotnet_file_exists_uses_metadata_without_reading_content() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/private", b"secret").unwrap();
    host.add_virtual_file("/tmp/block", b"file").unwrap();
    host.set_virtual_file_mode("/tmp/private", 0).unwrap();
    host.add_virtual_file("/tmp/locked/child", b"hidden")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0).unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            [IO.File]::Exists('/tmp/private')
            [IO.File]::Exists('/tmp/missing')
            [IO.File]::Exists('/tmp/locked/child')
            [IO.File]::Exists('/tmp/block/../private')
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["True", "False", "False", "False"]);
    assert_eq!(host.snapshot().limits_reached, 0);
}

#[test]
fn dotnet_file_exists_propagates_fallback_resource_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\listed.txt", b"seven!!")
        .unwrap();
    let mut host = HostWithoutFileSize::new(inner);
    let error = PowerShellEmulator::new()
        .emulate(r"[IO.File]::Exists('C:\Temp\listed.txt')", &mut host, 0)
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::MemoryLimit)
    ));
}

#[test]
fn dotnet_file_copy_propagates_destination_existence_errors() {
    let mut inner = VirtualHost::new(AnalysisLimits::default());
    inner
        .add_virtual_file(r"C:\Temp\source.txt", b"source")
        .unwrap();
    inner
        .add_virtual_file(r"C:\Temp\destination.txt", b"preserve")
        .unwrap();
    let mut host = HostWithoutFileSize::with_read_error(inner, r"C:\Temp\destination.txt");
    let error = PowerShellEmulator::new()
        .emulate(
            r"[IO.File]::Copy('C:\Temp\source.txt', 'C:\Temp\destination.txt')",
            &mut host,
            0,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        powershell_emulator::PowerShellError::Host(emulator_core::HostError::MemoryLimit)
    ));
    assert_eq!(
        host.inner.virtual_file(r"C:\Temp\destination.txt"),
        Some(&b"preserve"[..])
    );
}

#[test]
fn dotnet_file_move_does_not_read_file_contents() {
    let mut host = VirtualHost::linux(AnalysisLimits {
        max_accounted_memory_bytes: Some(0),
        ..AnalysisLimits::default()
    });
    host.add_virtual_file("/tmp/private", b"secret").unwrap();
    host.set_virtual_file_mode("/tmp/private", 0).unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            [IO.File]::Move('/tmp/private', '/tmp/moved')
            try { [IO.File]::Move('/tmp/missing', '/tmp/other') } catch { 'missing' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["missing"]);
    assert!(host.virtual_file("/tmp/private").is_none());
    assert_eq!(host.virtual_file("/tmp/moved"), Some(b"secret".as_slice()));
    assert_eq!(host.virtual_file_mode("/tmp/moved"), Some(0));
    assert_eq!(host.snapshot().limits_reached, 0);
}

#[test]
fn dotnet_file_copy_and_move_respect_overwrite() {
    for method in ["Copy", "Move"] {
        let mut host = VirtualHost::linux(AnalysisLimits::default());
        host.add_virtual_file("/tmp/source", b"source").unwrap();
        host.add_virtual_file("/tmp/target", b"target").unwrap();
        let script = format!(
            "try {{ [IO.File]::{method}('/tmp/source', '/tmp/target') }} catch {{ 'exists' }}; \
             try {{ [IO.File]::{method}('/tmp/missing', '/tmp/new') }} catch {{ 'missing' }}"
        );
        let result = PowerShellEmulator::new()
            .emulate(&script, &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, ["exists", "missing"], "{method}");
        assert_eq!(host.virtual_file("/tmp/source"), Some(b"source".as_slice()));
        assert_eq!(host.virtual_file("/tmp/target"), Some(b"target".as_slice()));
        assert!(host.virtual_file("/tmp/new").is_none());
        let script = format!("[IO.File]::{method}('/tmp/source', '/tmp/target', $true)");
        PowerShellEmulator::new()
            .emulate(&script, &mut host, 0)
            .unwrap();
        assert_eq!(host.virtual_file("/tmp/target"), Some(b"source".as_slice()));
        assert_eq!(host.virtual_file("/tmp/source").is_none(), method == "Move");
    }

    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"source").unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"try { [IO.File]::Copy('C:\Temp\file', 'c:\temp\FILE', $true) } catch { 'same' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["same"]);
    assert_eq!(
        host.virtual_file(r"C:\Temp\file"),
        Some(b"source".as_slice())
    );
}

#[test]
fn dotnet_file_delete_is_void_and_reports_access_errors() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\file", b"data").unwrap();
    host.add_virtual_file(r"C:\Temp\readonly", b"data").unwrap();
    host.set_virtual_file_attributes(
        r"C:\Temp\readonly",
        emulator_core::VirtualFileAttributes {
            read_only: true,
            ..emulator_core::VirtualFileAttributes::default()
        },
    )
    .unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"
            [IO.File]::Delete('C:\Temp\file')
            [IO.File]::Delete('C:\Temp\missing')
            try { [IO.File]::Delete('C:\Temp\readonly') } catch { 'denied' }
            'done'
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["denied", "done"]);
    assert!(host.virtual_file(r"C:\Temp\file").is_none());
    assert_eq!(
        host.virtual_file(r"C:\Temp\readonly"),
        Some(b"data".as_slice())
    );
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file("/tmp/locked/file", b"data").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0).unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r"try { [IO.File]::Delete('/tmp/locked/file') } catch { 'denied' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["denied"]);
    assert_eq!(
        host.virtual_file("/tmp/locked/file"),
        Some(b"data".as_slice())
    );
}

#[test]
fn dotnet_temp_path_uses_virtual_platform_environment() {
    for (mut host, expected) in [
        (VirtualHost::linux(AnalysisLimits::default()), "/tmp/"),
        (
            VirtualHost::macos(AnalysisLimits::default()),
            "/private/tmp/",
        ),
        (
            VirtualHost::new(AnalysisLimits::default()),
            r"C:\Users\analysis\AppData\Local\Temp\",
        ),
    ] {
        let result = PowerShellEmulator::new()
            .emulate("[IO.Path]::GetTempPath()", &mut host, 0)
            .unwrap();
        assert_eq!(result.stdout, [expected]);
    }

    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.set_environment_variable("TMPDIR", "/custom/tmp");
    let result = PowerShellEmulator::new()
        .emulate("[IO.Path]::GetTempPath()", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, ["/custom/tmp/"]);

    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_environment_variable("TMP", r"D:\scratch\");
    let result = PowerShellEmulator::new()
        .emulate("[IO.Path]::GetTempPath()", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, [r"D:\scratch\"]);
}

#[test]
fn dotnet_getfiles_lists_only_direct_files_in_the_requested_directory() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"/tmp/base/one\name", b"one")
        .unwrap();
    host.add_virtual_file("/tmp/base/sub/nested", b"nested")
        .unwrap();
    host.add_virtual_file("/tmp/base-sibling/other", b"other")
        .unwrap();
    host.add_virtual_file("/tmp/locked/file", b"private")
        .unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0).unwrap();
    let result = emulator
        .emulate(
            r"
            [IO.Directory]::GetFiles('/tmp/base')
            try { [IO.Directory]::GetFiles('/tmp/missing') }
            catch { Write-Output 'missing' }
            try { [IO.Directory]::GetFiles('/tmp/locked') }
            catch { Write-Output 'denied' }
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, [r"/tmp/base/one\name", "missing", "denied"]);
}

#[test]
fn dotnet_getfiles_applies_patterns_and_search_scope() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    for path in [
        "/tmp/base/root.txt",
        "/tmp/base/UPPER.TXT",
        "/tmp/base/nested/child.txt",
        "/tmp/base-sibling/not.txt",
    ] {
        host.add_virtual_file(path, b"x").unwrap();
    }
    let result = emulator
        .emulate(
            r"
            [IO.Directory]::GetFiles('/tmp/base', '*.txt')
            '---'
            [IO.Directory]::GetFiles('/tmp/base', '*.txt', [IO.SearchOption]::AllDirectories)
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [
            "/tmp/base/root.txt",
            "---",
            "/tmp/base/nested/child.txt",
            "/tmp/base/root.txt"
        ]
    );

    host.set_virtual_directory_mode("/tmp/base/nested", 0)
        .unwrap();
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            r"try { [IO.Directory]::GetFiles('/tmp/base', '*', [IO.SearchOption]::AllDirectories) } catch { 'denied' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["denied"]);
    let result = PowerShellEmulator::new()
        .emulate(
            r"try { [IO.Directory]::GetFiles('/tmp/base', '*', 42) } catch { 'invalid' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["invalid"]);
}

#[test]
fn dotnet_getfiles_windows_patterns_ignore_case() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\base\UPPER.TXT", b"x")
        .unwrap();
    host.add_virtual_file(r"C:\Temp\base\sub\child.txt", b"x")
        .unwrap();
    host.add_virtual_file(r"C:\Temp\base\plain", b"x").unwrap();
    let result = emulator
        .emulate(
            r"[IO.Directory]::GetFiles('C:\Temp\base', '*.txt', [IO.SearchOption]::AllDirectories)",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [r"c:\temp\base\sub\child.txt", r"c:\temp\base\upper.txt"]
    );
    let mut emulator = PowerShellEmulator::new();
    let result = emulator
        .emulate(
            r"[IO.Directory]::GetFiles('C:\Temp\base', '*.*')",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [r"c:\temp\base\plain", r"c:\temp\base\upper.txt"]
    );
}

#[test]
fn dotnet_getfiles_preserves_windows_directory_boundaries() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\base\one", b"one").unwrap();
    host.add_virtual_file(r"C:\Temp\base\sub\nested", b"nested")
        .unwrap();
    host.add_virtual_file(r"C:\Temp\base-sibling\other", b"other")
        .unwrap();
    let result = emulator
        .emulate(r"[IO.Directory]::GetFiles('C:\Temp\base')", &mut host, 0)
        .unwrap();
    assert_eq!(result.stdout, [r"c:\temp\base\one"]);
}

#[test]
fn dotnet_create_directory_creates_virtual_directory_and_reports_errors() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/locked").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0).unwrap();
    let result = emulator
        .emulate(
            r"
            [IO.Directory]::CreateDirectory('/tmp/new/child')
            try { [IO.Directory]::CreateDirectory('/tmp/locked/child') }
            catch { Write-Output 'denied' }
            try { [IO.Directory]::CreateDirectory('') }
            catch { Write-Output 'invalid' }
            [IO.Directory]::Exists('/tmp/new/child')
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["/tmp/new/child", "denied", "invalid", "True"]
    );
    assert!(host.directory_exists("/tmp/new/child"));
    assert!(!host.directory_exists("/tmp/locked/child"));
}

#[test]
fn dotnet_directory_exists_detects_empty_directories() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_directory("/tmp/empty").unwrap();
    host.add_virtual_directory("/tmp/locked/child").unwrap();
    host.set_virtual_directory_mode("/tmp/locked", 0).unwrap();
    let result = emulator
        .emulate(
            "[IO.Directory]::Exists('/tmp/empty'); [IO.Directory]::Exists('/tmp/missing'); [IO.Directory]::Exists('/tmp/locked/child')",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["True", "False", "False"]);
}

#[test]
fn powershell_posix_path_cmdlets_preserve_literal_backslashes() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let result = emulator
        .emulate(
            r"
        Join-Path '/tmp' 'child\name'
        Split-Path '/tmp/child\name' -Leaf
        Split-Path '/tmp/child\name'
        Split-Path '/rootfile'
        ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        [r"/tmp/child\name", r"child\name", "/tmp", "/"]
    );
}

#[test]
fn powershell_windows_path_cmdlets_keep_windows_separators() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator
        .emulate(
            r"
        Join-Path 'C:\Temp' 'file'
        Split-Path 'C:\Temp\file' -Leaf
        Split-Path 'C:\Temp\file'
        ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, [r"C:\Temp\file", "file", r"C:\Temp"]);
}

#[test]
fn powershell_posix_rename_preserves_parent_and_literal_backslashes() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"/tmp/old\name", b"private").unwrap();
    run(
        &mut emulator,
        &mut host,
        r"Rename-Item '/tmp/old\name' 'new\name'",
    );
    assert_eq!(host.virtual_file(r"/tmp/old\name"), None);
    assert_eq!(
        host.virtual_file(r"/tmp/new\name"),
        Some(b"private".as_slice())
    );
    run(
        &mut emulator,
        &mut host,
        r"Set-Location '/tmp'; Rename-Item 'new\name' 'relative\name'",
    );
    assert_eq!(host.virtual_file(r"/tmp/new\name"), None);
    assert_eq!(
        host.virtual_file(r"/tmp/relative\name"),
        Some(b"private".as_slice())
    );
}

#[test]
fn powershell_windows_rename_preserves_parent() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_file(r"C:\Temp\old.txt", b"private")
        .unwrap();
    run(
        &mut emulator,
        &mut host,
        r"Rename-Item 'C:\Temp\old.txt' 'new.txt'",
    );
    assert_eq!(host.virtual_file(r"C:\Temp\old.txt"), None);
    assert_eq!(
        host.virtual_file(r"C:\Temp\new.txt"),
        Some(b"private".as_slice())
    );
}

#[test]
fn rename_item_does_not_require_file_read_permission() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let source = "/tmp/private.txt";
    let destination = "/tmp/renamed.txt";
    host.add_virtual_file(source, b"private").unwrap();
    host.set_virtual_file_mode(source, 0).unwrap();
    run(
        &mut emulator,
        &mut host,
        r#"Rename-Item "/tmp/private.txt" "renamed.txt""#,
    );
    assert_eq!(host.virtual_file(source), None);
    assert_eq!(host.virtual_file(destination), Some(b"private".as_slice()));
    assert_eq!(host.virtual_file_mode(destination), Some(0));
}

#[test]
fn copy_item_reports_unreadable_source_and_honors_error_action() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let source = r"c:\users\analysis\private.txt";
    let destination = r"c:\users\analysis\copy.txt";
    host.add_virtual_file(source, b"private").unwrap();
    host.set_virtual_file_mode(source, 0).unwrap();
    let result = emulator
        .emulate(
            r#"Copy-Item "c:\users\analysis\private.txt" "c:\users\analysis\copy.txt"; Write-Output "after""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(host.virtual_file(destination), None);
    emulator
        .emulate(
            r#"Copy-Item "c:\users\analysis\private.txt" "c:\users\analysis\copy.txt" -ErrorAction SilentlyContinue"#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr().is_empty());
    let result = emulator
        .emulate(
            r#"try { Copy-Item "c:\users\analysis\private.txt" "c:\users\analysis\copy.txt" -ErrorAction Stop } catch { Write-Output "caught" }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn copy_item_reports_missing_source_and_honors_error_action() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator
        .emulate(
            r#"Copy-Item "c:\missing.txt" "c:\copy.txt"; Write-Output "after""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("not found"));
    emulator
        .emulate(r#"Move-Item "c:\missing.txt" "c:\copy.txt""#, &mut host, 0)
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("not found"));
    let result = emulator
        .emulate(
            r#"try { Copy-Item "c:\missing.txt" "c:\copy.txt" -ErrorAction Stop } catch { Write-Output "caught" }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn recursive_copy_reports_unreadable_files_and_copies_other_files() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"c:\tree\private.txt", b"private")
        .unwrap();
    host.set_virtual_file_mode(r"c:\tree\private.txt", 0)
        .unwrap();
    host.add_virtual_file(r"c:\tree\public.txt", b"public")
        .unwrap();
    emulator
        .emulate(r#"Copy-Item "c:\tree" "c:\copy" -Recurse"#, &mut host, 0)
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(host.virtual_file(r"c:\copy\private.txt"), None);
    assert_eq!(
        host.virtual_file(r"c:\copy\public.txt"),
        Some(b"public".as_slice())
    );
}

#[test]
fn copy_item_reports_unwritable_destination_and_honors_error_action() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let source = r"c:\users\analysis\source.txt";
    let destination = r"c:\users\analysis\locked.txt";
    host.add_virtual_file(source, b"source").unwrap();
    host.add_virtual_file(destination, b"existing").unwrap();
    host.set_virtual_file_mode(destination, 0).unwrap();
    let result = emulator
        .emulate(
            r#"Copy-Item "c:\users\analysis\source.txt" "c:\users\analysis\locked.txt"; Write-Output "after""#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["after"]);
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(host.virtual_file(destination), Some(b"existing".as_slice()));
    let result = emulator
        .emulate(
            r#"try { Copy-Item "c:\users\analysis\source.txt" "c:\users\analysis\locked.txt" -ErrorAction Stop } catch { Write-Output "caught" }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));
}

#[test]
fn recursive_copy_continues_after_unwritable_destination() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    host.add_virtual_file(r"c:\tree\private.txt", b"private")
        .unwrap();
    host.add_virtual_file(r"c:\tree\public.txt", b"public")
        .unwrap();
    host.add_virtual_file(r"c:\copy\tree\private.txt", b"existing")
        .unwrap();
    host.set_virtual_file_mode(r"c:\copy\tree\private.txt", 0)
        .unwrap();
    emulator
        .emulate(r#"Copy-Item "c:\tree" "c:\copy" -Recurse"#, &mut host, 0)
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("access denied"));
    assert_eq!(
        host.virtual_file(r"c:\copy\tree\private.txt"),
        Some(b"existing".as_slice())
    );
    assert_eq!(
        host.virtual_file(r"c:\copy\tree\public.txt"),
        Some(b"public".as_slice())
    );
}

#[test]
fn models_content_tail_delimiters_encodings_and_newlines() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(
        &mut emulator,
        &mut host,
        r#"Set-Content "C:\Users\analysis\records.txt" "one`ntwo`nthree" -NoNewline -Encoding UTF8"#,
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\records.txt" -Tail 2 -Encoding UTF8"#
        ),
        Some(Value::Array(vec![
            Value::String("two".into()),
            Value::String("three".into())
        ]))
    );

    run(
        &mut emulator,
        &mut host,
        r#"Set-Content "C:\Users\analysis\delimited.txt" "alpha|beta|gamma" -NoNewline"#,
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\delimited.txt" -Delimiter "|""#
        ),
        Some(Value::Array(vec![
            Value::String("alpha|".into()),
            Value::String("beta|".into()),
            Value::String("gamma".into())
        ]))
    );

    run(
        &mut emulator,
        &mut host,
        r#"Set-Content "C:\Users\analysis\unicode.txt" "safe" -Encoding Unicode"#,
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\unicode.txt" -Raw"#
        ),
        Some(Value::String("safe\r\n".into()))
    );
    run(
        &mut emulator,
        &mut host,
        r#"Out-File "C:\Users\analysis\joined.txt" "left" -Encoding UTF8 -NoNewline"#,
    );
    run(
        &mut emulator,
        &mut host,
        r#"Add-Content "C:\Users\analysis\joined.txt" "right" -Encoding UTF8 -NoNewline"#,
    );
    assert_eq!(
        run(
            &mut emulator,
            &mut host,
            r#"Get-Content "C:\Users\analysis\joined.txt" -Raw"#
        ),
        Some(Value::String("leftright".into()))
    );
}

#[test]
fn records_shell_association_and_synthetic_file_metadata_operations() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(
        &mut emulator,
        &mut host,
        r#"Set-Content "C:\Users\analysis\demo.ps1" "Write-Output safe""#,
    );

    run(
        &mut emulator,
        &mut host,
        r"Unblock-File C:\Users\analysis\demo.ps1",
    );
    run(
        &mut emulator,
        &mut host,
        r"Invoke-Item C:\Users\analysis\demo.ps1",
    );

    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].program, r"c:\users\analysis\demo.ps1");
    assert!(intents[0].origin.contains("shell association"));
    assert!(host.snapshot().trace.iter().any(|event| {
        event.kind == EventKind::Command
            && event
                .data
                .get("metadata")
                .is_some_and(|metadata| metadata == "Zone.Identifier")
    }));
}

#[test]
fn models_authenticode_signed_tampered_and_timestamped_files() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    host.add_virtual_file(
        r"C:\Users\analysis\signed.ps1",
        include_bytes!("../../script-signature-inspector/tests/fixtures/valid-ascii.ps1"),
    )
    .unwrap();
    let signature = run(
        &mut emulator,
        &mut host,
        r"Get-AuthenticodeSignature C:\Users\analysis\signed.ps1",
    )
    .unwrap();
    assert_eq!(
        property(&signature, "Status"),
        &Value::String("Valid".into())
    );
    assert_eq!(
        property(&signature, "SignatureType"),
        &Value::String("Authenticode".into())
    );
    assert_eq!(
        property(&signature, "ContentDigestValid"),
        &Value::Bool(true)
    );
    assert_eq!(
        property(property(&signature, "SignerCertificate"), "Subject"),
        &Value::String("clickfix-detect Script Signature Test".into())
    );

    host.add_virtual_file(
        r"C:\Users\analysis\timestamped.ps1",
        include_bytes!("../../script-signature-inspector/tests/fixtures/valid-timestamped.ps1"),
    )
    .unwrap();
    let timestamped = run(
        &mut emulator,
        &mut host,
        r"Get-AuthenticodeSignature C:\Users\analysis\timestamped.ps1",
    )
    .unwrap();
    assert_eq!(
        property(&timestamped, "TimestampCryptographicValid"),
        &Value::Bool(true)
    );
    assert_ne!(
        property(&timestamped, "TimeStamperCertificate"),
        &Value::Null
    );

    host.add_virtual_file(
        r"C:\Users\analysis\tampered.ps1",
        include_bytes!("../../script-signature-inspector/tests/fixtures/tampered.ps1"),
    )
    .unwrap();
    let tampered = run(
        &mut emulator,
        &mut host,
        r"Get-AuthenticodeSignature C:\Users\analysis\tampered.ps1",
    )
    .unwrap();
    assert_eq!(
        property(&tampered, "Status"),
        &Value::String("HashMismatch".into())
    );
}

#[test]
fn models_authenticode_unsigned_unsupported_missing_and_content_inputs() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    host.add_virtual_file(r"C:\Users\analysis\unsigned.ps1", b"Write-Output safe")
        .unwrap();
    let unsigned = run(
        &mut emulator,
        &mut host,
        r"Get-AuthenticodeSignature C:\Users\analysis\unsigned.ps1",
    )
    .unwrap();
    assert_eq!(
        property(&unsigned, "Status"),
        &Value::String("NotSigned".into())
    );

    let missing = run(
        &mut emulator,
        &mut host,
        r"Get-AuthenticodeSignature C:\Users\analysis\missing.ps1",
    )
    .unwrap();
    assert_eq!(
        property(&missing, "Status"),
        &Value::String("UnknownError".into())
    );
    host.add_virtual_file(r"C:\Users\analysis\unsigned.txt", b"safe")
        .unwrap();
    let unsupported = run(
        &mut emulator,
        &mut host,
        r"Get-AuthenticodeSignature C:\Users\analysis\unsigned.txt",
    )
    .unwrap();
    assert_eq!(
        property(&unsupported, "Status"),
        &Value::String("NotSupportedFileFormat".into())
    );

    let encoded = base64::engine::general_purpose::STANDARD.encode(include_bytes!(
        "../../script-signature-inspector/tests/fixtures/valid-ascii.ps1"
    ));
    let content_signature = run(
        &mut emulator,
        &mut host,
        &format!(
            "Get-AuthenticodeSignature -Content ([Convert]::FromBase64String('{encoded}')) -SourcePathOrExtension '.ps1'"
        ),
    )
    .unwrap();
    assert_eq!(
        property(&content_signature, "Status"),
        &Value::String("Valid".into())
    );
}

#[test]
fn authenticode_signature_distinguishes_unreadable_files_from_missing() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = "/tmp/private.ps1";
    host.add_virtual_file(path, b"Write-Output safe").unwrap();
    host.set_virtual_file_mode(path, 0).unwrap();

    let signature = run(
        &mut emulator,
        &mut host,
        "Get-AuthenticodeSignature '/tmp/private.ps1'",
    )
    .unwrap();

    assert_eq!(
        property(&signature, "Status"),
        &Value::String("UnknownError".into())
    );
    assert_eq!(
        property(&signature, "StatusMessage"),
        &Value::String("Access is denied.".into())
    );
}

#[test]
fn process_argument_strings_keep_empty_quoted_arguments() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());

    run(
        &mut emulator,
        &mut host,
        r#"[Diagnostics.Process]::Start("cmd.exe", '/c "" x')"#,
    );
    run(
        &mut emulator,
        &mut host,
        r#"Start-Process cmd.exe -ArgumentList '/c "" y'"#,
    );

    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 2);
    assert_eq!(intents[0].args, ["/c", "", "x"]);
    assert_eq!(intents[1].args, ["/c", "", "y"]);
}

#[test]
fn process_launch_apis_include_the_current_directory() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    emulator.set_current_directory(r"C:\work");
    run(&mut emulator, &mut host, r#"cmd.exe /c "echo test""#);
    run(
        &mut emulator,
        &mut host,
        r"Start-Process cmd.exe -ArgumentList '/c echo test'",
    );
    run(
        &mut emulator,
        &mut host,
        r#"[Diagnostics.Process]::Start("cmd.exe", "/c echo test")"#,
    );
    let intents = host.take_process_intents();
    assert_eq!(intents.len(), 3);
    assert!(intents
        .iter()
        .all(|intent| intent.current_directory == r"c:\work"));
}
