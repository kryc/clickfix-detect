use super::*;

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
fn direct_virtual_paths_exclude_descendants_and_sibling_prefixes() {
    for (platform, tree, direct, nested, sibling, child) in [
        (
            HostPlatform::Linux,
            "/tmp/tree",
            "/tmp/tree/a",
            "/tmp/tree/child/b",
            "/tmp/tree-sibling/c",
            "/tmp/tree/child",
        ),
        (
            HostPlatform::MacOs,
            "/tmp/tree",
            "/tmp/tree/a",
            "/tmp/tree/child/b",
            "/tmp/tree-sibling/c",
            "/tmp/tree/child",
        ),
        (
            HostPlatform::Windows,
            r"C:\tree",
            r"C:\tree\a",
            r"C:\tree\child\b",
            r"C:\tree-sibling\c",
            r"c:\tree\child",
        ),
    ] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        for path in [direct, nested, sibling] {
            host.add_virtual_file(path, b"").unwrap();
        }
        let direct = host.normalize_path(direct);
        assert_eq!(
            host.direct_virtual_file_paths(tree).collect::<Vec<_>>(),
            [direct.as_str()]
        );
        assert_eq!(
            host.direct_virtual_directory_paths(tree)
                .collect::<Vec<_>>(),
            [child]
        );
    }

    let mut host = VirtualHost::linux(AnalysisLimits::default());
    for path in ["a", "child/b", "../sibling", "/absolute"] {
        host.add_virtual_file(path, b"").unwrap();
    }
    assert_eq!(
        host.direct_virtual_file_paths(".").collect::<Vec<_>>(),
        ["a"]
    );
    assert_eq!(
        host.direct_virtual_directory_paths(".").collect::<Vec<_>>(),
        ["child"]
    );
}

#[test]
fn direct_virtual_paths_keep_neighbors_after_skipping_large_subtrees() {
    for (platform, root, separator) in [
        (HostPlatform::Linux, "/tmp/tree", '/'),
        (HostPlatform::Windows, r"C:\tree", '\\'),
    ] {
        let mut host = VirtualHost::with_platform(AnalysisLimits::default(), platform);
        for index in 0..40 {
            host.add_virtual_file(&format!("{root}{separator}child{separator}{index:02}"), b"")
                .unwrap();
        }
        for name in ["child!", "child-", "child.", "child0", "child]", "childé"] {
            host.add_virtual_file(&format!("{root}{separator}{name}"), b"")
                .unwrap();
        }
        let mut expected = ["child!", "child-", "child.", "child0", "child]", "childé"]
            .into_iter()
            .map(|name| host.normalize_path(&format!("{root}{separator}{name}")))
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(
            host.direct_virtual_file_paths(root).collect::<Vec<_>>(),
            expected.iter().map(String::as_str).collect::<Vec<_>>()
        );
        assert_eq!(
            host.direct_virtual_directory_paths(root)
                .collect::<Vec<_>>(),
            [host.normalize_path(&format!("{root}{separator}child"))]
        );
    }
}

#[test]
fn direct_virtual_paths_keep_direct_children_after_scattered_subtrees() {
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    for index in 0..140 {
        host.add_virtual_file(&format!("/tmp/tree/{index:03}/file"), b"")
            .unwrap();
    }
    host.add_virtual_file("/tmp/tree/last", b"").unwrap();
    host.add_virtual_file("/tmp/tree/last-child/file", b"")
        .unwrap();
    assert_eq!(
        host.direct_virtual_file_paths("/tmp/tree")
            .collect::<Vec<_>>(),
        ["/tmp/tree/last"]
    );
    assert_eq!(
        host.direct_virtual_directory_paths("/tmp/tree").count(),
        141
    );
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
fn windows_absolute_paths_resolve_dot_components_and_preserve_spelling() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"C:\Temp\Folder").unwrap();
    host.write_file(
        r"C:\Temp\Folder\..\Note.txt",
        b"data",
        false,
        Engine::Runbox,
        0,
    )
    .unwrap();
    assert_eq!(host.virtual_file(r"c:\temp\note.txt"), Some(&b"data"[..]));
    assert_eq!(
        host.virtual_file_display_path(r"C:\TEMP\.\note.txt"),
        Some(r"C:\Temp\Note.txt")
    );
    assert_eq!(
        host.try_read_file(r"C:\Temp\Folder\..\Note.txt", Engine::Runbox, 0)
            .unwrap(),
        Some(b"data".to_vec())
    );
    assert_eq!(
        normalize_windows_path(r"C:\..\Temp\.\Folder\"),
        r"c:\temp\folder\"
    );
    assert_eq!(
        normalize_windows_path(r"C:\Temp\name..txt"),
        r"c:\temp\name..txt"
    );
    assert_eq!(normalize_windows_path(r"..\Relative"), r"..\relative");
    assert_eq!(
        normalize_windows_path(r"C:Relative\..\File"),
        r"c:relative\..\file"
    );
}

#[test]
fn windows_unc_paths_preserve_share_roots_and_are_distinct_from_rooted_paths() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"\\Server\Share\Folder")
        .unwrap();
    host.add_virtual_file(r"\\server\share\Folder\..\Note.txt", b"unc")
        .unwrap();
    host.add_virtual_file(r"\server\share\Note.txt", b"rooted")
        .unwrap();

    assert_eq!(
        host.virtual_file(r"\\SERVER\SHARE\Note.txt"),
        Some(&b"unc"[..])
    );
    assert_eq!(
        host.virtual_file(r"\server\share\Note.txt"),
        Some(&b"rooted"[..])
    );
    assert_eq!(
        host.virtual_file_display_path(r"\\server\share\NOTE.TXT"),
        Some(r"\\Server\Share\Note.txt")
    );
    assert_eq!(
        normalize_windows_path(r"\\Server\Share\..\..\Folder\.\File"),
        r"\\server\share\folder\file"
    );
}

#[test]
fn windows_unc_share_root_accepts_a_trailing_separator() {
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.add_virtual_directory(r"\\Server\Share").unwrap();

    assert_eq!(
        host.virtual_directory_display_path(r"\\server\share\"),
        Some(r"\\Server\Share")
    );
    assert_eq!(
        normalize_windows_path(r"\\server\share\folder\..\"),
        r"\\server\share"
    );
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
