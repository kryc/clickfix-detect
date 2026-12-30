use super::*;

#[test]
fn host_trait_named_stream_operations_reach_virtual_host() {
    let mut runbox = Runbox::default();
    runbox.host_mut().add_virtual_file(r"C:\file", b"").unwrap();
    let host: &mut dyn Host = &mut runbox;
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
    let used = host.memory_budget().unwrap().used();
    let (bytes, reservation) = host
        .read_alternate_stream_reserved(r"C:\file", "name", 0)
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"value");
    assert_eq!(host.memory_budget().unwrap().used(), used + 5);
    drop((bytes, reservation));
    assert_eq!(host.memory_budget().unwrap().used(), used);
    assert!(host
        .remove_alternate_stream(r"C:\file", "name", Engine::Runbox, 0)
        .unwrap());
}

#[test]
fn powershell_get_content_reads_named_stream_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"default")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"stream value", Engine::Runbox, 0)
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Write-Output (Get-Content 'C:\file' -Stream name -Raw)".into(),
        ))
        .unwrap();
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output
            && event
                .data
                .get("value")
                .is_some_and(|value| value == "stream value")
    }));
    assert!(!result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output
            && event
                .data
                .get("value")
                .is_some_and(|value| value == "default")
    }));
}

#[test]
fn powershell_content_writes_named_stream_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"default")
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Set-Content 'C:\file' -Stream data -Value first -NoNewline; Add-Content 'C:\file' -Stream data -Value second -NoNewline".into(),
        ))
        .unwrap();
    let file = result
        .snapshot
        .virtual_files
        .iter()
        .find(|file| file.path == r"c:\file")
        .unwrap();
    assert_eq!(file.alternate_streams.len(), 1);
    assert_eq!(
        runbox
            .host()
            .artifact_content(file.alternate_streams[0].artifact_id)
            .unwrap(),
        Some(b"firstsecond".to_vec())
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\file"),
        Some(&b"default"[..])
    );
}

#[test]
fn powershell_remove_item_removes_stream_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"base")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Remove-Item 'C:\file' -Stream name".into(),
        ))
        .unwrap();
    let file = result
        .snapshot
        .virtual_files
        .iter()
        .find(|file| file.path == r"c:\file")
        .unwrap();
    assert!(file.alternate_streams.is_empty());
    assert_eq!(runbox.host().virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"value".to_vec())
    );
}

#[test]
fn powershell_clear_content_clears_stream_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"base")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Clear-Content 'C:\file' -Stream name".into(),
        ))
        .unwrap();
    let file = result
        .snapshot
        .virtual_files
        .iter()
        .find(|file| file.path == r"c:\file")
        .unwrap();
    assert_eq!(file.alternate_streams[0].size, 0);
    assert_eq!(runbox.host().virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"value".to_vec())
    );
}

#[test]
fn powershell_get_item_stream_lists_metadata_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"base")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Write-Output (Get-Item 'C:\file' -Stream name).Stream".into(),
        ))
        .unwrap();
    assert!(result.snapshot.trace.iter().any(|event| {
        event.kind == EventKind::Output
            && event.data.get("value").is_some_and(|value| value == "name")
    }));
}

#[test]
fn powershell_default_stream_selector_writes_default_content_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"before")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"kept", Engine::Runbox, 0)
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Set-Content 'C:\file' -Stream ':$DATA' -Value after -NoNewline".into(),
        ))
        .unwrap();
    assert_eq!(runbox.host().virtual_file(r"C:\file"), Some(&b"after"[..]));
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\file", "name")
            .unwrap(),
        Some(b"kept".to_vec())
    );
}

#[test]
fn cmd_type_reads_named_stream_paths_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"base")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"stream", Engine::Runbox, 0)
        .unwrap();
    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r"cmd.exe /c type C:\file:name:$DATA".into(),
        ))
        .unwrap();
    assert!(
        result.snapshot.trace.iter().any(|event| {
            event.kind == EventKind::Output
                && (event
                    .data
                    .get("stdout")
                    .is_some_and(|text| text.contains("stream"))
                    || event
                        .data
                        .get("text")
                        .is_some_and(|text| text.contains("stream"))
                    || event.message.contains("stream"))
        }),
        "{:?}",
        result.snapshot.trace
    );
}

#[test]
fn cmd_redirection_writes_named_stream_paths_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"base")
        .unwrap();
    runbox
        .emulate(RunboxInput::RawCommand(
            r"cmd.exe /c echo left>C:\file:name & echo right>>C:\file:name".into(),
        ))
        .unwrap();
    assert_eq!(runbox.host().virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\file", "name")
            .unwrap(),
        Some(b"left\r\nright\r\n".to_vec())
    );
}

#[test]
fn cmd_del_named_stream_path_preserves_owner_through_runbox() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\file", b"base")
        .unwrap();
    runbox
        .host_mut()
        .set_alternate_stream(r"C:\file", "name", b"value", Engine::Runbox, 0)
        .unwrap();
    runbox
        .emulate(RunboxInput::RawCommand(
            r"cmd.exe /c del C:\file:name".into(),
        ))
        .unwrap();
    assert_eq!(runbox.host().virtual_file(r"C:\file"), Some(&b"base"[..]));
    assert_eq!(
        runbox
            .host_mut()
            .read_alternate_stream(r"C:\file", "name")
            .unwrap(),
        None
    );
    assert_eq!(
        runbox.host().artifact_content(1).unwrap(),
        Some(b"value".to_vec())
    );
}
