use super::*;

fn make_test_zip(sizes: &[usize]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (index, size) in sizes.iter().copied().enumerate() {
        writer
            .start_file(
                format!("entry{index}.txt"),
                zip::write::FileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(&vec![b'a'; size]).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn zip_test_intent() -> ProcessIntent {
    ProcessIntent {
        program: "tar.exe".into(),
        args: ["-xf", r"C:\Temp\input.zip", "-C", r"C:\out"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        command_line: "tar -xf".into(),
        origin: "test".into(),
        depth: 1,
        stdin: Vec::new(),
        current_directory: r"C:\Temp".into(),
        causes: Vec::new(),
    }
}

#[test]
fn tar_and_cab_source_reads_enforce_shared_memory_budget() {
    let mut source = Runbox::default();
    source
        .host_mut()
        .add_virtual_file(r"C:\Temp\first", b"aa")
        .unwrap();
    source
        .host_mut()
        .add_virtual_file(r"C:\Temp\second", b"bb")
        .unwrap();
    let mut create = zip_test_intent();
    create.args = ["-cf", r"C:\Temp\staged.tar", "first", "second"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        source.process_request(create).unwrap().unwrap().exit_code,
        0
    );
    let tar = source
        .host()
        .virtual_file(r"C:\Temp\staged.tar")
        .unwrap()
        .to_vec();
    let mut count_limited = Runbox::new(AnalysisLimits {
        max_virtual_files: 1,
        ..AnalysisLimits::default()
    });
    count_limited
        .host_mut()
        .add_virtual_file(r"C:\Temp\input.zip", &tar)
        .unwrap();
    let result = count_limited
        .process_request(zip_test_intent())
        .unwrap()
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(count_limited.host().virtual_file(r"C:\out\first").is_none());
    let mut cab = b"CFX-CAB\0".to_vec();
    cab.extend_from_slice(&5_u32.to_le_bytes());
    cab.extend_from_slice(b"first");
    cab.extend_from_slice(b"aaaa");
    for (archive, first_content) in [(tar, b"aa".as_slice()), (cab, b"aaaa".as_slice())] {
        let budget = archive.len() * 2 + 4;
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(budget),
            max_trace_events: 0,
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\Temp\input.zip", &archive)
            .unwrap();
        let reservation = runbox
            .host()
            .memory_budget()
            .unwrap()
            .reserve(budget - 3)
            .unwrap();
        assert!(matches!(
            runbox.process_request(zip_test_intent()),
            Err(emulator_core::HostError::MemoryLimit)
        ));
        assert!(runbox.host().snapshot().limits_reached > 0);
        assert!(runbox.host().virtual_file(r"C:\out\first").is_none());
        assert_eq!(runbox.host().memory_budget().unwrap().used(), budget - 3);
        drop(reservation);
        let result = runbox.process_request(zip_test_intent()).unwrap().unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            runbox.host().virtual_file(r"C:\out\first"),
            Some(first_content)
        );
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn archive_utility_input_and_extracted_files_share_memory_budget() {
    let mut cab = b"CFX-CAB\0".to_vec();
    cab.extend_from_slice(&5_u32.to_le_bytes());
    cab.extend_from_slice(b"first");
    cab.extend_from_slice(b"aaaa");
    for (archive, output, size) in [
        (make_test_zip(&[5_000]), r"C:\out\entry0.txt", 5_000),
        (cab, r"C:\out\first", 4),
    ] {
        for scheduled in [false, true] {
            for enough in [false, true] {
                let mut runbox = Runbox::new(AnalysisLimits {
                    max_accounted_memory_bytes: Some(archive.len() + size - usize::from(!enough)),
                    ..AnalysisLimits::default()
                });
                runbox
                    .host_mut()
                    .add_virtual_file(r"C:\Temp\input.zip", &archive)
                    .unwrap();
                let intent = zip_test_intent();
                let result = if scheduled {
                    runbox.process_intent(intent).unwrap();
                    runbox
                        .run_next_process_slice()
                        .unwrap()
                        .unwrap()
                        .result
                        .unwrap()
                } else {
                    runbox.process_request(intent).unwrap().unwrap()
                };
                assert_eq!(result.exit_code == 0, enough);
                if enough {
                    assert_eq!(
                        runbox.host().virtual_file(output),
                        Some(vec![b'a'; size].as_slice())
                    );
                } else {
                    assert!(runbox.host().snapshot().limits_reached > 0);
                    assert!(runbox.host().virtual_file(output).is_none());
                }
                assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
            }
        }
    }
}

#[test]
fn zip_utility_staging_enforces_shared_and_file_budgets() {
    for (mut limits, sizes, held) in [
        (
            AnalysisLimits {
                max_total_virtual_file_bytes: 4096,
                ..AnalysisLimits::default()
            },
            vec![1, 6000],
            0,
        ),
        (
            AnalysisLimits {
                max_virtual_files: 2,
                ..AnalysisLimits::default()
            },
            vec![1, 1, 1],
            0,
        ),
        (
            AnalysisLimits {
                max_accounted_memory_bytes: Some(1000),
                ..AnalysisLimits::default()
            },
            vec![500, 500],
            1,
        ),
    ] {
        limits.max_trace_events = 0;
        for scheduled in [false, true] {
            let archive = make_test_zip(&sizes);
            if held != 0 {
                limits.max_accounted_memory_bytes = Some(1_000 + archive.len());
                assert!(archive.len() * 2 < 1_000 + archive.len() - held);
            }
            let mut runbox = Runbox::new(limits.clone());
            runbox
                .host_mut()
                .add_virtual_file(r"C:\Temp\input.zip", &archive)
                .unwrap();
            let reservation = runbox
                .host()
                .memory_budget()
                .unwrap()
                .reserve(held)
                .unwrap();
            let intent = zip_test_intent();
            let result = if scheduled {
                runbox.process_intent(intent).unwrap();
                runbox
                    .run_next_process_slice()
                    .unwrap()
                    .unwrap()
                    .result
                    .unwrap()
            } else {
                runbox.process_request(intent).unwrap().unwrap()
            };
            assert_ne!(result.exit_code, 0);
            assert!(runbox.host().snapshot().limits_reached > 0);
            assert!(runbox.host().virtual_file(r"C:\out\entry0.txt").is_none());
            assert_eq!(runbox.host().memory_budget().unwrap().used(), held);
            drop(reservation);
        }
    }
    let archive = make_test_zip(&[500, 500]);
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(1_000 + archive.len()),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\input.zip", &archive)
        .unwrap();
    let result = runbox.process_request(zip_test_intent()).unwrap().unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\entry0.txt"),
        Some(vec![b'a'; 500].as_slice())
    );
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\entry1.txt"),
        Some(vec![b'a'; 500].as_slice())
    );
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn powershell_zip_staging_uses_runbox_shared_memory_budget() {
    let mut runbox = Runbox::new(AnalysisLimits {
        max_accounted_memory_bytes: Some(4096),
        ..AnalysisLimits::default()
    });
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\file.txt", &vec![b'a'; 2000])
        .unwrap();
    runbox
        .emulate(RunboxInput::PowerShellScript(
            r"Compress-Archive -Path 'C:\Temp\file.txt' -DestinationPath 'C:\Temp\archive.zip'"
                .into(),
        ))
        .unwrap();
    assert!(
        runbox
            .host()
            .virtual_file(r"C:\Temp\archive.zip")
            .unwrap()
            .len()
            * 2
            < 4096 - 2100
    );
    let reservation = runbox
        .host()
        .memory_budget()
        .unwrap()
        .reserve(2100)
        .unwrap();
    let extraction = r"Expand-Archive -Path 'C:\Temp\archive.zip' -DestinationPath 'C:\out'";
    runbox
        .emulate(RunboxInput::PowerShellScript(extraction.into()))
        .unwrap();
    assert!(runbox.host().virtual_file(r"C:\out\file.txt").is_none());
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 2100);
    drop(reservation);
    runbox
        .emulate(RunboxInput::PowerShellScript(extraction.into()))
        .unwrap();
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\file.txt"),
        Some(vec![b'a'; 2000].as_slice())
    );
    assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
}

#[test]
fn makecab_and_expand_round_trip_virtual_files() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\source.txt",
            b"cabinet-safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "makecab.exe C:\Temp\source.txt C:\Temp\source.cab && expand.exe C:\Temp\source.cab C:\Extracted""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\extracted\source.txt")
            && file.text.as_deref() == Some("cabinet-safe")
    }));
    assert!(result
        .snapshot
        .artifacts
        .iter()
        .any(|artifact| artifact.name == "makecab-output.cab"));
}

#[test]
fn extrac32_extracts_modeled_cabinets() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\source.txt",
            b"extrac-safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "makecab.exe C:\Temp\source.txt C:\Temp\source.cab && extrac32.exe /Y /L C:\ExtracOut C:\Temp\source.cab""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\extracout\source.txt") && file.text.as_deref() == Some("extrac-safe")
    }));
}

#[test]
fn windows_zip_entry_paths_validate_parent_components() {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("dir/..", b"unsafe".as_slice()),
        ("sibling../file.txt", b"safe".as_slice()),
    ] {
        writer
            .start_file(name, zip::write::FileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .add_virtual_file(r"C:\Temp\input.zip", &writer.finish().unwrap().into_inner())
        .unwrap();
    let result = runbox.process_request(zip_test_intent()).unwrap().unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(runbox.host().virtual_file(r"C:\out").is_none());
    assert!(runbox
        .host()
        .snapshot()
        .warnings
        .iter()
        .any(|warning| warning.contains("dir/..")));
    assert_eq!(
        runbox.host().virtual_file(r"C:\out\sibling..\file.txt"),
        Some(&b"safe"[..])
    );
}

#[test]
fn posix_zip_extraction_preserves_backslashes_and_rejects_parent_entries() {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("one\\part.txt", b"safe".as_slice()),
        ("../escape.txt", b"unsafe".as_slice()),
    ] {
        writer
            .start_file(name, zip::write::FileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .add_virtual_file("/tmp/input.zip", &writer.finish().unwrap().into_inner())
        .unwrap();
    let result = runbox
        .process_request(ProcessIntent {
            program: "tar".into(),
            args: ["-xf", "input.zip", "-C", "out"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command_line: "tar".into(),
            origin: "test".into(),
            depth: 1,
            stdin: Vec::new(),
            current_directory: "/tmp".into(),
            causes: Vec::new(),
        })
        .unwrap()
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        runbox.host().virtual_file("/tmp/out/one\\part.txt"),
        Some(&b"safe"[..])
    );
    assert!(runbox.host().virtual_file("/tmp/escape.txt").is_none());
}

#[test]
fn posix_tar_round_trip_preserves_working_directory_and_backslashes() {
    for mut profile in [RunboxProfile::linux(), RunboxProfile::macos()] {
        profile.limits.max_trace_events = 0;
        let mut runbox = Runbox::from_profile(profile);
        runbox
            .host_mut()
            .add_virtual_file("/tmp/space dir/one\\part.txt", b"payload")
            .unwrap();
        for args in [
            vec!["-cf", "test.tar", "space dir/one\\part.txt"],
            vec!["-xf", "test.tar", "-C", "out"],
        ] {
            let result = runbox
                .process_request(ProcessIntent {
                    program: "tar".into(),
                    args: args.into_iter().map(str::to_owned).collect(),
                    command_line: "tar".into(),
                    origin: "test".into(),
                    depth: 1,
                    stdin: Vec::new(),
                    current_directory: "/tmp".into(),
                    causes: Vec::new(),
                })
                .unwrap()
                .unwrap();
            assert_eq!(result.exit_code, 0);
        }
        assert_eq!(
            runbox.host().virtual_file("/tmp/out/one\\part.txt"),
            Some(&b"payload"[..])
        );
    }
}

#[test]
fn tar_create_and_extract_round_trip_virtual_files() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\tar-source.txt",
            b"tar-safe",
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "tar.exe -cf C:\Temp\safe.tar C:\Temp\tar-source.txt && tar.exe -xf C:\Temp\safe.tar -C C:\TarOut""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.virtual_files.iter().any(|file| {
        file.path.ends_with(r"\tarout\tar-source.txt") && file.text.as_deref() == Some("tar-safe")
    }));
}

#[test]
fn archive_extraction_inspects_binary_entries_and_records_provenance() {
    let mut runbox = Runbox::default();
    runbox
        .host_mut()
        .write_file(
            r"C:\Temp\payload.exe",
            &minimal_elf64(),
            false,
            Engine::Runbox,
            0,
        )
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::RawCommand(
            r#"cmd.exe /c "tar.exe -cf C:\Temp\payload.tar C:\Temp\payload.exe && tar.exe -xf C:\Temp\payload.tar -C C:\Extracted""#
                .into(),
        ))
        .unwrap();

    assert!(result.snapshot.binary_inspections.iter().any(|record| {
        record
            .sources
            .iter()
            .any(|source| source.name.ends_with(r"\extracted\payload.exe"))
    }));
    assert!(result
        .snapshot
        .causal_edges
        .iter()
        .any(|edge| edge.relation == CausalRelation::Extracted));
}

#[test]
fn gzip_pipeline_executes_decompressed_shell_stdin() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"echo gzip-stage\n").unwrap();
    let compressed = encoder.finish().unwrap();
    let mut runbox = Runbox::new_linux(AnalysisLimits::default());
    runbox
        .host_mut()
        .write_file("/tmp/stage.gz", &compressed, false, Engine::Runbox, 0)
        .unwrap();

    let result = runbox
        .emulate(RunboxInput::LinuxShellScript(
            "cat /tmp/stage.gz | gzip -dc | zsh".into(),
        ))
        .unwrap();

    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Output && event.message == "gzip-stage"));
    assert!(result
        .snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::Decode && event.message.contains("GZip")));
}

#[test]
fn makecab_input_and_output_share_memory_budget() {
    let total = 4 + b"CFX-CAB\0".len() + 4 + "first".len() + 4;
    for (scheduled, enough, existing) in [
        (false, false, false),
        (true, false, true),
        (false, true, false),
        (true, true, false),
    ] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(total - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\first", b"data")
            .unwrap();
        if existing {
            runbox
                .host_mut()
                .add_virtual_file(r"C:\out.cab", b"old")
                .unwrap();
        }
        let intent = ProcessIntent {
            program: "makecab.exe".into(),
            args: vec![r"C:\first".into(), r"C:\out.cab".into()],
            command_line: "makecab memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .map(|record| record.and_then(|record| record.result))
                .map_err(|error| {
                    matches!(
                        error,
                        RunboxError::Host(emulator_core::HostError::MemoryLimit)
                    )
                })
        } else {
            runbox
                .process_request(intent)
                .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
        };
        if enough {
            assert_eq!(result.unwrap().unwrap().exit_code, 0);
            assert_eq!(
                runbox.host().virtual_file(r"C:\out.cab"),
                Some(b"CFX-CAB\0\x05\0\0\0firstdata".as_slice())
            );
        } else {
            assert!(matches!(result, Err(true)));
            assert!(runbox.host().snapshot().limits_reached > 0);
            assert_eq!(
                runbox.host().virtual_file(r"C:\out.cab"),
                existing.then_some(b"old".as_slice())
            );
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn archive_utilities_propagate_source_read_memory_errors() {
    for (program, args) in [
        ("makecab.exe", vec![r"C:\input"]),
        ("expand.exe", vec![r"C:\input"]),
        ("extrac32.exe", vec![r"C:\input"]),
        ("tar.exe", vec!["-xf", r"C:\input"]),
    ] {
        for scheduled in [false, true] {
            let mut runbox = Runbox::new(AnalysisLimits {
                max_accounted_memory_bytes: Some(3),
                ..AnalysisLimits::default()
            });
            runbox
                .host_mut()
                .add_virtual_file(r"C:\input", b"data")
                .unwrap();
            let intent = ProcessIntent {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                command_line: "archive source memory test".into(),
                origin: "test".into(),
                depth: 0,
                stdin: Vec::new(),
                current_directory: r"C:\".into(),
                causes: Vec::new(),
            };
            if scheduled {
                runbox.process_intent(intent.clone()).unwrap();
                assert!(
                    matches!(
                        runbox.run_next_process_slice(),
                        Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
                    ),
                    "{program}"
                );
            } else {
                assert!(
                    matches!(
                        runbox.process_request(intent.clone()),
                        Err(emulator_core::HostError::MemoryLimit)
                    ),
                    "{program}"
                );
            }
            let mut missing = Runbox::new(AnalysisLimits::default());
            let result = missing.process_request(intent).unwrap().unwrap();
            assert_ne!(result.exit_code, 0, "{program}");
        }
    }
}

#[test]
fn tar_creation_staging_respects_memory_budget() {
    for (size, output_len, high_water, scheduled, enough) in [
        (1, 2_048, 2_048, false, false),
        (1, 2_048, 2_048, true, true),
        (2_000, 3_584, 4_560, false, false),
        (2_000, 3_584, 4_560, true, true),
    ] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(high_water - usize::from(!enough)),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\first", &vec![b'a'; size])
            .unwrap();
        let intent = ProcessIntent {
            program: "tar.exe".into(),
            args: ["-cf", r"C:\out.tar", r"C:\first"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command_line: "tar staging memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        let result = if scheduled {
            runbox.process_intent(intent).unwrap();
            runbox
                .run_next_process_slice()
                .map(|record| record.and_then(|record| record.result))
                .map_err(|error| {
                    matches!(
                        error,
                        RunboxError::Host(emulator_core::HostError::MemoryLimit)
                    )
                })
        } else {
            runbox
                .process_request(intent)
                .map_err(|error| matches!(error, emulator_core::HostError::MemoryLimit))
        };
        if enough {
            assert_eq!(result.unwrap().unwrap().exit_code, 0);
            assert_eq!(
                runbox.host().virtual_file(r"C:\out.tar").unwrap().len(),
                output_len
            );
        } else {
            assert!(matches!(result, Err(true)));
            assert!(runbox.host().snapshot().limits_reached > 0);
            assert!(runbox.host().virtual_file(r"C:\out.tar").is_none());
        }
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}

#[test]
fn tar_creation_propagates_source_read_memory_errors_without_partial_output() {
    for (scheduled, existing) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut runbox = Runbox::new(AnalysisLimits {
            max_accounted_memory_bytes: Some(5_120),
            ..AnalysisLimits::default()
        });
        runbox
            .host_mut()
            .add_virtual_file(r"C:\first", b"a")
            .unwrap();
        runbox
            .host_mut()
            .add_virtual_file(r"C:\second", &vec![b'a'; 6_000])
            .unwrap();
        if existing {
            runbox
                .host_mut()
                .add_virtual_file(r"C:\out.tar", b"existing")
                .unwrap();
        }
        let intent = ProcessIntent {
            program: "tar.exe".into(),
            args: ["-cf", r"C:\out.tar", r"C:\first", r"C:\second"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            command_line: "tar source memory test".into(),
            origin: "test".into(),
            depth: 0,
            stdin: Vec::new(),
            current_directory: r"C:\".into(),
            causes: Vec::new(),
        };
        if scheduled {
            runbox.process_intent(intent).unwrap();
            assert!(matches!(
                runbox.run_next_process_slice(),
                Err(RunboxError::Host(emulator_core::HostError::MemoryLimit))
            ));
        } else {
            assert!(matches!(
                runbox.process_request(intent),
                Err(emulator_core::HostError::MemoryLimit)
            ));
        }
        assert_eq!(
            runbox.host().virtual_file(r"C:\out.tar"),
            existing.then_some(b"existing".as_slice())
        );
        assert_eq!(runbox.host().memory_budget().unwrap().used(), 0);
    }
}
