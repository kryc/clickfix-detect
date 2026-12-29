use emulator_core::{AnalysisLimits, EventKind, NetworkResponse, VirtualHost};
use powershell_emulator::PowerShellEmulator;
use std::collections::BTreeMap;

fn emulate(script: &str) -> (Vec<String>, VirtualHost) {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    let result = emulator.emulate(script, &mut host, 0).unwrap();
    (result.stdout, host)
}

#[test]
fn pipeline_collection_cmdlets_transform_objects() {
    let (stdout, _) = emulate(
        r#"
        $csv = "Name,Value`nbeta,2`nalpha,1`nalpha,1"
        $rows = $(ConvertFrom-Csv $csv)
        $rows |
            Sort-Object Name -Unique |
            ForEach-Object { Write-Output "$($_.Name)=$($_.Value)" }
        "first`nsecond-123`nthird-456" |
            Select-String -Pattern "[0-9]+" |
            Select-Object -ExpandProperty Line |
            ForEach-Object { Write-Output $_ }
        "#,
    );

    assert_eq!(stdout, ["alpha=1", "beta=2", "second-123", "third-456"]);
}

#[test]
fn file_pipeline_cmdlets_report_unreadable_and_missing_input() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::linux(AnalysisLimits::default());
    let path = r"c:\users\analysis\private.csv";
    host.add_virtual_file(path, b"name\nvalue\n").unwrap();
    host.set_virtual_file_mode(path, 0).unwrap();
    for (command, name) in [
        (
            r#"Import-Csv -Path "c:\users\analysis\private.csv""#,
            "Import-Csv",
        ),
        (
            r#"Format-Hex -Path "c:\users\analysis\private.csv""#,
            "Format-Hex",
        ),
        (
            r#"Select-String -Path "c:\users\analysis\private.csv" -Pattern "value""#,
            "Select-String",
        ),
    ] {
        emulator.emulate(command, &mut host, 0).unwrap();
        let errors = emulator.drain_stderr();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains(name));
        assert!(errors[0].contains("access denied"));
    }
    emulator
        .emulate(
            r#"Import-Csv -Path "c:\users\analysis\missing.csv""#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(emulator.drain_stderr()[0].contains("not found"));
    let result = emulator
        .emulate(
            r#"try { Select-String -Path "c:\users\analysis\private.csv" -Pattern value -ErrorAction Stop } catch { Write-Output "caught" }"#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout.last().map(String::as_str), Some("caught"));

    host.set_virtual_file_mode(path, 0o400).unwrap();
    let result = PowerShellEmulator::new()
        .emulate(
            r#"Select-String -Path "c:\users\analysis\private.csv" -Pattern value"#,
            &mut host,
            0,
        )
        .unwrap();
    assert!(matches!(
        result.last_value,
        Some(powershell_emulator::Value::Array(values)) if values.len() == 1
    ));
}

#[test]
fn where_object_matches_properties_with_case_and_regex_options() {
    let (stdout, _) = emulate(
        r#"
        $rows = $(ConvertFrom-Csv "Name`nAlpha`nalpha`nbeta")
        $rows | Where-Object Name -like 'a*' | ForEach-Object { $_.Name }
        $rows | Where-Object Name -clike 'a*' | ForEach-Object { $_.Name }
        $rows | Where-Object Name -match '^B' | ForEach-Object { $_.Name }
        "#,
    );
    assert_eq!(stdout, ["Alpha", "alpha", "alpha", "beta"]);
}

#[test]
fn sort_object_orders_numbers_numerically() {
    let (stdout, _) = emulate(
        r"
        $ascending = 10, 2, 9 | Sort-Object
        $descending = 10, 2, 9, 2.5 | Sort-Object -Descending
        $unique = 10, 2, 10, 9, 2 | Sort-Object -Unique
        $text = 'b', 'B', 'a' | Sort-Object -Unique
        $items = @(@{ n = 10 }, @{ n = 9 })
        $rows = $items | Sort-Object n | ForEach-Object { $_.n }
        Write-Output ($ascending -join ',')
        Write-Output ($descending -join ',')
        Write-Output ($unique -join ',')
        Write-Output ($text -join ',')
        Write-Output ($rows -join ',')
        ",
    );

    assert_eq!(stdout, ["2,9,10", "10,9,2.5,2", "2,9,10", "a,b", "9,10"]);
}

#[test]
fn com_objects_use_virtual_effects_and_blocked_networking() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.set_default_network_response_text("fixture body");

    let result = emulator
        .emulate(
            r#"
            $http = New-Object -ComObject MSXML2.XMLHTTP
            $http.Open("GET", "https://example.invalid/com", $false)
            $http.Send()
            $stream = New-Object -ComObject ADODB.Stream
            $stream.Open()
            $stream.WriteText($http.ResponseText)
            $stream.SaveToFile("C:\Temp\com.txt", 2)
            Write-Output (Get-Content -Raw "C:\Temp\com.txt")
            "#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["fixture body"]);
    let snapshot = host.snapshot();
    assert!(snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::NetworkIntent));
    assert_eq!(
        snapshot.virtual_files[0].text.as_deref(),
        Some("fixture body")
    );
}

#[test]
fn security_cmdlets_are_observable_but_not_applied() {
    let (_, host) = emulate(
        r#"
        Set-MpPreference -DisableRealtimeMonitoring $true
        Set-ExecutionPolicy Bypass
        $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-c echo safe"
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        Register-ScheduledTask -TaskName "SafeFixture" -Action $action -Trigger $trigger
        New-NetFirewallRule -DisplayName "SafeFixture" -Action Allow
        "#,
    );

    let snapshot = host.snapshot();
    assert!(snapshot.unsupported_operations >= 2);
    assert!(snapshot
        .trace
        .iter()
        .any(|event| event.kind == EventKind::RegistryWrite));
}

#[test]
fn recon_cmdlets_return_deterministic_objects() {
    let (stdout, _) = emulate(
        r#"
        $computer = Get-ComputerInfo
        $os = Get-CimInstance Win32_OperatingSystem
        $drive = Get-PSDrive | Where-Object { $_.Name -eq "C" }
        Write-Output "$($computer.CsName):$($os.OSArchitecture):$($drive.Name)"
        "#,
    );

    assert_eq!(stdout, ["ANALYSIS-HOST:64-bit:C"]);
}

#[test]
fn web_sessions_preserve_synthetic_cookies() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.register_network_response(
        "GET",
        "https://example.invalid/one",
        NetworkResponse {
            status: 200,
            headers: BTreeMap::from([("Set-Cookie".into(), "session=safe".into())]),
            body: b"first".to_vec(),
        },
    );
    host.register_network_response(
        "POST",
        "https://example.invalid/two",
        NetworkResponse::text("second"),
    );

    let result = emulator
        .emulate(
            r#"
            $one = Invoke-WebRequest -Uri "https://example.invalid/one" -SessionVariable web
            $two = Invoke-WebRequest -Uri "https://example.invalid/two" -Method POST -WebSession $web -Body "safe"
            Write-Output "$($one.Content):$($two.Content):$($web.Cookie)"
            "#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(result.stdout, ["first:second:session=safe"]);
    assert!(host.snapshot().trace.iter().any(|event| {
        event.kind == EventKind::NetworkIntent
            && event
                .data
                .get("request_body_bytes")
                .is_some_and(|value| value == "4")
            && event
                .data
                .get("request_headers")
                .is_some_and(|value| value == "1")
    }));
}

#[test]
fn bits_http_error_does_not_transfer_an_error_page() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.register_network_response(
        "GET",
        "https://example.invalid/missing",
        NetworkResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: b"not found".to_vec(),
        },
    );
    let result = emulator
        .emulate(
            r"
            $job = Start-BitsTransfer -Source 'https://example.invalid/missing' -Destination 'C:\Temp\missing' -Asynchronous
            Write-Output $job.JobState
            Write-Output $job.FilesTransferred
            ",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["Error", "0"]);
    assert!(host.virtual_file(r"C:\Temp\missing").is_none());
    emulator.drain_stdout();
    let result = emulator
        .emulate(
            "try { Start-BitsTransfer -Source 'https://example.invalid/missing' -ErrorAction Stop } catch { Write-Output 'caught' }",
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(result.stdout, ["caught"]);
}

#[test]
fn bits_file_count_distinguishes_unavailable_and_empty_responses() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    host.register_network_response(
        "GET",
        "https://example.invalid/empty",
        NetworkResponse::text(""),
    );
    let result = emulator
        .emulate(
            r#"
            $failed = Start-BitsTransfer -Source 'https://example.invalid/missing' -Asynchronous
            $empty = Start-BitsTransfer -Source 'https://example.invalid/empty' -Asynchronous
            Write-Output "$($failed.JobState):$($failed.FilesTransferred)"
            Write-Output "$($empty.JobState):$($empty.FilesTransferred)"
            Suspend-BitsTransfer -BitsJob $empty
            Resume-BitsTransfer -BitsJob $empty
            $resumed = Get-BitsTransfer -Name $empty.DisplayName
            Write-Output "$($resumed.JobState):$($resumed.FilesTransferred)"
            "#,
            &mut host,
            0,
        )
        .unwrap();
    assert_eq!(
        result.stdout,
        ["TransientError:0", "Transferred:1", "Transferred:1"]
    );
}

#[test]
fn powershell_51_web_aliases_and_bits_jobs_are_modeled() {
    let mut emulator = PowerShellEmulator::new();
    let mut host = VirtualHost::new(AnalysisLimits::default());
    for (url, body) in [
        ("https://example.invalid/curl", "curl-safe"),
        ("https://example.invalid/wget", "wget-safe"),
        ("https://example.invalid/bits", "bits-safe"),
    ] {
        host.register_network_response("GET", url, NetworkResponse::text(body));
    }

    let result = emulator
        .emulate(
            r#"
            $curlResponse = curl -Uri "https://example.invalid/curl"
            $wgetResponse = wget -Uri "https://example.invalid/wget"
            Write-Output "$($curlResponse.Content):$($wgetResponse.Content)"

            $job = Start-BitsTransfer -Source "https://example.invalid/bits" -Destination "C:\Temp\bits.txt" -DisplayName "SafeFixture" -Asynchronous
            $current = Get-BitsTransfer -Name "SafeFixture"
            Write-Output "$($current.JobState):$(Get-Content 'C:\Temp\bits.txt' -Raw)"
            Suspend-BitsTransfer -BitsJob $job
            $suspended = Get-BitsTransfer -Name "SafeFixture"
            Write-Output $suspended.JobState
            Resume-BitsTransfer -BitsJob $job
            $resumed = Get-BitsTransfer -Name "SafeFixture"
            Write-Output $resumed.JobState
            Complete-BitsTransfer -BitsJob $job
            $remaining = Get-BitsTransfer
            Write-Output "remaining=$($remaining.Count)"
            "#,
            &mut host,
            0,
        )
        .unwrap();

    assert_eq!(
        result.stdout,
        [
            "curl-safe:wget-safe",
            "Transferred:bits-safe",
            "Suspended",
            "Transferred",
            "remaining=0"
        ]
    );
    assert_eq!(
        host.snapshot()
            .virtual_files
            .iter()
            .find(|file| file.path.ends_with("bits.txt"))
            .and_then(|file| file.text.as_deref()),
        Some("bits-safe")
    );
}
