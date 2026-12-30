use crate::{
    display_path_for, normalize_path_for, normalize_posix_path, HostPlatform, VirtualDirectory,
    VirtualDirectoryAttributes, VirtualFile, VirtualFileId, VirtualHost, VirtualTimestamps,
};
use std::collections::BTreeMap;

impl VirtualHost {
    pub(super) fn baseline_directories(
        platform: HostPlatform,
        paths: Vec<&str>,
        baseline_time: i64,
    ) -> BTreeMap<String, VirtualDirectory> {
        paths
            .into_iter()
            .map(|path| {
                (
                    normalize_path_for(platform, path),
                    VirtualDirectory {
                        baseline: true,
                        display_path: display_path_for(platform, path),
                        attributes: VirtualDirectoryAttributes::default(),
                        extended_attributes: BTreeMap::new(),
                        alternate_streams: BTreeMap::new(),
                        posix_mode: 0o755,
                        timestamps: VirtualTimestamps::at(baseline_time),
                    },
                )
            })
            .collect()
    }

    pub(super) fn baseline_files(
        platform: HostPlatform,
        paths: Vec<&str>,
        baseline_time: i64,
    ) -> (BTreeMap<String, VirtualFile>, u64) {
        let mut next_file_id = 1_u64;
        let mut files: BTreeMap<String, VirtualFile> = paths
            .into_iter()
            .map(|path| {
                let id = VirtualFileId(next_file_id);
                next_file_id += 1;
                (
                    normalize_path_for(platform, path),
                    VirtualFile::new(
                        id,
                        Vec::new(),
                        true,
                        true,
                        display_path_for(platform, path),
                        baseline_time,
                    ),
                )
            })
            .collect();
        if platform == HostPlatform::Linux {
            for (path, bytes) in Self::linux_baseline_files() {
                let id = VirtualFileId(next_file_id);
                next_file_id += 1;
                files.insert(
                    normalize_posix_path(path),
                    VirtualFile::new(
                        id,
                        bytes.as_bytes().to_vec(),
                        false,
                        true,
                        path.into(),
                        baseline_time,
                    ),
                );
            }
        }
        (files, next_file_id)
    }

    #[must_use]
    pub fn windows_11_directories() -> Vec<&'static str> {
        vec![
            r"C:\",
            r"C:\Program Files",
            r"C:\Program Files\Common Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\analysis",
            r"C:\Users\analysis\Desktop",
            r"C:\Users\analysis\Documents",
            r"C:\Users\analysis\Downloads",
            r"C:\Users\analysis\OneDrive",
            r"C:\Users\analysis\AppData",
            r"C:\Users\analysis\AppData\Local",
            r"C:\Users\analysis\AppData\Local\Temp",
            r"C:\Users\analysis\AppData\Roaming",
            r"C:\Users\analysis\AppData\Roaming\Microsoft",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows\Start Menu",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
            r"C:\Users\analysis\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            r"C:\Users\Public",
            r"C:\Windows",
            r"C:\Windows\Microsoft.NET",
            r"C:\Windows\Microsoft.NET\Framework64",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319",
            r"C:\Windows\System32",
            r"C:\Windows\System32\Drivers",
            r"C:\Windows\System32\Drivers\DriverData",
            r"C:\Windows\System32\OpenSSH",
            r"C:\Windows\System32\Tasks",
            r"C:\Windows\System32\Wbem",
            r"C:\Windows\System32\WindowsPowerShell",
            r"C:\Windows\System32\WindowsPowerShell\v1.0",
            r"C:\Windows\SysWOW64",
            r"C:\Windows\Tasks",
            r"C:\Windows\Temp",
        ]
    }

    #[must_use]
    pub fn windows_11_executables() -> Vec<&'static str> {
        vec![
            r"C:\Windows\System32\attrib.exe",
            r"C:\Windows\System32\auditpol.exe",
            r"C:\Windows\System32\bitsadmin.exe",
            r"C:\Windows\System32\certutil.exe",
            r"C:\Windows\System32\chcp.com",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmdkey.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\System32\control.exe",
            r"C:\Windows\System32\cscript.exe",
            r"C:\Windows\System32\curl.exe",
            r"C:\Windows\System32\expand.exe",
            r"C:\Windows\System32\extrac32.exe",
            r"C:\Windows\System32\find.exe",
            r"C:\Windows\System32\findstr.exe",
            r"C:\Windows\System32\finger.exe",
            r"C:\Windows\System32\forfiles.exe",
            r"C:\Windows\System32\makecab.exe",
            r"C:\Windows\System32\more.com",
            r"C:\Windows\System32\mshta.exe",
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Windows\System32\netsh.exe",
            r"C:\Windows\System32\reg.exe",
            r"C:\Windows\System32\regsvr32.exe",
            r"C:\Windows\System32\robocopy.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\sc.exe",
            r"C:\Windows\System32\schtasks.exe",
            r"C:\Windows\System32\sort.exe",
            r"C:\Windows\System32\tar.exe",
            r"C:\Windows\System32\wevtutil.exe",
            r"C:\Windows\System32\where.exe",
            r"C:\Windows\System32\wmic.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\xcopy.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
        ]
    }

    #[must_use]
    pub fn windows_11_environment() -> BTreeMap<String, String> {
        [
                ("allusersprofile", r"C:\ProgramData"),
                ("appdata", r"C:\Users\analysis\AppData\Roaming"),
                (
                    "commonprogramfiles",
                    r"C:\Program Files\Common Files",
                ),
                (
                    "commonprogramfiles(x86)",
                    r"C:\Program Files (x86)\Common Files",
                ),
                (
                    "commonprogramw6432",
                    r"C:\Program Files\Common Files",
                ),
                ("computername", "ANALYSIS-HOST"),
                ("comspec", r"C:\Windows\System32\cmd.exe"),
                ("driverdata", r"C:\Windows\System32\Drivers\DriverData"),
                ("homedrive", "C:"),
                ("homepath", r"\Users\analysis"),
                ("localappdata", r"C:\Users\analysis\AppData\Local"),
                ("logonserver", r"\\ANALYSIS-HOST"),
                ("number_of_processors", "8"),
                ("onedrive", r"C:\Users\analysis\OneDrive"),
                ("os", "Windows_NT"),
                (
                    "path",
                    r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\",
                ),
                ("pathext", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL"),
                ("processor_architecture", "AMD64"),
                (
                    "processor_identifier",
                    "Intel64 Family 6 Model 158 Stepping 10, GenuineIntel",
                ),
                ("processor_level", "6"),
                ("processor_revision", "9e0a"),
                ("programdata", r"C:\ProgramData"),
                ("programfiles", r"C:\Program Files"),
                ("programfiles(x86)", r"C:\Program Files (x86)"),
                ("programw6432", r"C:\Program Files"),
                ("prompt", "$P$G"),
                (
                    "psmodulepath",
                    r"C:\Users\analysis\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
                ),
                ("public", r"C:\Users\Public"),
                ("sessionname", "Console"),
                ("systemdrive", "C:"),
                ("systemroot", r"C:\Windows"),
                ("temp", r"C:\Users\analysis\AppData\Local\Temp"),
                ("tmp", r"C:\Users\analysis\AppData\Local\Temp"),
                ("userdnsdomain", "ANALYSIS.LOCAL"),
                ("userdomain", "ANALYSIS"),
                ("userdomain_roamingprofile", "ANALYSIS"),
                ("username", "analysis"),
                ("userprofile", r"C:\Users\analysis"),
                ("windir", r"C:\Windows"),
            ]
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect()
    }

    #[must_use]
    pub fn macos_directories() -> Vec<&'static str> {
        vec![
            "/",
            "/Applications",
            "/Library",
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            "/System",
            "/System/Library",
            "/Users",
            "/Users/analysis",
            "/Users/analysis/Desktop",
            "/Users/analysis/Documents",
            "/Users/analysis/Downloads",
            "/Users/analysis/Library",
            "/Users/analysis/Library/Application Support",
            "/Users/analysis/Library/Caches",
            "/Users/analysis/Library/LaunchAgents",
            "/Users/analysis/Library/Preferences",
            "/bin",
            "/private",
            "/private/tmp",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/usr/sbin",
            "/var",
            "/var/tmp",
        ]
    }

    #[must_use]
    pub fn macos_executables() -> Vec<&'static str> {
        vec![
            "/bin/bash",
            "/bin/cat",
            "/bin/chmod",
            "/bin/cp",
            "/bin/date",
            "/bin/echo",
            "/bin/kill",
            "/bin/launchctl",
            "/bin/ls",
            "/bin/mkdir",
            "/bin/mv",
            "/bin/pwd",
            "/bin/rm",
            "/bin/sh",
            "/bin/sleep",
            "/bin/test",
            "/bin/zsh",
            "/usr/bin/awk",
            "/usr/bin/base64",
            "/usr/bin/curl",
            "/usr/bin/defaults",
            "/usr/bin/dscl",
            "/usr/bin/env",
            "/usr/bin/find",
            "/usr/bin/grep",
            "/usr/bin/head",
            "/usr/bin/nohup",
            "/usr/bin/open",
            "/usr/bin/osascript",
            "/usr/bin/perl",
            "/usr/bin/python3",
            "/usr/bin/sed",
            "/usr/bin/sort",
            "/usr/bin/sudo",
            "/usr/bin/tail",
            "/usr/bin/tar",
            "/usr/bin/tee",
            "/usr/bin/uname",
            "/usr/bin/wc",
            "/usr/bin/xattr",
            "/usr/bin/security",
            "/usr/bin/setsid",
            "/usr/bin/timeout",
            "/usr/sbin/scutil",
        ]
    }

    #[must_use]
    pub fn macos_environment() -> BTreeMap<String, String> {
        [
            ("HOME", "/Users/analysis"),
            ("LOGNAME", "analysis"),
            ("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
            ("PWD", "/Users/analysis"),
            ("SHELL", "/bin/zsh"),
            ("SHLVL", "1"),
            ("TMPDIR", "/private/tmp"),
            ("USER", "analysis"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "en_US.UTF-8"),
            ("HOSTNAME", "analysis-mac"),
            ("TERM", "xterm-256color"),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect()
    }

    #[must_use]
    pub fn linux_directories() -> Vec<&'static str> {
        vec![
            "/",
            "/bin",
            "/boot",
            "/dev",
            "/dev/shm",
            "/etc",
            "/etc/cron.d",
            "/etc/cron.daily",
            "/etc/init.d",
            "/etc/systemd",
            "/etc/systemd/system",
            "/home",
            "/home/analysis",
            "/home/analysis/.cache",
            "/home/analysis/.config",
            "/home/analysis/.config/autostart",
            "/home/analysis/.config/systemd",
            "/home/analysis/.config/systemd/user",
            "/home/analysis/.local",
            "/home/analysis/.local/bin",
            "/home/analysis/Downloads",
            "/lib",
            "/lib/systemd",
            "/lib/systemd/system",
            "/opt",
            "/proc",
            "/root",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/usr/sbin",
            "/var",
            "/var/lib",
            "/var/log",
            "/var/spool",
            "/var/spool/cron",
            "/var/tmp",
        ]
    }

    #[must_use]
    pub fn linux_executables() -> Vec<&'static str> {
        vec![
            "/bin/bash",
            "/bin/cat",
            "/bin/chmod",
            "/bin/chown",
            "/bin/cp",
            "/bin/date",
            "/bin/echo",
            "/bin/kill",
            "/bin/ls",
            "/bin/mkdir",
            "/bin/mv",
            "/bin/pwd",
            "/bin/rm",
            "/bin/sh",
            "/bin/sleep",
            "/bin/systemctl",
            "/bin/tar",
            "/bin/test",
            "/bin/zsh",
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/usr/bin/awk",
            "/usr/bin/base64",
            "/usr/bin/crontab",
            "/usr/bin/curl",
            "/usr/bin/dnf",
            "/usr/bin/dpkg",
            "/usr/bin/env",
            "/usr/bin/find",
            "/usr/bin/grep",
            "/usr/bin/head",
            "/usr/bin/id",
            "/usr/bin/nc",
            "/usr/bin/nohup",
            "/usr/bin/perl",
            "/usr/bin/python",
            "/usr/bin/python3",
            "/usr/bin/rpm",
            "/usr/bin/sed",
            "/usr/bin/setsid",
            "/usr/bin/sort",
            "/usr/bin/ssh",
            "/usr/bin/sudo",
            "/usr/bin/systemctl",
            "/usr/bin/tail",
            "/usr/bin/tee",
            "/usr/bin/timeout",
            "/usr/bin/uname",
            "/usr/bin/unzip",
            "/usr/bin/wc",
            "/usr/bin/wget",
            "/usr/bin/whoami",
            "/usr/bin/yum",
            "/usr/sbin/chroot",
            "/usr/sbin/iptables",
            "/usr/sbin/nft",
            "/usr/sbin/service",
            "/usr/sbin/ufw",
        ]
    }

    #[must_use]
    pub fn linux_environment() -> BTreeMap<String, String> {
        [
            ("HOME", "/home/analysis"),
            ("HOSTNAME", "analysis-linux"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "en_US.UTF-8"),
            ("LOGNAME", "analysis"),
            (
                "PATH",
                "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
            ),
            ("PWD", "/home/analysis"),
            ("SHELL", "/bin/bash"),
            ("SHLVL", "1"),
            ("TERM", "xterm-256color"),
            ("TMPDIR", "/tmp"),
            ("USER", "analysis"),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect()
    }

    #[must_use]
    pub fn linux_baseline_files() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "/etc/os-release",
                "NAME=\"Analysis Linux\"\nID=analysis\nVERSION_ID=\"1\"\nPRETTY_NAME=\"Analysis Linux 1\"\n",
            ),
            (
                "/etc/passwd",
                "root:x:0:0:root:/root:/bin/bash\nanalysis:x:1000:1000:Analysis User:/home/analysis:/bin/bash\n",
            ),
            (
                "/etc/hosts",
                "127.0.0.1 localhost\n127.0.1.1 analysis-linux\n::1 localhost ip6-localhost\n",
            ),
            (
                "/proc/version",
                "Linux version 6.8.0-analysis (analysis@analysis-linux) #1 SMP x86_64 GNU/Linux\n",
            ),
        ]
    }
}
