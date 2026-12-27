use crate::{BinaryCapability, BinaryImport};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
enum Symbol {
    Exact(&'static str),
    Prefix(&'static str),
}

use Symbol::{Exact, Prefix};

/// Imported API names, matched against the normalized symbol (lowercase, no
/// leading underscores, no `@version` suffix).
const SYMBOL_RULES: [(BinaryCapability, &[Symbol]); 6] = [
    (
        BinaryCapability::ProcessExecution,
        &[
            Prefix("createprocess"),
            Prefix("shellexecute"),
            Prefix("winexec"),
            Prefix("posix_spawn"),
            Exact("system"),
            Exact("wsystem"),
            Exact("execve"),
            Exact("fexecve"),
            Exact("fork"),
            Exact("vfork"),
            Exact("forkpty"),
        ],
    ),
    (
        BinaryCapability::Network,
        &[
            Prefix("winhttp"),
            Prefix("internetopen"),
            Prefix("internetconnect"),
            Prefix("urldownloadtofile"),
            Prefix("wsasocket"),
            Prefix("wsaconnect"),
            Prefix("wsasend"),
            Prefix("wsarecv"),
            Exact("socket"),
            Exact("connect"),
            Exact("send"),
            Exact("sendto"),
            Exact("sendmsg"),
            Exact("recv"),
            Exact("recvfrom"),
            Exact("recvmsg"),
        ],
    ),
    (
        BinaryCapability::MemoryInjection,
        &[
            Prefix("virtualallocex"),
            Prefix("writeprocessmemory"),
            Prefix("createremotethread"),
            Prefix("ntmapviewofsection"),
            Prefix("process_vm_writev"),
            Exact("ptrace"),
        ],
    ),
    (
        BinaryCapability::DynamicLoading,
        &[
            Prefix("loadlibrary"),
            Prefix("getprocaddress"),
            Prefix("nsmodule"),
            Exact("dlopen"),
            Exact("dlsym"),
        ],
    ),
    (
        BinaryCapability::Persistence,
        &[Prefix("createservice"), Prefix("regsetvalue")],
    ),
    (
        BinaryCapability::CredentialAccess,
        &[
            Prefix("credread"),
            Prefix("lsaretrieveprivatedata"),
            Prefix("seckeychain"),
            Prefix("secitem"),
        ],
    ),
];

/// Library identities, matched as substrings of the lowercase library path.
const LIBRARY_RULES: [(BinaryCapability, &[&str]); 3] = [
    (
        BinaryCapability::Network,
        &["winhttp", "wininet", "libcurl"],
    ),
    (
        BinaryCapability::Persistence,
        &["schtasks", "launchservices", "systemd"],
    ),
    (
        BinaryCapability::CredentialAccess,
        &["security.framework", "keychain", "libsecret"],
    ),
];

pub(crate) fn infer(imports: &[BinaryImport], dependencies: &[String]) -> Vec<BinaryCapability> {
    let mut capabilities = BTreeSet::new();
    for import in imports {
        let symbol = normalize_symbol(&import.symbol);
        for (capability, patterns) in SYMBOL_RULES {
            if patterns.iter().any(|pattern| match *pattern {
                Exact(name) => symbol == name,
                Prefix(prefix) => symbol.starts_with(prefix),
            }) {
                capabilities.insert(capability);
            }
        }
    }
    for library in imports
        .iter()
        .filter_map(|import| import.library.as_deref())
        .chain(dependencies.iter().map(String::as_str))
    {
        let library = library.to_ascii_lowercase();
        for (capability, patterns) in LIBRARY_RULES {
            if patterns.iter().any(|pattern| library.contains(pattern)) {
                capabilities.insert(capability);
            }
        }
    }
    capabilities.into_iter().collect()
}

fn normalize_symbol(symbol: &str) -> String {
    let symbol = symbol.split('@').next().unwrap_or_default();
    symbol.trim_start_matches('_').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import(library: &str, symbol: &str) -> BinaryImport {
        BinaryImport {
            library: Some(library.into()),
            symbol: symbol.into(),
            ordinal: None,
        }
    }

    #[test]
    fn libsystem_identity_does_not_imply_process_execution() {
        let libsystem = "/usr/lib/libSystem.B.dylib";
        let capabilities = infer(
            &[import(libsystem, "_printf"), import(libsystem, "_malloc")],
            &[libsystem.into()],
        );
        assert!(capabilities.is_empty(), "{capabilities:?}");

        let capabilities = infer(&[import(libsystem, "_system")], &[libsystem.into()]);
        assert_eq!(capabilities, [BinaryCapability::ProcessExecution]);
    }

    #[test]
    fn symbol_patterns_do_not_match_unrelated_api_names() {
        let capabilities = infer(
            &[
                import("KERNEL32.dll", "GetSystemTimeAsFileTime"),
                import("USER32.dll", "SendMessageW"),
            ],
            &["KERNEL32.dll".into(), "USER32.dll".into()],
        );
        assert!(capabilities.is_empty(), "{capabilities:?}");

        let capabilities = infer(
            &[BinaryImport {
                library: None,
                symbol: "execve@GLIBC_2.2.5".into(),
                ordinal: None,
            }],
            &["libc.so.6".into(), "libcurl.so.4".into()],
        );
        assert_eq!(
            capabilities,
            [
                BinaryCapability::Network,
                BinaryCapability::ProcessExecution
            ]
        );

        let capabilities = infer(
            &[
                import("libutil.so.1", "forkpty"),
                import("WS2_32.dll", "WSASendTo"),
                import("WS2_32.dll", "WSARecvFrom"),
                import("WS2_32.dll", "WSAConnect"),
                import("Security", "_SecItemCopyMatching"),
                import("Security", "_SecKeychainFindGenericPassword"),
            ],
            &[],
        );
        assert_eq!(
            capabilities,
            [
                BinaryCapability::CredentialAccess,
                BinaryCapability::Network,
                BinaryCapability::ProcessExecution,
            ]
        );
    }
}
