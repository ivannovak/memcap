use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

use memcap::{
    CapConfig, CapTermination, DEFAULT_MAX_FOOTPRINT_MIB, DEFAULT_MAX_TREE_PIDS, DEFAULT_POLL_MS,
    EXIT_FOOTPRINT, EXIT_PARENT_DIED, EXIT_TIMEOUT, run_capped,
};

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.trim().parse::<u64>().ok()
}

fn parse_u64_flag(flag: &str, raw: Option<OsString>) -> Result<u64, String> {
    let val = raw.ok_or_else(|| format!("memcap: missing value for {flag}"))?;
    let s = val
        .to_str()
        .ok_or_else(|| format!("memcap: non-UTF-8 value for {flag}"))?;
    s.parse::<u64>()
        .map_err(|_| format!("memcap: invalid integer for {flag}: {s}"))
}

fn usage() {
    eprintln!(
        "usage: memcap [--max-footprint-mib N] [--poll-ms N] [--timeout-ms N] [--max-tree-pids N] [--no-parent-tether] -- <cmd> [args...]"
    );
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut max_mib: u64 = env_u64("MEMCAP_MAX_FOOTPRINT_MIB").unwrap_or(DEFAULT_MAX_FOOTPRINT_MIB);
    let mut poll_ms: u64 = env_u64("MEMCAP_POLL_MS").unwrap_or(DEFAULT_POLL_MS);
    let mut timeout_ms: Option<u64> = env_u64("MEMCAP_TIMEOUT_MS");
    let mut max_tree_pids: usize = env_u64("MEMCAP_MAX_TREE_PIDS")
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_TREE_PIDS);
    let mut parent_tether = true;
    let mut cmd_args: Vec<OsString> = Vec::new();
    let mut in_cmd = false;

    while let Some(arg) = args.next() {
        if in_cmd {
            cmd_args.push(arg);
            continue;
        }
        match arg.to_str() {
            Some("--") => in_cmd = true,
            Some("--max-footprint-mib") => match parse_u64_flag("--max-footprint-mib", args.next()) {
                Ok(v) => max_mib = v,
                Err(msg) => {
                    eprintln!("{msg}");
                    return ExitCode::from(2);
                }
            },
            Some("--poll-ms") => match parse_u64_flag("--poll-ms", args.next()) {
                Ok(v) if v > 0 => poll_ms = v,
                Ok(_) => {
                    eprintln!("memcap: --poll-ms must be > 0");
                    return ExitCode::from(2);
                }
                Err(msg) => {
                    eprintln!("{msg}");
                    return ExitCode::from(2);
                }
            },
            Some("--timeout-ms") => match parse_u64_flag("--timeout-ms", args.next()) {
                Ok(v) if v > 0 => timeout_ms = Some(v),
                Ok(_) => {
                    eprintln!("memcap: --timeout-ms must be > 0");
                    return ExitCode::from(2);
                }
                Err(msg) => {
                    eprintln!("{msg}");
                    return ExitCode::from(2);
                }
            },
            Some("--max-tree-pids") => match parse_u64_flag("--max-tree-pids", args.next()) {
                Ok(v) if v > 0 => {
                    max_tree_pids = usize::try_from(v).unwrap_or(DEFAULT_MAX_TREE_PIDS);
                }
                Ok(_) => {
                    eprintln!("memcap: --max-tree-pids must be > 0");
                    return ExitCode::from(2);
                }
                Err(msg) => {
                    eprintln!("{msg}");
                    return ExitCode::from(2);
                }
            },
            Some("--no-parent-tether") => parent_tether = false,
            Some("--help") | Some("-h") => {
                usage();
                return ExitCode::from(0);
            }
            Some(flag) if flag.starts_with('-') => {
                eprintln!("memcap: unknown flag {flag}");
                return ExitCode::from(2);
            }
            _ => {
                in_cmd = true;
                cmd_args.push(arg);
            }
        }
    }

    if cmd_args.is_empty() {
        usage();
        return ExitCode::from(2);
    }

    let cfg = CapConfig {
        max_footprint_bytes: max_mib.saturating_mul(1024 * 1024),
        poll_interval: Duration::from_millis(poll_ms),
        timeout: timeout_ms.map(Duration::from_millis),
        parent_tether,
        max_tree_pids,
    };

    match run_capped(&cmd_args[0], &cmd_args[1..], &cfg) {
        Ok(CapTermination::Exited(code)) => ExitCode::from((code & 0xff) as u8),
        Ok(CapTermination::Signaled(sig)) => ExitCode::from(((128 + sig) & 0xff) as u8),
        Ok(CapTermination::FootprintExceeded {
            peak_bytes,
            limit_bytes,
        }) => {
            eprintln!(
                "memcap: reason=footprint_exceeded peak_bytes={peak_bytes} limit_bytes={limit_bytes}"
            );
            ExitCode::from(EXIT_FOOTPRINT as u8)
        }
        Ok(CapTermination::TreeTruncated { seen, limit }) => {
            eprintln!("memcap: reason=tree_truncated seen={seen} limit={limit}");
            ExitCode::from(EXIT_FOOTPRINT as u8)
        }
        Ok(CapTermination::TimedOut) => {
            eprintln!("memcap: reason=timeout");
            ExitCode::from(EXIT_TIMEOUT as u8)
        }
        Ok(CapTermination::ParentDied) => {
            eprintln!("memcap: reason=parent_died");
            ExitCode::from(EXIT_PARENT_DIED as u8)
        }
        Ok(CapTermination::SupervisorSignaled(sig)) => ExitCode::from(((128 + sig) & 0xff) as u8),
        Err(err) => {
            eprintln!("memcap: reason=spawn_error err={err}");
            ExitCode::from(127)
        }
    }
}
