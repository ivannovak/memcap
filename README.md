# memcap

Zero-dependency OS-level physical-footprint ceiling, wall-clock deadline, and kernel parent-death reaper for untrusted CLI subprocess trees on macOS and Linux.

## Why

On Linux, cgroups v2 (`systemd-run --scope -p MemoryMax=...`) enforces hard memory limits across a process tree. On macOS, `ulimit -v` (`RLIMIT_AS`) breaks runtimes like Node/V8 (which reserve multi-GB virtual cages at startup), `RLIMIT_RSS` / `RLIMIT_DATA` do not cap `mmap` or external `ArrayBuffer` allocations, and `SIGKILL` of an intermediate wrapper easily orphans grandchildren that created their own process group.

`memcap` enforces three Layer-0 OS invariants with zero external crate dependencies:

1. **Whole-tree physical-footprint ceiling:** Polls `proc_pid_rusage(RUSAGE_INFO_V4) -> ri_phys_footprint` on macOS (or `/proc/<pid>/status` `VmRSS + VmSwap` on Linux) summed across the child's process group (`PROC_PGRP_ONLY`) unioned with recursive descendants (`PROC_PPID_ONLY` / `/proc/<pid>/task/*/children`). Catches external/compressed memory and grandchildren even if a grandchild calls `setsid()` / `setpgid(0, 0)`.
2. **Kernel parent-death tether:** Watches the parent PID via `kqueue(EVFILT_PROC, NOTE_EXIT)` + post-attach `getppid()` verification on macOS (or `getppid()` polling on Linux). If the parent dies for any reason—including `SIGKILL`—`memcap` immediately `SIGKILL`s the entire descendant tree so no child is orphaned to `pid 1`.
3. **Hard wall-clock deadline & signal cleanup:** Catches `SIGTERM`/`SIGINT` via `kqueue(EVFILT_SIGNAL)` and enforces `--timeout-ms`, reaping the entire process tree before exiting.

## Usage

```sh
memcap \
  --max-footprint-mib 384 \
  --poll-ms 50 \
  --timeout-ms 8000 \
  -- some-command --arg1 --arg2
```

### Flags & Environment Variables

| Flag | Environment Variable | Default | Purpose |
| --- | --- | --- | --- |
| `--max-footprint-mib <N>` | `MEMCAP_MAX_FOOTPRINT_MIB` | `384` | Whole-tree physical-footprint ceiling in MiB (`0` disables footprint check) |
| `--poll-ms <N>` | `MEMCAP_POLL_MS` | `50` | Footprint poll interval in milliseconds |
| `--timeout-ms <N>` | `MEMCAP_TIMEOUT_MS` | none | Optional hard wall-clock deadline in milliseconds |
| `--no-parent-tether` | — | tether on | Disable parent-death reaping |

### Exit Codes & Structured Diagnostics

`memcap` passes child `stdout` and exit codes (`0..=125`) through untouched. When `memcap` itself terminates the process tree, it emits a single structured diagnostic line on `stderr` and exits with a sentinel code:

| Exit Code | `stderr` Sentinel | Meaning |
| --- | --- | --- |
| `124` | `memcap: reason=timeout` | Wall-clock `--timeout-ms` exceeded; tree `SIGKILL`ed |
| `137` | `memcap: reason=footprint_exceeded peak_bytes=... limit_bytes=...` | Tree physical footprint exceeded ceiling; tree `SIGKILL`ed |
| `138` | `memcap: reason=parent_died` | Parent exited (including `SIGKILL`); tree `SIGKILL`ed |
| `127` | `memcap: reason=spawn_error err=...` | Child executable could not be spawned |

Callers distinguishing supervisor kills from a child's own exit code `124`/`137` should check both the exit code and the `memcap: reason=...` stderr sentinel.

## Install

```sh
cargo install --path .
```

## Verify

```sh
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT
