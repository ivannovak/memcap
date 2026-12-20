# memcap

Zero-dependency OS-level physical-footprint trigger, wall-clock deadline, and kernel parent-death reaper for untrusted CLI subprocess trees on macOS and Linux.

## Why

On Linux, cgroups v2 (`systemd-run --scope -p MemoryMax=...`) enforces hard kernel memory limits across a process tree. On macOS, `ulimit -v` (`RLIMIT_AS`) breaks runtimes like Node/V8 (which reserve multi-GB virtual cages at startup), `RLIMIT_RSS` / `RLIMIT_DATA` do not cap `mmap` or external `ArrayBuffer` allocations, and `SIGKILL` of an intermediate wrapper easily orphans grandchildren that created their own process group.

`memcap` enforces three Layer-0 OS invariants with zero external crate dependencies:

1. **Whole-tree footprint trigger (fail-closed on truncation):**
   - **macOS:** Polls `proc_pid_rusage(RUSAGE_INFO_V4) -> ri_phys_footprint` (ABI constants and struct offset pinned at compile time by `build.rs` against `<sys/resource.h>` and `<libproc.h>`) summed across the child's process group (`PROC_PGRP_ONLY`) unioned with recursive descendants (`PROC_PPID_ONLY`). Catches compressed and external memory as well as grandchildren that call `setsid()` / `setpgid(0, 0)`.
   - **Linux:** Polls `/proc/<pid>/status` `VmRSS + VmSwap` across `/proc/<pid>/task/*/children`. Note that `VmRSS + VmSwap` is not identical to macOS `ri_phys_footprint`; prefer `systemd-run --scope -p MemoryMax=...` on Linux when a hard kernel cgroup wall is available.
   - **Fail-closed tree cap:** If descendant enumeration truncates at `--max-tree-pids` (default `4096`), `memcap` treats the measurement as a containment failure, `SIGKILL`s the tree, emits `memcap: reason=tree_truncated`, and exits `137` instead of silently under-measuring.
2. **Kernel parent-death tether:** Watches the parent PID via `kqueue(EVFILT_PROC, NOTE_EXIT)` + post-attach `getppid()` verification on macOS (or `getppid()` polling on Linux). If the parent dies for any reason—including `SIGKILL`—`memcap` immediately `SIGKILL`s the entire descendant tree so no child is orphaned to `pid 1`. (When invoked directly with `ppid == 1`, such as under `launchd`, the parent tether is inactive.)
3. **Hard wall-clock deadline & signal cleanup:** Catches `SIGTERM`/`SIGINT` via `kqueue(EVFILT_SIGNAL)` (restoring prior signal dispositions on drop when used as a library) and enforces `--timeout-ms`, reaping the entire process tree before exiting.

## Important Guarantees & Limits

- **`--max-footprint-mib` is a trigger point, not a hard kernel wall.** Because enforcement is poll-based, an allocator dirtying memory at full memory bandwidth (~10 GiB/s) can overshoot a `256 MiB` trigger by **1.4x–2.65x** at the default `50 ms` poll interval (~4% of one core for a 25-process tree) or **1.01x–1.17x** at `5 ms` (~19% of one core). Against slower runaways (e.g. ~0.6 GB/s), `50 ms` overshoots by ~30 MiB. Operators should set `--max-footprint-mib` to roughly **half of the memory the host can safely absorb** (or lower `--poll-ms` for fast-allocating workloads).
- **Zero stdout buffering; discard partial stdout on non-zero exit.** `memcap` inherits child `stdout`/`stderr` directly so the supervisor can never itself balloon on large streams. Consequently, if `memcap` kills a streaming child mid-output, the caller may receive a truncated stream and **must discard `stdout`** on non-zero exit (`124`, `137`, `138`).
- **Complementary to a host-wide watchdog.** `memcap` only governs processes launched through it; it does not replace a host-wide memory watchdog for arbitrary system or interactive processes.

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
| `--max-footprint-mib <N>` | `MEMCAP_MAX_FOOTPRINT_MIB` | `384` | Whole-tree physical-footprint trigger in MiB (`0` disables footprint check) |
| `--poll-ms <N>` | `MEMCAP_POLL_MS` | `50` | Footprint poll interval in milliseconds |
| `--timeout-ms <N>` | `MEMCAP_TIMEOUT_MS` | none | Optional hard wall-clock deadline in milliseconds |
| `--max-tree-pids <N>` | `MEMCAP_MAX_TREE_PIDS` | `4096` | Fail-closed process-tree enumeration ceiling |
| `--no-parent-tether` | — | tether on | Disable parent-death reaping |

### Exit Codes & Structured Diagnostics

`memcap` passes child `stdout` and exit codes (`0..=125`) through untouched. When `memcap` itself terminates the process tree, it emits a single structured diagnostic line on `stderr` and exits with a sentinel code:

| Exit Code | `stderr` Sentinel | Meaning |
| --- | --- | --- |
| `124` | `memcap: reason=timeout` | Wall-clock `--timeout-ms` exceeded; tree `SIGKILL`ed |
| `137` | `memcap: reason=footprint_exceeded peak_bytes=... limit_bytes=...` | Tree footprint exceeded trigger; tree `SIGKILL`ed |
| `137` | `memcap: reason=tree_truncated seen=... limit=...` | Tree exceeded `--max-tree-pids`; failed closed and `SIGKILL`ed |
| `138` | `memcap: reason=parent_died` | Parent exited (including `SIGKILL`); tree `SIGKILL`ed |
| `127` | `memcap: reason=spawn_error err=...` | Child executable could not be spawned |

Callers distinguishing supervisor kills from a child's own exit code `124`/`137` (or an external `SIGKILL` / jetsam kill) **must** check both the exit code and the `memcap: reason=...` stderr sentinel.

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
