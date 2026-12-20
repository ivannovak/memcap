//! Layer-0 OS containment supervisor: whole-tree physical-footprint trigger, wall-clock deadline,
//! and kernel parent-death reaping (zero external crate dependencies).

use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsString, c_int, c_void};
use std::io;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

pub const EXIT_TIMEOUT: i32 = 124;
pub const EXIT_FOOTPRINT: i32 = 137;
pub const EXIT_PARENT_DIED: i32 = 138;

pub const DEFAULT_MAX_FOOTPRINT_MIB: u64 = 384;
pub const DEFAULT_POLL_MS: u64 = 50;
pub const DEFAULT_MAX_TREE_PIDS: usize = 4096;

#[derive(Debug, Clone)]
pub struct CapConfig {
    pub max_footprint_bytes: u64,
    pub poll_interval: Duration,
    pub timeout: Option<Duration>,
    pub parent_tether: bool,
    /// Fail-closed ceiling on enumerated processes in the supervised tree (default 4096).
    pub max_tree_pids: usize,
}

impl Default for CapConfig {
    fn default() -> Self {
        Self {
            max_footprint_bytes: DEFAULT_MAX_FOOTPRINT_MIB * 1024 * 1024,
            poll_interval: Duration::from_millis(DEFAULT_POLL_MS),
            timeout: None,
            parent_tether: true,
            max_tree_pids: DEFAULT_MAX_TREE_PIDS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapTermination {
    Exited(i32),
    Signaled(i32),
    FootprintExceeded { peak_bytes: u64, limit_bytes: u64 },
    TreeTruncated { seen: usize, limit: usize },
    TimedOut,
    ParentDied,
    SupervisorSignaled(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSnapshot {
    pub pids: Vec<u32>,
    pub truncated: bool,
}

// -----------------------------------------------------------------------------------------------
// Platform OS primitives (macOS Darwin libproc + kqueue; Linux /proc + signals)
// -----------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    mod abi {
        include!(concat!(env!("OUT_DIR"), "/darwin_abi.rs"));
    }

    const RUSAGE_INFO_V4: c_int = 4;
    const RI_PHYS_FOOTPRINT_OFFSET: usize = 72;
    const PROC_PGRP_ONLY: u32 = 2;
    const PROC_PPID_ONLY: u32 = 6;

    pub const EVFILT_PROC: i16 = -5;
    pub const EVFILT_SIGNAL: i16 = -6;
    pub const EV_ADD: u16 = 0x0001;
    pub const EV_ONESHOT: u16 = 0x0010;
    pub const NOTE_EXIT: u32 = 0x8000_0000;

    pub const SIGINT: c_int = 2;
    pub const SIGKILL: c_int = 9;
    pub const SIGTERM: c_int = 15;
    pub const SIG_DFL: usize = 0;
    pub const SIG_IGN: usize = 1;
    const SIG_ERR: usize = usize::MAX;

    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;
    const EINTR: c_int = 4;

    #[repr(C, align(8))]
    struct RusageInfoV4Buf([u8; 296]);

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Kevent {
        pub ident: usize,
        pub filter: i16,
        pub flags: u16,
        pub fflags: u32,
        pub data: isize,
        pub udata: *mut c_void,
    }

    // Compile-time ABI pin verified against the installed macOS SDK headers by build.rs.
    const _: () = {
        assert!(RUSAGE_INFO_V4 == abi::SDK_RUSAGE_INFO_V4);
        assert!(std::mem::size_of::<RusageInfoV4Buf>() == abi::SDK_RUSAGE_INFO_V4_SIZE);
        assert!(RI_PHYS_FOOTPRINT_OFFSET == abi::SDK_RI_PHYS_FOOTPRINT_OFFSET);
        assert!(RI_PHYS_FOOTPRINT_OFFSET + 8 <= std::mem::size_of::<RusageInfoV4Buf>());
        assert!(PROC_PGRP_ONLY == abi::SDK_PROC_PGRP_ONLY);
        assert!(PROC_PPID_ONLY == abi::SDK_PROC_PPID_ONLY);
        assert!(std::mem::size_of::<Kevent>() == abi::SDK_KEVENT_SIZE);
        assert!(EVFILT_PROC == abi::SDK_EVFILT_PROC);
        assert!(EVFILT_SIGNAL == abi::SDK_EVFILT_SIGNAL);
        assert!(EV_ADD == abi::SDK_EV_ADD);
        assert!(EV_ONESHOT == abi::SDK_EV_ONESHOT);
        assert!(NOTE_EXIT == abi::SDK_NOTE_EXIT);
        assert!(SIGINT == abi::SDK_SIGINT);
        assert!(SIGKILL == abi::SDK_SIGKILL);
        assert!(SIGTERM == abi::SDK_SIGTERM);
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Timespec {
        pub tv_sec: i64,
        pub tv_nsec: i64,
    }

    unsafe extern "C" {
        fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        fn proc_listpids(r#type: u32, typeinfo: u32, buffer: *mut c_void, buffersize: c_int) -> c_int;
        pub fn kill(pid: c_int, sig: c_int) -> c_int;
        pub fn getppid() -> c_int;
        pub fn kqueue() -> c_int;
        pub fn kevent(
            kq: c_int,
            changelist: *const Kevent,
            nchanges: c_int,
            eventlist: *mut Kevent,
            nevents: c_int,
            timeout: *const Timespec,
        ) -> c_int;
        pub fn close(fd: c_int) -> c_int;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        pub fn signal(sig: c_int, handler: usize) -> usize;
    }

    pub fn set_cloexec(fd: c_int) {
        unsafe {
            let _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
    }

    pub fn process_footprint_bytes(pid: u32) -> u64 {
        let Ok(pid_i32) = c_int::try_from(pid) else {
            return 0;
        };
        if pid_i32 <= 0 {
            return 0;
        }
        let mut buf = RusageInfoV4Buf([0u8; 296]);
        let rc = unsafe {
            proc_pid_rusage(pid_i32, RUSAGE_INFO_V4, buf.0.as_mut_ptr() as *mut c_void)
        };
        if rc != 0 {
            return 0;
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buf.0[RI_PHYS_FOOTPRINT_OFFSET..RI_PHYS_FOOTPRINT_OFFSET + 8]);
        u64::from_ne_bytes(bytes)
    }

    fn list_pids_by(filter_type: u32, typeinfo: u32, max_pids: usize) -> (Vec<u32>, bool) {
        let hard_cap = max_pids.max(1);
        let mut cap: usize = 64.min(hard_cap.saturating_add(1));
        loop {
            let mut buf: Vec<i32> = vec![0; cap];
            let byte_cap = (cap * std::mem::size_of::<i32>()) as c_int;
            let written = unsafe {
                proc_listpids(filter_type, typeinfo, buf.as_mut_ptr() as *mut c_void, byte_cap)
            };
            if written <= 0 {
                return (Vec::new(), false);
            }
            let count = (written as usize) / std::mem::size_of::<i32>();
            if count < cap {
                let pids = buf[..count]
                    .iter()
                    .copied()
                    .filter(|&p| p > 1)
                    .map(|p| p as u32)
                    .collect();
                return (pids, false);
            }
            if cap > hard_cap {
                let pids = buf[..count]
                    .iter()
                    .copied()
                    .filter(|&p| p > 1)
                    .map(|p| p as u32)
                    .collect();
                return (pids, true);
            }
            cap = (cap * 2).min(hard_cap.saturating_add(1));
        }
    }

    pub fn collect_tree_pids_bounded(
        root_pid: u32,
        child_pgid: u32,
        max_pids: usize,
    ) -> TreeSnapshot {
        let limit = max_pids.max(1);
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut truncated = false;

        if root_pid > 1 {
            seen.insert(root_pid);
            queue.push_back(root_pid);
        }
        let (pgrp_pids, pgrp_trunc) = list_pids_by(PROC_PGRP_ONLY, child_pgid, limit);
        if pgrp_trunc {
            truncated = true;
        }
        for p in pgrp_pids {
            if !seen.contains(&p) {
                if seen.len() >= limit {
                    truncated = true;
                    break;
                }
                seen.insert(p);
                queue.push_back(p);
            }
        }
        while let Some(pid) = queue.pop_front() {
            let (children, child_trunc) = list_pids_by(PROC_PPID_ONLY, pid, limit);
            if child_trunc {
                truncated = true;
            }
            for child in children {
                if !seen.contains(&child) {
                    if seen.len() >= limit {
                        truncated = true;
                        break;
                    }
                    seen.insert(child);
                    queue.push_back(child);
                }
            }
            if truncated {
                break;
            }
        }
        TreeSnapshot {
            pids: seen.into_iter().collect(),
            truncated,
        }
    }

    pub fn send_sigkill_pgid(pgid: u32) {
        if let Ok(pg) = c_int::try_from(pgid)
            && pg > 1
        {
            unsafe {
                let _ = kill(-pg, SIGKILL);
            }
        }
    }

    pub fn send_sigkill_pid(pid: u32) {
        if let Ok(p) = c_int::try_from(pid)
            && p > 1
        {
            unsafe {
                let _ = kill(p, SIGKILL);
            }
        }
    }

    pub struct KqGuard {
        fd: c_int,
        parent_pid: Option<u32>,
        prev_sigterm: usize,
        prev_sigint: usize,
    }

    impl KqGuard {
        pub fn new(parent_tether: bool) -> io::Result<(Self, bool)> {
            let initial_ppid = unsafe { getppid() };
            let fd = unsafe { kqueue() };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            set_cloexec(fd);

            // Ignore SIGTERM/SIGINT only for the lifetime of this guard so kqueue delivers them
            // cleanly as events; prior dispositions are restored on Drop for library callers.
            let prev_sigterm = unsafe { signal(SIGTERM, SIG_IGN) };
            let prev_sigint = unsafe { signal(SIGINT, SIG_IGN) };

            let sig_events = [
                Kevent {
                    ident: SIGTERM as usize,
                    filter: EVFILT_SIGNAL,
                    flags: EV_ADD,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                },
                Kevent {
                    ident: SIGINT as usize,
                    filter: EVFILT_SIGNAL,
                    flags: EV_ADD,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                },
            ];
            let rc = unsafe {
                kevent(
                    fd,
                    sig_events.as_ptr(),
                    sig_events.len() as c_int,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    if prev_sigterm != SIG_ERR {
                        signal(SIGTERM, prev_sigterm);
                    }
                    if prev_sigint != SIG_ERR {
                        signal(SIGINT, prev_sigint);
                    }
                    close(fd);
                }
                return Err(err);
            }

            let mut parent_already_dead = false;
            let tracked_ppid = if parent_tether && initial_ppid > 1 {
                let ev = Kevent {
                    ident: initial_ppid as usize,
                    filter: EVFILT_PROC,
                    flags: EV_ADD | EV_ONESHOT,
                    fflags: NOTE_EXIT,
                    data: 0,
                    udata: std::ptr::null_mut(),
                };
                let prc = unsafe {
                    kevent(fd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null())
                };
                if prc < 0 && io::Error::last_os_error().raw_os_error() == Some(3) {
                    parent_already_dead = true;
                }
                // Re-check getppid() after attaching kqueue to close the fork-to-attach race.
                if unsafe { getppid() } != initial_ppid {
                    parent_already_dead = true;
                }
                Some(initial_ppid as u32)
            } else {
                None
            };

            Ok((
                Self {
                    fd,
                    parent_pid: tracked_ppid,
                    prev_sigterm,
                    prev_sigint,
                },
                parent_already_dead,
            ))
        }

        pub fn watch_child(&self, child_pid: u32) {
            let ev = Kevent {
                ident: child_pid as usize,
                filter: EVFILT_PROC,
                flags: EV_ADD | EV_ONESHOT,
                fflags: NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                let _ = kevent(self.fd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
        }

        pub fn parent_died_now(&self) -> bool {
            if let Some(expected) = self.parent_pid {
                unsafe { getppid() as u32 != expected }
            } else {
                false
            }
        }

        /// Wait up to `timeout` for child exit, parent death, or SIGTERM/SIGINT.
        pub fn wait_events(&self, timeout: Duration) -> WakeReason {
            let ts = Timespec {
                tv_sec: timeout.as_secs() as i64,
                tv_nsec: timeout.subsec_nanos() as i64,
            };
            let mut out = [Kevent::default(); 8];
            let n = unsafe {
                kevent(
                    self.fd,
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    out.len() as c_int,
                    &ts,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error();
                if self.parent_died_now() {
                    return WakeReason::ParentDied;
                }
                // Guard against busy-spinning at 100% CPU on any persistent non-EINTR kevent error.
                if err != Some(EINTR) && !timeout.is_zero() {
                    std::thread::sleep(timeout);
                }
                return WakeReason::PollTick;
            }
            if n == 0 {
                if self.parent_died_now() {
                    return WakeReason::ParentDied;
                }
                return WakeReason::PollTick;
            }
            for ev in &out[..(n as usize)] {
                if ev.filter == EVFILT_SIGNAL {
                    return WakeReason::Signal(ev.ident as i32);
                }
                if ev.filter == EVFILT_PROC && self.parent_pid == Some(ev.ident as u32) {
                    return WakeReason::ParentDied;
                }
            }
            if self.parent_died_now() {
                return WakeReason::ParentDied;
            }
            WakeReason::ChildEvent
        }
    }

    impl Drop for KqGuard {
        fn drop(&mut self) {
            unsafe {
                if self.prev_sigterm != SIG_ERR {
                    signal(SIGTERM, self.prev_sigterm);
                }
                if self.prev_sigint != SIG_ERR {
                    signal(SIGINT, self.prev_sigint);
                }
                let _ = close(self.fd);
            }
        }
    }

    pub enum WakeReason {
        PollTick,
        ChildEvent,
        ParentDied,
        Signal(i32),
    }

    pub unsafe fn reset_child_signals() {
        unsafe {
            signal(SIGTERM, SIG_DFL);
            signal(SIGINT, SIG_DFL);
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicI32, Ordering};

    pub const SIGINT: c_int = 2;
    pub const SIGKILL: c_int = 9;
    pub const SIGTERM: c_int = 15;
    pub const SIG_DFL: usize = 0;
    const SIG_ERR: usize = usize::MAX;

    static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

    extern "C" fn on_signal(sig: c_int) {
        RECEIVED_SIGNAL.store(sig, Ordering::SeqCst);
    }

    unsafe extern "C" {
        pub fn kill(pid: c_int, sig: c_int) -> c_int;
        pub fn getppid() -> c_int;
        fn signal(sig: c_int, handler: usize) -> usize;
    }

    pub fn process_footprint_bytes(pid: u32) -> u64 {
        let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return 0;
        };
        let mut rss_kb: u64 = 0;
        let mut swap_kb: u64 = 0;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmSwap:") {
                swap_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
        rss_kb.saturating_add(swap_kb).saturating_mul(1024)
    }

    fn list_direct_children(pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
            return out;
        };
        for entry in tasks.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(content) = fs::read_to_string(children_path) {
                for tok in content.split_whitespace() {
                    if let Ok(p) = tok.parse::<u32>()
                        && p > 1
                    {
                        out.push(p);
                    }
                }
            }
        }
        out
    }

    pub fn collect_tree_pids_bounded(
        root_pid: u32,
        _child_pgid: u32,
        max_pids: usize,
    ) -> TreeSnapshot {
        let limit = max_pids.max(1);
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut truncated = false;
        if root_pid > 1 {
            seen.insert(root_pid);
            queue.push_back(root_pid);
        }
        while let Some(pid) = queue.pop_front() {
            for child in list_direct_children(pid) {
                if !seen.contains(&child) {
                    if seen.len() >= limit {
                        truncated = true;
                        break;
                    }
                    seen.insert(child);
                    queue.push_back(child);
                }
            }
            if truncated {
                break;
            }
        }
        TreeSnapshot {
            pids: seen.into_iter().collect(),
            truncated,
        }
    }

    pub fn send_sigkill_pgid(pgid: u32) {
        if let Ok(pg) = c_int::try_from(pgid)
            && pg > 1
        {
            unsafe {
                let _ = kill(-pg, SIGKILL);
            }
        }
    }

    pub fn send_sigkill_pid(pid: u32) {
        if let Ok(p) = c_int::try_from(pid)
            && p > 1
        {
            unsafe {
                let _ = kill(p, SIGKILL);
            }
        }
    }

    pub struct KqGuard {
        parent_pid: Option<u32>,
        prev_sigterm: usize,
        prev_sigint: usize,
    }

    impl KqGuard {
        pub fn new(parent_tether: bool) -> io::Result<(Self, bool)> {
            let initial_ppid = unsafe { getppid() };
            RECEIVED_SIGNAL.store(0, Ordering::SeqCst);
            let prev_sigterm = unsafe { signal(SIGTERM, on_signal as usize) };
            let prev_sigint = unsafe { signal(SIGINT, on_signal as usize) };
            let tracked = if parent_tether && initial_ppid > 1 {
                Some(initial_ppid as u32)
            } else {
                None
            };
            let dead = tracked.is_some_and(|p| unsafe { getppid() as u32 != p });
            Ok((
                Self {
                    parent_pid: tracked,
                    prev_sigterm,
                    prev_sigint,
                },
                dead,
            ))
        }

        pub fn watch_child(&self, _child_pid: u32) {}

        pub fn parent_died_now(&self) -> bool {
            self.parent_pid.is_some_and(|p| unsafe { getppid() as u32 != p })
        }

        pub fn wait_events(&self, timeout: Duration) -> WakeReason {
            let until = Instant::now() + timeout;
            loop {
                let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
                if sig != 0 {
                    return WakeReason::Signal(sig);
                }
                if self.parent_died_now() {
                    return WakeReason::ParentDied;
                }
                let rem = until.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return WakeReason::PollTick;
                }
                std::thread::sleep(rem.min(Duration::from_millis(25)));
            }
        }
    }

    impl Drop for KqGuard {
        fn drop(&mut self) {
            unsafe {
                if self.prev_sigterm != SIG_ERR {
                    signal(SIGTERM, self.prev_sigterm);
                }
                if self.prev_sigint != SIG_ERR {
                    signal(SIGINT, self.prev_sigint);
                }
            }
        }
    }

    pub enum WakeReason {
        PollTick,
        ChildEvent,
        ParentDied,
        Signal(i32),
    }

    pub unsafe fn reset_child_signals() {
        unsafe {
            signal(SIGTERM, SIG_DFL);
            signal(SIGINT, SIG_DFL);
        }
    }
}

// -----------------------------------------------------------------------------------------------
// Public API
// -----------------------------------------------------------------------------------------------

pub fn process_footprint_bytes(pid: u32) -> u64 {
    platform::process_footprint_bytes(pid)
}

pub fn collect_tree_pids_bounded(root_pid: u32, child_pgid: u32, max_pids: usize) -> TreeSnapshot {
    platform::collect_tree_pids_bounded(root_pid, child_pgid, max_pids)
}

pub fn collect_tree_pids(root_pid: u32, child_pgid: u32) -> Vec<u32> {
    collect_tree_pids_bounded(root_pid, child_pgid, DEFAULT_MAX_TREE_PIDS).pids
}

/// Measure summed physical footprint across the supervised tree, failing closed (`Err(seen)`)
/// if enumeration truncates at `max_pids`.
pub fn tree_footprint_checked(
    root_pid: u32,
    child_pgid: u32,
    max_pids: usize,
) -> Result<u64, usize> {
    let snap = collect_tree_pids_bounded(root_pid, child_pgid, max_pids);
    if snap.truncated {
        return Err(snap.pids.len());
    }
    let mut total: u64 = 0;
    for pid in snap.pids {
        total = total.saturating_add(process_footprint_bytes(pid));
    }
    Ok(total)
}

pub fn tree_footprint_bytes(root_pid: u32, child_pgid: u32) -> u64 {
    let snap = collect_tree_pids_bounded(root_pid, child_pgid, DEFAULT_MAX_TREE_PIDS);
    let mut total: u64 = 0;
    for pid in snap.pids {
        total = total.saturating_add(process_footprint_bytes(pid));
    }
    total
}

/// Kill the child process group AND every discovered descendant PID (even if a descendant called
/// `setpgid`/`setsid`), then reap the direct child handle.
pub fn kill_tree(child: &mut Child, child_pid: u32) {
    // Snapshot descendants BEFORE killing the root, while parent->child links are still intact.
    let first_pass = collect_tree_pids_bounded(child_pid, child_pid, DEFAULT_MAX_TREE_PIDS).pids;
    platform::send_sigkill_pgid(child_pid);
    for pid in first_pass {
        platform::send_sigkill_pid(pid);
    }
    // Second pass catches any child forked during the kill race.
    let second_pass = collect_tree_pids_bounded(child_pid, child_pid, DEFAULT_MAX_TREE_PIDS).pids;
    platform::send_sigkill_pgid(child_pid);
    for pid in second_pass {
        platform::send_sigkill_pid(pid);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn status_to_termination(status: ExitStatus) -> CapTermination {
    if let Some(code) = status.code() {
        return CapTermination::Exited(code);
    }
    #[cfg(unix)]
    if let Some(sig) = status.signal() {
        return CapTermination::Signaled(sig);
    }
    CapTermination::Exited(1)
}

pub fn run_capped(
    program: &OsString,
    args: &[OsString],
    cfg: &CapConfig,
) -> io::Result<CapTermination> {
    let (guard, parent_already_dead) = platform::KqGuard::new(cfg.parent_tether)?;
    if parent_already_dead {
        return Ok(CapTermination::ParentDied);
    }

    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(unix)]
    {
        cmd.process_group(0);
        // SAFETY: `reset_child_signals` only calls async-signal-safe `signal(SIG, SIG_DFL)`.
        unsafe {
            cmd.pre_exec(|| {
                platform::reset_child_signals();
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    guard.watch_child(child_pid);

    let deadline = cfg.timeout.map(|d| Instant::now() + d);
    let poll_interval = cfg.poll_interval.max(Duration::from_millis(5));
    let max_tree_pids = cfg.max_tree_pids.max(1);
    let mut peak_bytes: u64 = 0;

    loop {
        if guard.parent_died_now() {
            kill_tree(&mut child, child_pid);
            return Ok(CapTermination::ParentDied);
        }

        if let Some(status) = child.try_wait()? {
            // Reap any lingering grandchildren left in PGID Q after the direct child exited.
            let stragglers = collect_tree_pids_bounded(child_pid, child_pid, DEFAULT_MAX_TREE_PIDS).pids;
            if !stragglers.is_empty() {
                platform::send_sigkill_pgid(child_pid);
                for pid in stragglers {
                    platform::send_sigkill_pid(pid);
                }
            }
            return Ok(status_to_termination(status));
        }

        if cfg.max_footprint_bytes > 0 {
            match tree_footprint_checked(child_pid, child_pid, max_tree_pids) {
                Ok(footprint) => {
                    if footprint > peak_bytes {
                        peak_bytes = footprint;
                    }
                    if footprint > cfg.max_footprint_bytes {
                        kill_tree(&mut child, child_pid);
                        return Ok(CapTermination::FootprintExceeded {
                            peak_bytes,
                            limit_bytes: cfg.max_footprint_bytes,
                        });
                    }
                }
                Err(seen) => {
                    kill_tree(&mut child, child_pid);
                    return Ok(CapTermination::TreeTruncated {
                        seen,
                        limit: max_tree_pids,
                    });
                }
            }
        }

        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            kill_tree(&mut child, child_pid);
            return Ok(CapTermination::TimedOut);
        }

        let wait_for = match deadline {
            Some(dl) => dl.saturating_duration_since(Instant::now()).min(poll_interval),
            None => poll_interval,
        };

        match guard.wait_events(wait_for) {
            platform::WakeReason::ParentDied => {
                kill_tree(&mut child, child_pid);
                return Ok(CapTermination::ParentDied);
            }
            platform::WakeReason::Signal(sig) => {
                kill_tree(&mut child, child_pid);
                return Ok(CapTermination::SupervisorSignaled(sig));
            }
            platform::WakeReason::ChildEvent | platform::WakeReason::PollTick => {}
        }
    }
}
