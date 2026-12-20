use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn memcap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_memcap")
}

#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let Ok(p) = i32::try_from(pid) else {
        return false;
    };
    if p <= 1 {
        return false;
    }
    let rc = unsafe { kill(p, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM means the process exists even if we cannot signal it; ESRCH means dead.
    std::io::Error::last_os_error().raw_os_error() == Some(1)
}

#[cfg(unix)]
fn force_kill(pid: u32) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if let Ok(p) = i32::try_from(pid)
        && p > 1
    {
        unsafe {
            let _ = kill(p, 9);
        }
    }
}

fn wait_for_pid_file(path: &Path, timeout: Duration) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(path)
            && let Ok(pid) = s.trim().parse::<u32>()
            && pid > 1
        {
            return Some(pid);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    None
}

fn wait_until_dead(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !pid_alive(pid)
}

fn unique_tmp_file(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("memcap-test-{tag}-{}-{nanos}.pid", std::process::id()))
}

#[test]
fn instrument_footprint_measures_real_allocation() {
    let before = memcap::process_footprint_bytes(std::process::id());
    assert!(before > 0, "process_footprint_bytes returned 0 for self");
    // Touch 32 MiB of non-zero bytes so the OS commits real anonymous pages.
    let mut buf = vec![0x5Au8; 32 * 1024 * 1024];
    std::hint::black_box(&mut buf);
    let after = memcap::process_footprint_bytes(std::process::id());
    assert!(
        after >= before.saturating_add(16 * 1024 * 1024),
        "expected footprint to grow by >=16 MiB after touching 32 MiB; before={before} after={after}"
    );
    drop(buf);
}

#[test]
fn clean_child_passes_stdout_and_exit_code_through() {
    let out = Command::new(memcap_bin())
        .args(["--max-footprint-mib", "256", "--poll-ms", "25", "--", "sh", "-c", "printf hello-memcap"])
        .output()
        .expect("spawn memcap");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello-memcap");

    let out42 = Command::new(memcap_bin())
        .args(["--max-footprint-mib", "256", "--", "sh", "-c", "exit 42"])
        .output()
        .expect("spawn memcap");
    assert_eq!(out42.status.code(), Some(42));
}

#[test]
fn footprint_cap_kills_external_buffer_balloon_in_child() {
    // Allocate and touch 180 MiB of non-zero bytes (incompressible-ish stride so macOS compressor
    // cannot shrink 180 MiB below 64 MiB), then wait briefly so the stub would exit 0 if uncapped.
    let py = r#"
import os, time
chunks = []
for _ in range(180):
    chunks.append(os.urandom(1024 * 1024))
time.sleep(0.5)
"#;
    let out = Command::new(memcap_bin())
        .args(["--max-footprint-mib", "64", "--poll-ms", "25", "--timeout-ms", "4000", "--", "python3", "-c", py])
        .output()
        .expect("spawn memcap");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(137),
        "expected exit 137 (footprint kill); got {:?}, stderr={stderr}",
        out.status.code()
    );
    assert!(
        stderr.contains("reason=footprint_exceeded"),
        "expected structured stderr diagnostic, got: {stderr}"
    );
}

#[test]
fn footprint_cap_kills_grandchild_in_separate_pgid() {
    let pidfile = unique_tmp_file("grandchild");
    let py_grandchild = format!(
        r#"
import os, time
with open({:?}, "w") as f:
    f.write(str(os.getpid()))
    f.flush()
chunks = [os.urandom(1024 * 1024) for _ in range(160)]
time.sleep(5)
"#,
        pidfile.to_string_lossy()
    );
    // Intermediate child places grandchild in its own PGID (start_new_session=True) to defeat naive PGID-only kills.
    let py_child = format!(
        r#"
import subprocess, sys, time
p = subprocess.Popen([sys.executable, "-c", {:?}], start_new_session=True)
time.sleep(5)
"#,
        py_grandchild
    );
    let out = Command::new(memcap_bin())
        .args(["--max-footprint-mib", "64", "--poll-ms", "25", "--timeout-ms", "4000", "--", "python3", "-c", &py_child])
        .output()
        .expect("spawn memcap");

    let gc_pid = wait_for_pid_file(&pidfile, Duration::from_millis(50))
        .expect("grandchild pid file must be written before footprint kill");
    let _ = fs::remove_file(&pidfile);

    let gc_dead = wait_until_dead(gc_pid, Duration::from_millis(500));
    if !gc_dead {
        force_kill(gc_pid);
    }

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(137),
        "expected exit 137 for grandchild balloon; got {:?}, stderr={stderr}",
        out.status.code()
    );
    assert!(gc_dead, "grandchild pid {gc_pid} survived footprint kill");
}

#[test]
fn parent_death_sigkill_reaps_caged_child_without_orphan() {
    let sleeper_pidfile = unique_tmp_file("orphan-sleeper");
    let memcap_pidfile = unique_tmp_file("orphan-memcap");

    // Intermediate parent (like Striatum) spawns memcap in a separate PGID (start_new_session=True)
    // and then waits. Our test SIGKILLs the intermediate parent directly.
    let py_sleeper = format!(
        r#"
import os, time
with open({:?}, "w") as f:
    f.write(str(os.getpid()))
    f.flush()
time.sleep(30)
"#,
        sleeper_pidfile.to_string_lossy()
    );
    let py_mid = format!(
        r#"
import subprocess, sys, time
p = subprocess.Popen(
    [{:?}, "--max-footprint-mib", "256", "--poll-ms", "25", "--", sys.executable, "-c", {:?}],
    start_new_session=True,
)
with open({:?}, "w") as f:
    f.write(str(p.pid))
    f.flush()
p.wait()
"#,
        memcap_bin(),
        py_sleeper,
        memcap_pidfile.to_string_lossy()
    );

    let mut mid = Command::new("python3")
        .args(["-c", &py_mid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn intermediate parent");

    let memcap_pid = wait_for_pid_file(&memcap_pidfile, Duration::from_secs(3))
        .expect("memcap did not start in time");
    let sleeper_pid = wait_for_pid_file(&sleeper_pidfile, Duration::from_secs(3))
        .expect("sleeper did not start in time");

    // Simulate Hypsograph sending SIGKILL to Striatum (intermediate parent).
    let _ = mid.kill();
    let _ = mid.wait();

    let sleeper_dead = wait_until_dead(sleeper_pid, Duration::from_millis(800));
    let memcap_dead = wait_until_dead(memcap_pid, Duration::from_millis(800));

    // Clean up any leaked processes before asserting (critical during red-first run!).
    if !sleeper_dead {
        force_kill(sleeper_pid);
    }
    if !memcap_dead {
        force_kill(memcap_pid);
    }
    let _ = fs::remove_file(&sleeper_pidfile);
    let _ = fs::remove_file(&memcap_pidfile);

    assert!(sleeper_dead, "caged sleeper pid {sleeper_pid} was orphaned after parent SIGKILL");
    assert!(memcap_dead, "memcap pid {memcap_pid} did not exit after parent SIGKILL");
}

#[test]
fn timeout_kills_entire_process_tree_and_exits_124() {
    let pidfile = unique_tmp_file("timeout-bg");
    let cmd = format!("sleep 4 & echo $! > {}; wait", pidfile.to_string_lossy());
    let out = Command::new(memcap_bin())
        .args(["--max-footprint-mib", "256", "--poll-ms", "25", "--timeout-ms", "500", "--", "sh", "-c", &cmd])
        .output()
        .expect("spawn memcap");

    let bg_pid = wait_for_pid_file(&pidfile, Duration::from_millis(100))
        .expect("background sleeper pid file must be written before timeout");
    let _ = fs::remove_file(&pidfile);

    let bg_dead = wait_until_dead(bg_pid, Duration::from_millis(500));
    if !bg_dead {
        force_kill(bg_pid);
    }

    assert_eq!(out.status.code(), Some(124), "expected timeout exit 124, got {:?}", out.status.code());
    assert!(bg_dead, "background child pid {bg_pid} survived timeout kill");
}

#[test]
fn sigterm_to_memcap_kills_child_tree_cleanly() {
    let pidfile = unique_tmp_file("sigterm-bg");
    let cmd = format!("sleep 30 & echo $! > {}; wait", pidfile.to_string_lossy());
    let mut child = Command::new(memcap_bin())
        .args(["--max-footprint-mib", "256", "--poll-ms", "25", "--", "sh", "-c", &cmd])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn memcap");

    let bg_pid = wait_for_pid_file(&pidfile, Duration::from_secs(3)).expect("bg sleeper did not start");

    #[cfg(unix)]
    unsafe {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let _ = kill(child.id() as i32, 15);
    }

    let bg_dead = wait_until_dead(bg_pid, Duration::from_millis(800));
    let _ = child.kill();
    let _ = child.wait();
    if !bg_dead {
        force_kill(bg_pid);
    }
    let _ = fs::remove_file(&pidfile);

    assert!(bg_dead, "background child pid {bg_pid} survived SIGTERM to memcap");
}

#[cfg(target_os = "macos")]
#[test]
fn instrument_distinguishes_phys_footprint_from_resident_size() {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;

    const PROT_READ: i32 = 1;
    const MAP_SHARED: i32 = 1;
    const MAP_FAILED: *mut std::ffi::c_void = !0usize as *mut std::ffi::c_void;

    unsafe extern "C" {
        fn mmap(
            addr: *mut std::ffi::c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut std::ffi::c_void;
        fn munmap(addr: *mut std::ffi::c_void, len: usize) -> i32;
    }

    let path = unique_tmp_file("mmap-ro");
    let size: usize = 64 * 1024 * 1024;
    let chunk = vec![0x5Au8; 1024 * 1024];
    {
        let mut f = fs::File::create(&path).expect("create 64 MiB temp file");
        for _ in 0..64 {
            f.write_all(&chunk).expect("write chunk");
        }
        f.sync_all().expect("sync temp file");
    }

    let file = fs::File::open(&path).expect("open temp file read-only");
    let before = memcap::process_footprint_bytes(std::process::id());
    let ptr = unsafe {
        mmap(
            std::ptr::null_mut(),
            size,
            PROT_READ,
            MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(ptr, MAP_FAILED, "mmap failed");

    // Fault every 16 KiB page read-only so ri_resident_size grows by ~64 MiB while
    // ri_phys_footprint stays flat (~0 MiB).
    let mut acc: u8 = 0;
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) };
    for off in (0..size).step_by(16 * 1024) {
        acc ^= unsafe { std::ptr::read_volatile(&bytes[off]) };
    }
    std::hint::black_box(acc);
    let after = memcap::process_footprint_bytes(std::process::id());

    unsafe {
        let _ = munmap(ptr, size);
    }
    drop(file);
    let _ = fs::remove_file(&path);

    let delta = after.saturating_sub(before);
    assert!(
        delta < 16 * 1024 * 1024,
        "clean 64 MiB read-only mmap inflated process_footprint_bytes by {} MiB (before={before}, after={after}); likely reading ri_resident_size (offset 64) instead of ri_phys_footprint (offset 72)!",
        delta / (1024 * 1024)
    );
}

#[cfg(unix)]
#[test]
fn library_run_capped_restores_caller_signal_handlers() {
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    const SIG_DFL: usize = 0;
    const SIG_IGN: usize = 1;

    unsafe extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }

    // Install SIG_DFL explicitly before calling run_capped so we know the exact prior disposition.
    unsafe {
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
    }

    let cfg = memcap::CapConfig::default();
    let res = memcap::run_capped(
        &std::ffi::OsString::from("sh"),
        &[std::ffi::OsString::from("-c"), std::ffi::OsString::from("exit 0")],
        &cfg,
    )
    .expect("run_capped");
    assert_eq!(res, memcap::CapTermination::Exited(0));

    let prev_term = unsafe { signal(SIGTERM, SIG_DFL) };
    let prev_int = unsafe { signal(SIGINT, SIG_DFL) };
    assert_ne!(prev_term, SIG_IGN, "run_capped left SIGTERM set to SIG_IGN in caller");
    assert_ne!(prev_int, SIG_IGN, "run_capped left SIGINT set to SIG_IGN in caller");
    assert_eq!(prev_term, SIG_DFL, "SIGTERM disposition was not restored to SIG_DFL");
    assert_eq!(prev_int, SIG_DFL, "SIGINT disposition was not restored to SIG_DFL");
}

#[test]
fn tree_truncation_fails_closed_and_kills_tree() {
    let pidfile1 = unique_tmp_file("trunc-1");
    let pidfile2 = unique_tmp_file("trunc-2");
    let cmd = format!(
        "sleep 10 & echo $! > {}; sleep 10 & echo $! > {}; wait",
        pidfile1.to_string_lossy(),
        pidfile2.to_string_lossy()
    );
    // 3 processes in tree (sh + 2 sleeps) with --max-tree-pids 2 MUST trigger fail-closed truncation!
    let out = Command::new(memcap_bin())
        .args([
            "--max-footprint-mib",
            "512",
            "--poll-ms",
            "25",
            "--timeout-ms",
            "3000",
            "--max-tree-pids",
            "2",
            "--",
            "sh",
            "-c",
            &cmd,
        ])
        .output()
        .expect("spawn memcap");

    let p1 = wait_for_pid_file(&pidfile1, Duration::from_millis(100));
    let p2 = wait_for_pid_file(&pidfile2, Duration::from_millis(100));
    let _ = fs::remove_file(&pidfile1);
    let _ = fs::remove_file(&pidfile2);

    let d1 = p1.is_none_or(|p| wait_until_dead(p, Duration::from_millis(500)));
    let d2 = p2.is_none_or(|p| wait_until_dead(p, Duration::from_millis(500)));
    if let Some(p) = p1
        && !d1
    {
        force_kill(p);
    }
    if let Some(p) = p2
        && !d2
    {
        force_kill(p);
    }

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(137),
        "expected exit 137 on tree truncation; got {:?}, stderr={stderr}",
        out.status.code()
    );
    assert!(
        stderr.contains("reason=tree_truncated"),
        "expected reason=tree_truncated diagnostic, got: {stderr}"
    );
    assert!(d1 && d2, "descendants survived fail-closed tree truncation kill");
}
