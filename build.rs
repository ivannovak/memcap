use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let c_path = out_dir.join("darwin_abi_probe.c");
    let bin_path = out_dir.join("darwin_abi_probe");
    let rs_path = out_dir.join("darwin_abi.rs");

    let probe_src = r#"
#include <stdio.h>
#include <stddef.h>
#include <signal.h>
#include <sys/resource.h>
#include <libproc.h>
#include <sys/event.h>

int main(void) {
    printf("pub const SDK_RUSAGE_INFO_V4: i32 = %d;\n", RUSAGE_INFO_V4);
    printf("pub const SDK_RUSAGE_INFO_V4_SIZE: usize = %zu;\n", sizeof(struct rusage_info_v4));
    printf("pub const SDK_RI_PHYS_FOOTPRINT_OFFSET: usize = %zu;\n", offsetof(struct rusage_info_v4, ri_phys_footprint));
    printf("pub const SDK_PROC_PGRP_ONLY: u32 = %u;\n", (unsigned)PROC_PGRP_ONLY);
    printf("pub const SDK_PROC_PPID_ONLY: u32 = %u;\n", (unsigned)PROC_PPID_ONLY);
    printf("pub const SDK_KEVENT_SIZE: usize = %zu;\n", sizeof(struct kevent));
    printf("pub const SDK_EVFILT_PROC: i16 = %d;\n", EVFILT_PROC);
    printf("pub const SDK_EVFILT_SIGNAL: i16 = %d;\n", EVFILT_SIGNAL);
    printf("pub const SDK_EV_ADD: u16 = %u;\n", (unsigned)EV_ADD);
    printf("pub const SDK_EV_ONESHOT: u16 = %u;\n", (unsigned)EV_ONESHOT);
    printf("pub const SDK_NOTE_EXIT: u32 = %u;\n", (unsigned)NOTE_EXIT);
    printf("pub const SDK_SIGINT: i32 = %d;\n", SIGINT);
    printf("pub const SDK_SIGKILL: i32 = %d;\n", SIGKILL);
    printf("pub const SDK_SIGTERM: i32 = %d;\n", SIGTERM);
    return 0;
}
"#;

    fs::write(&c_path, probe_src).expect("write darwin_abi_probe.c");

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let status = Command::new(&cc)
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke C compiler '{cc}' for Darwin ABI pin: {e}"));
    assert!(
        status.success(),
        "Darwin ABI probe failed to compile with '{cc}' (exit {status})"
    );

    let output = Command::new(&bin_path)
        .output()
        .expect("failed to execute darwin_abi_probe");
    assert!(
        output.status.success(),
        "darwin_abi_probe exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    fs::write(&rs_path, &output.stdout).expect("write darwin_abi.rs");
}
