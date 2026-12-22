//! End-to-end tests for cross-platform process stdout/stderr capture in `std/process`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_zynxc-seed")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("bootstrap_rs lives inside the workspace root")
        .to_path_buf()
}

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("zynxc-proc-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn emits_deterministic_binaries_for_process_capture_across_all_targets() {
    let dir = temp_dir("cross");
    let src_path = dir.join("proc_cross.zx");
    let src = r#"
import "std/process";
import "std/console";
import "std/time";

fn main() => int {
    int t0 = clock_monotonic_ns();
    rc, out, err = run_capture("echo hi");
    int t1 = clock_monotonic_ns();
    if t1 < t0 { return 99; }
    print_int(rc);
    println(out);
    eprintln(err);
    str_free(out);
    str_free(err);
    rc2, out2, err2 = run_capture_clean("echo hi");
    str_free(out2);
    str_free(err2);
    return rc2;
}
"#;
    fs::write(&src_path, src).expect("write test source");

    for target in ["windows-x64", "linux-x64", "macos-arm64"] {
        let out_a = dir.join(format!("out_{target}_a.bin"));
        let out_b = dir.join(format!("out_{target}_b.bin"));
        for out in [&out_a, &out_b] {
            let status = Command::new(binary())
                .env("PATH", "")
                .arg("build")
                .arg("--std-dir")
                .arg(repo_root().join("std"))
                .arg("--target")
                .arg(target)
                .arg(&src_path)
                .arg("-o")
                .arg(out)
                .status()
                .expect("run zynxc-seed build");
            assert!(status.success(), "build failed for {target}");
        }
        let bytes_a = fs::read(&out_a).expect("read out_a");
        let bytes_b = fs::read(&out_b).expect("read out_b");
        assert_eq!(bytes_a, bytes_b, "non-deterministic build for {target}");
        assert!(bytes_a.len() > 256);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn captures_stdout_stderr_exit_codes_large_output_and_clean_path() {
    let dir = temp_dir("run");
    let child_src = dir.join("child_emitter.zx");
    let child_exe = dir.join(if cfg!(windows) {
        "child_emitter.exe"
    } else {
        "child_emitter"
    });
    let runner_src = dir.join("runner.zx");
    let runner_exe = dir.join(if cfg!(windows) {
        "runner.exe"
    } else {
        "runner"
    });

    // Helper binary writes both large stdout (~40KB) and large stderr (~20KB), plus PATH check.
    let child_code = r#"
import "std/console";
import "std/os";

fn main() => int {
    str mode = "";
    if arg_count() > 1 {
        mode = arg_get(1);
    }
    if mode == "path" {
        print(env_get("PATH"));
        return 0;
    }
    // Write interleaved ~40KB stdout and ~20KB stderr (exceeds default pipe buffers).
    int i = 0;
    while i < 500 {
        println("OUT_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789");
        if i % 2 == 0 {
            eprintln("ERR_abcdefghijklmnopqrstuvwxyz_abcdefghijklmnopqrstuvwxyz_abcdefghijklmnopqrstuv");
        }
        i += 1;
    }
    return 42;
}
"#;
    fs::write(&child_src, child_code).expect("write child source");

    let runner_code = r#"
import "std/process";
import "std/console";
import "std/os";
import "std/mem";
import "std/time";

fn starts_with(str s, str prefix) => bool {
    if s.len < prefix.len {
        return false;
    }
    return str_from_parts(s.ptr, prefix.len) == prefix;
}

fn main() => int {
    str child = arg_get(1);

    // 1) Large interleaved stdout/stderr + exit code 42
    int t_start = clock_monotonic_ns();
    rc, out, err = run_capture(child);
    int t_end = clock_monotonic_ns();
    if t_start <= 0 || t_end < t_start {
        println("clock_monotonic_ns invalid");
        return 7;
    }
    if rc != 42 {
        println("bad exit code");
        str_free(out);
        str_free(err);
        return 1;
    }
    if out.len != 40500 && out.len != 41000 {
        println("unexpected out len");
        print_int(out.len);
        str_free(out);
        str_free(err);
        return 2;
    }
    if err.len != 20250 && err.len != 20500 {
        println("unexpected err len");
        print_int(err.len);
        str_free(out);
        str_free(err);
        return 3;
    }
    if !starts_with(out, "OUT_0123456789") || !starts_with(err, "ERR_abcdef") {
        println("unexpected prefix");
        str_free(out);
        str_free(err);
        return 4;
    }
    str_free(out);
    str_free(err);

    // 2) Clean PATH mode clears PATH inside child process
    str path_cmd = arg_get(2);
    rc_p, out_p, err_p = run_capture_clean(path_cmd);
    if rc_p != 0 || out_p.len != 0 || err_p.len != 0 {
        println("clean PATH mismatch");
        str_free(out_p);
        str_free(err_p);
        return 5;
    }
    str_free(out_p);
    str_free(err_p);

    // 3) Bare nonexistent binary returns non-zero cleanly
    rc_m, out_m, err_m = run_capture_clean("definitely_missing_zynx_tool_xyz");
    if rc_m == 0 {
        println("expected failure for missing binary");
        str_free(out_m);
        str_free(err_m);
        return 6;
    }
    str_free(out_m);
    str_free(err_m);

    println("PROCESS_CAPTURE_OK");
    return 0;
}
"#;
    fs::write(&runner_src, runner_code).expect("write runner source");

    for (src, exe) in [(&child_src, &child_exe), (&runner_src, &runner_exe)] {
        let build = Command::new(binary())
            .env("PATH", "")
            .arg("build")
            .arg("--std-dir")
            .arg(repo_root().join("std"))
            .arg(src)
            .arg("-o")
            .arg(exe)
            .output()
            .expect("build test binary");
        assert!(
            build.status.success(),
            "build failed for {}: {}",
            src.display(),
            String::from_utf8_lossy(&build.stderr)
        );
    }

    let path_cmd = format!("{} path", child_exe.display());
    let run = Command::new(&runner_exe)
        .arg(&child_exe)
        .arg(&path_cmd)
        .output()
        .expect("run runner_exe");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "runner failed (exit {:?}): stdout={stdout}, stderr={stderr}",
        run.status.code()
    );
    assert_eq!(stdout.trim(), "PROCESS_CAPTURE_OK");

    let _ = fs::remove_dir_all(&dir);
}
