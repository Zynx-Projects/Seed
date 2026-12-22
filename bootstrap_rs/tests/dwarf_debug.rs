//! Integration tests for `-g` / `--debug` DWARF v4 emission across all three
//! native targets: Mach-O arm64 (`__DWARF`), Linux ELF64 (`.debug_*`), and
//! Windows PE32+ (DWARF-in-PE with COFF long section names & symbol table).

use std::path::PathBuf;
use std::process::Command;

fn zynxc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zynxc-seed"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn emits_deterministic_dwarf_v4_across_all_three_targets() {
    let root = repo_root();
    let src = root.join("tests/cases/003_struct_ptr.zx");
    let std_dir = root.join("std");
    let tmp = std::env::temp_dir().join("zynx_dwarf_v4_test");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create tmp dir");

    for (target, ext) in [
        ("macos-arm64", "macho"),
        ("linux-x64", "elf"),
        ("windows-x64", "exe"),
    ] {
        let out_a = tmp.join(format!("a_{target}.{ext}"));
        let out_b = tmp.join(format!("b_{target}.{ext}"));
        for out in [&out_a, &out_b] {
            let status = Command::new(zynxc_bin())
                .arg("build")
                .arg(&src)
                .arg("-g")
                .arg("--std-dir")
                .arg(&std_dir)
                .arg("--target")
                .arg(target)
                .arg("-o")
                .arg(out)
                .status()
                .expect("run zynxc-seed build -g");
            assert!(status.success(), "build -g failed for {target}");
        }
        let bytes_a = std::fs::read(&out_a).expect("read a");
        let bytes_b = std::fs::read(&out_b).expect("read b");
        assert_eq!(bytes_a, bytes_b, "non-deterministic -g output for {target}");
        assert!(
            bytes_a.windows(11).any(|w| w == b"zynxc 0.1.0"),
            "missing DWARF producer string in {target}"
        );
        assert!(
            bytes_a.windows(8).any(|w| w == b"sum_list"),
            "missing DWARF function symbol in {target}"
        );

        // On macOS hosts, verify every target's DWARF v4 output with Apple's `dwarfdump --verify`.
        if cfg!(target_os = "macos") {
            let verify = Command::new("dwarfdump")
                .arg("--verify")
                .arg(&out_a)
                .output()
                .expect("run dwarfdump --verify");
            let stdout = String::from_utf8_lossy(&verify.stdout);
            let stderr = String::from_utf8_lossy(&verify.stderr);
            assert!(
                verify.status.success() && stdout.contains("No errors."),
                "dwarfdump --verify failed for {target}:\nstdout={stdout}\nstderr={stderr}"
            );
        }
    }

    // On macOS ARM64 host, also execute the -g binary natively to confirm code signing & runtime.
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        let run = Command::new(tmp.join("a_macos-arm64.macho"))
            .output()
            .expect("run macOS -g binary");
        assert!(run.status.success(), "-g macOS binary exited non-zero");
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "42");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
