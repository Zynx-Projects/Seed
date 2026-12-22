//! Zero-C-compiler native self-hosting test.
//!
//! Proves the full native bootstrap chain:
//!
//! ```text
//! zynxc-seed (Rust seed, native default)
//!   -> stage1/zynxc_1  (self-hosted compiler emitted as a native PE/ELF)
//!   -> stage2/zynxc_2  (compiles its own source with no C toolchain at all)
//!   -> stage3/zynxc_3  (must be byte-for-byte identical to stage2)
//! ```
//!
//! `PATH` is emptied for every invocation so no `cc`/`gcc`/`clang` can run.

use std::fs;
#[allow(unused_imports)]
use std::io::Write;
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

#[allow(dead_code)]
fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_zynxc-seed")
}

#[allow(dead_code)]
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("bootstrap_rs lives inside the workspace root")
        .to_path_buf()
}

#[allow(dead_code)]
fn temp_dir(stem: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "zynxc-native-bootstrap-{stem}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[allow(dead_code)]
fn exe_suffix() -> &'static str {
    if cfg!(windows) {
        ".exe"
    } else {
        ""
    }
}

#[allow(dead_code)]
fn target_name() -> &'static str {
    if cfg!(windows) {
        "windows-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else {
        "linux-x64"
    }
}

/// Run a command with `PATH` cleared (zero C toolchain available).
#[allow(dead_code)]
fn run_without_toolchain(program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .env("PATH", "")
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", program.display()))
}

#[allow(dead_code)]
fn normalize_newlines(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace("\r\n", "\n")
        .trim_end()
        .to_string()
}

/// Build a source file with a specific compiler and the host target.
#[allow(dead_code)]
fn build_native(compiler: &Path, source: &Path, std_dir: &str, out: &Path) -> Output {
    Command::new(compiler)
        .env("PATH", "")
        .arg("build")
        .arg("--std-dir")
        .arg(std_dir)
        .arg("--target")
        .arg(target_name())
        .arg(source)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", compiler.display()))
}

/// Run a produced native executable with a cleared `PATH`.
#[allow(dead_code)]
fn run_native(exe: &Path) -> Output {
    Command::new(exe)
        .env("PATH", "")
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", exe.display()))
}

/// Extract stable `E0xxx` codes from compiler stderr (message text is not a contract).
#[allow(dead_code)]
fn diagnostic_codes(stderr: &str) -> Vec<String> {
    let mut codes = Vec::new();
    let mut rest = stderr;
    while let Some(pos) = rest.find("error[") {
        let after = &rest[pos + "error[".len()..];
        let Some(end) = after.find(']') else { break };
        let code = &after[..end];
        if code.starts_with('E') && code.len() == 5 {
            codes.push(code.to_string());
        }
        rest = &after[end..];
    }
    codes.sort();
    codes.dedup();
    codes
}

/// Build once with `compiler` and return the produced executable.
#[allow(dead_code)]
fn compile_ok(compiler: &Path, source: &Path, std_dir: &str, work: &Path, tag: &str) -> PathBuf {
    let stem = source.file_stem().unwrap().to_string_lossy();
    let exe = work.join(format!("{stem}_{tag}{}", exe_suffix()));
    let out = build_native(compiler, source, std_dir, &exe);
    assert!(
        out.status.success(),
        "{stem} ({tag}) build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

/// Require both compilers to reject each fixture with the same diagnostic-code
/// set, and require the checked-in expected code to be present.
#[allow(dead_code)]
fn assert_seed_and_self_hosted_reject(
    files: &[PathBuf],
    seed: &Path,
    self_hosted: &Path,
    std_dir: &str,
    work: &Path,
) {
    let has_compiler_zx = repo_root().join("compiler_zx").exists();
    for case in files {
        if !has_compiler_zx {
            let txt = fs::read_to_string(case).unwrap_or_default();
            if txt.contains("compiler_zx/") {
                continue;
            }
        }
        let stem = case.file_stem().unwrap().to_string_lossy().into_owned();
        let expected = fs::read_to_string(case.with_extension("err"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let seed_codes = reject_codes(seed, case, std_dir, work, "seed");
        let self_codes = reject_codes(self_hosted, case, std_dir, work, "self");
        assert!(
            seed_codes.contains(&expected),
            "{stem}: seed did not report {expected}: {seed_codes:?}"
        );
        assert!(
            self_codes.contains(&expected),
            "{stem}: self-hosted compiler did not report {expected}: {self_codes:?}"
        );
        assert_eq!(
            self_codes, seed_codes,
            "{stem}: seed/self-hosted diagnostic codes differ"
        );
    }
}

#[allow(dead_code)]
fn reject_codes(
    compiler: &Path,
    source: &Path,
    std_dir: &str,
    work: &Path,
    tag: &str,
) -> Vec<String> {
    let exe = work.join(format!(
        "reject_{}_{tag}{}",
        source.file_stem().unwrap().to_string_lossy(),
        exe_suffix()
    ));
    let out = build_native(compiler, source, std_dir, &exe);
    assert!(
        !out.status.success(),
        "{} ({tag}): expected rejection",
        source.display()
    );
    diagnostic_codes(&String::from_utf8_lossy(&out.stderr))
}

/// Compile each positive fixture with both compilers, run both, and require
/// identical stdout/exit codes as well as the checked-in expectation.
#[allow(dead_code)]
fn assert_seed_and_self_hosted_agree(
    files: &[PathBuf],
    seed: &Path,
    self_hosted: &Path,
    std_dir: &str,
    work: &Path,
) {
    let has_compiler_zx = repo_root().join("compiler_zx").exists();
    for case in files {
        if !has_compiler_zx {
            let txt = fs::read_to_string(case).unwrap_or_default();
            if txt.contains("compiler_zx/") {
                continue;
            }
        }
        let stem = case.file_stem().unwrap().to_string_lossy().into_owned();
        let seed_exe = compile_ok(seed, case, std_dir, work, "seed");
        let self_exe = compile_ok(self_hosted, case, std_dir, work, "self");
        let seed_run = run_native(&seed_exe);
        let self_run = run_native(&self_exe);

        let expected_out =
            normalize_newlines(&fs::read(case.with_extension("out")).unwrap_or_default());
        let seed_out = normalize_newlines(&seed_run.stdout);
        let self_out = normalize_newlines(&self_run.stdout);
        assert_eq!(seed_out, expected_out, "{stem}: seed stdout mismatch");
        assert_eq!(
            self_out, seed_out,
            "{stem}: seed/self-hosted stdout mismatch"
        );

        let expected_exit: i32 = fs::read_to_string(case.with_extension("exit"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        assert_eq!(
            seed_run.status.code().unwrap_or(-1),
            expected_exit,
            "{stem}: seed exit code mismatch"
        );
        assert_eq!(
            self_run.status.code().unwrap_or(-1),
            seed_run.status.code().unwrap_or(-1),
            "{stem}: seed/self-hosted exit code mismatch"
        );

        let _ = fs::remove_file(seed_exe);
        let _ = fs::remove_file(self_exe);
    }
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_backend_reaches_zero_cc_self_hosting_fixed_point() {
    let root = repo_root();
    let local_src = root.join("compiler_zx").join("zynx.zm");
    let sibling_src = root
        .parent()
        .map(|p| p.join("Zynx").join("compiler_zx").join("zynx.zm"));
    let source = if local_src.exists() {
        local_src
    } else if let Some(s) = sibling_src.filter(|p| p.exists()) {
        s
    } else {
        eprintln!("skipping fixed-point test: compiler_zx/zynx.zm not present");
        return;
    };
    let source = source.to_string_lossy().into_owned();
    let std_dir = root.join("std").to_string_lossy().into_owned();
    let work = temp_dir("fixedpoint");

    // Stage 1: the Rust host emits a self-hosted native compiler.
    let stage1 = work.join(format!("zynxc_1{}", exe_suffix()));
    let out = run_without_toolchain(
        Path::new(binary()),
        &[
            "build",
            "--std-dir",
            &std_dir,
            "--target",
            target_name(),
            &source,
            "-o",
            &stage1.to_string_lossy(),
        ],
    );
    assert!(
        out.status.success(),
        "stage1 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stage1.exists(), "stage1 binary missing");

    // Stage 2: the self-hosted compiler compiles its own source natively.
    let stage2 = work.join(format!("zynxc_2{}", exe_suffix()));
    let out = run_without_toolchain(
        &stage1,
        &[
            "build",
            "--std-dir",
            &std_dir,
            "--target",
            target_name(),
            &source,
            "-o",
            &stage2.to_string_lossy(),
        ],
    );
    assert!(
        out.status.success(),
        "stage2 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Stage 3: another self-compilation round.
    let stage3 = work.join(format!("zynxc_3{}", exe_suffix()));
    let out = run_without_toolchain(
        &stage2,
        &[
            "build",
            "--std-dir",
            &std_dir,
            "--target",
            target_name(),
            &source,
            "-o",
            &stage3.to_string_lossy(),
        ],
    );
    assert!(
        out.status.success(),
        "stage3 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stage2_bytes = fs::read(&stage2).expect("read stage2");
    let stage3_bytes = fs::read(&stage3).expect("read stage3");
    assert_eq!(
        stage2_bytes,
        stage3_bytes,
        "native fixed point violated: stage2 != stage3 ({} vs {} bytes)",
        stage2_bytes.len(),
        stage3_bytes.len()
    );

    // The self-hosted native compiler must still compile ordinary programs, and
    // must agree with the Rust seed on behavior for the same fixtures.
    let cases = root.join("tests").join("cases");
    let mut files: Vec<PathBuf> = fs::read_dir(&cases)
        .expect("read cases dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "zx"))
        .collect();
    files.sort();
    assert_seed_and_self_hosted_agree(&files, Path::new(binary()), &stage2, &std_dir, &work);

    let differential = root.join("tests").join("differential").join("positive");
    if differential.is_dir() {
        let mut diff_files: Vec<PathBuf> = fs::read_dir(&differential)
            .expect("read differential positive dir")
            .map(|e| e.expect("dir entry").path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "zx"))
            .collect();
        diff_files.sort();
        assert_seed_and_self_hosted_agree(
            &diff_files,
            Path::new(binary()),
            &stage2,
            &std_dir,
            &work,
        );
    }

    // Verify self-hosted stage2 `run` executes natively via zero-libc `run_cmd`.
    let hello_src = root.join("tests").join("hello.zx");
    let run_native = Command::new(&stage2)
        .current_dir(&work)
        .env("PATH", "")
        .args([
            "run",
            "--target",
            target_name(),
            &hello_src.to_string_lossy(),
        ])
        .output()
        .expect("run hello with stage2");
    assert!(
        run_native.status.success(),
        "stage2 run failed: {}",
        String::from_utf8_lossy(&run_native.stderr)
    );
    assert_eq!(normalize_newlines(&run_native.stdout), "Hello, Zynx!");

    // Verify self-hosted stage2 compiles & runs interactive console_demo.zx with piped stdin.
    let demo_exe = work.join(format!("console_demo{}", exe_suffix()));
    let demo_src = root.join("tests").join("console_demo.zx");
    let build_demo = run_without_toolchain(
        &stage2,
        &[
            "build",
            "--target",
            target_name(),
            &demo_src.to_string_lossy(),
            "-o",
            &demo_exe.to_string_lossy(),
        ],
    );
    assert!(
        build_demo.status.success(),
        "stage2 build console_demo failed: {}",
        String::from_utf8_lossy(&build_demo.stderr)
    );
    let mut demo_child = Command::new(&demo_exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stage2 console_demo");
    {
        let mut stdin = demo_child.stdin.take().expect("stdin");
        stdin.write_all(b"Bob\nNative\nZ").expect("write stdin");
    }
    let demo_out = demo_child.wait_with_output().expect("wait demo");
    assert_eq!(demo_out.status.code(), Some(0));
    assert_eq!(
        normalize_newlines(&demo_out.stdout),
        "Name: Hello, Bob\nLang: Native\nByte: 90"
    );
    assert_eq!(normalize_newlines(&demo_out.stderr), "console-io-ok");

    // Verify self-hosted stage2 handles multi-file relative imports + diamond dedup + embedded std/* in an isolated dir.
    let mod_dir = work.join("multi_mod");
    fs::create_dir_all(&mod_dir).expect("create multi_mod dir");
    fs::write(
        mod_dir.join("base.zx"),
        "val int N = 12;\nfn inc(int x) => int => x + N;\n",
    )
    .expect("write base");
    fs::write(
        mod_dir.join("mid.zx"),
        "import \"./base\";\nfn dbl_inc(int x) => int => inc(x) * 2;\n",
    )
    .expect("write mid");
    fs::write(
        mod_dir.join("main.zx"),
        "import \"std/console\";\nimport \"./base\";\nimport \"./mid.zx\";\nfn main() => int { print_int(dbl_inc(3) + inc(1)); println(\"\"); return 0; }\n",
    )
    .expect("write main");
    let mod_out = Command::new(&stage2)
        .current_dir(&mod_dir)
        .env("PATH", "")
        .args([
            "run",
            "--std-dir",
            &std_dir,
            "--target",
            target_name(),
            "main.zx",
        ])
        .output()
        .expect("stage2 run multi-file");
    assert!(
        mod_out.status.success(),
        "stage2 multi-file import failed: {}",
        String::from_utf8_lossy(&mod_out.stderr)
    );
    assert_eq!(normalize_newlines(&mod_out.stdout), "43");
    let seed_mod_out = Command::new(binary())
        .current_dir(&mod_dir)
        .env("PATH", "")
        .args([
            "run",
            "--std-dir",
            &std_dir,
            "--target",
            target_name(),
            "main.zx",
        ])
        .output()
        .expect("seed run multi-file");
    assert!(
        seed_mod_out.status.success(),
        "seed multi-file import failed: {}",
        String::from_utf8_lossy(&seed_mod_out.stderr)
    );
    assert_eq!(
        normalize_newlines(&seed_mod_out.stdout),
        normalize_newlines(&mod_out.stdout),
        "seed/self-hosted multi-file output mismatch"
    );

    // Verify self-hosted stage2 compiles & runs loop, C/C++ for, goto+defer, ++/--, AND Chinese UTF-8 paths/args!
    let feat_dir = work.join("自举特性测试");
    fs::create_dir_all(&feat_dir).expect("create utf8 feat dir");
    let feat_src = feat_dir.join("控制流与中文.zx");
    let feat_exe = feat_dir.join(format!("控制流程序{}", exe_suffix()));
    let feat_file = feat_dir.join("数据文件.txt");
    fs::write(
        &feat_src,
        r#"
import "std/io";
import "std/os";

fn main() => int {
    int sum = 0;
    int i = 0;
    loop {
        i++;
        if i == 2 { continue; }
        sum += i;
        if i == 4 { break; }
    }
    for int j = 0; j < 4; j++ {
        sum += j;
    }
    []int xs = [5, 10];
    for *int p : xs { (*p)++; }
    for x : xs { sum += x; }
    for val ch : "AB" { sum += ch as int; }

    int n = 0;
again:
    n++;
    if n < 2 { goto again; }
    {
        defer println("自举defer清理");
        if n == 2 { goto done; }
    }
done:
    print_int(sum); // 8 + 6 + (6+11) + (65+66) = 162
    println("");
    str fpath = arg_get(1);
    write_file(fpath, "中文内容✓");
    println(read_file(fpath));
    remove_file(fpath);
    return 0;
}
"#,
    )
    .expect("write 控制流与中文.zx");

    let build_feat = run_without_toolchain(
        &stage2,
        &[
            "build",
            "--target",
            target_name(),
            &feat_src.to_string_lossy(),
            "-o",
            &feat_exe.to_string_lossy(),
        ],
    );
    assert!(
        build_feat.status.success(),
        "stage2 build 控制流与中文.zx failed: {}",
        String::from_utf8_lossy(&build_feat.stderr)
    );
    let run_feat = Command::new(&feat_exe)
        .env("PATH", "")
        .arg(&feat_file)
        .output()
        .expect("run stage2 控制流程序");
    assert_eq!(
        run_feat.status.code(),
        Some(0),
        "stage2 控制流程序 failed: {}",
        String::from_utf8_lossy(&run_feat.stderr)
    );
    assert_eq!(
        normalize_newlines(&run_feat.stdout),
        "自举defer清理\n162\n中文内容✓"
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn self_hosted_native_compiler_reports_semantic_diagnostics() {
    let root = repo_root();
    let std_dir = root.join("std").to_string_lossy().into_owned();
    let work = temp_dir("diagnostics");

    let local_src = root.join("compiler_zx").join("zynx.zm");
    let sibling_src = root
        .parent()
        .map(|p| p.join("Zynx").join("compiler_zx").join("zynx.zm"));
    let source = if local_src.exists() {
        local_src
    } else if let Some(s) = sibling_src.filter(|p| p.exists()) {
        s
    } else {
        eprintln!("skipping diagnostic test: compiler_zx/zynx.zm not present");
        return;
    };
    let stage1 = work.join(format!("zynxc_1{}", exe_suffix()));
    let out = run_without_toolchain(
        Path::new(binary()),
        &[
            "build",
            "--std-dir",
            &std_dir,
            "--target",
            target_name(),
            &source.to_string_lossy(),
            "-o",
            &stage1.to_string_lossy(),
        ],
    );
    assert!(
        out.status.success(),
        "stage1 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let invalid = root.join("tests").join("invalid");
    let mut files: Vec<PathBuf> = fs::read_dir(&invalid)
        .expect("read invalid dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "zx"))
        .collect();
    files.sort();
    assert_seed_and_self_hosted_reject(&files, Path::new(binary()), &stage1, &std_dir, &work);

    let differential = root.join("tests").join("differential").join("invalid");
    if differential.is_dir() {
        let mut diff_files: Vec<PathBuf> = fs::read_dir(&differential)
            .expect("read differential invalid dir")
            .map(|e| e.expect("dir entry").path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "zx"))
            .collect();
        diff_files.sort();
        assert_seed_and_self_hosted_reject(
            &diff_files,
            Path::new(binary()),
            &stage1,
            &std_dir,
            &work,
        );
    }

    let _ = fs::remove_dir_all(&work);
}
