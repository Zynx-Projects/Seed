//! End-to-end tests for `zynxc build` and `zynxc run`, covering positive cases,
//! negative semantic cases, C99 determinism, and CLI error handling.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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

fn temp_path(stem: &str, ext: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("zynxc-e2e-{stem}-{}-{n}.{ext}", std::process::id()))
}

fn normalize_newlines(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn all_positive_e2e_cases_build_and_match_expected_output() {
    // Frozen v0.1 C99 backend fixtures use direct `@extern("c")` bindings against `runtime/zynx_rt.h`,
    // decoupled from post-v0.1 `std/*.zx` modules.
    let v01_cases: &[(&str, &str, i32, &str)] = &[
        (
            "v01_hello",
            r#"
@extern("c") fn print(str msg) => void;
@extern("c") fn println(str msg) => void;
fn main() => int {
    print("Hello, ");
    println("Zynx!");
    return 0;
}
"#,
            0,
            "Hello, Zynx!\n",
        ),
        (
            "v01_arith_struct_enum",
            r#"
@extern("c") fn alloc(int bytes) => *u8;
@extern("c") fn free(*u8 ptr) => void;
@extern("c") fn print_int(int value) => void;
@extern("c") fn print_bool(bool value) => void;
@extern("c") fn print(str msg) => void;

struct Box { int v; }
enum Val { Nil, Num(int) }

fn divmod(int a, int b) => (int, int) => (a / b, a % b);

fn main() => int {
    *u8 p = alloc(16);
    defer free(p);
    Box b = Box { v: 12 };
    q, r = divmod(b.v, 5);
    Val v = Val::Num(q + r);
    int res = match v { Nil => 0, Num(n) => n };
    print_int(res);
    print(" ");
    print_bool(res == 4);
    print("\n");
    return 0;
}
"#,
            0,
            "4 true\n",
        ),
    ];

    for (stem, source, expected_exit, expected_out) in v01_cases {
        let src_path = temp_path(stem, "zx");
        fs::write(&src_path, source).expect("write v01 fixture");
        let exe_path = temp_path(stem, if cfg!(windows) { "exe" } else { "out" });

        let build = Command::new(binary())
            .arg("build")
            .arg("--backend")
            .arg("c")
            .arg(&src_path)
            .arg("-o")
            .arg(&exe_path)
            .output()
            .expect("invoke zynxc build");
        let _ = fs::remove_file(&src_path);
        assert_eq!(
            build.status.code(),
            Some(0),
            "build failed for {stem}:\n{}",
            stderr(&build)
        );

        let run = Command::new(&exe_path)
            .output()
            .expect("execute built binary");
        let _ = fs::remove_file(&exe_path);

        assert_eq!(
            run.status.code(),
            Some(*expected_exit),
            "unexpected exit code for {stem} (stderr: {})",
            stderr(&run)
        );
        let actual_out = normalize_newlines(&run.stdout);
        assert_eq!(actual_out, *expected_out, "stdout mismatch for {stem}");
    }
}

#[test]
fn all_invalid_cases_fail_with_expected_diagnostic_code() {
    let invalid_dir = repo_root().join("tests").join("invalid");
    let mut znx_files: Vec<PathBuf> = fs::read_dir(&invalid_dir)
        .expect("read tests/invalid")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("zx"))
        .collect();
    znx_files.sort();
    assert!(!znx_files.is_empty(), "expected at least one invalid case");

    for znx in znx_files {
        let stem = znx.file_stem().and_then(|s| s.to_str()).unwrap_or("bad");
        let exe_path = temp_path(stem, if cfg!(windows) { "exe" } else { "out" });

        let build = Command::new(binary())
            .arg("build")
            .arg("--backend")
            .arg("c")
            .arg(&znx)
            .arg("-o")
            .arg(&exe_path)
            .output()
            .expect("invoke zynxc build on invalid case");
        let _ = fs::remove_file(&exe_path);

        assert_eq!(
            build.status.code(),
            Some(1),
            "expected exit code 1 for {}",
            znx.display()
        );
        let expected_code = fs::read_to_string(znx.with_extension("err"))
            .expect("read .err fixture")
            .trim()
            .to_string();
        let err_text = stderr(&build);
        assert!(
            err_text.contains(&expected_code),
            "expected diagnostic '{expected_code}' for {}, got:\n{err_text}",
            znx.display()
        );
    }
}

#[test]
fn zynxc_run_executes_hello_showcase_and_forwards_exit_code() {
    let root = repo_root();

    let hello = Command::new(binary())
        .arg("run")
        .arg("--backend")
        .arg("c")
        .arg(root.join("tests").join("hello.zx"))
        .output()
        .expect("run hello.zx");
    assert_eq!(hello.status.code(), Some(0), "{}", stderr(&hello));
    assert_eq!(normalize_newlines(&hello.stdout), "Hello, Zynx!\n");

    let v01_showcase = temp_path("v01_showcase", "zx");
    fs::write(
        &v01_showcase,
        r#"
@extern("c") fn print(str msg) => void;
@extern("c") fn print_int(int value) => void;
fn max(int a, int b) => int => if a > b { a } else { b };
fn main() => int {
    print("7Zynx parser showcase\n");
    print_int(max(1, 2));
    return 9;
}
"#,
    )
    .expect("write v01 showcase");
    let showcase = Command::new(binary())
        .arg("run")
        .arg("--backend")
        .arg("c")
        .arg(&v01_showcase)
        .output()
        .expect("run v01 showcase");
    let _ = fs::remove_file(&v01_showcase);
    assert_eq!(showcase.status.code(), Some(9), "{}", stderr(&showcase));
    let out = normalize_newlines(&showcase.stdout);
    assert!(out.starts_with("7Zynx parser showcase\n"), "{out}");

    let exit_src = temp_path("v01_exit7", "zx");
    fs::write(
        &exit_src,
        "@extern(\"c\") fn println(str msg) => void;\nfn main() => int { println(\"exiting with 7\"); return 7; }\n",
    )
    .expect("write exit7");
    let exit_case = Command::new(binary())
        .arg("run")
        .arg("--backend")
        .arg("c")
        .arg(&exit_src)
        .output()
        .expect("run v01_exit7");
    let _ = fs::remove_file(&exit_src);
    assert_eq!(exit_case.status.code(), Some(7), "{}", stderr(&exit_case));
    assert_eq!(normalize_newlines(&exit_case.stdout), "exiting with 7\n");
}

#[test]
fn emit_c_is_deterministic_and_free_of_absolute_paths() {
    let showcase = temp_path("det_v01_showcase", "zx");
    fs::write(
        &showcase,
        "@extern(\"c\") fn print_int(int v) => void;\nfn main() => int { print_int(42); return 0; }\n",
    )
    .expect("write det_v01_showcase");
    let c1 = temp_path("det1", "c");
    let c2 = temp_path("det2", "c");
    let exe1 = temp_path("det1", if cfg!(windows) { "exe" } else { "out" });
    let exe2 = temp_path("det2", if cfg!(windows) { "exe" } else { "out" });

    let b1 = Command::new(binary())
        .arg("build")
        .arg("--backend")
        .arg("c")
        .arg(&showcase)
        .arg("--emit-c")
        .arg(&c1)
        .arg("-o")
        .arg(&exe1)
        .output()
        .expect("first build");
    assert_eq!(b1.status.code(), Some(0), "{}", stderr(&b1));

    let b2 = Command::new(binary())
        .arg("build")
        .arg("--backend")
        .arg("c")
        .arg(&showcase)
        .arg("--emit-c")
        .arg(&c2)
        .arg("-o")
        .arg(&exe2)
        .output()
        .expect("second build");
    assert_eq!(b2.status.code(), Some(0), "{}", stderr(&b2));

    let text1 = fs::read(&c1).expect("read first emitted C");
    let text2 = fs::read(&c2).expect("read second emitted C");
    let _ = fs::remove_file(&showcase);
    let _ = fs::remove_file(&c1);
    let _ = fs::remove_file(&c2);
    let _ = fs::remove_file(&exe1);
    let _ = fs::remove_file(&exe2);

    assert_eq!(text1, text2, "emitted C must be byte-for-byte identical");
    let text_str = String::from_utf8_lossy(&text1);
    let root_str = repo_root().to_string_lossy().into_owned();
    assert!(
        !text_str.contains(&root_str),
        "emitted C must not contain absolute workspace paths"
    );
    assert!(text_str.contains("/* module: "));
}

#[test]
fn build_and_run_cli_usage_and_error_codes() {
    let help = Command::new(binary())
        .arg("--help")
        .output()
        .expect("zynxc --help");
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("zynxc-seed build"), "{help_text}");
    assert!(help_text.contains("zynxc-seed run"), "{help_text}");

    let bad_flag = Command::new(binary())
        .arg("build")
        .arg("--nope")
        .output()
        .expect("build bad flag");
    assert_eq!(bad_flag.status.code(), Some(2));

    let missing_file = Command::new(binary())
        .arg("build")
        .arg(temp_path("missing", "zx"))
        .output()
        .expect("build missing file");
    assert_eq!(missing_file.status.code(), Some(3));

    let bad_cc = Command::new(binary())
        .arg("build")
        .arg("--backend")
        .arg("c")
        .arg(repo_root().join("tests").join("hello.zx"))
        .arg("--cc")
        .arg("definitely_not_a_real_c_compiler_xyz")
        .arg("-o")
        .arg(temp_path("badcc", "exe"))
        .output()
        .expect("build bad cc");
    assert_eq!(bad_cc.status.code(), Some(3));
}

#[test]
fn standalone_binary_works_outside_repo_directory() {
    let isolated_dir = temp_path("standalone_dir", "d");
    fs::create_dir_all(&isolated_dir).expect("create isolated temp dir");

    let exe_name = if cfg!(windows) {
        "zynxc-seed.exe"
    } else {
        "zynxc-seed"
    };
    let copied_compiler = isolated_dir.join(exe_name);
    fs::copy(binary(), &copied_compiler).expect("copy zynxc binary to isolated dir");

    let src = isolated_dir.join("hello.zx");
    fs::write(
        &src,
        "@extern(\"c\") fn println(str msg) => void;\nfn main() => int { println(\"standalone ok\"); return 0; }\n",
    )
    .expect("write isolated source");

    let out_exe = isolated_dir.join(if cfg!(windows) { "hello.exe" } else { "hello" });
    let build = Command::new(&copied_compiler)
        .current_dir(&isolated_dir)
        .env_remove("ZYNX_RUNTIME_DIR")
        .arg("build")
        .arg("--backend")
        .arg("c")
        .arg(&src)
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("run standalone zynxc build");
    assert_eq!(build.status.code(), Some(0), "{}", stderr(&build));

    let run = Command::new(&out_exe)
        .current_dir(&isolated_dir)
        .output()
        .expect("run standalone compiled binary");
    let _ = fs::remove_dir_all(&isolated_dir);

    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    assert_eq!(normalize_newlines(&run.stdout), "standalone ok\n");
}
