//! End-to-end tests for the default standalone native x86-64 machine code
//! backend, verifying zero-C-compiler PE32+ execution, Linux ELF64
//! cross-generation, byte-for-byte determinism, and backend isolation.

use std::fs;
#[allow(unused_imports)]
use std::io::Write;
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::process::{Command, Output, Stdio};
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
    std::env::temp_dir().join(format!(
        "zynxc-native-{stem}-{}-{n}.{ext}",
        std::process::id()
    ))
}

#[allow(dead_code)]
fn normalize_newlines(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_backend_builds_and_runs_all_positive_cases_without_c_compiler() {
    let cases_dir = repo_root().join("tests").join("cases");
    let mut znx_files: Vec<PathBuf> = fs::read_dir(&cases_dir)
        .expect("read tests/cases")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("zx"))
        .collect();
    znx_files.sort();
    assert!(!znx_files.is_empty());

    for znx in znx_files {
        let stem = znx.file_stem().and_then(|s| s.to_str()).unwrap_or("case");
        let exe_path = temp_path(stem, if cfg!(windows) { "exe" } else { "bin" });

        // Explicitly strip PATH so no C compiler (`cc`/`gcc`/`clang`) can ever be invoked!
        let build = Command::new(binary())
            .env("PATH", "")
            .arg("build")
            .arg(&znx)
            .arg("-o")
            .arg(&exe_path)
            .output()
            .expect("invoke zynxc build");
        assert_eq!(
            build.status.code(),
            Some(0),
            "native build failed for {}:\n{}",
            znx.display(),
            stderr(&build)
        );

        let run = Command::new(&exe_path)
            .output()
            .expect("execute native binary");
        let _ = fs::remove_file(&exe_path);

        let expected_exit: i32 = fs::read_to_string(znx.with_extension("exit"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        assert_eq!(
            run.status.code(),
            Some(expected_exit),
            "native exit mismatch for {} (stderr: {})",
            znx.display(),
            stderr(&run)
        );

        let expected_out =
            normalize_newlines(&fs::read(znx.with_extension("out")).expect("read .out fixture"));
        let actual_out = normalize_newlines(&run.stdout);
        assert_eq!(
            actual_out,
            expected_out,
            "native stdout mismatch for {}",
            znx.display()
        );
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
fn native_backend_runs_hello_and_parser_showcase_without_c_compiler() {
    let root = repo_root();

    let hello = Command::new(binary())
        .env("PATH", "")
        .arg("run")
        .arg(root.join("tests").join("hello.zx"))
        .output()
        .expect("native run hello.zx");
    assert_eq!(hello.status.code(), Some(0), "{}", stderr(&hello));
    assert_eq!(normalize_newlines(&hello.stdout), "Hello, Zynx!\n");

    let showcase = Command::new(binary())
        .env("PATH", "")
        .arg("run")
        .arg(root.join("tests").join("parser_showcase.zx"))
        .output()
        .expect("native run parser_showcase.zx");
    assert_eq!(showcase.status.code(), Some(9), "{}", stderr(&showcase));
    let out = normalize_newlines(&showcase.stdout);
    assert!(out.starts_with("7Zynx parser showcase\n"), "{out}");
}

#[test]
fn native_cross_emits_valid_deterministic_pe32_and_elf64() {
    let showcase = repo_root().join("tests").join("parser_showcase.zx");

    let pe1 = temp_path("det_pe1", "exe");
    let pe2 = temp_path("det_pe2", "exe");
    let elf1 = temp_path("det_elf1", "elf");
    let elf2 = temp_path("det_elf2", "elf");

    for (target, out_path) in [
        ("windows-x64", &pe1),
        ("windows-x64", &pe2),
        ("linux-x64", &elf1),
        ("linux-x64", &elf2),
    ] {
        let res = Command::new(binary())
            .env("PATH", "")
            .arg("build")
            .arg("--target")
            .arg(target)
            .arg(&showcase)
            .arg("-o")
            .arg(out_path)
            .output()
            .expect("native cross build");
        assert_eq!(
            res.status.code(),
            Some(0),
            "target {target} failed:\n{}",
            stderr(&res)
        );
    }

    let pe_bytes1 = fs::read(&pe1).expect("read pe1");
    let pe_bytes2 = fs::read(&pe2).expect("read pe2");
    let elf_bytes1 = fs::read(&elf1).expect("read elf1");
    let elf_bytes2 = fs::read(&elf2).expect("read elf2");

    let _ = fs::remove_file(&pe1);
    let _ = fs::remove_file(&pe2);
    let _ = fs::remove_file(&elf1);
    let _ = fs::remove_file(&elf2);

    // Byte-for-byte reproducibility (zero timestamps!)
    assert_eq!(pe_bytes1, pe_bytes2, "PE32+ output must be deterministic");
    assert_eq!(elf_bytes1, elf_bytes2, "ELF64 output must be deterministic");

    // Verify PE32+ magic headers: MZ + PE\0\0 + AMD64 (0x8664) + PE32+ (0x020B)
    assert_eq!(&pe_bytes1[0..2], b"MZ");
    assert_eq!(&pe_bytes1[0x80..0x84], b"PE\0\0");
    assert_eq!(
        u16::from_le_bytes([pe_bytes1[0x84], pe_bytes1[0x85]]),
        0x8664
    );
    assert_eq!(
        u16::from_le_bytes([pe_bytes1[0x98], pe_bytes1[0x99]]),
        0x020B
    );
    // Deterministic TimeDateStamp == 0
    assert_eq!(
        u32::from_le_bytes([
            pe_bytes1[0x88],
            pe_bytes1[0x89],
            pe_bytes1[0x8A],
            pe_bytes1[0x8B]
        ]),
        0
    );

    // Verify ELF64 magic headers: \x7FELF + 64-bit + LE + ET_EXEC(2) + EM_X86_64(62)
    assert_eq!(&elf_bytes1[0..4], b"\x7FELF");
    assert_eq!(elf_bytes1[4], 2);
    assert_eq!(elf_bytes1[5], 1);
    assert_eq!(u16::from_le_bytes([elf_bytes1[16], elf_bytes1[17]]), 2);
    assert_eq!(u16::from_le_bytes([elf_bytes1[18], elf_bytes1[19]]), 62);

    // Also verify the modularized self-hosted compiler (`compiler_zx/zynx.zm`) compiles
    // deterministically to windows-x64, linux-x64, and macos-arm64.
    let local_zm = repo_root().join("compiler_zx").join("zynx.zm");
    let sibling_zm = repo_root()
        .parent()
        .map(|p| p.join("Zynx").join("compiler_zx").join("zynx.zm"));
    let zm_manifest = if local_zm.exists() {
        local_zm
    } else if let Some(s) = sibling_zm.filter(|p| p.exists()) {
        s
    } else {
        return;
    };
    let compiler_pe1 = temp_path("zynxc_pe1", "exe");
    let compiler_pe2 = temp_path("zynxc_pe2", "exe");
    let compiler_elf1 = temp_path("zynxc_elf1", "elf");
    let compiler_elf2 = temp_path("zynxc_elf2", "elf");
    let compiler_mach1 = temp_path("zynxc_mac1", "bin");
    let compiler_mach2 = temp_path("zynxc_mac2", "bin");
    for (target, out_path) in [
        ("windows-x64", &compiler_pe1),
        ("windows-x64", &compiler_pe2),
        ("linux-x64", &compiler_elf1),
        ("linux-x64", &compiler_elf2),
        ("macos-arm64", &compiler_mach1),
        ("macos-arm64", &compiler_mach2),
    ] {
        let res = Command::new(binary())
            .env("PATH", "")
            .arg("build")
            .arg("--target")
            .arg(target)
            .arg(&zm_manifest)
            .arg("-o")
            .arg(out_path)
            .output()
            .expect("cross-compile compiler_zx/zynx.zm");
        assert_eq!(
            res.status.code(),
            Some(0),
            "compiler_zx/zynx.zm target {target} failed:\n{}",
            stderr(&res)
        );
    }
    assert_eq!(
        fs::read(&compiler_pe1).unwrap(),
        fs::read(&compiler_pe2).unwrap()
    );
    assert_eq!(
        fs::read(&compiler_elf1).unwrap(),
        fs::read(&compiler_elf2).unwrap()
    );
    let mac1 = fs::read(&compiler_mach1).unwrap();
    let mac2 = fs::read(&compiler_mach2).unwrap();
    assert_eq!(mac1, mac2);
    assert_eq!(
        u32::from_le_bytes([mac1[0], mac1[1], mac1[2], mac1[3]]),
        0xFEED_FACF
    );
    assert_eq!(
        u32::from_le_bytes([mac1[4], mac1[5], mac1[6], mac1[7]]),
        0x0100_000C
    );
    let _ = fs::remove_file(&compiler_pe1);
    let _ = fs::remove_file(&compiler_pe2);
    let _ = fs::remove_file(&compiler_elf1);
    let _ = fs::remove_file(&compiler_elf2);
    let _ = fs::remove_file(&compiler_mach1);
    let _ = fs::remove_file(&compiler_mach2);
}

#[test]
fn native_cli_hides_c99_enforces_suffixes_and_decouples_external_std() {
    let help = Command::new(binary()).arg("--help").output().expect("help");
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(!help_text.contains("--backend"), "{help_text}");
    assert!(!help_text.contains("--emit-c"), "{help_text}");
    assert!(!help_text.contains("--keep-c"), "{help_text}");
    assert!(help_text.contains("--std-dir"), "{help_text}");

    let root = temp_path("decoupled_std", "d");
    let _ = fs::remove_dir_all(&root);
    let std_dir = root.join("custom_std");
    fs::create_dir_all(&std_dir).unwrap();
    fs::write(std_dir.join("std.zm"), "module std;\nversion \"0.1.0\";\n").unwrap();
    fs::write(
        std_dir.join("console.zx"),
        "@extern(\"native\") fn print(str msg) => void;\nfn greet() => void { print(\"v1\"); }\n",
    )
    .unwrap();

    let app_dir = root.join("app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join("zynx.zm"), "module app;\nentry \"main.zx\";\n").unwrap();
    fs::write(
        app_dir.join("main.zx"),
        "import \"std/console\";\nfn id<T>(T x) { return x; }\nfn main() { greet(); int n = id(1); return 0; }\n",
    )
    .unwrap();

    // Missing std dir must fail cleanly with E0107 (zero embedded fallback).
    let missing = Command::new(binary())
        .arg("build")
        .arg("--target")
        .arg("linux-x64")
        .arg("--std-dir")
        .arg(root.join("missing_std"))
        .arg(app_dir.join("zynx.zm"))
        .arg("-o")
        .arg(root.join("missing.elf"))
        .output()
        .expect("missing std");
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("E0107"), "{}", stderr(&missing));

    // Hot-updating std/console.zx changes emitted ELF bytes without rebuilding the compiler.
    let elf_v1 = root.join("v1.elf");
    let elf_v2 = root.join("v2.elf");
    let b1 = Command::new(binary())
        .arg("build")
        .arg("--target")
        .arg("linux-x64")
        .arg("--std-dir")
        .arg(&std_dir)
        .arg(app_dir.join("zynx.zm"))
        .arg("-o")
        .arg(&elf_v1)
        .output()
        .unwrap();
    assert_eq!(b1.status.code(), Some(0), "{}", stderr(&b1));

    fs::write(
        std_dir.join("console.zx"),
        "@extern(\"native\") fn print(str msg) => void;\nfn greet() => void { print(\"UPDATED_STD_v2\"); }\n",
    )
    .unwrap();
    let b2 = Command::new(binary())
        .arg("build")
        .arg("--target")
        .arg("linux-x64")
        .arg("--std-dir")
        .arg(&std_dir)
        .arg(app_dir.join("zynx.zm"))
        .arg("-o")
        .arg(&elf_v2)
        .output()
        .unwrap();
    assert_eq!(b2.status.code(), Some(0), "{}", stderr(&b2));

    let bytes1 = fs::read(&elf_v1).unwrap();
    let bytes2 = fs::read(&elf_v2).unwrap();
    assert_ne!(bytes1, bytes2);
    assert!(bytes2
        .windows(b"UPDATED_STD_v2".len())
        .any(|w| w == b"UPDATED_STD_v2"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn native_backend_rejects_unknown_extern_with_e0401_and_validates_cli_separation() {
    // Unknown external C function must fail with E0401 on the default native backend.
    let bad_src = temp_path("bad_ext", "zx");
    fs::write(
        &bad_src,
        "@extern(\"c\") fn custom_c_func(int x) => int;\nfn main() => int { return custom_c_func(1); }\n",
    )
    .expect("write bad_ext.zx");
    let out_exe = temp_path("bad_ext", "exe");

    let res = Command::new(binary())
        .arg("build")
        .arg(&bad_src)
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("native build unknown extern");
    let _ = fs::remove_file(&bad_src);
    let _ = fs::remove_file(&out_exe);

    assert_eq!(res.status.code(), Some(1));
    assert!(stderr(&res).contains("E0401"), "{}", stderr(&res));

    // Combining default native backend with C-backend-only `--emit-c` is a usage error (exit 2).
    let conflict = Command::new(binary())
        .arg("build")
        .arg("--emit-c")
        .arg("foo.c")
        .arg(repo_root().join("tests").join("hello.zx"))
        .output()
        .expect("conflicting flags");
    assert_eq!(conflict.status.code(), Some(2));

    // Using `--target` with legacy `--backend c` is a usage error (exit 2).
    let conflict2 = Command::new(binary())
        .arg("build")
        .arg("--backend")
        .arg("c")
        .arg("--target")
        .arg("linux-x64")
        .arg(repo_root().join("tests").join("hello.zx"))
        .output()
        .expect("target with c backend");
    assert_eq!(conflict2.status.code(), Some(2));
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_backend_handles_small_composites_and_os_id() {
    let src = r#"
import "std/console";
import "std/os";

struct RGB {
    u8 r;
    u8 g;
    u8 b;
}

struct DualRGB {
    RGB first;
    RGB second;
}

enum Color {
    Red,
    Green,
    Blue,
}

fn make_rgb(u8 r, u8 g, u8 b) => RGB {
    return RGB { r: r, g: g, b: b };
}

fn pair_u8(u8 a, u8 b) => (u8, u8) {
    return (a, b);
}

fn pick_color(int n) => Color {
    if n == 1 { return Color::Green; }
    return Color::Blue;
}

fn color_code(Color c) => int {
    return match c {
        Red => 10,
        Green => 20,
        Blue => 30,
    };
}

fn main() => int {
    DualRGB d = DualRGB {
        first: make_rgb(1, 2, 3),
        second: make_rgb(4, 5, 6),
    };
    d.first = make_rgb(7, 8, 9);
    print_int(d.first.r as int);
    println("");
    print_int(d.second.r as int);
    println("");
    print_int(make_rgb(11, 22, 33).g as int);
    println("");

    x, y = pair_u8(40, 2);
    print_int((x as int) + (y as int));
    println("");

    print_int(color_code(pick_color(1)));
    println("");
    print_int(os_id());
    println("");
    print_float(-3.25);
    println("");
    return 0;
}
"#;
    let src_path = temp_path("small_composites", "zx");
    fs::write(&src_path, src).expect("write small_composites.zx");

    let run = Command::new(binary())
        .env("PATH", "")
        .arg("run")
        .arg(&src_path)
        .output()
        .expect("run small_composites");
    let _ = fs::remove_file(&src_path);

    assert_eq!(run.status.code(), Some(0), "stderr: {}", stderr(&run));
    let expected_os = if cfg!(windows) {
        2
    } else if cfg!(target_os = "macos") {
        3
    } else {
        1
    };
    let expected = format!("7\n4\n22\n42\n20\n{expected_os}\n-3.25\n");
    assert_eq!(normalize_newlines(&run.stdout), expected);
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_backend_basic_file_console_io_and_run_cmd() {
    let ext = if cfg!(windows) { "exe" } else { "bin" };

    // 1) Interactive console I/O demo with piped stdin / stdout / stderr (zero cc).
    let demo_exe = temp_path("console_demo", ext);
    let build_demo = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg(repo_root().join("tests").join("console_demo.zx"))
        .arg("-o")
        .arg(&demo_exe)
        .output()
        .expect("build console_demo");
    assert!(build_demo.status.success(), "{}", stderr(&build_demo));

    let mut child = Command::new(&demo_exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn console_demo");
    {
        let mut stdin = child.stdin.take().expect("stdin pipe");
        stdin.write_all(b"Alice\r\nZynx\nY").expect("write stdin");
    }
    let demo_out = child.wait_with_output().expect("wait console_demo");
    let _ = fs::remove_file(&demo_exe);
    assert_eq!(demo_out.status.code(), Some(0));
    assert_eq!(
        normalize_newlines(&demo_out.stdout),
        "Name: Hello, Alice\nLang: Zynx\nByte: 89\n"
    );
    assert_eq!(normalize_newlines(&demo_out.stderr), "console-io-ok\n");

    // 2) Helper executable using `import "std/os";` (zero @extern boilerplate, exits 42 via exit_proc).
    let helper_src = temp_path("exit42", "zx");
    let helper_exe = temp_path("exit42", ext);
    fs::write(
        &helper_src,
        "import \"std/os\";\nfn main() => int { exit_proc(42); return 0; }\n",
    )
    .expect("write helper");
    let build_helper = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg(&helper_src)
        .arg("-o")
        .arg(&helper_exe)
        .output()
        .expect("build helper");
    let _ = fs::remove_file(&helper_src);
    assert!(build_helper.status.success(), "{}", stderr(&build_helper));

    // 3) Basic file I/O (append_file, file_size, rename_file) + native run_cmd + read_byte EOF.
    let f1 = temp_path("io_a", "txt");
    let f2 = temp_path("io_b", "txt");
    let _ = fs::remove_file(&f1);
    let _ = fs::remove_file(&f2);

    let io_src = temp_path("basic_io", "zx");
    let io_exe = temp_path("basic_io", ext);
    fs::write(
        &io_src,
        r#"
import "std/io";
import "std/os";

fn main() => int {
    str p1 = arg_get(1);
    str p2 = arg_get(2);
    str helper = arg_get(3);

    print_int(file_size(p1));
    println("");
    print_bool(write_file(p1, "hi"));
    println("");
    print_bool(append_file(p1, "-znx"));
    println("");
    print_int(file_size(p1));
    println("");
    print_bool(rename_file(p1, p2));
    println("");
    print_bool(file_exists(p1));
    println("");
    println(read_file(p2));
    print_bool(remove_file(p2));
    println("");

    print_int(run_cmd(helper));
    println("");
    print_int(read_byte());
    println("");
    exit_proc(7);
    return 99;
}
"#,
    )
    .expect("write basic_io");

    let build_io = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg(&io_src)
        .arg("-o")
        .arg(&io_exe)
        .output()
        .expect("build basic_io");
    let _ = fs::remove_file(&io_src);
    assert!(build_io.status.success(), "{}", stderr(&build_io));

    let mut io_child = Command::new(&io_exe)
        .env("PATH", "")
        .arg(&f1)
        .arg(&f2)
        .arg(&helper_exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn basic_io");
    // Close stdin immediately so read_byte() observes EOF (-1).
    drop(io_child.stdin.take());
    let io_out = io_child.wait_with_output().expect("wait basic_io");

    let _ = fs::remove_file(&io_exe);
    let _ = fs::remove_file(&helper_exe);
    let _ = fs::remove_file(&f1);
    let _ = fs::remove_file(&f2);

    assert_eq!(io_out.status.code(), Some(7), "stderr: {}", stderr(&io_out));
    assert_eq!(
        normalize_newlines(&io_out.stdout),
        "-1\ntrue\ntrue\n6\ntrue\nfalse\nhi-znx\ntrue\n42\n-1\n"
    );
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_std_error_contracts_and_owned_strings() {
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let missing = temp_path("std_missing", "txt");
    let empty = temp_path("std_empty", "txt");
    let nonempty = temp_path("std_nonempty", "txt");
    let _ = fs::remove_file(&missing);
    fs::write(&empty, "").expect("write empty file");
    fs::write(&nonempty, "hello").expect("write non-empty file");

    let src = temp_path("std_contracts", "zx");
    let exe = temp_path("std_contracts", ext);
    fs::write(
        &src,
        r#"
import "std/io";
import "std/os";
import "std/mem";

fn main() => int {
    str missing = arg_get(1);
    str empty = arg_get(2);
    str nonempty = arg_get(3);

    bool have = false;
    str content = "";
    have, content = try_read_file(missing);
    print_bool(have);
    println("");
    if have { str_free(content); }

    bool sized = true;
    int size = 0;
    sized, size = try_file_size(missing);
    print_bool(sized);
    print(" ");
    print_int(size);
    println("");

    str raw = read_file(missing);
    print_int(raw.len);
    println("");

    have, content = try_read_file(empty);
    print_bool(have);
    print(" ");
    print_int(content.len);
    println("");
    if have { str_free(content); }

    have, content = try_read_file(nonempty);
    print_bool(have);
    print(" ");
    print_int(content.len);
    print(" ");
    print(content);
    println("");
    if have { str_free(content); }

    int i = 0;
    while i < 1000 {
        str s = read_file(nonempty);
        str_free(s);
        i++;
    }
    println("loop-ok");

    println(env_or("ZYNX_TEST_MISSING_ENV_VAR_XYZ", "fallback"));
    println(arg_or(99, "fallback"));

    bool ok1 = false;
    str line1 = "";
    ok1, line1 = read_line_checked();
    print_bool(ok1);
    print(" ");
    print_int(line1.len);
    println("");
    if ok1 { str_free(line1); }

    bool ok2 = false;
    str line2 = "";
    ok2, line2 = read_line_checked();
    print_bool(ok2);
    print(" ");
    print_int(line2.len);
    print(" ");
    print(line2);
    println("");
    if ok2 { str_free(line2); }

    bool ok3 = true;
    str line3 = "";
    ok3, line3 = read_line_checked();
    print_bool(ok3);
    print(" ");
    print_int(line3.len);
    println("");

    str eof_line = read_line();
    print_int(eof_line.len);
    println("");
    str_free(eof_line);

    int os = os_id();
    int arch = arch_id();
    bool host = (os == OS_LINUX && arch == ARCH_X64)
        || (os == OS_WINDOWS && arch == ARCH_X64)
        || (os == OS_MACOS && arch == ARCH_ARM64);
    if host { println("host-ok"); } else { println("host-bad"); }
    return 0;
}
"#,
    )
    .expect("write std contracts fixture");

    let build = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("build std contracts fixture");
    assert!(build.status.success(), "{}", stderr(&build));

    let mut child = Command::new(&exe)
        .env("PATH", "")
        .arg(&missing)
        .arg(&empty)
        .arg(&nonempty)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn std contracts fixture");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(b"\nX\n")
        .expect("write stdin");
    let out = child
        .wait_with_output()
        .expect("wait std contracts fixture");

    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&exe);
    let _ = fs::remove_file(&empty);
    let _ = fs::remove_file(&nonempty);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        normalize_newlines(&out.stdout),
        "false\nfalse 0\n0\ntrue 0\ntrue 5 hello\nloop-ok\nfallback\nfallback\ntrue 0\ntrue 1 X\nfalse 0\n0\nhost-ok\n"
    );
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_run_rejects_cross_target_and_accepts_host_target() {
    let host = if cfg!(windows) {
        "windows-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else {
        "linux-x64"
    };
    let other = if host == "windows-x64" {
        "linux-x64"
    } else {
        "windows-x64"
    };
    let hello = repo_root().join("tests").join("hello.zx");

    let rejected = Command::new(binary())
        .env("PATH", "")
        .arg("run")
        .arg("--target")
        .arg(other)
        .arg(&hello)
        .output()
        .expect("run cross-target");
    assert_eq!(rejected.status.code(), Some(2));
    let rejected_err = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        rejected_err.contains("cannot run"),
        "unexpected stderr: {rejected_err}"
    );

    let accepted = Command::new(binary())
        .env("PATH", "")
        .arg("run")
        .arg("--target")
        .arg(host)
        .arg(&hello)
        .output()
        .expect("run host target");
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&accepted)
    );
    assert_eq!(normalize_newlines(&accepted.stdout), "Hello, Zynx!\n");
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_backend_multi_file_import_and_optional_console_module() {
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let dir = std::env::temp_dir().join(format!("zynxc-mod-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create mod temp dir");

    // 1) Console I/O is strictly optional: without `import "std/console";`, `input`/`println` fail with E0200.
    let no_import = dir.join("no_console.zx");
    fs::write(
        &no_import,
        "fn main() => int { str s = input(\">\"); println(s); return 0; }\n",
    )
    .expect("write no_console");
    let res_no_imp = Command::new(binary())
        .env("PATH", "")
        .current_dir(&dir)
        .args(["build", "no_console.zx", "-o"])
        .arg(dir.join(format!("no_console.{ext}")))
        .output()
        .expect("build no_console");
    assert_eq!(res_no_imp.status.code(), Some(1));
    assert!(
        stderr(&res_no_imp).contains("E0200"),
        "{}",
        stderr(&res_no_imp)
    );

    // 2) Multi-file relative imports + diamond dedup + embedded `std/*` outside repo dir.
    fs::write(
        dir.join("common.zx"),
        "import \"std/os\";\nval int BASE = 10;\nfn add_base(int x) => int => x + BASE;\n",
    )
    .expect("write common");
    fs::write(
        dir.join("math.zx"),
        "import \"./common\";\nfn twice_plus_base(int x) => int => add_base(x * 2);\n",
    )
    .expect("write math");
    fs::write(
        dir.join("app.zx"),
        r#"
import "std/console";
import "./common";
import "./math.zx";

fn main() => int {
    print_int(twice_plus_base(5) + add_base(1));
    println("");
    print_int(OS_WINDOWS);
    println("");
    return 0;
}
"#,
    )
    .expect("write app");

    let app_exe = dir.join(format!("app.{ext}"));
    let build_app = Command::new(binary())
        .env("PATH", "")
        .current_dir(&dir)
        .args(["build", "app.zx", "-o"])
        .arg(&app_exe)
        .output()
        .expect("build app");
    assert!(build_app.status.success(), "{}", stderr(&build_app));
    let run_app = Command::new(&app_exe).output().expect("run app");
    assert_eq!(run_app.status.code(), Some(0));
    assert_eq!(normalize_newlines(&run_app.stdout), "31\n2\n");

    // 3) Cyclic import detection -> E0107.
    fs::write(
        dir.join("cyc_a.zx"),
        "import \"./cyc_b\";\nfn main() => int { return 0; }\n",
    )
    .expect("write cyc_a");
    fs::write(
        dir.join("cyc_b.zx"),
        "import \"./cyc_a\";\nval int K = 1;\n",
    )
    .expect("write cyc_b");
    let res_cyc = Command::new(binary())
        .env("PATH", "")
        .current_dir(&dir)
        .args(["build", "cyc_a.zx", "-o"])
        .arg(dir.join(format!("cyc.{ext}")))
        .output()
        .expect("build cyc");
    assert_eq!(res_cyc.status.code(), Some(1));
    assert!(stderr(&res_cyc).contains("E0107"), "{}", stderr(&res_cyc));

    // 4) Missing imported module -> E0107.
    fs::write(
        dir.join("missing_dep.zx"),
        "import \"./does_not_exist\";\nfn main() => int { return 0; }\n",
    )
    .expect("write missing_dep");
    let res_miss = Command::new(binary())
        .env("PATH", "")
        .current_dir(&dir)
        .args(["build", "missing_dep.zx", "-o"])
        .arg(dir.join(format!("miss.{ext}")))
        .output()
        .expect("build missing_dep");
    assert_eq!(res_miss.status.code(), Some(1));
    assert!(stderr(&res_miss).contains("E0107"), "{}", stderr(&res_miss));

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
fn native_backend_loop_for_goto_and_inc_dec() {
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let src = temp_path("ctrl_flow", "zx");
    let exe = temp_path("ctrl_flow", ext);
    fs::write(
        &src,
        r#"
import "std/console";

struct Pair {
    int a;
    int b;
}

fn find_sq(int target) => int {
    int n = 1;
    loop {
        if n * n >= target {
            return n;
        }
        n++;
    }
}

fn main() => int {
    // 1. Diverging loop + break/continue loop
    print_int(find_sq(20)); // 5
    println("");

    int lsum = 0;
    int k = 0;
    loop {
        k++;
        if k == 2 { continue; }
        lsum += k;
        if k == 4 { break; }
    }
    print_int(lsum); // 1 + 3 + 4 = 8
    println("");

    // 2. C-style for (without and with parens, continue -> step, ++/--)
    int fsum = 0;
    for int i = 0; i < 6; i++ {
        if i % 2 == 0 { continue; }
        fsum += i;
    }
    for (int j = 4; j > 0; --j) {
        fsum += j;
    }
    int inf = 0;
    for ;; {
        inf++;
        if inf == 3 { break; }
    }
    print_int(fsum); // (1+3+5) + (4+3+2+1) = 19
    println("");
    print_int(inf); // 3
    println("");

    // 3. C++-style range-based for ([]int, *int mutation, []Struct, str)
    []int nums = [10, 20, 30];
    for *int p : nums {
        (*p)++;
    }
    int rsum = 0;
    for x : nums {
        if x == 21 { continue; }
        rsum += x;
    }
    print_int(rsum); // 11 + 31 = 42
    println("");

    []Pair pairs = [Pair { a: 2, b: 3 }, Pair { a: 4, b: 5 }];
    int psum = 0;
    for (val Pair pr : pairs) {
        psum += pr.a * pr.b;
    }
    print_int(psum); // 6 + 20 = 26
    println("");

    int ssum = 0;
    for val ch : "ABC" {
        ssum += ch as int;
    }
    print_int(ssum); // 65 + 66 + 67 = 198
    println("");

    // 4. Prefix vs postfix ++ / -- on int & u8
    int v = 10;
    int old_v = v++;
    int new_v = ++v;
    int old_d = v--;
    int new_d = --v;
    print_int(old_v * 1000 + new_v * 100 + old_d * 10 + new_d); // 10000+1200+120+10 = 11330
    println("");

    u8 ub = 255;
    ub++;
    print_int(ub as int); // 0 (wrapping u8)
    println("");

    // 5. C-style goto: backward loop + forward exit running defer LIFO
    int tries = 0;
retry:
    tries++;
    if tries < 3 {
        goto retry;
    }
    print_int(tries); // 3
    println("");

    {
        defer println("defer-1");
        defer println("defer-2");
        if tries == 3 {
            goto cleanup;
        }
        println("unreachable");
    }
cleanup:
    println("clean-ok");
    return 0;
}
"#,
    )
    .expect("write ctrl_flow.zx");

    // Verify frozen v0.1 C99 backend rejects new constructs with E0300.
    let c99_res = Command::new(binary())
        .args(["build", "--backend", "c"])
        .arg(&src)
        .arg("-o")
        .arg(temp_path("ctrl_flow_c", ext))
        .output()
        .expect("c99 reject new control flow");
    assert_eq!(c99_res.status.code(), Some(1));
    assert!(
        stderr(&c99_res).contains("E0300"),
        "expected E0300 on frozen C99 backend, got:\n{}",
        stderr(&c99_res)
    );

    // Build and run natively with PATH="" (zero C toolchain).
    let build = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("native build ctrl_flow");
    let _ = fs::remove_file(&src);
    assert!(build.status.success(), "{}", stderr(&build));

    let run = Command::new(&exe).output().expect("run ctrl_flow");
    let _ = fs::remove_file(&exe);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    assert_eq!(
        normalize_newlines(&run.stdout),
        "5\n8\n19\n3\n42\n26\n198\n11330\n0\n3\ndefer-2\ndefer-1\nclean-ok\n"
    );
}

#[test]
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(target_os = "windows", target_os = "linux")
    ),
    all(target_arch = "aarch64", target_os = "macos")
))]
fn native_backend_utf8_console_paths_and_args() {
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let dir = std::env::temp_dir().join(format!("zynxc-utf8-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create utf8 temp dir");

    let src = dir.join("中文源码_utf8.zx");
    let exe = dir.join(format!("中文程序.{ext}"));
    let f1 = dir.join("临时数据_甲.txt");
    let f2 = dir.join("重命名数据_乙.txt");

    fs::write(
        &src,
        r#"
import "std/io";
import "std/os";

fn main() => int {
    str name = input("请输入：");
    print("你好，");
    println(name);

    str arg1 = arg_get(1);
    str p1 = arg_get(2);
    str p2 = arg_get(3);
    println(arg1);

    write_file(p1, "第一行");
    append_file(p1, "-中文成功");
    print_bool(file_exists(p1));
    println("");
    rename_file(p1, p2);
    println(read_file(p2));
    remove_file(p2);
    print_bool(file_exists(p2));
    println("");
    return 0;
}
"#,
    )
    .expect("write 中文源码_utf8.zx");

    let build = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("build utf8 program");
    assert!(build.status.success(), "{}", stderr(&build));

    let mut child = Command::new(&exe)
        .env("PATH", "")
        .arg("中文参数_OK")
        .arg(&f1)
        .arg(&f2)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn utf8 exe");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all("世界\n".as_bytes())
            .expect("write utf8 stdin");
    }
    let out = child.wait_with_output().expect("wait utf8 exe");
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        normalize_newlines(&out.stdout),
        "请输入：你好，世界\n中文参数_OK\ntrue\n第一行-中文成功\nfalse\n"
    );
}
