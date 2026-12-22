#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn zynxc_seed_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zynxc-seed"))
}

#[test]
fn builds_static_libs_headers_and_links_deterministically_across_all_targets() {
    let tmp = std::env::temp_dir().join(format!("zynx_static_link_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let lib_src = tmp.join("math_lib.zx");
    fs::write(
        &lib_src,
        r#"
@export("c") pub fn zynx_add(int a, int b) => int {
    return a * 10 + b;
}

@export("c") pub fn zynx_fma(float a, float b, float c) => float {
    return a * b + c;
}
"#,
    )
    .unwrap();

    let app_src = tmp.join("math_app.zx");
    fs::write(
        &app_src,
        r#"
import "std/console";
@extern("c") fn zynx_add(int a, int b) => int;
@extern("c") fn zynx_fma(float a, float b, float c) => float;

fn main() => int {
    print("add=");
    print_int(zynx_add(4, 2));
    print(",fma=");
    print_int(zynx_fma(3.0, 5.0, 7.0) as int);
    print("\n");
    return 0;
}
"#,
    )
    .unwrap();

    let seed = zynxc_seed_bin();
    let hdr = tmp.join("math_zx.h");

    for (target, lib_file, lib_name, exe_file) in [
        ("macos-arm64", "libmath_mac.a", "math_mac", "app_mac"),
        ("linux-x64", "libmath_lin.a", "math_lin", "app_lin"),
        ("windows-x64", "math_win.lib", "math_win", "app_win.exe"),
    ] {
        let lib_out = tmp.join(lib_file);
        let lib_out2 = tmp.join(format!("{lib_file}.2"));
        let st = Command::new(&seed)
            .args([
                "build",
                "--lib=static",
                "--target",
                target,
                "--emit-header",
                hdr.to_str().unwrap(),
                lib_src.to_str().unwrap(),
                "-o",
                lib_out.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st.success(), "static lib build failed for {target}");

        let st2 = Command::new(&seed)
            .args([
                "build",
                "--lib=static",
                "--target",
                target,
                lib_src.to_str().unwrap(),
                "-o",
                lib_out2.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st2.success());
        assert_eq!(
            fs::read(&lib_out).unwrap(),
            fs::read(&lib_out2).unwrap(),
            "static archive must be byte-for-byte deterministic for {target}"
        );

        let exe_out = tmp.join(exe_file);
        let st_link = Command::new(&seed)
            .args([
                "build",
                "--target",
                target,
                "-L",
                tmp.to_str().unwrap(),
                "-l",
                lib_name,
                app_src.to_str().unwrap(),
                "-o",
                exe_out.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st_link.success(), "static link failed for {target}");
    }

    let hdr_text = fs::read_to_string(&hdr).unwrap();
    assert!(hdr_text.contains("int64_t zynx_add(int64_t a, int64_t b);"));
    assert!(hdr_text.contains("double zynx_fma(double a, double b, double c);"));

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let out = Command::new(tmp.join("app_mac")).output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "add=42,fma=22\n");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn builds_and_imports_zp_package_with_classes_and_sha256_integrity() {
    let tmp = std::env::temp_dir().join(format!("zynx_zp_pkg_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let pkg_dir = tmp.join("pkgs").join("acme");
    fs::create_dir_all(&pkg_dir).unwrap();

    let lib_src = tmp.join("vec2.zx");
    fs::write(
        &lib_src,
        r#"
pub class Vec2 {
    pub int x;
    pub int y;
    pub Vec2(int x, int y) {
        this.x = x;
        this.y = y;
    }
    pub fn dot(Vec2 other) => int {
        return this.x * other.x + this.y * other.y;
    }
}

pub fn make_vec(int x, int y) => Vec2 {
    return Vec2(x, y);
}
"#,
    )
    .unwrap();

    let zp_out = pkg_dir.join("vec2.zp");
    let seed = zynxc_seed_bin();
    let st = Command::new(&seed)
        .args([
            "build",
            "--lib=zp",
            lib_src.to_str().unwrap(),
            "-o",
            zp_out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "building .zp package failed");

    let app_src = tmp.join("use_zp.zx");
    fs::write(
        &app_src,
        r#"
import "std/console";
import "acme/vec2";

fn main() => int {
    a = make_vec(3, 4);
    b = Vec2(5, 6);
    print("dot=");
    print_int(a.dot(b));
    print("\n");
    return 0;
}
"#,
    )
    .unwrap();

    let out = Command::new(&seed)
        .args([
            "run",
            "-L",
            tmp.join("pkgs").to_str().unwrap(),
            app_src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "running app importing .zp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "dot=39\n");

    // Tamper with one byte of the .zp package -> must fail with E0108!
    let mut tampered = fs::read(&zp_out).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    fs::write(&zp_out, &tampered).unwrap();
    let bad = Command::new(&seed)
        .args([
            "run",
            "-L",
            tmp.join("pkgs").to_str().unwrap(),
            app_src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("E0108"),
        "expected E0108 on corrupted .zp, got: {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn builds_dynamic_libraries_for_all_targets_and_loads_host_dylib() {
    let seed = env!("CARGO_BIN_EXE_zynxc-seed");
    let tmp = std::env::temp_dir().join(format!("zynx-dynlib-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let lib_src = tmp.join("mathdyn.zx");
    fs::write(
        &lib_src,
        r#"
@export("c")
pub fn zynx_add(int a, int b) => int {
    return a * 10 + b;
}

@export("c")
pub fn zynx_fma(float a, float b, float c) => float {
    return a * b + c;
}
"#,
    )
    .unwrap();

    let dylib = tmp.join("libmathdyn.dylib");
    let dylib2 = tmp.join("libmathdyn2.dylib");
    let so = tmp.join("libmathdyn.so");
    let dll = tmp.join("mathdyn.dll");

    for (target, out) in [
        ("macos-arm64", &dylib),
        ("macos-arm64", &dylib2),
        ("linux-x64", &so),
        ("windows-x64", &dll),
    ] {
        let res = Command::new(seed)
            .args([
                "build",
                "--lib=dynamic",
                "--target",
                target,
                "-o",
                out.to_str().unwrap(),
                lib_src.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            res.status.success(),
            "dynamic build for {target} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let dylib_bytes = fs::read(&dylib).unwrap();
    let dylib2_bytes = fs::read(&dylib2).unwrap();
    assert_eq!(
        dylib_bytes, dylib2_bytes,
        "dylib emission must be deterministic"
    );
    assert_eq!(&dylib_bytes[0..4], &0xFEED_FACFu32.to_le_bytes());
    assert_eq!(&dylib_bytes[12..16], &6u32.to_le_bytes()); // MH_DYLIB

    let so_bytes = fs::read(&so).unwrap();
    assert_eq!(&so_bytes[0..4], b"\x7FELF");
    assert_eq!(&so_bytes[16..18], &3u16.to_le_bytes()); // ET_DYN

    let dll_bytes = fs::read(&dll).unwrap();
    assert_eq!(&dll_bytes[0..2], b"MZ");
    assert_eq!(&dll_bytes[64..68], b"PE\0\0");
    assert_eq!(&dll_bytes[86..88], &0x2022u16.to_le_bytes()); // IMAGE_FILE_DLL

    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        let py = Command::new("python3")
            .args([
                "-c",
                "import ctypes, sys; lib = ctypes.CDLL(sys.argv[1]); lib.zynx_add.argtypes = [ctypes.c_int64, ctypes.c_int64]; lib.zynx_add.restype = ctypes.c_int64; lib.zynx_fma.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]; lib.zynx_fma.restype = ctypes.c_double; print(lib.zynx_add(4, 2), lib.zynx_fma(3.0, 5.0, 7.0))",
                dylib.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            py.status.success(),
            "ctypes dylib load failed: {}",
            String::from_utf8_lossy(&py.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&py.stdout).trim(), "42 22.0");
    }

    let _ = fs::remove_dir_all(&tmp);
}
