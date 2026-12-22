//! Manual performance baseline for the native compiler.
//!
//! Run with:
//! ```text
//! cargo test --release --test performance -- --ignored --nocapture
//! ```
//!
//! This is intentionally ignored: timings are machine-specific and must not be
//! a CI gate. The results feed `docs/performance.md`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use zynxc_seed::native::NativeTarget;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("bootstrap_rs lives inside the workspace root")
        .to_path_buf()
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zynxc-perf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create performance temp dir");
    dir
}

fn build(
    compiler: &Path,
    source: &Path,
    std_dir: &Path,
    target: &str,
    out: &Path,
) -> std::process::Output {
    Command::new(compiler)
        .env("PATH", "")
        .arg("build")
        .arg("--std-dir")
        .arg(std_dir)
        .arg("--target")
        .arg(target)
        .arg(source)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", compiler.display()))
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("finite timing"));
    values[values.len() / 2]
}

fn time_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn compile_median(
    compiler: &Path,
    source: &Path,
    std_dir: &Path,
    target: &str,
    out: &Path,
    runs: usize,
) -> f64 {
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let result = build(compiler, source, std_dir, target, out);
        let elapsed = time_ms(start);
        assert!(
            result.status.success(),
            "compile failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        samples.push(elapsed);
    }
    median(samples)
}

fn run_median(exe: &Path, runs: usize) -> f64 {
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let result = Command::new(exe)
            .env("PATH", "")
            .output()
            .unwrap_or_else(|e| panic!("failed to run {}: {e}", exe.display()));
        let elapsed = time_ms(start);
        assert!(
            result.status.success(),
            "program failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        samples.push(elapsed);
    }
    median(samples)
}

fn write_source(dir: &Path, name: &str, source: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, source).expect("write generated source");
    path
}

fn symbol_workload(n: usize) -> String {
    let mut src = String::from("import \"std/console\";\n\n");
    for i in 0..n {
        src.push_str(&format!("fn f{i}() => int => {i};\n"));
    }
    src.push_str("\nfn main() => int {\n    int s = 0;\n");
    for i in 0..n {
        src.push_str(&format!("    s += f{i}();\n"));
    }
    src.push_str("    print_int(s);\n    println(\"\");\n    return 0;\n}\n");
    src
}

fn local_workload(n: usize) -> String {
    let mut src = String::from("import \"std/console\";\n\nfn main() => int {\n");
    for i in 0..n {
        src.push_str(&format!("    int v{i} = {i};\n"));
    }
    src.push_str("    int s = 0;\n");
    for i in 0..n {
        src.push_str(&format!("    s += v{i};\n"));
    }
    src.push_str("    print_int(s);\n    println(\"\");\n    return 0;\n}\n");
    src
}

#[test]
#[ignore = "manual performance baseline"]
fn measure_performance_baseline() {
    let Some(host) = NativeTarget::host_target() else {
        eprintln!("performance baseline skipped: unsupported host");
        return;
    };
    let target = host.as_str();
    let root = repo_root();
    let std_dir = root.join("std");
    let work = temp_dir();
    let seed = Path::new(env!("CARGO_BIN_EXE_zynxc-seed"));
    let compiler_source = root.join("compiler_zx").join("zynx.zm");

    // Build the self-hosted compiler once and measure the self-build.
    let stage1 = work.join(format!("zynxc_stage1{}", std::env::consts::EXE_SUFFIX));
    let stage1_ms = compile_median(seed, &compiler_source, &std_dir, target, &stage1, 1);
    let stage1_bytes = fs::metadata(&stage1).expect("stage1 metadata").len();
    let self_build_ms = compile_median(
        &stage1,
        &compiler_source,
        &std_dir,
        target,
        &work.join("zynxc_stage2"),
        1,
    );
    let self_build_bytes = fs::metadata(work.join("zynxc_stage2"))
        .expect("stage2 metadata")
        .len();

    println!();
    println!("## Compiler self-build");
    println!();
    println!("| step | wall ms (median) | binary bytes |");
    println!("| --- | ---: | ---: |");
    println!("| seed compiles self-hosted compiler | {stage1_ms:.1} | {stage1_bytes} |");
    println!("| self-hosted compiles itself | {self_build_ms:.1} | {self_build_bytes} |");

    let workloads = [
        (
            "arith_loop",
            "import \"std/console\";\nfn main() => int {\n    int s = 0;\n    for int i = 0; i < 5000000; i++ { s = (s + i * 3) % 1000003; }\n    print_int(s);\n    println(\"\");\n    return 0;\n}\n".to_string(),
        ),
        (
            "call_heavy",
            "import \"std/console\";\nfn add(int a, int b) => int => a + b;\nfn main() => int {\n    int s = 0;\n    for int i = 0; i < 2000000; i++ { s = add(s, i); }\n    print_int(s);\n    println(\"\");\n    return 0;\n}\n".to_string(),
        ),
        (
            "alloc_churn",
            "import \"std/io\";\nimport \"std/mem\";\nfn main() => int {\n    int i = 0;\n    while i < 20000 {\n        *u8 p = alloc(64);\n        p[0] = i as u8;\n        free(p);\n        i++;\n    }\n    println(\"alloc-ok\");\n    return 0;\n}\n".to_string(),
        ),
    ];

    println!();
    println!("## Runtime and end-to-end compile");
    println!();
    println!("| workload | compile ms (median) | binary bytes | run ms (median) |");
    println!("| --- | ---: | ---: | ---: |");
    for (name, source) in &workloads {
        let src = write_source(&work, &format!("{name}.zx"), source);
        let exe = work.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        let compile_ms = compile_median(&stage1, &src, &std_dir, target, &exe, 3);
        let bytes = fs::metadata(&exe).expect("workload metadata").len();
        let run_ms = run_median(&exe, 5);
        println!("| {name} | {compile_ms:.1} | {bytes} | {run_ms:.1} |");
    }

    println!();
    println!("## Symbol/local scaling");
    println!();
    println!("| shape | N | compile ms (median) | binary bytes |");
    println!("| --- | ---: | ---: | ---: |");
    for n in [64usize, 128, 256] {
        let src = write_source(&work, &format!("symbols_{n}.zx"), &symbol_workload(n));
        let exe = work.join(format!("symbols_{n}{}", std::env::consts::EXE_SUFFIX));
        let compile_ms = compile_median(&stage1, &src, &std_dir, target, &exe, 3);
        let bytes = fs::metadata(&exe).expect("symbols metadata").len();
        println!("| symbols | {n} | {compile_ms:.1} | {bytes} |");
    }
    for n in [128usize, 256, 512] {
        let src = write_source(&work, &format!("locals_{n}.zx"), &local_workload(n));
        let exe = work.join(format!("locals_{n}{}", std::env::consts::EXE_SUFFIX));
        let compile_ms = compile_median(&stage1, &src, &std_dir, target, &exe, 3);
        let bytes = fs::metadata(&exe).expect("locals metadata").len();
        println!("| locals | {n} | {compile_ms:.1} | {bytes} |");
    }

    // Keep the temp directory on success is not useful; report and clean up.
    println!();
    println!(
        "Environment: target={target}, compiler version={}.",
        env!("CARGO_PKG_VERSION")
    );
    let _ = fs::remove_dir_all(&work);
}
