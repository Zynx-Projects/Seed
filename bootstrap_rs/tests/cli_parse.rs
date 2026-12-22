use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_zynxc-seed")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("package directory has a parent")
        .to_path_buf()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn temp_path(extension: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "zynxc-parse-test-{}-{}.{}",
        std::process::id(),
        sequence,
        extension
    ))
}

#[test]
fn parse_fixture_prints_declarations() {
    let source = repo_root().join("tests").join("hello.zx");
    let output = Command::new(binary())
        .arg("parse")
        .arg(source)
        .output()
        .expect("run zynxc parse tests/hello.zx");

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("parsed 2 top-level item(s)"), "{text}");
    assert!(text.contains("@extern(\"c\") fn print"), "{text}");
    assert!(text.contains("fn main"), "{text}");
}

#[test]
fn parse_showcase_covers_all_declaration_kinds() {
    let source = repo_root().join("tests").join("parser_showcase.zx");
    let output = Command::new(binary())
        .arg("parse")
        .arg(source)
        .output()
        .expect("run zynxc parse on the showcase");

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("parsed 13 top-level item(s)"), "{text}");
    assert!(text.contains("import \"std/console\""), "{text}");
    assert!(text.contains("struct Node (2 field(s))"), "{text}");
    assert!(text.contains("enum Value (3 variant(s))"), "{text}");
    assert!(text.contains("fn is_truthy"), "{text}");
}

#[test]
fn parse_error_renders_diagnostic_and_exits_1() {
    let path = temp_path("zx");
    std::fs::write(&path, "fn main() => int { return 1 }\n").expect("write temp source");

    let output = Command::new(binary())
        .arg("parse")
        .arg(&path)
        .output()
        .expect("run zynxc parse on invalid source");
    let _ = std::fs::remove_file(&path);

    assert_eq!(output.status.code(), Some(1));
    let text = stderr(&output);
    assert!(text.contains("error[E0100]"), "{text}");
    assert!(text.contains("expected"), "{text}");
}

#[test]
fn parse_requires_exactly_one_file() {
    let output = Command::new(binary())
        .arg("parse")
        .output()
        .expect("run zynxc parse without a file");

    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("exactly one source file"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn help_lists_parse_command() {
    let output = Command::new(binary())
        .arg("--help")
        .output()
        .expect("run zynxc --help");

    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("zynxc-seed parse <file.zx>"), "{text}");
}

#[test]
fn parse_missing_file_exits_3() {
    let path = temp_path("zx");
    let output = Command::new(binary())
        .arg("parse")
        .arg(&path)
        .output()
        .expect("run zynxc parse on missing file");

    assert_eq!(output.status.code(), Some(3));
    assert!(
        stderr(&output).contains("failed to read"),
        "{}",
        stderr(&output)
    );
}
