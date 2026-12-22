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
        "zynxc-cli-test-{}-{}.{}",
        std::process::id(),
        sequence,
        extension
    ))
}

#[test]
fn version_flag_prints_package_version() {
    let output = Command::new(binary())
        .arg("--version")
        .output()
        .expect("run zynxc --version");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output).trim(),
        format!("zynxc-seed {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_flag_lists_lex_command() {
    let output = Command::new(binary())
        .arg("--help")
        .output()
        .expect("run zynxc --help");

    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("Usage:"), "{text}");
    assert!(text.contains("zynxc-seed lex <file.zx>"), "{text}");
}

#[test]
fn missing_command_is_a_usage_error() {
    let output = Command::new(binary()).output().expect("run zynxc");

    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("missing command"));
    assert!(stderr(&output).contains("Usage:"));
}

#[test]
fn unknown_command_is_a_usage_error() {
    let output = Command::new(binary())
        .arg("frobnicate")
        .output()
        .expect("run zynxc frobnicate");

    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("unknown command 'frobnicate'"));

    // Extensionless input passed to subcommands is also rejected as an unknown command.
    for sub in ["lex", "parse", "build", "run"] {
        let out = Command::new(binary())
            .args([sub, "no_extension_file"])
            .output()
            .expect("run subcommand without suffix");
        assert_eq!(out.status.code(), Some(2), "{sub}");
        assert!(
            stderr(&out).contains("unknown command 'no_extension_file'"),
            "{sub}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn lex_fixture_prints_tokens() {
    let source = repo_root().join("tests").join("hello.zx");
    let output = Command::new(binary())
        .arg("lex")
        .arg(source)
        .output()
        .expect("run zynxc lex tests/hello.zx");

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("\tfn\tfn"), "{text}");
    assert!(text.contains("\tstr_lit\t"), "{text}");
    assert!(text.contains("\teof\t"), "{text}");
}

#[test]
fn lex_error_renders_diagnostic_and_exits_1() {
    let path = temp_path("zx");
    std::fs::write(&path, "fn main() => int { $ }\n").expect("write temp source");

    let output = Command::new(binary())
        .arg("lex")
        .arg(&path)
        .output()
        .expect("run zynxc lex on invalid source");
    let _ = std::fs::remove_file(&path);

    assert_eq!(output.status.code(), Some(1));
    let text = stderr(&output);
    assert!(text.contains("error[E0001]"), "{text}");
    assert!(text.contains("unexpected character"), "{text}");
}

#[test]
fn lex_requires_exactly_one_file() {
    let output = Command::new(binary())
        .arg("lex")
        .output()
        .expect("run zynxc lex without a file");

    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("exactly one source file"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn utf8_bom_is_stripped_before_lexing() {
    let path = temp_path("zx");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(b"fn main() => int { return 0; }\n");
    std::fs::write(&path, bytes).expect("write BOM source");

    let output = Command::new(binary())
        .arg("lex")
        .arg(&path)
        .output()
        .expect("run zynxc lex on BOM source");
    let _ = std::fs::remove_file(&path);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("\tfn\tfn"), "{}", stdout(&output));
}

#[test]
fn missing_file_exits_3() {
    let path = temp_path("zx");
    let output = Command::new(binary())
        .arg("lex")
        .arg(&path)
        .output()
        .expect("run zynxc lex on missing file");

    assert_eq!(output.status.code(), Some(3));
    assert!(
        stderr(&output).contains("failed to read"),
        "{}",
        stderr(&output)
    );
}
