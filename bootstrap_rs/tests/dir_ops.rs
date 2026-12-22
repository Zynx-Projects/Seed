//! End-to-end tests for cross-platform directory & symlink operations in `std/fs`.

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
    let dir = std::env::temp_dir().join(format!("zynxc-dir-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn emits_deterministic_binaries_using_dir_ops_across_all_targets() {
    let dir = temp_dir("cross");
    let src_path = dir.join("dir_cross.zx");
    let src = r#"
import "std/dir";
import "std/console";

fn main() => int {
    ok_cwd, cwd = getcwd();
    if ok_cwd {
        println(cwd);
        str_free(cwd);
    }
    if mkdir_all("a/b/c") {
        ok, entries = read_dir("a");
        if ok {
            print_int(entries.len);
            dir_entries_free(&entries);
        }
    }
    return 0;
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
fn runs_directory_operations_and_preserves_symlink_targets() {
    let dir = temp_dir("run");
    let work = dir.join("work");
    let protected = dir.join("protected_target");
    fs::create_dir_all(&work).expect("create work dir");
    fs::create_dir_all(&protected).expect("create protected dir");
    let protected_file = protected.join("keep.txt");
    fs::write(&protected_file, "must survive").expect("write protected file");

    // Create a symlink inside `work` pointing to `protected_target` to verify
    // `remove_dir_all` removes the symlink itself without deleting `protected_target`.
    let tree_root = work.join("tree");
    fs::create_dir_all(&tree_root).expect("create tree root");
    let link_path = tree_root.join("link_to_protected");
    let real_parent = work.join("real_parent");
    let sym_parent = work.join("sym_parent");
    fs::create_dir_all(&real_parent).expect("create real_parent");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&protected, &link_path).expect("create unix symlink");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).expect("create parent dir symlink");
    }
    #[cfg(windows)]
    {
        let _ = std::os::windows::fs::symlink_dir(&protected, &link_path);
        let _ = std::os::windows::fs::symlink_dir(&real_parent, &sym_parent);
    }

    let src_path = dir.join("dir_test.zx");
    let exe_path = dir.join(if cfg!(windows) {
        "dir_test.exe"
    } else {
        "dir_test"
    });

    let src = r#"
import "std/dir";
import "std/console";
import "std/os";

fn main() => int {
    str base = arg_get(1);
    ok_cwd, orig_cwd = getcwd();
    if !ok_cwd || orig_cwd.len == 0 {
        println("getcwd failed");
        return 1;
    }
    if !chdir(base) {
        str_free(orig_cwd);
        println("chdir failed");
        return 2;
    }

    // Verify nested UTF-8 directory creation and type predicates.
    if !mkdir_all("alpha/目录/deep") {
        println("mkdir_all failed");
        return 3;
    }
    if !is_dir("alpha/目录/deep") || is_file("alpha/目录/deep") || is_symlink("alpha/目录/deep") {
        println("dir predicate mismatch");
        return 4;
    }
    if !write_file("alpha/目录/hello.txt", "zynx-dir") {
        println("write_file failed");
        return 5;
    }
    if !is_file("alpha/目录/hello.txt") || is_dir("alpha/目录/hello.txt") {
        println("file predicate mismatch");
        return 6;
    }

    // Enumerate `alpha/目录` entries.
    ok_rd, entries = read_dir("alpha/目录");
    if !ok_rd || entries.len != 2 {
        println("read_dir count mismatch");
        return 7;
    }
    bool saw_deep = false;
    bool saw_hello = false;
    int i = 0;
    while i < entries.len {
        if entries.data[i] == "deep" { saw_deep = true; }
        if entries.data[i] == "hello.txt" { saw_hello = true; }
        i += 1;
    }
    dir_entries_free(&entries);
    if !saw_deep || !saw_hello {
        println("read_dir missing expected names");
        return 8;
    }

    // Error handling: opening a missing directory must fail cleanly.
    ok_bad, bad_h = try_dir_open("does_not_exist_dir");
    if ok_bad || bad_h >= 0 {
        println("missing dir unexpectedly opened");
        return 9;
    }

    // Remove `tree` containing a symlink (must unlink symlink without touching target).
    if is_dir("tree") {
        if !remove_dir_all("tree") {
            println("remove_dir_all(tree) failed");
            return 10;
        }
        if is_dir("tree") {
            println("tree still exists");
            return 11;
        }
    }

    // Remove `alpha` recursively.
    if !remove_dir_all("alpha") || is_dir("alpha") {
        println("remove_dir_all(alpha) failed");
        return 12;
    }

    // If `sym_parent` is a directory symlink, `mkdir_all` through it must succeed.
    if is_symlink("sym_parent") {
        if !mkdir_all("sym_parent/nested/leaf") || !is_dir("sym_parent/nested/leaf") {
            println("mkdir_all through symlink parent failed");
            return 14;
        }
    }

    if !chdir(orig_cwd) {
        str_free(orig_cwd);
        println("restore chdir failed");
        return 13;
    }
    str_free(orig_cwd);
    println("DIR_OPS_OK");
    return 0;
}
"#;
    fs::write(&src_path, src).expect("write dir_test.zx");

    let build = Command::new(binary())
        .env("PATH", "")
        .arg("build")
        .arg("--std-dir")
        .arg(repo_root().join("std"))
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output()
        .expect("build dir_test.zx");
    assert!(
        build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&exe_path)
        .arg(&work)
        .output()
        .expect("run dir_test");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "dir_test failed (exit {:?}): stdout={stdout}, stderr={stderr}",
        run.status.code()
    );
    assert_eq!(stdout.trim(), "DIR_OPS_OK");

    // Protected target directory & file MUST still exist untouched!
    assert!(protected_file.exists(), "symlink target file was deleted!");
    assert_eq!(
        fs::read_to_string(&protected_file).expect("read protected file"),
        "must survive"
    );

    let _ = fs::remove_dir_all(&dir);
}
