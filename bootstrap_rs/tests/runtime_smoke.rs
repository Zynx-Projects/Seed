//! Runtime C99 smoke test: compiles and runs a small C99 program against
//! `runtime/zynx_rt.h` using the system `cc` compiler.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("bootstrap_rs lives inside the workspace root")
        .to_path_buf()
}

fn temp_file(stem: &str, ext: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("zynx-rt-{stem}-{}-{n}.{ext}", std::process::id()))
}

#[test]
fn runtime_header_compiles_and_executes_core_primitives() {
    let runtime_dir = repo_root().join("runtime");
    let c_path = temp_file("smoke", "c");
    let exe_path = temp_file("smoke", if cfg!(windows) { "exe" } else { "out" });
    let data_path = temp_file("io", "txt");
    let data_path_c = data_path.to_string_lossy().replace('\\', "/");

    let c_source = format!(
        r#"#include "zynx_rt.h"

int main(void) {{
    znx_str a = znx_str_make("hello", 5);
    znx_str b = znx_str_make("hello", 5);
    znx_str c = znx_str_make("world", 5);
    if (!znx_str_eq(a, b) || znx_str_eq(a, c)) {{
        return 10;
    }}

    uint8_t* buf = znx_alloc(16);
    if (buf == NULL) {{
        return 11;
    }}
    buf[0] = 42;
    znx_free(buf);

    int64_t arr[3] = {{ 10, 20, 30 }};
    int64_t* dup = (int64_t*)znx_slice_dup(arr, (int64_t)sizeof(int64_t), 3);
    if (dup == NULL || dup[0] != 10 || dup[2] != 30) {{
        return 12;
    }}
    znx_free(dup);

    znx_str path = znx_str_make("{data_path_c}", {path_len});
    znx_str content = znx_str_make("zynx-io-ok", 10);
    if (!znx_write_file(path, content)) {{
        return 13;
    }}
    znx_str read_back = znx_read_file(path);
    if (!znx_str_eq(read_back, content)) {{
        return 14;
    }}
    znx_free((void*)read_back.ptr);

    znx_print(znx_str_make("ok:", 3));
    znx_print_int(42);
    znx_print(znx_str_make(":", 1));
    znx_print_bool(true);
    znx_println(znx_str_make("!", 1));
    return 0;
}}
"#,
        path_len = data_path_c.len()
    );

    fs::write(&c_path, c_source).expect("write runtime smoke C source");

    let compile = Command::new("cc")
        .arg("-std=c99")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(&runtime_dir)
        .arg(&c_path)
        .arg("-o")
        .arg(&exe_path)
        .output()
        .expect("invoke cc on runtime smoke test");
    assert!(
        compile.status.success(),
        "cc failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&exe_path)
        .output()
        .expect("execute runtime smoke binary");
    let _ = fs::remove_file(&c_path);
    let _ = fs::remove_file(&exe_path);
    let _ = fs::remove_file(&data_path);

    assert_eq!(
        run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n"),
        "ok:42:true!\n"
    );
}
