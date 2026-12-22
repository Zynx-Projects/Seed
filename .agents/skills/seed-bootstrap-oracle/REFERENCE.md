# Seed Bootstrap Oracle Reference

Companion reference for [SKILL.md](SKILL.md).

## CLI Surface (`bootstrap_rs/src/main.rs`)

| Command | Arguments / Flags | Notes |
| --- | --- | --- |
| `lex` | `<file.zx>` | Tokenizes a source file and prints tokens |
| `parse` | `<file.zx>` | Parses a source file and prints top-level declarations |
| `build` | `<file.zx\|file.zm> [--std-dir <dir>] [--backend native\|c] [--target windows-x64\|linux-x64\|macos-arm64] [-o <out>] [--emit-c <file>] [--cc <path>] [--timings]` | Compiles to a native executable by default; `--backend c` targets frozen v0.1 C99 |
| `run` | `<file.zx\|file.zm> [--std-dir <dir>] [--target windows-x64\|linux-x64\|macos-arm64] [-- args...]` | Compiles and executes on the host target only |
| `--help` / `-h` | — | Prints CLI usage |
| `--version` / `-V` | — | Prints `zynxc-seed <CARGO_PKG_VERSION>` |

## Known Frozen Seed Limitations

| Area | Symptom | Mitigation |
| --- | --- | --- |
| `*T <-> int` casts | Rejected with `error[E0209]` | In main-repo `bootstrap/seed-compat/v<MAJOR>/std_min/`, use seed-compatible `std/` modules (`console`, `fs`, `mem`, `os`, `time`, `std.zm`). |
| Long `\|\|` chains | Seed-built Windows x64 `b_stage1.exe` faults with `0xC0000005` at 14 chained `\|\|` terms inside large functions (`SizeOfStackReserve = 0x200000`, `Commit = 0x100000`) | Split boolean chains into short `if ... { return true; }` guards inside bridge snapshots. |
| Post-`77e879d` syntax | Rejected by seed parser/sema | Keep `v<MAJOR>/` bridges within the frozen seed subset; fork from `v<MAJOR-1>/` when main `compiler_zx/` drifts. |
| Frozen C99 backend | Post-v0.1 constructs fail with `E0300` | Use `--backend native` for modern stdlib/differential tests; reserve `--backend c` for v0.1 fixtures. |

## Recovery Chain Against Main `Zynx`

```text
Zynx-Seed (77e879d)
  -> bridge_stage1 (bootstrap/seed-compat/v<MAJOR>/compiler_zx/zynx.zm + std_min/)
  -> bridge_stage2 (bootstrap/seed-compat/v<MAJOR>/compiler_zx/zynx.zm + std_min/)
  -> current stage3 == current stage4 (main compiler_zx/zynx.zm + ./std)
```

## Key Test Files (`bootstrap_rs/tests/`)

| Test File | Scope |
| --- | --- |
| `bootstrap_native.rs` | Zero-CC multi-stage self-hosting fixed point (skips if `compiler_zx/zynx.zm` is absent) |
| `e2e.rs` | Frozen v0.1 C99 backend end-to-end tests |
| `e2e_native.rs` | Native PE32+/ELF64/Mach-O end-to-end, determinism, and backend isolation |
| `runtime_smoke.rs` | Compiles and executes `runtime/zynx_rt.h` via system `cc` (`-std=c99 -Wall -Wextra -Werror`) |
| `sources_lex.rs` / `sources_parse.rs` / `sources_sema.rs` | Sweep across `std`, `tests` (and `lib`/`compiler_zx`/`tools` if present) |
| `process_capture.rs` / `dir_ops.rs` | Cross-platform `std/process` and `std/dir` runtime behavior |
| `performance.rs` | Ignored benchmark harness (`cargo test --release --test performance -- --ignored --nocapture`) |
