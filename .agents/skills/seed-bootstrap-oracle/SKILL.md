---
name: seed-bootstrap-oracle
description: Build and run zynxc-seed as a bootstrap compiler or differential oracle against the main Zynx repository, while respecting frozen seed limitations. Use when building zynxc-seed, running differential or fixed-point bootstrap checks, debugging E0209/0xC0000005 seed limits, or working with std/ and tests/differential/.
---

# Seed Bootstrap Oracle

`zynxc-seed` is the frozen Rust seed compiler anchored at `source_commit = 77e879d6ebcd53347ad10c2ceb7338aed5ed1623`. Detailed limits and test matrix live in [REFERENCE.md](REFERENCE.md).

## Quick Start

```bash
cargo build --release -p zynxc-seed
cargo test --workspace
```

```bash
./target/release/zynxc-seed --version
./target/release/zynxc-seed lex tests/hello.zx
./target/release/zynxc-seed parse tests/hello.zx
./target/release/zynxc-seed build --std-dir std --target windows-x64 tests/hello.zx -o target/hello.exe
./target/release/zynxc-seed run --std-dir std tests/hello.zx
```

Use `--backend c` only for legacy C99 oracle fixtures (`runtime/zynx_rt.h`); the default backend is `native`.

## Workflows

### 1. Run Oracle / Test Suite
- [ ] Run `cargo test --workspace` (note: `bootstrap_native.rs` checks local `compiler_zx/zynx.zm` or sibling `../Zynx/compiler_zx/zynx.zm` and skips when absent).
- [ ] For legacy C99 runtime verification, run `cargo test --test runtime_smoke` (requires system `cc`).
- [ ] Keep differential fixtures under `tests/differential/{positive,invalid}/` synchronized with expected `.out` / `.exit` / `.err` files.

### 2. Support Main `Zynx` Recovery / DDC
- [ ] Treat `Zynx-Seed` as frozen; do **not** add post-`77e879d` language features here.
- [ ] When current `Zynx/compiler_zx/` exceeds seed capabilities, build the recovery bridge in the main repo under `bootstrap/seed-compat/v<MAJOR>/` instead of modifying this archive.
- [ ] Verify the 3-step recovery chain honestly with SHA-256 hashes (see [REFERENCE.md](REFERENCE.md)).

## Key Invariants

- Keep `std/std.zm` pinned at `version "1.0.0"` (predates `0.x` renumbering).
- Keep `runtime/zynx_rt.h` intact for `--backend c` and `runtime_smoke`.
- Never claim DDC or cross-OS execution passed unless actually executed on that target.
