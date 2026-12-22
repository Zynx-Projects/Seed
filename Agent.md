# `Agent.md` — Zynx-Seed Contributor & AI Guide

`Zynx-Seed` is the **frozen**, zero-dependency Rust bootstrap compiler (`zynxc-seed`) and legacy C99 runtime (`runtime/zynx_rt.h`) archived as the trust root and differential oracle for the self-hosted `Zynx` compiler.

## Repository Map

| Path | Purpose |
| --- | --- |
| `bootstrap_rs/` | Zero-dependency Rust seed compiler (`#![forbid(unsafe_code)]`, `publish = false`) |
| `bootstrap_rs/src/native/` | Hand-encoded native backends (`windows-x64` PE32+, `linux-x64` static ELF64, `macos-arm64` Mach-O) |
| `bootstrap_rs/src/codegen_c.rs` | Frozen v0.1 deterministic C99 code generator |
| `bootstrap_rs/tests/` | Unit, CLI, native E2E, bootstrap fixed-point, DWARF, archive, and runtime smoke tests |
| `runtime/zynx_rt.h` | Legacy C99 runtime header embedded into `zynxc-seed` |
| `std/` | Seed-frozen pure-Zynx standard library (`std/std.zm` pinned at `version "1.0.0"`) |
| `tests/` | Positive, invalid, and differential fixtures (`cases/`, `invalid/`, `differential/`) |
| `scripts/` | Legacy bootstrap scripts (`bootstrap*.{ps1,sh}`) |
| `SEED_PROVENANCE.txt` | Upstream archive provenance and frozen `source_commit` |
| `.agents/` | Seed-specific agent skills and collaboration index |

## Core Invariants

1. **Frozen archive**: Do not implement post-`77e879d6ebcd53347ad10c2ceb7338aed5ed1623` language features here.
2. **Zero unsafe & zero dependencies**: Keep `#![forbid(unsafe_code)]` in `bootstrap_rs/src/lib.rs` and `bootstrap_rs/src/main.rs`, and keep `[dependencies]` empty in `bootstrap_rs/Cargo.toml`.
3. **Deterministic output**: Avoid non-deterministic iteration order (`HashMap`/`HashSet`), timestamps, PIDs, or absolute host paths in compiler outputs.
4. **Public repo hygiene**: Never commit private forge URLs, local home paths, tokens, or personal commit emails. Run `zynx-privacy-audit` with `-Strict` / `--strict` before publishing.

## Common Commands

```bash
cargo build --release -p zynxc-seed
cargo test --workspace
```

```powershell
# Archive invariants
pwsh -NoProfile -ExecutionPolicy Bypass -File .agents\skills\seed-freeze-provenance\scripts\verify_seed.ps1
# Privacy audit
pwsh -NoProfile -ExecutionPolicy Bypass -File .agents\skills\zynx-privacy-audit\scripts\check_privacy.ps1 -Strict
```

## Skills Index

See [`.agents/README.md`](.agents/README.md):

- `seed-bootstrap-oracle` — Seed CLI usage, differential testing, known seed limits, and DDC recovery workflow.
- `seed-native-backend` — Native x86-64 / ARM64 backend modules, binary formats, diagnostics, and determinism tests.
- `seed-freeze-provenance` — Deterministic freeze, provenance, zero-dependency, and `#![forbid(unsafe_code)]` verification.
- `zynx-privacy-audit` — Pre-publish privacy, internal domain, secret, local path, and Git metadata scanner.

## Definition of Done

- Minimal scoped change respecting the frozen archive contract.
- `verify_seed.{ps1,sh}` passes cleanly.
- `check_privacy.{ps1,sh}` passes with zero `HIGH` findings (and zero `WARN` in `--strict` mode for public snapshots).
- Relevant `cargo test` targets pass when compiler, stdlib, runtime, or test code is modified.
