# Zynx-Seed (Archived Rust Bootstrap Compiler & Differential Oracle)

This repository archives the zero-dependency Rust seed compiler (`bootstrap_rs/`,
`#![forbid(unsafe_code)]`) and legacy C99 runtime (`runtime/`) used to bootstrap
[Zynx](https://github.com/Zynx-Projects/Zynx) and act as an independent
differential oracle against the self-hosted `zynxc` compiler.

## Provenance & Freeze Policy

- **Public archive**: `https://github.com/Zynx-Projects/Seed.git`
- **Upstream repository**: `Zynx`
- **Frozen source commit**: `77e879d6ebcd53347ad10c2ceb7338aed5ed1623`
- **Manifest metadata**: See [`SEED_PROVENANCE.txt`](SEED_PROVENANCE.txt) (`std/std.zm` remains pinned at `version "1.0.0"` because this archive predates the `0.x` renumbering).

This repository is maintained as a frozen bootstrap anchor. Do not add post-seed language features here; compatibility bridges for newer major releases belong in the main `Zynx` repository under `bootstrap/seed-compat/v<MAJOR>/`.

## Usage

```bash
cargo test --workspace
cargo build --release -p zynxc-seed
```

For CLI usage (`lex`, `parse`, `build`, `run`), target details (`windows-x64`, `linux-x64`, `macos-arm64`), and archive guardrails, see [`Agent.md`](Agent.md) and [`.agents/README.md`](.agents/README.md).
