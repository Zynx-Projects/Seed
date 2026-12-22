---
name: seed-freeze-provenance
description: Verify Zynx-Seed's frozen archive invariants, provenance metadata, zero-dependency Cargo configuration, forbid(unsafe_code) attributes, pinned std/std.zm version, and absence of stray build/main-repo artifacts. Use before committing, tagging, syncing the public Seed archive, or modifying Cargo.toml, SEED_PROVENANCE.txt, or std/std.zm.
---

# Seed Freeze & Provenance Check

Run the deterministic verifier before committing or publishing updates to `Zynx-Seed`.

## Commands

### Windows (`pwsh`)

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .agents\skills\seed-freeze-provenance\scripts\verify_seed.ps1
```

### Linux / macOS / Git Bash (`bash`)

```bash
bash .agents/skills/seed-freeze-provenance/scripts/verify_seed.sh
```

## Checks Performed

1. `Cargo.toml` keeps workspace members scoped to `bootstrap_rs`.
2. `bootstrap_rs/Cargo.toml` keeps `publish = false` and an empty `[dependencies]` table.
3. `bootstrap_rs/src/lib.rs` and `bootstrap_rs/src/main.rs` both contain `#![forbid(unsafe_code)]`.
4. `SEED_PROVENANCE.txt` defines `upstream_repo`, `seed_remote`, and the frozen `source_commit = 77e879d6ebcd53347ad10c2ceb7338aed5ed1623`.
5. `std/std.zm` retains `module std;` and `version "1.0.0";`.
6. `runtime/zynx_rt.h` exists for legacy C99 oracle checks.
7. No `compiler_zx/` directory exists inside this archive repository.
8. `bootstrap_rs/src/` contains no `HashMap` or `HashSet` usage that could break deterministic code generation.

## Escalation Rule

If a check fails intentionally (for example, changing the archive remote URL), confirm the change matches `README.md`, `SEED_PROVENANCE.txt`, and the user's explicit request before editing the check. Never weaken `#![forbid(unsafe_code)]` or add external crate dependencies.
