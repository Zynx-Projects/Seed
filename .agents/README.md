# `.agents/` — Zynx-Seed Agent Skills

This directory stores project-specific skills tailored to the frozen `Zynx-Seed` bootstrap compiler and differential oracle repository.

## Skills

| Skill | Purpose |
| --- | --- |
| [`skills/seed-bootstrap-oracle/SKILL.md`](skills/seed-bootstrap-oracle/SKILL.md) | Operate `zynxc-seed` as a bootstrap compiler and differential oracle; document frozen commit and known seed limitations. |
| [`skills/seed-native-backend/SKILL.md`](skills/seed-native-backend/SKILL.md) | Navigate and test the zero-CC native backends (`windows-x64`, `linux-x64`, `macos-arm64`), object/library emission, and `E04xx` diagnostics. |
| [`skills/seed-freeze-provenance/SKILL.md`](skills/seed-freeze-provenance/SKILL.md) | Verify archive freeze invariants (`#![forbid(unsafe_code)]`, zero deps, `SEED_PROVENANCE.txt`, pinned `std/std.zm`, no stray `compiler_zx/`). |
| [`skills/zynx-privacy-audit/SKILL.md`](skills/zynx-privacy-audit/SKILL.md) | Audit working tree and Git metadata for private/internal URLs, secrets, local paths, RFC1918 IPs, emails, and sensitive files. |

## Reading Order

1. [`../Agent.md`](../Agent.md) — Repository map, invariants, and common commands.
2. [`../SEED_PROVENANCE.txt`](../SEED_PROVENANCE.txt) — Frozen upstream commit and public archive URL.
3. Load only the skill matching the task at hand.
