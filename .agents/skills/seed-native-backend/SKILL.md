---
name: seed-native-backend
description: Inspect, debug, or test Zynx-Seed's zero-dependency native machine-code backends under bootstrap_rs/src/native/ (PE32+, static ELF64, Mach-O ARM64). Use when touching x64/arm64 codegen, runtime stubs, DWARF, object/static/dynamic library emission, .zp packages, or E04xx native diagnostics.
---

# Seed Native Backend

`bootstrap_rs/src/native/` emits runnable native binaries directly without `cc`, external assemblers, external linkers, or `codesign`. Module layout and ABI details live in [REFERENCE.md](REFERENCE.md).

## Targets

| Target Flag | Format | Link Dependencies |
| --- | --- | --- |
| `windows-x64` | PE32+ (`.exe` / `.dll` / COFF `.obj`) | `kernel32.dll` only |
| `linux-x64` | Static ELF64 | Zero libc (raw kernel `syscall`) |
| `macos-arm64` | ARM64 Mach-O (ad-hoc SHA-256 signature) | `/usr/lib/libSystem.B.dylib` only |

## Verification Workflow

```bash
cargo test --test e2e_native
cargo test --test static_lib_link
cargo test --test dwarf_debug
cargo test --test bootstrap_native
```

Checklist when diagnosing or making a minimal bugfix in `bootstrap_rs/src/native/`:
- [ ] Preserve `#![forbid(unsafe_code)]` and zero external crate dependencies.
- [ ] Preserve byte-for-byte determinism: no `HashMap`/`HashSet` iteration order, timestamps, PIDs, or absolute host paths in emitted bytes.
- [ ] Keep `codegen_c.rs` isolated from native backend changes (`E03xx` stays separate from `E04xx`).
- [ ] Test host execution where supported and label cross-emitted targets honestly as cross-emitted unless executed natively on that OS/arch.
