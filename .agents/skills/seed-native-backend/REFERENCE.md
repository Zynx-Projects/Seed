# Seed Native Backend Reference

Companion reference for [SKILL.md](SKILL.md).

## Module Map (`bootstrap_rs/src/native/`)

| File | Responsibility |
| --- | --- |
| `mod.rs` | `NativeTarget`, `EmitKind`, `NativeOptions`, `emit_executable*`, `E04xx` codes |
| `x64_asm.rs` | Hand-encoded x86-64 instruction emitter |
| `codegen_x64.rs` | AST + `sema::Analysis` -> x86-64 machine code |
| `runtime_x64.rs` | Embedded Windows x64 / Linux x64 runtime stubs |
| `pe.rs` | Windows PE32+ executable writer |
| `elf.rs` | Static Linux ELF64 executable writer |
| `arm64_asm.rs` | Hand-encoded AArch64 instruction emitter |
| `codegen_arm64.rs` | AST + `sema::Analysis` -> ARM64 machine code |
| `runtime_arm64.rs` | Embedded macOS ARM64 runtime stubs |
| `macho.rs` | 16 KiB-aligned Mach-O writer with ad-hoc code signature |
| `sha256.rs` | Pure-Rust SHA-256 implementation for Mach-O signing |
| `dwarf.rs` | DWARF v4 debug info generation |
| `layout.rs` | Composite type layout and ABI sizing |
| `obj_writer.rs` | Object and static archive emission |
| `linker.rs` | Built-in static archive / symbol linker |
| `dynlib.rs` | Dynamic library (`.dll` / `.so` / `.dylib`) emission |
| `zp.rs` | Precompiled `.zp` package handling |

## Emit Kinds

- `Executable` — standalone runnable binary
- `Object` — relocatable native object file
- `StaticLib` — static archive library
- `DynamicLib` — shared library
- `Zp` — Zynx precompiled package

## Diagnostic Codes

### Native Backend (`bootstrap_rs/src/native/mod.rs`)
- `E0400` — `UNSUPPORTED_CONSTRUCT`
- `E0401` — `UNSUPPORTED_EXTERN`
- `E0402` — `INTERNAL_INVARIANT`
- `E0403` — `MISSING_MAIN`

### Frozen C99 Backend (`bootstrap_rs/src/codegen_c.rs`)
- `E0300` — `UNSUPPORTED_CONSTRUCT`
- `E0301` — `INTERNAL_INVARIANT`
