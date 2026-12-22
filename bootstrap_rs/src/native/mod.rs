//! Standalone native x86-64 machine code backend (v0.2).
//!
//! Completely independent of the v0.1 C99 backend (`codegen_c.rs`), external C
//! compilers (`cc`), assemblers, linkers, and `libc`. Emits deterministic
//! Windows PE32+ (`.exe`, importing only `kernel32.dll`) and Linux ELF64
//! (zero-dependency static `syscall`) executables directly from the shared
//! AST and frozen [`crate::sema::Analysis`].

pub mod arm64_asm;
pub mod codegen_arm64;
pub mod codegen_x64;
pub mod dwarf;
pub mod dynlib;
pub mod elf;
pub mod layout;
pub mod linker;
pub mod macho;
pub mod obj_writer;
pub mod pe;
pub mod runtime_arm64;
pub mod runtime_x64;
pub mod sha256;
pub mod x64_asm;
pub mod zp;

use crate::ast::Program;
use crate::sema::Analysis;
use crate::span::{Result, SourceMap};

/// Diagnostic codes reserved for the native machine-code backend (`E04xx`).
pub mod codes {
    pub const UNSUPPORTED_CONSTRUCT: &str = "E0400";
    pub const UNSUPPORTED_EXTERN: &str = "E0401";
    pub const INTERNAL_INVARIANT: &str = "E0402";
    pub const MISSING_MAIN: &str = "E0403";
}

/// Target executable format and OS ABI for native code emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeTarget {
    /// Windows x86-64 PE32+ console executable (imports `kernel32.dll` only).
    WindowsX64,
    /// Linux x86-64 static ELF64 executable (direct kernel `syscall`, zero libc).
    LinuxX64,
    /// macOS Apple Silicon ARM64 Mach-O executable (ad-hoc signed, `libSystem.B.dylib`).
    MacosArm64,
}

impl NativeTarget {
    /// Map a host OS/architecture pair to a native target.
    ///
    /// Only the three combinations with a shipped backend are accepted; callers
    /// must ask for an explicit `--target` on any other host.
    pub fn from_host(os: &str, arch: &str) -> Option<Self> {
        match (os, arch) {
            ("windows", "x86_64") => Some(Self::WindowsX64),
            ("linux", "x86_64") => Some(Self::LinuxX64),
            ("macos", "aarch64") => Some(Self::MacosArm64),
            _ => None,
        }
    }

    /// Native target for the current host, or `None` if the host is unsupported.
    pub fn host_target() -> Option<Self> {
        Self::from_host(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Parse a CLI target string (`windows-x64`, `linux-x64`, or `macos-arm64`).
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "windows-x64" | "win64" => Some(Self::WindowsX64),
            "linux-x64" | "linux" => Some(Self::LinuxX64),
            "macos-arm64" | "darwin-arm64" | "macos" => Some(Self::MacosArm64),
            _ => None,
        }
    }

    /// Canonical name for diagnostics and help text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsX64 => "windows-x64",
            Self::LinuxX64 => "linux-x64",
            Self::MacosArm64 => "macos-arm64",
        }
    }
}

/// Output artifact kind for native compilation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitKind {
    Executable,
    Object,
    StaticLib,
    DynamicLib,
    Zp,
}

/// Options controlling standalone native executable or library emission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeOptions {
    pub target: NativeTarget,
    pub debug: bool,
    pub emit_kind: EmitKind,
    pub lib_dirs: Vec<std::path::PathBuf>,
    pub link_libs: Vec<String>,
    pub member_name: String,
}

impl NativeOptions {
    pub fn new(target: NativeTarget) -> Self {
        Self {
            target,
            debug: false,
            emit_kind: EmitKind::Executable,
            lib_dirs: Vec::new(),
            link_libs: Vec::new(),
            member_name: "zynx_mod.o".to_string(),
        }
    }
}

/// Pure function that compiles a parsed and semantically analyzed Zynx program
/// directly into a standalone PE32+, ELF64, or Mach-O executable byte vector.
pub fn emit_executable(
    program: &Program,
    analysis: &Analysis,
    options: NativeOptions,
) -> Result<Vec<u8>> {
    emit_executable_with_sources(program, analysis, None, options)
}

/// Like [`emit_executable`], passing a [`SourceMap`] so `-g` / `options.debug`
/// populates exact file paths and line/column entries in DWARF v4 sections.
pub fn emit_executable_with_sources(
    program: &Program,
    analysis: &Analysis,
    source_map: Option<&SourceMap>,
    options: NativeOptions,
) -> Result<Vec<u8>> {
    let library_mode = options.emit_kind != EmitKind::Executable;
    let mut all_libs = analysis.link_libs.clone();
    for l in &options.link_libs {
        if !all_libs.contains(l) {
            all_libs.push(l.clone());
        }
    }
    let allow_external_c = library_mode || !all_libs.is_empty();

    match options.target {
        NativeTarget::WindowsX64 => {
            let mut image = codegen_x64::compile_x64_ex(
                program,
                analysis,
                options.target,
                source_map,
                options.debug,
                library_mode,
                allow_external_c,
            )?;
            match options.emit_kind {
                EmitKind::Executable => {
                    linker::link_x64_static(&mut image, &all_libs, &options.lib_dirs, true)?;
                    Ok(pe::emit_pe32_plus(&image))
                }
                EmitKind::Object | EmitKind::Zp => Ok(obj_writer::emit_coff_x64_obj(&image)),
                EmitKind::StaticLib => {
                    let obj = obj_writer::emit_coff_x64_obj(&image);
                    let syms: Vec<String> = image.exports.iter().map(|(n, _)| n.clone()).collect();
                    let mname = if options.member_name.ends_with(".obj") {
                        options.member_name.clone()
                    } else {
                        format!("{}.obj", options.member_name.trim_end_matches(".o"))
                    };
                    Ok(obj_writer::emit_static_archive(&mname, &obj, &syms, false))
                }
                EmitKind::DynamicLib => {
                    linker::link_x64_static(&mut image, &all_libs, &options.lib_dirs, true)?;
                    let dll_name = format!("{}.dll", options.member_name.trim_end_matches(".o"));
                    Ok(dynlib::emit_pe32_plus_dll(&image, &dll_name))
                }
            }
        }
        NativeTarget::LinuxX64 => {
            let mut image = codegen_x64::compile_x64_ex(
                program,
                analysis,
                options.target,
                source_map,
                options.debug,
                library_mode,
                allow_external_c,
            )?;
            match options.emit_kind {
                EmitKind::Executable => {
                    linker::link_x64_static(&mut image, &all_libs, &options.lib_dirs, false)?;
                    Ok(elf::emit_elf64(&image))
                }
                EmitKind::Object | EmitKind::Zp => Ok(obj_writer::emit_elf64_x64_obj(&image)),
                EmitKind::StaticLib => {
                    let obj = obj_writer::emit_elf64_x64_obj(&image);
                    let syms: Vec<String> = image.exports.iter().map(|(n, _)| n.clone()).collect();
                    Ok(obj_writer::emit_static_archive(
                        &options.member_name,
                        &obj,
                        &syms,
                        false,
                    ))
                }
                EmitKind::DynamicLib => {
                    linker::link_x64_static(&mut image, &all_libs, &options.lib_dirs, false)?;
                    let so_name = format!("lib{}.so", options.member_name.trim_end_matches(".o"));
                    Ok(dynlib::emit_elf64_x64_so(&image, &so_name))
                }
            }
        }
        NativeTarget::MacosArm64 => {
            let mut image = codegen_arm64::compile_arm64_ex(
                program,
                analysis,
                source_map,
                options.debug,
                library_mode,
                allow_external_c,
            )?;
            match options.emit_kind {
                EmitKind::Executable => {
                    linker::link_arm64_static(&mut image, &all_libs, &options.lib_dirs)?;
                    Ok(macho::emit_macho_arm64(&image))
                }
                EmitKind::Object | EmitKind::Zp => Ok(obj_writer::emit_macho_arm64_obj(&image)),
                EmitKind::StaticLib => {
                    let obj = obj_writer::emit_macho_arm64_obj(&image);
                    let syms: Vec<String> = image.exports.iter().map(|(n, _)| n.clone()).collect();
                    Ok(obj_writer::emit_static_archive(
                        &options.member_name,
                        &obj,
                        &syms,
                        true,
                    ))
                }
                EmitKind::DynamicLib => {
                    linker::link_arm64_static(&mut image, &all_libs, &options.lib_dirs)?;
                    let install_name =
                        format!("lib{}.dylib", options.member_name.trim_end_matches(".o"));
                    Ok(dynlib::emit_macho_arm64_dylib(&image, &install_name))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parser, sema, span::SourceMap};

    #[test]
    fn host_target_mapping_is_explicit_about_supported_combinations() {
        assert_eq!(
            NativeTarget::from_host("windows", "x86_64"),
            Some(NativeTarget::WindowsX64)
        );
        assert_eq!(
            NativeTarget::from_host("linux", "x86_64"),
            Some(NativeTarget::LinuxX64)
        );
        assert_eq!(
            NativeTarget::from_host("macos", "aarch64"),
            Some(NativeTarget::MacosArm64)
        );
        for (os, arch) in [
            ("linux", "aarch64"),
            ("windows", "aarch64"),
            ("macos", "x86_64"),
            ("freebsd", "x86_64"),
            ("linux", "arm"),
        ] {
            assert_eq!(
                NativeTarget::from_host(os, arch),
                None,
                "{os}-{arch} must not silently fall back"
            );
        }
    }

    #[test]
    fn emits_deterministic_pe32_and_elf64_for_post_v01_features() {
        let src = r#"
            @extern("native") fn alloc(int n) => *u8;
            @extern("native") fn str_from_parts(*u8 p, int n) => str;
            @extern("native") fn free(*u8 p) => void;
            @extern("native") fn print(str s) => void;
            @extern("native") fn env_get(str key) => str;

            fn id<T>(T x) { return x; }
            fn combine(int a, int b) => a + b;
            fn combine(str a, str b) => a;
            fn sum(...int xs) {
                int acc = 0;
                for x : xs { acc += x; }
                return acc;
            }
            fn printf(any v) {
                match v {
                    str s => print(s),
                    int n => {},
                    u8 b => {},
                    float f => {},
                    bool ok => {},
                }
            }
            fn printf(str fmt, ...any args) {
                for a : args { printf(a); }
            }
            fn main() {
                str label = "\'ok\'";
                int v = combine(id(4), sum(1, 2, 3));
                str e = env_get("PATH");
                printf(v);
                printf("{label} e={}", e);
                printf(combine(label, e));
                return 0;
            }
        "#;
        let mut map = SourceMap::new();
        let file = map.add_file("native_features.zx", src);
        let prog = parser::parse(file, src).unwrap();
        let analysis = sema::analyze(&prog).unwrap();
        for target in [
            NativeTarget::WindowsX64,
            NativeTarget::LinuxX64,
            NativeTarget::MacosArm64,
        ] {
            let a = emit_executable(&prog, &analysis, NativeOptions::new(target)).unwrap();
            let b = emit_executable(&prog, &analysis, NativeOptions::new(target)).unwrap();
            assert_eq!(a, b);
            assert!(a.len() > 256);
        }
    }
}
