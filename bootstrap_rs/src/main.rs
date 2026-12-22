#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

use zynxc_seed::ast::{Item, Program};
use zynxc_seed::codegen_c::{self, EmitOptions};
use zynxc_seed::lexer::{lex, Token, TokenKind};
use zynxc_seed::module::{self, LoadError, LoadOptions};
use zynxc_seed::native::{self, EmitKind, NativeOptions, NativeTarget};
use zynxc_seed::parser;
use zynxc_seed::sema::{self, Analysis};
use zynxc_seed::span::{FileId, Location, SourceMap};
use zynxc_seed::VERSION;

const EXIT_OK: u8 = 0;
const EXIT_DIAGNOSTIC: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_IO: u8 = 3;

const EMBEDDED_RUNTIME_H: &str = include_str!("../../runtime/zynx_rt.h");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    C99,
    Native,
}

impl Backend {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "c" | "c99" => Some(Self::C99),
            "native" | "x64" => Some(Self::Native),
            _ => None,
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        eprintln!("error: missing command");
        eprintln!();
        eprintln!("{}", usage());
        return ExitCode::from(EXIT_USAGE);
    }

    match args[0].to_str() {
        Some("--help") | Some("-h") => {
            println!("{}", usage());
            ExitCode::from(EXIT_OK)
        }
        Some("--version") | Some("-V") => {
            println!("zynxc-seed {VERSION}");
            ExitCode::from(EXIT_OK)
        }
        Some("lex") => {
            if args.len() != 2 {
                eprintln!("error: 'lex' expects exactly one source file");
                eprintln!();
                eprintln!("{}", usage());
                return ExitCode::from(EXIT_USAGE);
            }
            run_lex(Path::new(&args[1]))
        }
        Some("parse") => {
            if args.len() != 2 {
                eprintln!("error: 'parse' expects exactly one source file");
                eprintln!();
                eprintln!("{}", usage());
                return ExitCode::from(EXIT_USAGE);
            }
            run_parse(Path::new(&args[1]))
        }
        Some("build") => run_build(&args[1..]),
        Some("run") => run_execute(&args[1..]),
        Some(other) => {
            eprintln!("error: unknown command '{other}'");
            eprintln!();
            eprintln!("{}", usage());
            ExitCode::from(EXIT_USAGE)
        }
        None => {
            eprintln!("error: command is not valid UTF-8");
            eprintln!();
            eprintln!("{}", usage());
            ExitCode::from(EXIT_USAGE)
        }
    }
}

struct BuildArgs {
    input: PathBuf,
    output: Option<PathBuf>,
    backend: Backend,
    target: Option<NativeTarget>,
    std_dir: Option<PathBuf>,
    emit_c: Option<PathBuf>,
    cc: Option<OsString>,
    keep_c: bool,
    timings: bool,
    profile_out: Option<PathBuf>,
    debug: bool,
    emit_kind: EmitKind,
    emit_header: Option<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    link_libs: Vec<String>,
}

fn validate_cli_input_suffix(path: &Path, allow_zm: bool) -> std::result::Result<(), String> {
    let raw = path.display().to_string();
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return Err(format!("unknown command '{raw}'"));
    };
    if ext == "zx" || (allow_zm && ext == "zm") {
        Ok(())
    } else {
        Err(format!(
            "unsupported source file suffix for '{raw}'; expected '.zx'{}",
            if allow_zm { " or '.zm'" } else { "" }
        ))
    }
}

fn parse_build_args(args: &[OsString]) -> std::result::Result<BuildArgs, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut backend = Backend::Native;
    let mut target: Option<NativeTarget> = None;
    let mut std_dir: Option<PathBuf> = None;
    let mut emit_c: Option<PathBuf> = None;
    let mut cc: Option<OsString> = None;
    let mut keep_c = false;
    let mut timings = false;
    let mut profile_out: Option<PathBuf> = None;
    let mut debug = false;
    let mut emit_kind = EmitKind::Executable;
    let mut emit_header: Option<PathBuf> = None;
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut link_libs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-o") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'-o' requires an output path".to_string());
                };
                output = Some(PathBuf::from(val));
            }
            Some("--std-dir") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--std-dir' requires a directory path".to_string());
                };
                std_dir = Some(PathBuf::from(val));
            }
            Some("--backend") => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    return Err("'--backend' requires 'c' or 'native'".to_string());
                };
                backend = Backend::parse(val)
                    .ok_or_else(|| format!("unknown backend '{val}'; expected 'c' or 'native'"))?;
            }
            Some("--target") => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    return Err(
                        "'--target' requires 'windows-x64', 'linux-x64', or 'macos-arm64'"
                            .to_string(),
                    );
                };
                target = Some(NativeTarget::parse(val).ok_or_else(|| {
                    format!(
                        "unknown native target '{val}'; expected 'windows-x64', 'linux-x64', or 'macos-arm64'"
                    )
                })?);
            }
            Some("--emit-c") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--emit-c' requires a file path".to_string());
                };
                emit_c = Some(PathBuf::from(val));
            }
            Some("--cc") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--cc' requires a compiler path".to_string());
                };
                cc = Some(val.clone());
            }
            Some("--timings") => {
                timings = true;
            }
            Some("--profile") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--profile' requires a trace output path".to_string());
                };
                profile_out = Some(PathBuf::from(val));
            }
            Some("-g") | Some("--debug") => {
                debug = true;
            }
            Some("--emit=obj") => {
                emit_kind = EmitKind::Object;
            }
            Some("--lib=static") | Some("--lib") => {
                emit_kind = EmitKind::StaticLib;
            }
            Some("--lib=dynamic") | Some("--lib=shared") => {
                emit_kind = EmitKind::DynamicLib;
            }
            Some("--lib=zp") | Some("--emit=zp") => {
                emit_kind = EmitKind::Zp;
            }
            Some("--emit-header") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--emit-header' requires a header file path".to_string());
                };
                emit_header = Some(PathBuf::from(val));
            }
            Some("-L") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'-L' requires a library search directory".to_string());
                };
                lib_dirs.push(PathBuf::from(val));
            }
            Some("-l") => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    return Err("'-l' requires a library name".to_string());
                };
                link_libs.push(val.to_string());
            }
            Some(flag) if flag.starts_with("-L") && flag.len() > 2 => {
                lib_dirs.push(PathBuf::from(&flag[2..]));
            }
            Some(flag) if flag.starts_with("-l") && flag.len() > 2 => {
                link_libs.push(flag[2..].to_string());
            }
            Some("--keep-c") => {
                keep_c = true;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for 'build'"));
            }
            _ => {
                if input.is_some() {
                    return Err("'build' expects exactly one source file".to_string());
                }
                input = Some(PathBuf::from(&args[i]));
            }
        }
        i += 1;
    }

    let Some(input) = input else {
        return Err("'build' requires a source file".to_string());
    };
    validate_cli_input_suffix(&input, true)?;

    if backend == Backend::Native {
        if emit_c.is_some() || cc.is_some() || keep_c {
            return Err(
                "'--emit-c', '--cc', and '--keep-c' apply only to '--backend c'".to_string(),
            );
        }
    } else if target.is_some() {
        return Err("'--target' applies only to the native backend".to_string());
    }

    Ok(BuildArgs {
        input,
        output,
        backend,
        target,
        std_dir,
        emit_c,
        cc,
        keep_c,
        timings,
        profile_out,
        debug,
        emit_kind,
        emit_header,
        lib_dirs,
        link_libs,
    })
}

struct RunArgs {
    input: PathBuf,
    backend: Backend,
    target: Option<NativeTarget>,
    std_dir: Option<PathBuf>,
    cc: Option<OsString>,
    timings: bool,
    debug: bool,
    lib_dirs: Vec<PathBuf>,
    link_libs: Vec<String>,
    program_args: Vec<OsString>,
}

fn parse_run_args(args: &[OsString]) -> std::result::Result<RunArgs, String> {
    let mut input: Option<PathBuf> = None;
    let mut backend = Backend::Native;
    let mut target: Option<NativeTarget> = None;
    let mut std_dir: Option<PathBuf> = None;
    let mut cc: Option<OsString> = None;
    let mut timings = false;
    let mut debug = false;
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut link_libs: Vec<String> = Vec::new();
    let mut program_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--") => {
                program_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            Some("--std-dir") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--std-dir' requires a directory path".to_string());
                };
                std_dir = Some(PathBuf::from(val));
            }
            Some("--backend") => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    return Err("'--backend' requires 'c' or 'native'".to_string());
                };
                backend = Backend::parse(val)
                    .ok_or_else(|| format!("unknown backend '{val}'; expected 'c' or 'native'"))?;
            }
            Some("--target") => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    return Err(
                        "'--target' requires 'windows-x64', 'linux-x64', or 'macos-arm64'"
                            .to_string(),
                    );
                };
                target = Some(NativeTarget::parse(val).ok_or_else(|| {
                    format!(
                        "unknown native target '{val}'; expected 'windows-x64', 'linux-x64', or 'macos-arm64'"
                    )
                })?);
            }
            Some("--cc") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'--cc' requires a compiler path".to_string());
                };
                cc = Some(val.clone());
            }
            Some("--timings") => {
                timings = true;
            }
            Some("-g") | Some("--debug") => {
                debug = true;
            }
            Some("-L") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("'-L' requires a library search directory".to_string());
                };
                lib_dirs.push(PathBuf::from(val));
            }
            Some("-l") => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    return Err("'-l' requires a library name".to_string());
                };
                link_libs.push(val.to_string());
            }
            Some(flag) if flag.starts_with("-L") && flag.len() > 2 => {
                lib_dirs.push(PathBuf::from(&flag[2..]));
            }
            Some(flag) if flag.starts_with("-l") && flag.len() > 2 => {
                link_libs.push(flag[2..].to_string());
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for 'run'"));
            }
            _ => {
                if input.is_some() {
                    return Err(
                        "'run' expects one source file (use '--' before program arguments)"
                            .to_string(),
                    );
                }
                input = Some(PathBuf::from(&args[i]));
            }
        }
        i += 1;
    }

    let Some(input) = input else {
        return Err("'run' requires a source file".to_string());
    };
    validate_cli_input_suffix(&input, true)?;

    if backend == Backend::Native && cc.is_some() {
        return Err("'--cc' applies only to '--backend c'".to_string());
    }
    if backend == Backend::C99 && target.is_some() {
        return Err("'--target' applies only to the native backend".to_string());
    }

    Ok(RunArgs {
        input,
        backend,
        target,
        std_dir,
        cc,
        timings,
        debug,
        lib_dirs,
        link_libs,
        program_args,
    })
}

/// Read a source file, validate UTF-8/size, strip an optional BOM, and
/// register the exact text that will be tokenized in a `SourceMap`.
fn load_source(path: &Path) -> std::result::Result<(String, SourceMap, FileId), u8> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("error: failed to read '{}': {error}", path.display());
            return Err(EXIT_IO);
        }
    };

    let mut source = match String::from_utf8(bytes) {
        Ok(source) => source,
        Err(error) => {
            eprintln!("error: '{}' is not valid UTF-8: {error}", path.display());
            return Err(EXIT_IO);
        }
    };

    if source.len() > u32::MAX as usize {
        eprintln!(
            "error: '{}' is too large (maximum source size is 4 GiB)",
            path.display()
        );
        return Err(EXIT_IO);
    }

    if source.starts_with('\u{FEFF}') {
        source = source
            .strip_prefix('\u{FEFF}')
            .unwrap_or(&source)
            .to_string();
    }

    let mut map = SourceMap::new();
    let file = map.add_file(path.display().to_string(), source.clone());
    Ok((source, map, file))
}

fn parse_and_analyze(
    path: &Path,
    load_opts: &LoadOptions,
) -> std::result::Result<(Program, Analysis, SourceMap), u8> {
    let entry_path = match module::resolve_cli_entry(path) {
        Ok(entry) => entry,
        Err(LoadError::Io(msg)) => {
            eprintln!("error: {msg}");
            return Err(EXIT_IO);
        }
        Err(LoadError::Diagnostics {
            diagnostics,
            source_map,
        }) => {
            eprint!("{}", diagnostics.render(&source_map));
            return Err(EXIT_DIAGNOSTIC);
        }
    };

    let loaded = match module::load_program_with_options(&entry_path, load_opts) {
        Ok(loaded) => loaded,
        Err(LoadError::Io(msg)) => {
            eprintln!("error: {msg}");
            return Err(EXIT_IO);
        }
        Err(LoadError::Diagnostics {
            diagnostics,
            source_map,
        }) => {
            eprint!("{}", diagnostics.render(&source_map));
            return Err(EXIT_DIAGNOSTIC);
        }
    };

    let analysis = match sema::analyze(&loaded.program) {
        Ok(analysis) => analysis,
        Err(diagnostics) => {
            eprint!("{}", diagnostics.render(&loaded.source_map));
            return Err(EXIT_DIAGNOSTIC);
        }
    };

    Ok((loaded.program, analysis, loaded.source_map))
}

fn compile_to_c(path: &Path, load_opts: &LoadOptions) -> std::result::Result<String, u8> {
    let (program, analysis, map) = parse_and_analyze(path, load_opts)?;

    // Only pass the file basename so emitted C never contains absolute paths.
    let module_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string);
    let options = EmitOptions { module_name };

    match codegen_c::emit_c(&program, &analysis, &options) {
        Ok(c_code) => Ok(c_code),
        Err(diagnostics) => {
            eprint!("{}", diagnostics.render(&map));
            Err(EXIT_DIAGNOSTIC)
        }
    }
}

fn compile_native(
    path: &Path,
    load_opts: &LoadOptions,
    options: NativeOptions,
    emit_header: Option<&Path>,
    timings: bool,
    profile_out: Option<&Path>,
) -> std::result::Result<Vec<u8>, u8> {
    let t0 = std::time::Instant::now();
    let entry_path = match module::resolve_cli_entry(path) {
        Ok(entry) => entry,
        Err(LoadError::Io(msg)) => {
            eprintln!("error: {msg}");
            return Err(EXIT_IO);
        }
        Err(LoadError::Diagnostics {
            diagnostics,
            source_map,
        }) => {
            eprint!("{}", diagnostics.render(&source_map));
            return Err(EXIT_DIAGNOSTIC);
        }
    };
    let loaded = match module::load_program_with_options(&entry_path, load_opts) {
        Ok(loaded) => loaded,
        Err(LoadError::Io(msg)) => {
            eprintln!("error: {msg}");
            return Err(EXIT_IO);
        }
        Err(LoadError::Diagnostics {
            diagnostics,
            source_map,
        }) => {
            eprint!("{}", diagnostics.render(&source_map));
            return Err(EXIT_DIAGNOSTIC);
        }
    };
    let t1 = std::time::Instant::now();
    let require_main = options.emit_kind == EmitKind::Executable;
    let analysis =
        match sema::analyze_with_options(&loaded.program, sema::AnalyzeOptions { require_main }) {
            Ok(analysis) => analysis,
            Err(diagnostics) => {
                eprint!("{}", diagnostics.render(&loaded.source_map));
                return Err(EXIT_DIAGNOSTIC);
            }
        };
    if let Some(hpath) = emit_header {
        let hname = hpath
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("zynx.h");
        let hdr = native::obj_writer::emit_c_header(&analysis, hname);
        if let Err(err) = fs::write(hpath, hdr) {
            eprintln!("error: failed to write header '{}': {err}", hpath.display());
            return Err(EXIT_IO);
        }
    }
    let is_zp = options.emit_kind == EmitKind::Zp;
    let target_id = match options.target {
        NativeTarget::WindowsX64 => 1u32,
        NativeTarget::LinuxX64 => 2u32,
        NativeTarget::MacosArm64 => 3u32,
    };
    let pkg_name = options
        .member_name
        .trim_end_matches(".o")
        .trim_end_matches(".obj")
        .to_string();
    let target_name = options.target.as_str();
    let t2 = std::time::Instant::now();
    let raw_bytes = match native::emit_executable_with_sources(
        &loaded.program,
        &analysis,
        Some(&loaded.source_map),
        options,
    ) {
        Ok(bytes) => bytes,
        Err(diagnostics) => {
            eprint!("{}", diagnostics.render(&loaded.source_map));
            return Err(EXIT_DIAGNOSTIC);
        }
    };
    let bytes = if is_zp {
        let src_text = fs::read_to_string(&entry_path).unwrap_or_default();
        native::zp::emit_zp(&pkg_name, target_id, &src_text, &raw_bytes)
    } else {
        raw_bytes
    };
    let t3 = std::time::Instant::now();
    if timings {
        eprintln!("timings:");
        eprintln!("  load+parse: {:.1} ms", (t1 - t0).as_secs_f64() * 1000.0);
        eprintln!("  sema      : {:.1} ms", (t2 - t1).as_secs_f64() * 1000.0);
        eprintln!("  codegen+em: {:.1} ms", (t3 - t2).as_secs_f64() * 1000.0);
        eprintln!("  total     : {:.1} ms", (t3 - t0).as_secs_f64() * 1000.0);
    }
    if let Some(ppath) = profile_out {
        let d0 = 0u128;
        let d1 = (t1 - t0).as_nanos();
        let d2 = (t2 - t0).as_nanos();
        let d3 = (t3 - t0).as_nanos();
        let mut trace = String::new();
        trace.push_str("ZPROF1\n");
        trace.push_str(&format!(
            "META target={} source={}\n",
            target_name,
            path.display()
        ));
        trace.push_str(&format!("EV B compile {d0} 0\n"));
        trace.push_str(&format!("EV B load_parse {d0} 0\n"));
        trace.push_str(&format!("EV E load_parse {d1} 0\n"));
        trace.push_str(&format!("EV B sema {d1} 0\n"));
        trace.push_str(&format!("EV E sema {d2} 0\n"));
        trace.push_str(&format!("EV B codegen_emit {d2} 0\n"));
        trace.push_str(&format!("EV E codegen_emit {d3} 0\n"));
        trace.push_str(&format!("EV E compile {d3} 0\n"));
        if let Err(err) = fs::write(ppath, trace) {
            eprintln!(
                "error: failed to write profile trace '{}': {err}",
                ppath.display()
            );
            return Err(EXIT_IO);
        }
    }
    Ok(bytes)
}

fn write_executable_file(path: &Path, bytes: &[u8]) -> std::result::Result<(), u8> {
    if let Err(error) = fs::write(path, bytes) {
        eprintln!(
            "error: failed to write executable '{}': {error}",
            path.display()
        );
        return Err(EXIT_IO);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(0o755)) {
            eprintln!(
                "error: failed to set executable permission on '{}': {error}",
                path.display()
            );
            return Err(EXIT_IO);
        }
    }
    Ok(())
}

fn find_runtime_dir() -> std::result::Result<PathBuf, u8> {
    if let Some(env_dir) = std::env::var_os("ZYNX_RUNTIME_DIR") {
        let dir = PathBuf::from(env_dir);
        if dir.join("zynx_rt.h").is_file() {
            return Ok(dir);
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        let candidate = cwd.join("runtime");
        if candidate.join("zynx_rt.h").is_file() {
            return Ok(candidate);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        let mut cursor = exe.parent();
        for _ in 0..5 {
            let Some(dir) = cursor else {
                break;
            };
            let candidate = dir.join("runtime");
            if candidate.join("zynx_rt.h").is_file() {
                return Ok(candidate);
            }
            cursor = dir.parent();
        }
    }

    let embedded_dir = std::env::temp_dir().join(format!("zynxc-rt-{VERSION}"));
    if let Err(error) = fs::create_dir_all(&embedded_dir) {
        eprintln!(
            "error: failed to create runtime cache directory '{}': {error}",
            embedded_dir.display()
        );
        return Err(EXIT_IO);
    }
    let header_path = embedded_dir.join("zynx_rt.h");
    let needs_write = fs::read_to_string(&header_path)
        .map(|existing| existing != EMBEDDED_RUNTIME_H)
        .unwrap_or(true);
    if needs_write {
        if let Err(error) = fs::write(&header_path, EMBEDDED_RUNTIME_H) {
            eprintln!(
                "error: failed to write embedded runtime header '{}': {error}",
                header_path.display()
            );
            return Err(EXIT_IO);
        }
    }
    Ok(embedded_dir)
}

fn temp_artifact(stem: &str, ext: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("zynxc-{stem}-{}-{n}.{ext}", std::process::id()))
}

fn invoke_cc(
    cc: Option<&OsString>,
    runtime_dir: &Path,
    c_path: &Path,
    exe_path: &Path,
) -> std::result::Result<(), u8> {
    let compiler = cc
        .cloned()
        .or_else(|| std::env::var_os("ZYNX_CC"))
        .unwrap_or_else(|| OsString::from("cc"));

    let mut cmd = Command::new(&compiler);
    cmd.arg("-std=c99")
        .arg("-I")
        .arg(runtime_dir)
        .arg(c_path)
        .arg("-o")
        .arg(exe_path);
    if cfg!(windows) {
        cmd.arg("-Wl,--no-insert-timestamp");
    }
    let output = match cmd.output() {
        Ok(output) => output,
        Err(error) => {
            eprintln!(
                "error: failed to invoke C compiler '{}': {error}",
                Path::new(&compiler).display()
            );
            return Err(EXIT_IO);
        }
    };

    if !output.status.success() {
        eprintln!(
            "error: C compiler '{}' failed with status {}",
            Path::new(&compiler).display(),
            output.status
        );
        if !output.stderr.is_empty() {
            let _ = io::stderr().write_all(&output.stderr);
        }
        return Err(EXIT_IO);
    }

    Ok(())
}

fn default_exe_path(input: &Path, is_windows_exe: bool) -> PathBuf {
    let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("a");
    if is_windows_exe {
        PathBuf::from(format!("{stem}.exe"))
    } else {
        PathBuf::from(stem)
    }
}

fn run_build(raw_args: &[OsString]) -> ExitCode {
    let args = match parse_build_args(raw_args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("error: {message}");
            eprintln!();
            eprintln!("{}", usage());
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let load_opts = LoadOptions {
        std_dir: args.std_dir,
        pkg_dirs: args.lib_dirs.clone(),
    };

    if args.backend == Backend::Native {
        let target = match args.target {
            Some(target) => target,
            None => match NativeTarget::host_target() {
                Some(target) => target,
                None => {
                    eprintln!(
                        "error: unsupported host '{}-{}'; pass --target windows-x64|linux-x64|macos-arm64",
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    );
                    return ExitCode::from(EXIT_USAGE);
                }
            },
        };
        let stem = args
            .input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("zynx_mod");
        let native_opts = NativeOptions {
            target,
            debug: args.debug,
            emit_kind: args.emit_kind,
            lib_dirs: args.lib_dirs,
            link_libs: args.link_libs,
            member_name: format!("{stem}.o"),
        };
        let bytes = match compile_native(
            &args.input,
            &load_opts,
            native_opts,
            args.emit_header.as_deref(),
            args.timings,
            args.profile_out.as_deref(),
        ) {
            Ok(bytes) => bytes,
            Err(code) => return ExitCode::from(code),
        };
        let exe_path = args.output.unwrap_or_else(|| match args.emit_kind {
            EmitKind::Executable => {
                default_exe_path(&args.input, target == NativeTarget::WindowsX64)
            }
            EmitKind::Object => args
                .input
                .with_extension(if target == NativeTarget::WindowsX64 {
                    "obj"
                } else {
                    "o"
                }),
            EmitKind::StaticLib => {
                args.input
                    .with_extension(if target == NativeTarget::WindowsX64 {
                        "lib"
                    } else {
                        "a"
                    })
            }
            EmitKind::DynamicLib => args.input.with_extension(match target {
                NativeTarget::WindowsX64 => "dll",
                NativeTarget::LinuxX64 => "so",
                NativeTarget::MacosArm64 => "dylib",
            }),
            EmitKind::Zp => args.input.with_extension("zp"),
        });
        if args.emit_kind != EmitKind::Executable && args.emit_kind != EmitKind::DynamicLib {
            return match fs::write(&exe_path, &bytes) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(error) => {
                    eprintln!("error: failed to write '{}': {error}", exe_path.display());
                    ExitCode::from(EXIT_IO)
                }
            };
        }
        return match write_executable_file(&exe_path, &bytes) {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err(code) => ExitCode::from(code),
        };
    }

    let c_code = match compile_to_c(&args.input, &load_opts) {
        Ok(code) => code,
        Err(code) => return ExitCode::from(code),
    };

    let runtime_dir = match find_runtime_dir() {
        Ok(dir) => dir,
        Err(code) => return ExitCode::from(code),
    };

    let exe_path = args
        .output
        .clone()
        .unwrap_or_else(|| default_exe_path(&args.input, cfg!(windows)));

    let (c_path, remove_c) = if let Some(path) = args.emit_c {
        (path, false)
    } else if args.keep_c {
        (exe_path.with_extension("c"), false)
    } else {
        (temp_artifact("build", "c"), true)
    };

    if let Err(error) = fs::write(&c_path, &c_code) {
        eprintln!(
            "error: failed to write generated C file '{}': {error}",
            c_path.display()
        );
        return ExitCode::from(EXIT_IO);
    }

    let cc_res = invoke_cc(args.cc.as_ref(), &runtime_dir, &c_path, &exe_path);
    if remove_c {
        let _ = fs::remove_file(&c_path);
    }

    match cc_res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(code) => ExitCode::from(code),
    }
}

fn run_execute(raw_args: &[OsString]) -> ExitCode {
    let args = match parse_run_args(raw_args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("error: {message}");
            eprintln!();
            eprintln!("{}", usage());
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let exe_path = temp_artifact("run", if cfg!(windows) { "exe" } else { "out" });
    let load_opts = LoadOptions {
        std_dir: args.std_dir,
        pkg_dirs: args.lib_dirs.clone(),
    };

    if args.backend == Backend::Native {
        let host = match NativeTarget::host_target() {
            Some(host) => host,
            None => {
                eprintln!(
                    "error: unsupported host '{}-{}'; use 'zynxc build --target windows-x64|linux-x64|macos-arm64' to cross-compile",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
                return ExitCode::from(EXIT_USAGE);
            }
        };
        let target = args.target.unwrap_or(host);
        if target != host {
            eprintln!(
                "error: cannot run a {} binary on this {} host; use 'zynxc build --target {}' to cross-compile",
                target.as_str(),
                host.as_str(),
                target.as_str()
            );
            return ExitCode::from(EXIT_USAGE);
        }
        let native_opts = NativeOptions {
            target,
            debug: args.debug,
            emit_kind: EmitKind::Executable,
            lib_dirs: args.lib_dirs,
            link_libs: args.link_libs,
            member_name: "zynx_mod.o".to_string(),
        };
        let bytes = match compile_native(
            &args.input,
            &load_opts,
            native_opts,
            None,
            args.timings,
            None,
        ) {
            Ok(bytes) => bytes,
            Err(code) => return ExitCode::from(code),
        };
        if let Err(code) = write_executable_file(&exe_path, &bytes) {
            return ExitCode::from(code);
        }
    } else {
        let c_code = match compile_to_c(&args.input, &load_opts) {
            Ok(code) => code,
            Err(code) => return ExitCode::from(code),
        };
        let runtime_dir = match find_runtime_dir() {
            Ok(dir) => dir,
            Err(code) => return ExitCode::from(code),
        };
        let c_path = temp_artifact("run", "c");
        if let Err(error) = fs::write(&c_path, &c_code) {
            eprintln!(
                "error: failed to write temporary C file '{}': {error}",
                c_path.display()
            );
            return ExitCode::from(EXIT_IO);
        }
        let cc_res = invoke_cc(args.cc.as_ref(), &runtime_dir, &c_path, &exe_path);
        let _ = fs::remove_file(&c_path);
        if let Err(code) = cc_res {
            let _ = fs::remove_file(&exe_path);
            return ExitCode::from(code);
        }
    }

    let status = Command::new(&exe_path).args(&args.program_args).status();
    let _ = fs::remove_file(&exe_path);

    match status {
        Ok(exit) => match exit.code() {
            Some(code) => ExitCode::from((code & 0xFF) as u8),
            None => ExitCode::from(1),
        },
        Err(error) => {
            eprintln!("error: failed to execute compiled binary: {error}");
            ExitCode::from(EXIT_IO)
        }
    }
}

fn run_lex(path: &Path) -> ExitCode {
    if let Err(message) = validate_cli_input_suffix(path, false) {
        eprintln!("error: {message}");
        eprintln!();
        eprintln!("{}", usage());
        return ExitCode::from(EXIT_USAGE);
    }
    let (source, map, file) = match load_source(path) {
        Ok(loaded) => loaded,
        Err(code) => return ExitCode::from(code),
    };

    match lex(file, &source) {
        Ok(tokens) => match print_tokens(&map, &tokens) {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err(error) => {
                eprintln!("error: failed to write output: {error}");
                ExitCode::from(EXIT_IO)
            }
        },
        Err(diagnostics) => {
            eprint!("{}", diagnostics.render(&map));
            ExitCode::from(EXIT_DIAGNOSTIC)
        }
    }
}

fn run_parse(path: &Path) -> ExitCode {
    if let Err(message) = validate_cli_input_suffix(path, false) {
        eprintln!("error: {message}");
        eprintln!();
        eprintln!("{}", usage());
        return ExitCode::from(EXIT_USAGE);
    }
    let (source, map, file) = match load_source(path) {
        Ok(loaded) => loaded,
        Err(code) => return ExitCode::from(code),
    };

    match parser::parse(file, &source) {
        Ok(program) => {
            print_program(&program);
            ExitCode::from(EXIT_OK)
        }
        Err(diagnostics) => {
            eprint!("{}", diagnostics.render(&map));
            ExitCode::from(EXIT_DIAGNOSTIC)
        }
    }
}

fn print_tokens(map: &SourceMap, tokens: &[Token]) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for token in tokens {
        let location = map
            .location(token.span)
            .unwrap_or(Location { line: 0, column: 0 });
        writeln!(
            out,
            "{}:{}\t{}\t{}",
            location.line,
            location.column,
            token.kind.name(),
            token_text(&token.kind)
        )?;
    }
    out.flush()
}

fn print_program(program: &Program) {
    println!("parsed {} top-level item(s)", program.items.len());
    for item in &program.items {
        match item {
            Item::Import(import) => println!("import \"{}\"", import.path),
            Item::Link(link) => println!("@extern(\"{}\") link \"{}\"", link.abi, link.lib),
            Item::Fn(function) => println!("fn {}", function.name),
            Item::ExternFn(function) => {
                println!("@extern(\"{}\") fn {}", function.abi, function.name);
            }
            Item::Struct(declaration) => {
                println!(
                    "struct {} ({} field(s))",
                    declaration.name,
                    declaration.fields.len()
                );
            }
            Item::Enum(declaration) => {
                println!(
                    "enum {} ({} variant(s))",
                    declaration.name,
                    declaration.variants.len()
                );
            }
            Item::Global(declaration) => {
                println!(
                    "{} {} = <expr>",
                    if declaration.is_val { "val" } else { "var" },
                    declaration.name
                );
            }
            Item::Class(declaration) => {
                println!(
                    "class {} ({} field(s), {} method(s))",
                    declaration.name,
                    declaration.fields.len(),
                    declaration.methods.len()
                );
            }
            Item::Interface(declaration) => {
                println!(
                    "interface {} ({} method(s))",
                    declaration.name,
                    declaration.methods.len()
                );
            }
        }
    }
}

fn token_text(kind: &TokenKind) -> String {
    match kind {
        TokenKind::Ident(name) => name.clone(),
        TokenKind::Int(value) => value.to_string(),
        TokenKind::Float(value) => format!("{value:?}"),
        TokenKind::Str(value) => format!("{value:?}"),
        TokenKind::Eof => String::new(),
        other => other.name().to_string(),
    }
}

fn usage() -> String {
    format!(
        "zynxc-seed {VERSION} - Zynx Rust bootstrap seed compiler (bootstraps native zynxc)\n\
         \n\
         Usage:\n\
           zynxc-seed lex <file.zx>                                               Tokenize a Zynx source file\n\
           zynxc-seed parse <file.zx>                                             Parse a Zynx source file and print declarations\n\
           zynxc-seed build <file.zx|file.zm> [--std-dir <dir>] [--target windows-x64|linux-x64|macos-arm64] [-o <exe>]\n\
                                                                                  Compile a Zynx file or manifest to a native executable\n\
           zynxc-seed run <file.zx|file.zm> [--std-dir <dir>] [--target windows-x64|linux-x64|macos-arm64] [-- args...]\n\
                                                                                  Compile and execute a Zynx file or manifest (host target only)\n\
           zynxc-seed --help                                                      Show this help\n\
           zynxc-seed --version                                                   Show version"
    )
}
