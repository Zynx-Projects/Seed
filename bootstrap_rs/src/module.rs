//! Deterministic multi-file `import` and `.zm` manifest module loader for Zynx.
//!
//! Resolves:
//! - External standard-library modules (`import "std/console";`) with no
//!   hardcoded embedded fallback (`--std-dir` > `ZYNX_STD_DIR` > `zynx.zm` >
//!   executable-adjacent `std/` > `./std` > source ancestors).
//! - Project manifests (`zynx.zm`) and directory module entries (`mod.zm`).
//! - Named local dependencies (`dep <alias> "<dir>";` in `zynx.zm`).
//! - Relative user modules (`import "./helper";` -> `.zx` or `/mod.zm`).

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::ast::{Item, Program};
use crate::lexer::{lex, Token, TokenKind};
use crate::parser::{self, codes};
use crate::span::{Diagnostic, Diagnostics, FileId, SourceMap, Span};

/// Options controlling module and standard-library resolution.
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Explicit `--std-dir <path>` CLI override. When set, only this directory is
    /// searched for `std/...` modules.
    pub std_dir: Option<PathBuf>,
    /// Third-party `.zp` package search directories (`-L <dir>`).
    pub pkg_dirs: Vec<PathBuf>,
}

/// Parsed `.zm` manifest (`zynx.zm` or `mod.zm`).
#[derive(Clone, Debug, Default)]
pub struct ZmManifest {
    pub name: Option<String>,
    pub version: Option<String>,
    pub entry: Option<PathBuf>,
    pub std_dir: Option<PathBuf>,
    pub deps: Vec<(String, PathBuf)>,
    pub imports: Vec<(String, Span)>,
    pub root_dir: PathBuf,
}

/// Result of loading an entry source file together with all transitively
/// imported modules.
#[derive(Debug)]
pub struct LoadedProgram {
    pub program: Program,
    pub source_map: SourceMap,
}

/// Failure while loading a module graph.
#[derive(Debug)]
pub enum LoadError {
    /// Entry-file I/O or UTF-8 failure (maps to CLI exit code 3).
    Io(String),
    /// Lex, parse, manifest, or module-resolution diagnostic (maps to CLI exit code 1).
    Diagnostics {
        diagnostics: Diagnostics,
        source_map: SourceMap,
    },
}

/// Resolve a CLI input path (`.zx` source file or `.zm` project manifest) into
/// the concrete entry `.zx` path.
pub fn resolve_cli_entry(input: &Path) -> std::result::Result<PathBuf, LoadError> {
    let ext = input.extension().and_then(|e| e.to_str());
    if ext != Some("zm") {
        return Ok(input.to_path_buf());
    }

    let source = read_utf8_file(input).map_err(LoadError::Io)?;
    let mut map = SourceMap::new();
    let file_id = map.add_file(input.display().to_string(), source.clone());
    let base_dir = input
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let manifest = match parse_zm_manifest(file_id, &source, base_dir) {
        Ok(m) => m,
        Err(diagnostics) => {
            return Err(LoadError::Diagnostics {
                diagnostics,
                source_map: map,
            });
        }
    };

    match manifest.entry {
        Some(entry) => Ok(entry),
        None => {
            let span = Span::new(file_id, 0, 0);
            Err(LoadError::Diagnostics {
                diagnostics: Diagnostics::single(Diagnostic::error(
                    codes::MODULE_ERROR,
                    format!(
                        "project manifest '{}' is missing an `entry \"<file.zx>\";` directive",
                        input.display()
                    ),
                    span,
                )),
                source_map: map,
            })
        }
    }
}

/// Load `entry_path` and recursively expand all `import "<path>";` directives
/// in deterministic post-order using default options.
pub fn load_program(entry_path: &Path) -> std::result::Result<LoadedProgram, LoadError> {
    load_program_with_options(entry_path, &LoadOptions::default())
}

/// Load `entry_path` and recursively expand all `import "<path>";` directives
/// in deterministic post-order with explicit [`LoadOptions`].
pub fn load_program_with_options(
    entry_path: &Path,
    options: &LoadOptions,
) -> std::result::Result<LoadedProgram, LoadError> {
    let entry_source = read_utf8_file(entry_path).map_err(LoadError::Io)?;
    let entry_key = normalize_fs_path(entry_path);
    let entry_dir = entry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let mut source_map = SourceMap::new();
    let project_manifest = match load_nearest_project_manifest(&entry_dir, &mut source_map) {
        Ok(m) => m,
        Err(diagnostics) => {
            return Err(LoadError::Diagnostics {
                diagnostics,
                source_map,
            });
        }
    };

    let manifest_std = project_manifest.as_ref().and_then(|m| m.std_dir.clone());
    let deps = project_manifest
        .as_ref()
        .map(|m| m.deps.clone())
        .unwrap_or_default();

    let std_candidates = collect_std_roots(
        options.std_dir.as_deref(),
        manifest_std.as_deref(),
        entry_path,
    );

    let mut loader = ModuleLoader {
        source_map,
        next_node_id: 0,
        visited: Vec::new(),
        loading: Vec::new(),
        items: Vec::new(),
        std_candidates,
        deps,
        pkg_dirs: options.pkg_dirs.clone(),
        explicit_std_dir: options.std_dir.is_some(),
    };

    if let Err(diagnostics) = loader.load_source_unit(
        &entry_key,
        entry_path.display().to_string(),
        entry_source,
        &entry_dir,
    ) {
        return Err(LoadError::Diagnostics {
            diagnostics,
            source_map: loader.source_map,
        });
    }

    Ok(LoadedProgram {
        program: Program::new(loader.items),
        source_map: loader.source_map,
    })
}

fn load_nearest_project_manifest(
    start_dir: &Path,
    source_map: &mut SourceMap,
) -> crate::span::Result<Option<ZmManifest>> {
    let abs_start = if start_dir.is_absolute() {
        start_dir.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(start_dir)
    } else {
        start_dir.to_path_buf()
    };

    let mut cursor = Some(abs_start.as_path());
    for _ in 0..6 {
        let Some(dir) = cursor else {
            break;
        };
        let cand = dir.join("zynx.zm");
        if cand.is_file() {
            let source = read_utf8_file(&cand).map_err(|msg| {
                Diagnostics::single(Diagnostic::error(
                    codes::MODULE_ERROR,
                    msg,
                    Span::new(FileId(0), 0, 0),
                ))
            })?;
            let file_id = source_map.add_file(cand.display().to_string(), source.clone());
            let manifest = parse_zm_manifest(file_id, &source, dir)?;
            return Ok(Some(manifest));
        }
        cursor = dir.parent();
    }
    Ok(None)
}

/// Parse a `.zm` manifest (`zynx.zm` or `mod.zm`) using Zynx's lexer.
pub fn parse_zm_manifest(
    file_id: FileId,
    source: &str,
    manifest_dir: &Path,
) -> crate::span::Result<ZmManifest> {
    let tokens = lex(file_id, source)?;
    let mut pos = 0usize;
    let mut out = ZmManifest {
        root_dir: manifest_dir.to_path_buf(),
        ..ZmManifest::default()
    };

    let cur = |p: usize| -> &Token {
        tokens
            .get(p)
            .unwrap_or_else(|| tokens.last().expect("lexer emits Eof"))
    };

    while !matches!(cur(pos).kind, TokenKind::Eof) {
        let tok = cur(pos).clone();
        match &tok.kind {
            TokenKind::Import => {
                pos += 1;
                let (path_str, pspan) = expect_zm_string(&tokens, &mut pos)?;
                expect_zm_semi(&tokens, &mut pos)?;
                out.imports.push((path_str, tok.span.merge(pspan)));
            }
            TokenKind::Ident(dir_kw) if dir_kw == "module" => {
                pos += 1;
                let name = expect_zm_ident(&tokens, &mut pos)?;
                expect_zm_semi(&tokens, &mut pos)?;
                out.name = Some(name);
            }
            TokenKind::Ident(dir_kw) if dir_kw == "version" => {
                pos += 1;
                let (ver, _) = expect_zm_string(&tokens, &mut pos)?;
                expect_zm_semi(&tokens, &mut pos)?;
                out.version = Some(ver);
            }
            TokenKind::Ident(dir_kw) if dir_kw == "entry" => {
                pos += 1;
                let (rel, _) = expect_zm_string(&tokens, &mut pos)?;
                expect_zm_semi(&tokens, &mut pos)?;
                out.entry = Some(manifest_dir.join(rel));
            }
            TokenKind::Ident(dir_kw) if dir_kw == "std" => {
                pos += 1;
                let (rel, _) = expect_zm_string(&tokens, &mut pos)?;
                expect_zm_semi(&tokens, &mut pos)?;
                out.std_dir = Some(manifest_dir.join(rel));
            }
            TokenKind::Ident(dir_kw) if dir_kw == "dep" => {
                pos += 1;
                let alias = expect_zm_ident(&tokens, &mut pos)?;
                let (rel, _) = expect_zm_string(&tokens, &mut pos)?;
                expect_zm_semi(&tokens, &mut pos)?;
                let resolved = manifest_dir.join(rel);
                if alias == "std" {
                    out.std_dir = Some(resolved);
                } else {
                    out.deps.push((alias, resolved));
                }
            }
            _ => {
                return Err(Diagnostics::single(Diagnostic::error(
                    codes::MODULE_ERROR,
                    format!(
                        "unexpected token '{}' in `.zm` manifest (expected `module`, `version`, `entry`, `std`, `dep`, or `import`)",
                        tok.kind.name()
                    ),
                    tok.span,
                )));
            }
        }
    }

    Ok(out)
}

fn expect_zm_ident(tokens: &[Token], pos: &mut usize) -> crate::span::Result<String> {
    let tok = tokens
        .get(*pos)
        .unwrap_or_else(|| tokens.last().expect("eof"));
    if let TokenKind::Ident(name) = &tok.kind {
        *pos += 1;
        Ok(name.clone())
    } else {
        Err(Diagnostics::single(Diagnostic::error(
            codes::MODULE_ERROR,
            format!(
                "expected identifier in `.zm` manifest, found '{}'",
                tok.kind.name()
            ),
            tok.span,
        )))
    }
}

fn expect_zm_string(tokens: &[Token], pos: &mut usize) -> crate::span::Result<(String, Span)> {
    let tok = tokens
        .get(*pos)
        .unwrap_or_else(|| tokens.last().expect("eof"));
    if let TokenKind::Str(text) = &tok.kind {
        *pos += 1;
        Ok((text.clone(), tok.span))
    } else {
        Err(Diagnostics::single(Diagnostic::error(
            codes::MODULE_ERROR,
            format!(
                "expected string literal in `.zm` manifest, found '{}'",
                tok.kind.name()
            ),
            tok.span,
        )))
    }
}

fn expect_zm_semi(tokens: &[Token], pos: &mut usize) -> crate::span::Result<()> {
    let tok = tokens
        .get(*pos)
        .unwrap_or_else(|| tokens.last().expect("eof"));
    if matches!(tok.kind, TokenKind::Semicolon) {
        *pos += 1;
        Ok(())
    } else {
        Err(Diagnostics::single(Diagnostic::error(
            codes::MODULE_ERROR,
            format!(
                "expected ';' in `.zm` manifest, found '{}'",
                tok.kind.name()
            ),
            tok.span,
        )))
    }
}

struct ModuleLoader {
    source_map: SourceMap,
    next_node_id: u32,
    visited: Vec<String>,
    loading: Vec<String>,
    items: Vec<Item>,
    std_candidates: Vec<PathBuf>,
    deps: Vec<(String, PathBuf)>,
    pkg_dirs: Vec<PathBuf>,
    explicit_std_dir: bool,
}

impl ModuleLoader {
    fn load_source_unit(
        &mut self,
        canonical_key: &str,
        display_name: String,
        source: String,
        current_dir: &Path,
    ) -> crate::span::Result<()> {
        if self.visited.iter().any(|k| k == canonical_key) {
            return Ok(());
        }

        self.loading.push(canonical_key.to_string());
        let file_id = self.source_map.add_file(display_name, source.clone());
        let (parsed, next_id) = parser::parse_with_start_id(file_id, &source, self.next_node_id)?;
        self.next_node_id = next_id;

        let mut own_items = Vec::new();
        for item in parsed.items {
            match item {
                Item::Import(decl) => {
                    self.load_import(&decl.path, decl.span, current_dir)?;
                }
                other => own_items.push(other),
            }
        }

        self.loading.pop();
        self.visited.push(canonical_key.to_string());
        self.items.extend(own_items);
        Ok(())
    }

    fn load_zm_unit(
        &mut self,
        canonical_key: &str,
        display_name: String,
        source: String,
        current_dir: &Path,
    ) -> crate::span::Result<()> {
        if self.visited.iter().any(|k| k == canonical_key) {
            return Ok(());
        }

        self.loading.push(canonical_key.to_string());
        let file_id = self.source_map.add_file(display_name, source.clone());
        let manifest = parse_zm_manifest(file_id, &source, current_dir)?;

        if let Some(entry_path) = manifest.entry {
            let entry_spec = entry_path.display().to_string();
            self.load_target_file(&entry_path, &entry_spec, Span::new(file_id, 0, 0))?;
        }
        for (imp_spec, imp_span) in manifest.imports {
            self.load_import(&imp_spec, imp_span, current_dir)?;
        }

        self.loading.pop();
        self.visited.push(canonical_key.to_string());
        Ok(())
    }

    fn load_target_file(
        &mut self,
        target: &Path,
        spec: &str,
        span: Span,
    ) -> crate::span::Result<()> {
        let key = normalize_fs_path(target);
        if self.loading.iter().any(|k| k == &key) {
            return Err(Diagnostics::single(Diagnostic::error(
                codes::MODULE_ERROR,
                format!("cyclic module import '{spec}'"),
                span,
            )));
        }
        if self.visited.iter().any(|k| k == &key) {
            return Ok(());
        }
        let source = read_utf8_file(target).map_err(|msg| {
            Diagnostics::single(Diagnostic::error(codes::MODULE_ERROR, msg, span))
        })?;
        let next_dir = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if target.extension().and_then(|e| e.to_str()) == Some("zm") {
            self.load_zm_unit(&key, target.display().to_string(), source, next_dir)
        } else {
            self.load_source_unit(&key, target.display().to_string(), source, next_dir)
        }
    }

    fn resolve_under_base(&self, base_dir: &Path, rel: &str) -> Option<PathBuf> {
        let raw = base_dir.join(rel);
        if rel.ends_with(".zx") || rel.ends_with(".zm") {
            return raw.is_file().then_some(raw);
        }
        let zx = raw.with_extension("zx");
        if zx.is_file() {
            return Some(zx);
        }
        let mod_zm = raw.join("mod.zm");
        if mod_zm.is_file() {
            return Some(mod_zm);
        }
        None
    }

    fn load_import(
        &mut self,
        spec: &str,
        span: Span,
        current_dir: &Path,
    ) -> crate::span::Result<()> {
        let clean = spec.replace('\\', "/");
        if clean.is_empty() {
            return Err(Diagnostics::single(Diagnostic::error(
                codes::MODULE_ERROR,
                "import path cannot be empty",
                span,
            )));
        }
        if clean.split('/').any(|seg| seg == "..")
            && !clean.starts_with("./")
            && !clean.starts_with("../")
        {
            return Err(Diagnostics::single(Diagnostic::error(
                codes::MODULE_ERROR,
                format!("invalid module path '{spec}'"),
                span,
            )));
        }

        // 1. Standard library module: `std/<name>` (resolved strictly from external `std/`).
        if let Some(rel) = clean.strip_prefix("std/") {
            if rel.is_empty() || rel.split('/').any(|seg| seg == "..") {
                return Err(Diagnostics::single(Diagnostic::error(
                    codes::MODULE_ERROR,
                    format!("invalid standard module path '{spec}'"),
                    span,
                )));
            }
            let mut found: Option<PathBuf> = None;
            for root in &self.std_candidates {
                if let Some(hit) = self.resolve_under_base(root, rel) {
                    found = Some(hit);
                    break;
                }
            }
            let Some(target) = found else {
                let hint = if self.explicit_std_dir {
                    "check `--std-dir`"
                } else {
                    "pass `--std-dir <path>`, set `ZYNX_STD_DIR`, configure `std` in `zynx.zm`, or place `std/` beside the compiler"
                };
                return Err(Diagnostics::single(Diagnostic::error(
                    codes::MODULE_ERROR,
                    format!("standard module '{spec}' not found ({hint})"),
                    span,
                )));
            };
            return self.load_target_file(&target, spec, span);
        }

        // 2. Named dependency mapped in `zynx.zm` (`dep <alias> "<dir>";`),
        //    or standard-first then third-party `.zp` package (`import "pkg/mod";`).
        if !clean.starts_with("./") && !clean.starts_with("../") {
            // 2a. Std-first lookup even without `std/` prefix if matching std module exists.
            for root in &self.std_candidates {
                if let Some(hit) = self.resolve_under_base(root, &clean) {
                    return self.load_target_file(&hit, spec, span);
                }
            }
            // 2b. Named local dependency from `zynx.zm`.
            for (alias, dep_root) in self.deps.clone() {
                if clean == alias {
                    let mod_zm = dep_root.join("mod.zm");
                    if mod_zm.is_file() {
                        return self.load_target_file(&mod_zm, spec, span);
                    }
                    let idx_zx = dep_root.with_extension("zx");
                    if idx_zx.is_file() {
                        return self.load_target_file(&idx_zx, spec, span);
                    }
                } else if let Some(rest) = clean.strip_prefix(&format!("{alias}/")) {
                    if let Some(target) = self.resolve_under_base(&dep_root, rest) {
                        return self.load_target_file(&target, spec, span);
                    }
                    return Err(Diagnostics::single(Diagnostic::error(
                        codes::MODULE_ERROR,
                        format!(
                            "dependency module '{spec}' not found under '{}'",
                            dep_root.display()
                        ),
                        span,
                    )));
                }
            }
            // 2c. Third-party `.zp` package lookup in `-L` pkg_dirs + `./libs`.
            let mut search_dirs = self.pkg_dirs.clone();
            search_dirs.push(current_dir.join("libs"));
            search_dirs.push(current_dir.to_path_buf());
            for dir in search_dirs {
                let zp_path = dir.join(format!("{clean}.zp"));
                if zp_path.is_file() {
                    let key = normalize_fs_path(&zp_path);
                    if self.visited.iter().any(|k| k == &key) {
                        return Ok(());
                    }
                    let raw = fs::read(&zp_path).map_err(|e| {
                        Diagnostics::single(Diagnostic::error(
                            codes::MODULE_ERROR,
                            format!("failed to read .zp package '{}': {e}", zp_path.display()),
                            span,
                        ))
                    })?;
                    let pkg = crate::native::zp::read_zp(&raw)
                        .map_err(|e| Diagnostics::single(Diagnostic::error("E0108", e, span)))?;
                    let zp_dir = zp_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    return self.load_source_unit(
                        &key,
                        zp_path.display().to_string(),
                        pkg.source,
                        zp_dir,
                    );
                }
            }
        }

        // 3. Relative / user module path (`.zx` file or `<dir>/mod.zm`).
        let Some(target) = self.resolve_under_base(current_dir, &clean) else {
            return Err(Diagnostics::single(Diagnostic::error(
                codes::MODULE_ERROR,
                format!(
                    "imported module '{spec}' not found relative to '{}'",
                    current_dir.display()
                ),
                span,
            )));
        };
        self.load_target_file(&target, spec, span)
    }
}

fn normalize_fs_path(path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return canon.to_string_lossy().replace('\\', "/");
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    parts.join("/").replace('\\', "/")
}

fn collect_std_roots(
    cli_std_dir: Option<&Path>,
    manifest_std_dir: Option<&Path>,
    entry_path: &Path,
) -> Vec<PathBuf> {
    if let Some(dir) = cli_std_dir {
        return vec![dir.to_path_buf()];
    }

    let mut candidates = Vec::new();
    if let Some(env_dir) = env::var_os("ZYNX_STD_DIR") {
        if !env_dir.is_empty() {
            candidates.push(PathBuf::from(env_dir));
        }
    }
    if let Some(mdir) = manifest_std_dir {
        candidates.push(mdir.to_path_buf());
    }
    if let Ok(exe) = env::current_exe() {
        let mut cursor = exe.parent();
        for _ in 0..4 {
            let Some(dir) = cursor else {
                break;
            };
            candidates.push(dir.join("std"));
            cursor = dir.parent();
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("std"));
    }
    if let Some(mut dir) = entry_path.parent().map(Path::to_path_buf) {
        for _ in 0..6 {
            candidates.push(dir.join("std"));
            if !dir.pop() {
                break;
            }
        }
    }
    candidates
}

fn read_utf8_file(path: &Path) -> std::result::Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let mut source = String::from_utf8(bytes)
        .map_err(|e| format!("'{}' is not valid UTF-8: {e}", path.display()))?;
    if source.len() > u32::MAX as usize {
        return Err(format!(
            "'{}' is too large (maximum source size is 4 GiB)",
            path.display()
        ));
    }
    if source.starts_with('\u{FEFF}') {
        source = source
            .strip_prefix('\u{FEFF}')
            .unwrap_or(&source)
            .to_string();
    }
    Ok(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            env::temp_dir().join(format!("zynx-mod-test-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_zm_manifest_mod_zm_deps_and_external_std_dir() {
        let root = make_temp_dir("zm");
        let std_dir = root.join("custom_std");
        fs::create_dir_all(&std_dir).unwrap();
        fs::write(std_dir.join("std.zm"), "module std;\nversion \"0.2.0\";\n").unwrap();
        fs::write(
            std_dir.join("console.zx"),
            "@extern(\"native\") fn print(str msg) => void;\nfn greet() => void { print(\"hi\"); }\n",
        )
        .unwrap();

        let dep_dir = root.join("my_dep");
        fs::create_dir_all(&dep_dir).unwrap();
        fs::write(
            dep_dir.join("mod.zm"),
            "module my_dep;\nentry \"entry.zx\";\n",
        )
        .unwrap();
        fs::write(
            dep_dir.join("entry.zx"),
            "fn helper() => int { return 7; }\n",
        )
        .unwrap();

        let proj_dir = root.join("app");
        fs::create_dir_all(proj_dir.join("sub")).unwrap();
        fs::write(
            proj_dir.join("sub/mod.zm"),
            "module sub;\nentry \"sub_entry.zx\";\n",
        )
        .unwrap();
        fs::write(
            proj_dir.join("sub/sub_entry.zx"),
            "fn sub_val() => int { return 5; }\n",
        )
        .unwrap();
        fs::write(
            proj_dir.join("zynx.zm"),
            "module app;\nversion \"0.1.0\";\nentry \"src_main.zx\";\nstd \"../custom_std\";\ndep mydep \"../my_dep\";\n",
        )
        .unwrap();
        fs::write(
            proj_dir.join("src_main.zx"),
            "import \"std/console\";\nimport \"./sub\";\nimport \"mydep\";\nfn main() => int { greet(); return helper() + sub_val(); }\n",
        )
        .unwrap();

        let entry = resolve_cli_entry(&proj_dir.join("zynx.zm")).unwrap();
        assert_eq!(entry, proj_dir.join("src_main.zx"));

        let loaded = load_program_with_options(
            &entry,
            &LoadOptions {
                std_dir: Some(std_dir),
                pkg_dirs: Vec::new(),
            },
        )
        .unwrap();
        assert!(loaded
            .program
            .items
            .iter()
            .any(|i| matches!(i, Item::Fn(f) if f.name.name == "greet")));
        assert!(loaded
            .program
            .items
            .iter()
            .any(|i| matches!(i, Item::Fn(f) if f.name.name == "helper")));
        assert!(loaded
            .program
            .items
            .iter()
            .any(|i| matches!(i, Item::Fn(f) if f.name.name == "sub_val")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_external_std_fails_with_e0107() {
        let root = make_temp_dir("missing_std");
        let missing_std = root.join("does_not_exist");
        let entry = root.join("main.zx");
        fs::write(
            &entry,
            "import \"std/console\";\nfn main() => int { return 0; }\n",
        )
        .unwrap();

        let err = load_program_with_options(
            &entry,
            &LoadOptions {
                std_dir: Some(missing_std),
                pkg_dirs: Vec::new(),
            },
        )
        .unwrap_err();
        match err {
            LoadError::Diagnostics { diagnostics, .. } => {
                assert_eq!(diagnostics.items[0].code, Some(codes::MODULE_ERROR));
            }
            LoadError::Io(e) => panic!("expected diagnostics, got IO: {e}"),
        }
        let _ = fs::remove_dir_all(&root);
    }
}
