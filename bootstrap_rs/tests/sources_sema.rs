//! Integration test: every `.zx` source file in the repository must pass
//! semantic analysis.

use std::fs;
use std::path::{Path, PathBuf};

use zynxc_seed::module::{self, LoadError};
use zynxc_seed::sema::{self, AnalyzeOptions, AssignResolution, DeferExitKind};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("bootstrap_rs lives inside the workspace root")
        .to_path_buf()
}

fn collect_znx_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("failed to read directory")
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("invalid") {
                continue;
            }
            collect_znx_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("zx") {
            out.push(path);
        }
    }
}

#[test]
fn every_repository_source_passes_sema() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["std", "lib", "compiler_zx", "tools", "tests"] {
        collect_znx_files(&root.join(dir), &mut files);
    }

    assert!(!files.is_empty(), "expected at least one .zx source file");

    let has_compiler_zx = root.join("compiler_zx").exists();
    for path in files {
        if !has_compiler_zx {
            let txt = std::fs::read_to_string(&path).unwrap_or_default();
            if txt.contains("compiler_zx/") {
                continue;
            }
        }
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let loaded = match module::load_program(&path) {
            Ok(loaded) => loaded,
            Err(LoadError::Io(msg)) => panic!("failed to read {}: {msg}", rel.display()),
            Err(LoadError::Diagnostics {
                diagnostics,
                source_map,
            }) => panic!(
                "failed to load {}:\n{}",
                rel.display(),
                diagnostics.render(&source_map)
            ),
        };

        let require_main = !rel_str.starts_with("std/")
            && !rel_str.starts_with("lib/")
            && (!rel_str.starts_with("compiler_zx/") || rel_str == "compiler_zx/main.zx")
            && (!rel_str.starts_with("tools/") || rel_str.ends_with("/main.zx"));
        let result = sema::analyze_with_options(&loaded.program, AnalyzeOptions { require_main });
        if let Err(diags) = result {
            panic!(
                "failed semantic analysis for {}:\n{}",
                rel.display(),
                diags.render(&loaded.source_map)
            );
        }
    }
}

#[test]
fn parser_showcase_produces_expected_sema_artifacts() {
    let root = repo_root();
    let path = root.join("tests").join("parser_showcase.zx");
    let loaded = module::load_program(&path).expect("load parser_showcase.zx");
    let analysis = match sema::analyze(&loaded.program) {
        Ok(analysis) => analysis,
        Err(diags) => panic!("sema failed:\n{}", diags.render(&loaded.source_map)),
    };

    assert!(analysis.entry_fn.is_some());

    // Two anonymous lambdas (`handler` and `doubled`) are lifted deterministically.
    let lifted: Vec<&str> = analysis
        .functions
        .iter()
        .filter(|f| f.is_lifted())
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(lifted, vec!["__lambda_0", "__lambda_1"]);

    // Implicit variable declarations (`handler` and `doubled`).
    let implicit_decls = analysis
        .assign_resolutions
        .iter()
        .flatten()
        .filter(|r| matches!(r, AssignResolution::ImplicitDecl(_)))
        .count();
    assert_eq!(implicit_decls, 2);

    // `defer free(buf);` in `process()` produces one FnExit defer plan.
    let fn_exit_defers = analysis
        .defer_plans
        .iter()
        .filter(|p| matches!(p.exit, DeferExitKind::FnExit(_)))
        .count();
    assert_eq!(fn_exit_defers, 1);

    // `match v` in `is_truthy()` (3 arms) and `std/console.zx::printf` (5 arms).
    let match_plans: Vec<_> = analysis.match_plans.iter().flatten().collect();
    assert_eq!(match_plans.len(), 2);
    assert_eq!(match_plans[0].arms.len(), 3);
    assert_eq!(match_plans[1].arms.len(), 5);
}
