use std::fs;
use std::path::{Path, PathBuf};

use zynxc_seed::parser::parse;
use zynxc_seed::span::SourceMap;

fn collect_znx(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("target") {
                continue;
            }
            collect_znx(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("zx") {
            out.push(path);
        }
    }
}

#[test]
fn every_repository_source_parses() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("package directory has a parent")
        .to_path_buf();

    let mut files = Vec::new();
    for directory in ["std", "lib", "compiler_zx", "tools", "tests"] {
        collect_znx(&root.join(directory), &mut files);
    }
    files.sort();
    files.dedup();
    assert!(!files.is_empty(), "expected .zx scaffold files");

    for path in files {
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
        let mut map = SourceMap::new();
        let file = map.add_file(path.display().to_string(), source.clone());
        if let Err(diagnostics) = parse(file, &source) {
            panic!(
                "failed to parse {}:\n{}",
                path.display(),
                diagnostics.render(&map)
            );
        }
    }
}
