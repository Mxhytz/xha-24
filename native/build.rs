use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=XHA24_NODE_LIB");
    println!("cargo:rerun-if-env-changed=npm_config_nodedir");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        // On Unix-like hosts an addon resolves N-API symbols from the host
        // executable at load time; no import library is required here.
        return;
    }

    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(p) = env::var("XHA24_NODE_LIB") {
        candidates.push(PathBuf::from(p));
    }

    if let Ok(local) = env::var("LOCALAPPDATA") {
        let cache = PathBuf::from(local).join("node-gyp").join("Cache");
        if let Ok(entries) = std::fs::read_dir(&cache) {
            for entry in entries.flatten() {
                candidates.push(entry.path().join("x64").join("node.lib"));
            }
        }
    }

    if let Ok(home) = env::var("USERPROFILE") {
        let cache = PathBuf::from(home).join(".node-gyp");
        if let Ok(entries) = std::fs::read_dir(&cache) {
            for entry in entries.flatten() {
                candidates.push(entry.path().join("x64").join("node.lib"));
            }
        }
    }

    if let Ok(nodedir) = env::var("npm_config_nodedir") {
        candidates.push(PathBuf::from(&nodedir).join("x64").join("node.lib"));
        candidates.push(
            PathBuf::from(&nodedir)
                .join("Release")
                .join("node.lib"),
        );
    }

    let node_lib = candidates.into_iter().find(|p| p.is_file()).unwrap_or_else(|| {
        panic!(
            "node.lib not found for the Windows N-API addon. Set XHA24_NODE_LIB to the \
             node.lib path (the node-gyp cache normally has one under \
             %LOCALAPPDATA%\\node-gyp\\Cache\\<version>\\x64\\node.lib)."
        )
    });

    let dir = node_lib.parent().expect("node.lib has a parent directory");
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=node");
    println!("cargo:rerun-if-changed={}", node_lib.display());
}
