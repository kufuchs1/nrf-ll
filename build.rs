//! Build script: the commit of this checkout for the boot log, as the
//! environment variable `NRF_LL_COMMIT` of the crate. It is what `git
//! describe --always --dirty --abbrev=12` prints in the crate's directory,
//! a commit hash with `-dirty` after it for uncommitted changes, or
//! `unknown` without git or a repository: a firmware built against this
//! checkout, through a local path or through Cargo's checkout of the git
//! dependency, logs which revision of the link layer it runs.

use std::{fs, path::Path, process::Command};

/// Sets `NRF_LL_COMMIT` and has Cargo run the script again when the
/// checkout's HEAD, the branch it names or the index changes.
fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let commit = Command::new("git")
        .args(["describe", "--always", "--dirty", "--abbrev=12"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo::rustc-env=NRF_LL_COMMIT={commit}");
    let git = root.join(".git");
    let branch = fs::read_to_string(git.join("HEAD"))
        .ok()
        .and_then(|head| head.strip_prefix("ref: ").map(|name| git.join(name.trim())));
    let mut watched = false;
    for path in [Some(git.join("HEAD")), Some(git.join("index")), branch].into_iter().flatten() {
        if path.exists() {
            println!("cargo::rerun-if-changed={}", path.display());
            watched = true;
        }
    }
    if !watched {
        println!("cargo::rerun-if-changed=build.rs");
    }
}
