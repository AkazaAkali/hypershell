// Embeds the source revision so `hypershell --version` can pin the exact
// commit a binary was built from, even between releases that share a Cargo
// version. When git metadata is unavailable (source tarballs, no git on PATH)
// no variable is emitted and the CLI falls back to the plain version line.
//
// Shared by the Unix workspace (crates/hypershell) and the Windows workspace
// (crates/hypershell-backend-windows), whose binary target compiles the same
// src/main.rs; both must stamp the same revision.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"),
    );
    let Some(root) = git(&manifest_dir, &["rev-parse", "--show-toplevel"]) else {
        return;
    };
    let root = Path::new(&root);
    // The source tree may sit inside an unrelated git repository (a release
    // tarball unpacked in one, or a copy nested inside another HyperShell
    // checkout): the toplevel must be THIS checkout's workspace root, or we
    // would stamp the outer repository's revision.
    if !is_project_root(root, &manifest_dir) {
        return;
    }
    let Some(hash) = git(root, &["rev-parse", "--short=12", "HEAD"]) else {
        return;
    };
    // Reject anything that is not a plain hex hash: the value is spliced into
    // a cargo directive and later into the version line.
    if !(4..=40).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
        .map(|output| output.status.success() && !output.stdout.is_empty())
        .unwrap_or(false);
    let revision = if dirty { format!("{hash}-dirty") } else { hash };
    println!("cargo:rustc-env=HYPERSHELL_GIT_REV={revision}");
    watch_git_state(root);
}

fn is_project_root(root: &Path, manifest_dir: &Path) -> bool {
    // Both packages sharing this script live directly under <root>/crates,
    // and the root must be the HyperShell workspace itself. Directory layout
    // alone cannot distinguish a nested copy from the real checkout: only the
    // manifest's location ties the revision to THIS checkout.
    let crates = root.join("crates");
    manifest_dir.parent() == Some(crates.as_path())
        && root.join("Cargo.toml").is_file()
        && crates.join("hypershell").is_dir()
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    if text.contains(['\n', '\r']) {
        return None;
    }
    Some(text.to_string())
}

// Keep the embedded revision fresh: cargo must rerun this script when HEAD
// moves, and the dirty marker must refresh when repo sources change. Git
// worktrees keep HEAD outside the common git dir, so internal paths come from
// `git rev-parse --git-path` instead of assuming <root>/.git/<selector>;
// packed refs are watched when the loose branch ref does not exist. Watching
// the crates/ and profiles/ trees covers every input to the CLI binary;
// doc-only edits outside them can leave a stale (clean) marker, which only
// affects local diagnostics, never a released build.
fn watch_git_state(root: &Path) {
    for sources in [root.join("crates"), root.join("profiles")] {
        if sources.is_dir() {
            println!("cargo:rerun-if-changed={}", sources.display());
        }
    }
    let Some(head) = git_path(root, "HEAD") else {
        return;
    };
    println!("cargo:rerun-if-changed={}", head.display());
    let Ok(contents) = fs::read_to_string(&head) else {
        return;
    };
    let Some(reference) = contents.trim().strip_prefix("ref: ") else {
        return;
    };
    if let Some(path) = git_path(root, reference.trim()) {
        println!("cargo:rerun-if-changed={}", path.display());
        return;
    }
    // The branch ref is packed: the next commit recreates it as a loose file
    // without touching packed-refs, so watching packed-refs alone goes stale.
    // Watch the refs/heads directory (cargo sees new loose refs appear) and
    // packed-refs itself (re-packing keeps the pair self-correcting).
    if let Some(heads) = git_existing_path(root, "refs/heads") {
        println!("cargo:rerun-if-changed={}", heads.display());
    }
    if let Some(packed) = git_path(root, "packed-refs") {
        println!("cargo:rerun-if-changed={}", packed.display());
    }
}

// Resolves a git-internal selector (HEAD, refs/heads/main, packed-refs) to its
// concrete location, honouring worktree and packed layouts.
fn git_existing_path(root: &Path, selector: &str) -> Option<PathBuf> {
    let text = git(root, &["rev-parse", "--git-path", selector])?;
    let path = PathBuf::from(text);
    let path = if path.is_absolute() {
        path
    } else {
        root.join(path)
    };
    path.exists().then_some(path)
}

// Same, but only for selectors that must resolve to a regular file.
fn git_path(root: &Path, selector: &str) -> Option<PathBuf> {
    let path = git_existing_path(root, selector)?;
    path.is_file().then_some(path)
}
