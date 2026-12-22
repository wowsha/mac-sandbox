//! Builds the C++ Dynarmic shim and links the Dynarmic static libraries.

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=cpp/dynarmic_shim.cpp");
    println!("cargo:rerun-if-changed=cpp/dynarmic_shim.h");
    println!("cargo:rerun-if-env-changed=MACSANDBOX_DYNARMIC_SRC");
    println!("cargo:rerun-if-env-changed=MACSANDBOX_DYNARMIC_BUILD");

    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.join("..").join("..");

    // In a git worktree the prebuilt Dynarmic libraries live in the main
    // checkout's `target/work`, so fall back to it when this tree has none.
    let work_dir = shared_work_dir(&workspace_root);

    // Include root of the Dynarmic sources (the directory containing `dynarmic/`).
    // The Eden fork is vendored under `third_party/dynarmic`; fall back to the
    // older `target/work/dynarmic-eden` checkout if present.
    let vendored_src = workspace_root
        .join("third_party")
        .join("dynarmic")
        .join("src");
    let dynarmic_src = std::env::var_os("MACSANDBOX_DYNARMIC_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if vendored_src.join("dynarmic").is_dir() {
                vendored_src.clone()
            } else {
                work_dir.join("dynarmic-eden").join("src")
            }
        });
    // Directory containing the built static libraries (CMake build tree).
    let dynarmic_build = std::env::var_os("MACSANDBOX_DYNARMIC_BUILD")
        .map(PathBuf::from)
        .unwrap_or_else(|| work_dir.join("dynarmic-eden-build"));
    if let Some(source_root) = dynarmic_src.parent().and_then(Path::parent) {
        for rel in [
            "CMakeLists.txt",
            "src/dynarmic/interface",
            "externals/xbyak/xbyak.h",
        ] {
            let path = source_root.join(rel);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++20")
        .warnings(false)
        .include(manifest_dir.join("cpp"))
        .include(&dynarmic_src)
        .include(dynarmic_src.join("..").join("externals").join("xbyak"))
        .file("cpp/dynarmic_shim.cpp");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Typed catch blocks around calls into Dynarmic need unwind semantics.
        build.flag("/EHsc");
    } else {
        build.flag("-fexceptions");
    }
    build.compile("dynarmic_shim");

    for dir in [
        dynarmic_build.join("src").join("dynarmic"),
        dynarmic_build.join("externals").join("fmt"),
        dynarmic_build.join("externals").join("mcl").join("src"),
        dynarmic_build.join("externals").join("zydis"),
        dynarmic_build
            .join("externals")
            .join("zydis")
            .join("zycore"),
    ] {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    for lib in ["dynarmic", "fmt", "mcl", "Zydis", "Zycore"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    // Relink when the prebuilt static libraries change.
    for lib in [
        dynarmic_build
            .join("src")
            .join("dynarmic")
            .join("dynarmic.lib"),
        dynarmic_build.join("externals").join("fmt").join("fmt.lib"),
        dynarmic_build
            .join("externals")
            .join("mcl")
            .join("src")
            .join("mcl.lib"),
        dynarmic_build
            .join("externals")
            .join("zydis")
            .join("Zydis.lib"),
        dynarmic_build
            .join("externals")
            .join("zydis")
            .join("zycore")
            .join("Zycore.lib"),
    ] {
        println!("cargo:rerun-if-changed={}", lib.display());
    }
}

/// Returns this tree's `target/work`, or the main checkout's when this is a git
/// worktree that has no local copy.
fn shared_work_dir(workspace_root: &Path) -> PathBuf {
    let local = workspace_root.join("target").join("work");
    if local.join("dynarmic-eden").join("src").exists()
        || local.join("dynarmic-eden-build").exists()
    {
        return local;
    }

    // In a linked worktree, the common git dir is `<main-checkout>/.git`.
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(workspace_root)
        .output();
    if let Ok(output) = output
        && output.status.success()
    {
        let common = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        if let Some(main_root) = common.parent() {
            let candidate = main_root.join("target").join("work");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    local
}
