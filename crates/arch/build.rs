//! Builds the C++ Dynarmic shim and links the Dynarmic static libraries.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=cpp/dynarmic_shim.cpp");
    println!("cargo:rerun-if-changed=cpp/dynarmic_shim.h");
    println!("cargo:rerun-if-env-changed=MACSANDBOX_DYNARMIC_SRC");
    println!("cargo:rerun-if-env-changed=MACSANDBOX_DYNARMIC_BUILD");

    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.join("..").join("..");

    // Include root of the Dynarmic sources (the directory containing `dynarmic/`).
    let dynarmic_src = std::env::var_os("MACSANDBOX_DYNARMIC_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            workspace_root
                .join("target")
                .join("work")
                .join("dynarmic-eden")
                .join("src")
        });
    // Directory containing the built static libraries (CMake build tree).
    let dynarmic_build = std::env::var_os("MACSANDBOX_DYNARMIC_BUILD")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            workspace_root
                .join("target")
                .join("work")
                .join("dynarmic-eden-build")
        });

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
