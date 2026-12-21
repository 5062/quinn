fn main() {
    // The DOCA sealer is switched on by the environment rather than a feature, like the
    // DPDK socket in quinn/build.rs: the relays depend on upstream Quinn when built on
    // their own, and Cargo rejects a reference to a feature that upstream lacks.
    println!("cargo:rustc-check-cfg=cfg(quinn_doca)");
    println!("cargo:rerun-if-env-changed=QUINN_BUILD_DOCA");
    println!("cargo:rerun-if-env-changed=QUINN_DOCA_DIR");
    if std::env::var_os("QUINN_BUILD_DOCA").is_some_and(|v| v == "1") {
        println!("cargo:rustc-cfg=quinn_doca");
        println!("cargo:rerun-if-changed=doca/shim.c");
        // The shim needs DOCA's headers to build and dlopens its libraries at run time.
        let doca = std::env::var("QUINN_DOCA_DIR").unwrap_or_else(|_| "/opt/mellanox/doca".into());
        cc::Build::new()
            .file("doca/shim.c")
            .include(format!("{doca}/include"))
            .define("ALLOW_EXPERIMENTAL_API", None)
            .flag_if_supported("-Wno-deprecated-declarations")
            .compile("quinn_doca_shim");
        println!("cargo:rustc-env=QUINN_DOCA_LIB_DIR={doca}/lib/aarch64-linux-gnu");
    }
}
