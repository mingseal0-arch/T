fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    println!("cargo:rerun-if-changed=platform/macos/tunnel.c");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("orbsi-tunnel");
    let arch = if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    assert!(
        std::process::Command::new("xcrun")
            .args([
                "clang",
                "-Wall",
                "-Werror",
                "-Os",
                "-arch",
                arch,
                "platform/macos/tunnel.c",
                "-o"
            ])
            .arg(out)
            .status()
            .unwrap()
            .success()
    );
}
