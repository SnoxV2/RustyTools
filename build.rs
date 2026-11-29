//! Embeds the Windows version resource into rustytools.exe: product name,
//! version and description show in Explorer's file properties, and
//! SignPath requires them on signed binaries (product name = project name,
//! same product version across the build).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let version = env!("CARGO_PKG_VERSION");
        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "RustyTools")
            .set("FileDescription", "RustyTools — Network Diagnostics")
            .set("ProductVersion", version)
            .set("FileVersion", version)
            .set("InternalName", "rustytools")
            .set("OriginalFilename", "rustytools.exe")
            .set("LegalCopyright", "MIT License");
        if let Err(e) = res.compile() {
            // A missing resource compiler must not break a local build; the
            // release build on GitHub's Windows runners always has one.
            println!("cargo:warning=Windows version resource not embedded: {e}");
        }
    }
}
