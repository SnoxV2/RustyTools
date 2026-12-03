//! Embeds the Windows resources into the exe: the logo as its icon, the
//! manifest, and the publisher, product name, version and description shown
//! in Explorer's file properties.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/rustytools.ico");
    println!("cargo:rerun-if-changed=assets/rustytools.manifest");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let version = env!("CARGO_PKG_VERSION");
        let mut res = winresource::WindowsResource::new();
        // Generated from the logo: see logo.rs, write_windows_icon.
        res.set_icon("assets/rustytools.ico");
        res.set_manifest_file("assets/rustytools.manifest");
        res.set("CompanyName", "SnoxV2")
            .set("ProductName", "RustyTools")
            .set("FileDescription", "RustyTools — Network Diagnostics")
            .set("ProductVersion", version)
            .set("FileVersion", version)
            .set("InternalName", "rustytools")
            .set("OriginalFilename", "RustyTools.exe")
            .set("LegalCopyright", "MIT License");
        if let Err(e) = res.compile() {
            // A missing resource compiler must not break a local build; the
            // release build on GitHub's Windows runners always has one.
            println!("cargo:warning=Windows version resource not embedded: {e}");
        }
    }
}
