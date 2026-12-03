//! Embeds the Windows resources into the exe: the logo as its icon, the
//! manifest, and the publisher, product name, version and description shown
//! in Explorer's file properties. Also keeps Windows from loading DLLs planted
//! next to the exe.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/rustytools.ico");
    println!("cargo:rerun-if-changed=assets/rustytools.manifest");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // By default Windows looks for DLLs next to the exe first: one planted
        // in the Downloads folder would run with the app. main.rs forbids it
        // for the DLLs loaded once the app runs; these flags cover those loaded
        // before, when the process starts.
        for arg in [
            // The DLLs of the import table only come from System32 (0x800).
            "/DEPENDENTLOADFLAG:0x800",
            // That does not cover the DLLs these two bring along (CRYPTBASE,
            // GLU32): load them on first use, after main.rs has run.
            "/DELAYLOAD:advapi32.dll",
            "/DELAYLOAD:opengl32.dll",
            "delayimp.lib",
        ] {
            println!("cargo:rustc-link-arg-bins={arg}");
        }
    }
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
