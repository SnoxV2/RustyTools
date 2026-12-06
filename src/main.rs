#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;

mod app;
mod arp;
#[allow(dead_code)] // drawn by the Console tab (next commits)
mod console;
mod dns;
mod home;
#[cfg(unix)]
mod icmp;
mod logo;
mod logzip;
mod mtu;
mod netconfig;
mod packet;
mod ping;
mod publicip;
mod settings;
mod speedtest;
mod theme;
mod traceroute;
mod update;
mod util;

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    load_dlls_from_system32_only();
    update::remove_previous();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            // 1440: the ping statistics table (11 columns) fits without clipping.
            .with_inner_size([1440.0, 720.0])
            // 540: the navigation rail needs ~520 px (Settings sits at its bottom).
            .with_min_inner_size([640.0, 540.0])
            .with_icon(logo::icon()),
        #[cfg(windows)]
        wgpu_options: directx12(),
        ..Default::default()
    };
    let result = eframe::run_native(
        "RustyTools — Network Diagnostics",
        options,
        Box::new(|cc| Ok(Box::new(app::RustyToolsApp::new(cc)))),
    );
    // Without a console, the error would close the app without a word.
    #[cfg(windows)]
    if let Err(e) = &result {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("RustyTools error")
            .set_description(format!(
                "RustyTools cannot open its window:
{e}"
            ))
            .show();
    }
    result
}

/// From here on, a DLL asked for by name only comes from System32, never from
/// the folder of the exe (see build.rs for the ones loaded before).
#[cfg(windows)]
fn load_dlls_from_system32_only() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDefaultDllDirectories(flags: u32) -> i32;
    }
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
    // SAFETY: takes a flag, no pointer. It only fails on an invalid flag.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

/// DirectX 12 only (wgpu would also try Vulkan and OpenGL), on the most frugal
/// graphics card, or on Windows' software device when there is none. The
/// default memory setting reserves large blocks, meant for games.
#[cfg(windows)]
fn directx12() -> eframe::egui_wgpu::WgpuConfiguration {
    let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::default();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup.power_preference = wgpu::PowerPreference::LowPower;
    let device = setup.device_descriptor.clone();
    setup.device_descriptor = std::sync::Arc::new(move |adapter| wgpu::DeviceDescriptor {
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        ..device(adapter)
    });
    eframe::egui_wgpu::WgpuConfiguration {
        wgpu_setup: setup.into(),
        ..Default::default()
    }
}
