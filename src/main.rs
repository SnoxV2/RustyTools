#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;

mod app;
mod arp;
mod dns;
mod home;
#[cfg(unix)]
mod icmp;
mod logo;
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
    update::remove_previous();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            // 1440: the ping statistics table (11 columns) fits without clipping.
            .with_inner_size([1440.0, 720.0])
            // 540: the navigation rail needs ~520 px (Settings sits at its bottom).
            .with_min_inner_size([640.0, 540.0])
            .with_icon(logo::icon()),
        ..Default::default()
    };
    eframe::run_native(
        "RustyTools — Network Diagnostics",
        options,
        Box::new(|cc| Ok(Box::new(app::RustyToolsApp::new(cc)))),
    )
}
