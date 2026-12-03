//! Home page: this computer's connection at a glance.

use std::time::{Duration, Instant};

use eframe::egui;

use super::{fmt_ms, Event, Shared};
use crate::home::{Addressing, HomeReport, DNS_PROBE};
use crate::theme;

/// Counted from the end of the previous check.
const REFRESH_EVERY: Duration = Duration::from_secs(3);
/// While another window is in use: a connection to the same address every 3 s
/// for hours looks like malware calling home.
const REFRESH_EVERY_IN_BACKGROUND: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct HomeTab {
    report: Option<HomeReport>,
    loading: bool,
    updated: Option<Instant>,
}

impl HomeTab {
    pub(super) fn is_busy(&self) -> bool {
        self.loading
    }

    pub(super) fn on_report(&mut self, report: HomeReport) {
        self.report = Some(report);
        self.loading = false;
        self.updated = Some(Instant::now());
    }

    fn refresh(&mut self, shared: &Shared, ctx: &egui::Context) {
        if self.loading {
            return;
        }
        self.loading = true;
        let (tx, ctx) = (shared.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Event::Home(HomeReport::gather()));
            // Nothing else wakes the window to show it.
            ctx.request_repaint();
        });
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        // Only while the page is shown: ui() is not called on other pages.
        // Coming back to the window repaints it, which checks again at once.
        let every = if ctx.input(|i| i.focused) {
            REFRESH_EVERY
        } else {
            REFRESH_EVERY_IN_BACKGROUND
        };
        let due = self
            .updated
            .map_or(Duration::ZERO, |t| every.saturating_sub(t.elapsed()));
        if due.is_zero() {
            self.refresh(shared, ctx);
        } else {
            ctx.request_repaint_after(due);
        }
        egui::CentralPanel::default()
            .frame(theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.heading("This computer");
                    ui.add_space(12.0);
                    ui.weak("updated every 3 s (30 s in the background)");
                });
                ui.add_space(10.0);
                let Some(r) = &self.report else { return };
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| report_ui(ui, r));
            });
    }
}

fn report_ui(ui: &mut egui::Ui, r: &HomeReport) {
    let internet = match &r.internet {
        Ok((name, took)) => status(
            true,
            "Reachable",
            format!("{name} answered in {}", fmt_ms(*took)),
        ),
        Err(e) => status(
            false,
            "No access",
            format!("1.1.1.1 and 8.8.8.8 unreachable: {e}"),
        ),
    };
    let dns = match &r.dns {
        Ok((ip, took)) => status(
            true,
            "Working",
            format!("{DNS_PROBE} resolved to {ip} in {}", fmt_ms(*took)),
        ),
        Err(e) => status(false, "Failing", format!("{DNS_PROBE}: {e}")),
    };
    let tiles = [
        ("Internet access", internet),
        ("Name resolution (DNS)", dns),
    ];
    // Side by side when there is room, stacked in a narrow window.
    if ui.available_width() > 600.0 {
        ui.columns(2, |cols| {
            for (col, (title, s)) in cols.iter_mut().zip(&tiles) {
                tile(col, title, s);
            }
        });
    } else {
        for (title, s) in &tiles {
            tile(ui, title, s);
            ui.add_space(10.0);
        }
    }
    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let itf = match &r.iface {
            Ok(itf) => itf,
            Err(e) => {
                ui.colored_label(theme::TEXT_MUTED, "Interface in use");
                ui.colored_label(theme::DANGER, e);
                return;
            }
        };
        ui.colored_label(theme::TEXT_MUTED, "Interface in use (default route)");
        ui.label(egui::RichText::new(&itf.name).size(18.0).color(theme::TEXT));
        ui.add_space(4.0);
        let none = || "(none)".to_string();
        let list = |v: &[String]| if v.is_empty() { none() } else { v.join("\n") };
        let (addressing, color) = match &itf.addressing {
            Addressing::Dhcp(Some(server)) => (format!("DHCP (server {server})"), theme::TEXT),
            Addressing::Dhcp(None) => ("DHCP".to_string(), theme::TEXT),
            Addressing::Static => ("Static (set by hand)".to_string(), theme::TEXT),
            Addressing::Unknown => ("Unknown".to_string(), theme::TEXT_MUTED),
        };
        egui::Grid::new("home_iface")
            .num_columns(2)
            .min_col_width(100.0)
            .spacing(egui::vec2(18.0, 6.0))
            .show(ui, |ui| {
                let mut row = |k: &str, v: String, color| {
                    ui.colored_label(theme::TEXT_MUTED, k);
                    ui.add(egui::Label::new(egui::RichText::new(v).color(color)).selectable(true));
                    ui.end_row();
                };
                row("IPv4", list(&itf.ipv4), theme::ACCENT);
                row("Addressing", addressing, color);
                row("MAC", itf.mac.clone().unwrap_or_else(none), theme::TEXT);
                row(
                    "Gateway",
                    itf.gateway.clone().unwrap_or_else(none),
                    theme::TEXT,
                );
                row("DNS servers", list(&itf.dns_servers), theme::TEXT);
                row("IPv6", list(&itf.ipv6), theme::TEXT);
                row("Hostname", r.hostname.clone(), theme::TEXT);
            });
    });
}

struct Status {
    ok: bool,
    value: &'static str,
    detail: String,
}

fn status(ok: bool, value: &'static str, detail: String) -> Status {
    Status { ok, value, detail }
}

fn tile(ui: &mut egui::Ui, title: &str, s: &Status) {
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.colored_label(theme::TEXT_MUTED, title);
        ui.horizontal(|ui| {
            let color = if s.ok { theme::OK } else { theme::DANGER };
            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 6.0, color);
            ui.label(
                egui::RichText::new(s.value)
                    .family(egui::FontFamily::Name(theme::INTER_SEMIBOLD.into()))
                    .size(24.0)
                    .color(color),
            );
        });
        ui.weak(&s.detail);
    });
}
