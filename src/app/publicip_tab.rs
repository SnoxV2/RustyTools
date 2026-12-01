//! Public IP page: what the Internet sees of this connection, or of any
//! address entered.

use std::net::IpAddr;

use eframe::egui;

use super::{error_label, run_button, Event, Shared};
use crate::publicip::{self, Entry, PublicIpReport};
use crate::theme;

#[derive(Default)]
pub(super) struct PublicIpTab {
    /// Empty: this connection's addresses.
    target: String,
    report: Option<PublicIpReport>,
    loading: bool,
    error: Option<String>,
}

impl PublicIpTab {
    pub(super) fn is_busy(&self) -> bool {
        self.loading
    }

    pub(super) fn on_report(&mut self, report: PublicIpReport) {
        self.report = Some(report);
        self.loading = false;
    }

    fn start(&mut self, shared: &Shared) {
        let text = self.target.trim();
        let target = if text.is_empty() {
            None
        } else {
            match text.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    self.error = Some(format!("Not an IP address: {text}"));
                    return;
                }
            }
        };
        self.error = None;
        self.loading = true;
        let tx = shared.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Event::PublicIp(publicip::lookup(target)));
        });
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        egui::SidePanel::left("publicip_side")
            .frame(theme::side_panel_frame())
            .resizable(false)
            .exact_width(300.0)
            .show(ctx, |ui| {
                ui.set_max_width(272.0);
                self.side_panel(ui, shared);
            });

        egui::CentralPanel::default()
            .frame(theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                let Some(r) = &self.report else {
                    ui.label(
                        "Shows the IPv4 and IPv6 addresses the Internet sees (or the address \
                         you enter), their reverse DNS, the operator that routes them, the \
                         network they belong to with its registration country and abuse \
                         contact, and whether you are behind NAT.",
                    );
                    return;
                };
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (i, entry) in r.entries.iter().enumerate() {
                            if i > 0 {
                                ui.add_space(10.0);
                            }
                            card(ui, i, entry);
                        }
                        ui.add_space(8.0);
                        ui.weak(format!("Looked up {}", r.timestamp));
                    });
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        ui.add_space(6.0);
        ui.heading("Public IP");
        ui.add_space(8.0);
        ui.label("Address to look up:");
        let field = ui.add_enabled(
            !self.loading,
            egui::TextEdit::singleline(&mut self.target)
                .margin(theme::TEXT_EDIT_MARGIN)
                .desired_width(f32::INFINITY)
                .hint_text(egui::RichText::new("empty = this connection").color(theme::HINT)),
        );
        let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(10.0);
        let clicked = ui
            .add_enabled_ui(!self.loading, |ui| run_button(ui, false, "🔍 Look up"))
            .inner;
        if (clicked || enter) && !self.loading {
            self.start(shared);
        }
        error_label(ui, self.error.as_deref());
        if self.loading {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Looking up…");
            });
        }
        ui.add_space(10.0);
        ui.weak(
            "Your addresses come from api.ipify.org and api6.ipify.org (not asked when you \
             enter one). Reverse names: 1.1.1.1 and 8.8.8.8, your own DNS as fallback. \
             Operator: RIPEstat (BGP). Network, country and abuse contact: RDAP, the \
             registries' whois.",
        );
        ui.add_space(6.0);
        ui.weak(
            "The country is where the address block is registered, not where you are: \
             IP geolocation databases disagree too often to be useful.",
        );
    }
}

fn card(ui: &mut egui::Ui, i: usize, entry: &Entry) {
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.colored_label(theme::TEXT_MUTED, entry.title);
        let a = match &entry.info {
            Ok(a) => a,
            Err(e) => {
                ui.colored_label(theme::WARN, e);
                return;
            }
        };
        ui.horizontal(|ui| {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(a.ip.to_string())
                        .family(egui::FontFamily::Name(theme::INTER_SEMIBOLD.into()))
                        // An IPv6 can be 39 characters: smaller, so it fits.
                        .size(if a.ip.is_ipv4() { 26.0 } else { 19.0 })
                        .color(theme::ACCENT),
                )
                .selectable(true),
            );
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(a.ip.to_string());
            }
        });
        let text = |r: &Result<String, String>| match r {
            Ok(s) => s.clone(),
            Err(e) => format!("({e})"),
        };
        let mut rows = vec![
            ("Reverse DNS", text(&a.ptr)),
            ("Operator", text(&a.operator)),
        ];
        match &a.network {
            Ok(n) => {
                let none = || "(none)".to_string();
                rows.push(("Network", n.name.clone()));
                rows.push(("Country", n.country.clone().unwrap_or_else(none)));
                rows.push(("Abuse contact", n.abuse.clone().unwrap_or_else(none)));
            }
            Err(e) => rows.push(("Network", format!("({e})"))),
        }
        if let Some(nat) = a.nat {
            let nat = if nat {
                "Yes: no interface of this PC holds this address"
            } else {
                "No: this PC holds the public address"
            };
            rows.push(("NAT", nat.to_string()));
        }
        egui::Grid::new(("publicip_grid", i))
            .num_columns(2)
            .min_col_width(100.0)
            .spacing(egui::vec2(18.0, 5.0))
            .show(ui, |ui| {
                for (k, v) in rows {
                    ui.colored_label(theme::TEXT_MUTED, k);
                    ui.add(egui::Label::new(v).selectable(true));
                    ui.end_row();
                }
            });
    });
}
