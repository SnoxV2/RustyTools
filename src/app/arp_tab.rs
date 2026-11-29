//! ARP page: neighbor table, subnet sweep and MAC vendor identification.

use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use eframe::egui;

use super::{raw_output, Event, Shared};
use crate::arp::{self, ArpEntry, ArpEvent};
use crate::theme;

pub(super) struct ArpTab {
    entries: Vec<ArpEntry>,
    raw: String,
    /// Resolved vendor per OUI prefix.
    vendors: HashMap<String, String>,
    vendor_running: bool,
    vendor_online: bool,
    filter: String,
    only_reachable: bool,
    message: Option<String>,
    auto: bool,
    last_refresh: Instant,
    subnets: Vec<arp::Subnet>,
    subnets_loaded: bool,
    subnet_sel: usize,
    scanning: bool,
    /// (done, total, alive) of the running scan.
    scan: Option<(usize, usize, usize)>,
    /// The ARP table is being read in the background.
    loading: bool,
}

impl Default for ArpTab {
    fn default() -> Self {
        ArpTab {
            entries: Vec::new(),
            raw: String::new(),
            vendors: HashMap::new(),
            vendor_running: false,
            vendor_online: false,
            filter: String::new(),
            only_reachable: false,
            message: None,
            auto: false,
            last_refresh: Instant::now(),
            subnets: Vec::new(),
            subnets_loaded: false,
            subnet_sel: 0,
            scanning: false,
            scan: None,
            loading: false,
        }
    }
}

impl ArpTab {
    pub(super) fn is_busy(&self) -> bool {
        self.vendor_running || self.scanning || self.loading
    }

    pub(super) fn wants_periodic_refresh(&self) -> bool {
        self.auto
    }

    pub(super) fn on_event(&mut self, ev: ArpEvent, tx: &Sender<Event>) {
        match ev {
            ArpEvent::Table { entries, raw } => {
                self.entries = entries;
                self.raw = raw;
                self.loading = false;
                self.last_refresh = Instant::now();
            }
            ArpEvent::Vendor { oui, vendor } => {
                self.vendors.insert(oui, vendor);
            }
            ArpEvent::Error(msg) => self.message = Some(msg),
            ArpEvent::Done => self.vendor_running = false,
            ArpEvent::ScanProgress { done, total, alive } => {
                self.scan = Some((done, total, alive));
            }
            ArpEvent::ScanDone { alive } => {
                self.scanning = false;
                self.scan = None;
                self.refresh(tx);
                self.message = Some(format!(
                    "Scan complete: {alive} host(s) responded. Refreshing the ARP table."
                ));
            }
        }
    }

    /// Re-reads the ARP table off the UI thread (see `ArpEvent::Table`).
    fn refresh(&mut self, tx: &Sender<Event>) {
        if !self.loading {
            self.loading = true;
            arp::gather_in_background(tx.clone());
        }
    }

    fn resolve_vendors(&mut self, macs: Vec<String>, tx: &Sender<Event>) {
        self.vendor_running = true;
        if self.vendor_online {
            arp::lookup_vendors_online(macs, tx.clone());
        } else {
            arp::lookup_vendors(macs, tx.clone());
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        if self.auto && self.last_refresh.elapsed() >= Duration::from_secs(3) {
            self.refresh(&shared.tx);
        }
        if !self.subnets_loaded {
            self.subnets = arp::local_subnets();
            self.subnets_loaded = true;
        }
        egui::SidePanel::left("arp_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(false)
            .exact_width(310.0)
            .show(ctx, |ui| {
                ui.set_max_width(282.0);
                self.side_panel(ui, shared);
            });

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| self.device_table(ui, shared));
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        ui.add_space(6.0);
        ui.heading("ARP");
        ui.add_space(8.0);
        if ui
            .add_sized(
                [ui.available_width(), 30.0],
                egui::Button::new("🔄 Refresh"),
            )
            .clicked()
        {
            self.refresh(&shared.tx);
            self.message = None;
            self.subnets = arp::local_subnets();
        }
        ui.horizontal(|ui| {
            if ui.checkbox(&mut self.auto, "Auto-refresh (3 s)").changed() {
                self.last_refresh = Instant::now();
            }
            if self.loading {
                ui.spinner();
            }
        });

        ui.add_space(10.0);
        self.scan_ui(ui, shared);

        ui.add_space(10.0);
        ui.label("Search (IP or MAC):");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .margin(theme::TEXT_EDIT_MARGIN)
                    // Room for the clear button; egui adds the margin
                    // outside the desired width.
                    .desired_width(ui.available_width() - 40.0 - theme::TEXT_EDIT_MARGIN.sum().x)
                    .hint_text(egui::RichText::new("e.g. 192.168.1 or a4:2b").color(theme::HINT)),
            );
            if ui.button("✖").on_hover_text("Clear search").clicked() {
                self.filter.clear();
            }
        });
        ui.checkbox(&mut self.only_reachable, "Reachable only (hide incomplete)");

        ui.add_space(10.0);
        self.vendor_ui(ui, shared);

        ui.add_space(10.0);
        if ui
            .add_enabled(
                !self.entries.is_empty(),
                egui::Button::new("💾 Export").min_size(egui::vec2(ui.available_width(), 28.0)),
            )
            .clicked()
        {
            self.message = Some(
                match arp::export(
                    &self.entries,
                    &self.vendors,
                    &self.raw,
                    &shared.config.log_dir,
                ) {
                    Ok(path) => format!("Exported: {}", path.display()),
                    Err(e) => format!("Export failed: {e}"),
                },
            );
        }

        ui.add_space(10.0);
        shared.delete_logs_ui(ui, "arp", true);
        if let Some(msg) = &self.message {
            ui.add_space(4.0);
            ui.label(msg.clone());
        }
    }

    fn scan_ui(&mut self, ui: &mut egui::Ui, shared: &Shared) {
        ui.label("Subnet ICMP scan:");
        if self.subnets.is_empty() {
            ui.weak("No scannable local subnet detected.");
            return;
        }
        let sel = self.subnet_sel.min(self.subnets.len() - 1);
        self.subnet_sel = sel;
        egui::ComboBox::from_id_salt("arp_subnet")
            .width(ui.available_width())
            // A long label must not widen this fixed-width panel.
            .truncate()
            .selected_text(self.subnets[sel].label.clone())
            .show_ui(ui, |ui| {
                for (i, subnet) in self.subnets.iter().enumerate() {
                    ui.selectable_value(&mut self.subnet_sel, i, &subnet.label);
                }
            });
        if self.scanning {
            let (done, total, alive) = self.scan.unwrap_or((0, 0, 0));
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Scanning {done}/{total} — {alive} up"));
            });
        } else if ui
            .add_sized(
                [ui.available_width(), 30.0],
                egui::Button::new("📡 Scan subnet (ICMP)"),
            )
            .on_hover_text(
                "Ping every host (1 probe, 1 s timeout) to reveal devices and \
                 populate the ARP table",
            )
            .clicked()
        {
            let hosts = self.subnets[sel].hosts.clone();
            self.scan = Some((0, hosts.len(), 0));
            self.scanning = true;
            arp::scan_subnet(hosts, shared.tx.clone());
        }
    }

    fn vendor_ui(&mut self, ui: &mut egui::Ui, shared: &Shared) {
        const LOCAL: &str = "Local OUI database";
        const ONLINE: &str = "Online (macvendors.com)";
        ui.label("Vendor source:");
        egui::ComboBox::from_id_salt("arp_vendor_source")
            .width(ui.available_width())
            .truncate()
            .selected_text(if self.vendor_online { ONLINE } else { LOCAL })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut self.vendor_online, false, LOCAL);
                ui.selectable_value(&mut self.vendor_online, true, ONLINE);
            });
        let resolvable = self.entries.iter().any(|e| arp::oui_of(&e.mac).is_some());
        let hint = if self.vendor_online {
            "Query macvendors.com for each unique OUI (~1/s, OUI only)"
        } else {
            "Identify manufacturers from the embedded IEEE OUI database"
        };
        if ui
            .add_enabled(
                !self.vendor_running && resolvable,
                egui::Button::new("🏷 Resolve vendors")
                    .min_size(egui::vec2(ui.available_width(), 30.0)),
            )
            .on_hover_text(hint)
            .clicked()
        {
            // A new run replaces the previous results (e.g. after switching
            // between the local and online source).
            self.vendors.clear();
            let macs = self.entries.iter().map(|e| e.mac.clone()).collect();
            self.resolve_vendors(macs, &shared.tx);
        }
        if self.vendor_running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("resolving…");
            });
        }
    }

    fn device_table(&mut self, ui: &mut egui::Ui, shared: &Shared) {
        ui.add_space(4.0);
        let total = self.entries.len();
        let filter = self.filter.trim().to_lowercase();
        let entries: Vec<&ArpEntry> = self
            .entries
            .iter()
            .filter(|e| !self.only_reachable || arp::is_reachable(e))
            .filter(|e| {
                filter.is_empty()
                    || e.ip.to_lowercase().contains(&filter)
                    || e.mac.to_lowercase().contains(&filter)
            })
            .collect();
        if filter.is_empty() {
            ui.heading(format!("Devices ({total})"));
        } else {
            ui.heading(format!("Devices ({} / {total})", entries.len()));
        }
        ui.add_space(4.0);
        if total == 0 {
            ui.label(
                "Press Refresh to list the devices present in the ARP/neighbor table \
                 of this host, then resolve MAC vendors on demand.",
            );
            return;
        }
        if entries.is_empty() {
            ui.weak("No device matches the search.");
            return;
        }

        // A single-row resolve is recorded here and dispatched after the
        // table, which borrows self.entries.
        let mut resolve_one: Option<String> = None;
        egui::ScrollArea::vertical()
            .id_salt("arp_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("arp_table")
                    .striped(true)
                    .min_col_width(80.0)
                    .show(ui, |ui| {
                        for header in ["IP", "MAC", "Vendor", "Interface", "State"] {
                            ui.strong(header);
                        }
                        ui.end_row();
                        for entry in &entries {
                            ui.label(&entry.ip);
                            ui.monospace(&entry.mac);
                            match arp::oui_of(&entry.mac).and_then(|oui| self.vendors.get(&oui)) {
                                Some(vendor) => {
                                    ui.label(vendor);
                                }
                                None if self.vendor_running => {
                                    ui.weak("…");
                                }
                                None => {
                                    if ui
                                        .small_button("Resolve")
                                        .on_hover_text("Resolve this vendor only")
                                        .clicked()
                                    {
                                        resolve_one = Some(entry.mac.clone());
                                    }
                                }
                            }
                            ui.label(&entry.iface);
                            let state_color = match entry.state.as_str() {
                                "incomplete" | "failed" => theme::TEXT_MUTED,
                                // Linux neighbor states that need a recheck.
                                "stale" | "delay" | "probe" => theme::WARN,
                                // reachable, permanent, Windows dynamic/static…
                                _ => theme::OK,
                            };
                            ui.colored_label(state_color, &entry.state);
                            ui.end_row();
                        }
                    });
                ui.add_space(8.0);
                egui::CollapsingHeader::new("Raw output")
                    .default_open(false)
                    .show(ui, |ui| raw_output(ui, &self.raw));
            });

        if let Some(mac) = resolve_one {
            self.resolve_vendors(vec![mac], &shared.tx);
        }
    }
}
