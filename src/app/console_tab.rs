//! Console page: this PC's logs and zips imported from other PCs, on one
//! timeline. Incidents first, then graphs, then every raw line.

use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use egui_plot::{Legend, Line, MarkerShape, Plot, PlotPoints, Points};

use super::{error_label, Shared};
use crate::app::Event;
use crate::console::{
    self, Incident, Kind, LoadEvent, LogEvent, Period, Problem, Scope, Store, Thresholds, Tool,
};
use crate::logzip::{ImportedZip, StationInfo};
use crate::theme;

const PRESETS: [(&str, Option<u64>); 5] = [
    ("15 min", Some(15 * 60)),
    ("1 h", Some(3600)),
    ("6 h", Some(6 * 3600)),
    ("24 h", Some(24 * 3600)),
    ("All", None),
];

#[derive(Clone, Copy, PartialEq)]
enum Choice {
    /// Index in PRESETS.
    Preset(usize),
    Custom,
    Around,
    /// The period around a clicked incident, exact to the millisecond.
    Range(Period),
}

/// Incidents listed; the rest (least severe) are counted.
const MAX_INCIDENT_ROWS: usize = 200;
/// Points per graph line: more are bucketed, keeping each bucket's peak.
const MAX_LINE_POINTS: usize = 2000;
const GRAPH_COLORS: [egui::Color32; 6] = [
    egui::Color32::from_rgb(0x4f, 0xc3, 0xf7),
    egui::Color32::from_rgb(0xff, 0xb7, 0x4d),
    egui::Color32::from_rgb(0x81, 0xc7, 0x84),
    egui::Color32::from_rgb(0xba, 0x68, 0xc8),
    egui::Color32::from_rgb(0xf0, 0x62, 0x92),
    egui::Color32::from_rgb(0x4d, 0xd0, 0xe1),
];

/// What incidents and graphs were computed from.
#[derive(Clone, PartialEq)]
struct ViewKey {
    generation: u64,
    period: Period,
    visible: Vec<bool>,
    thresholds: (i64, u64, u64),
}

/// Latency per station and target, and losses (x: UTC seconds).
struct Graph {
    lines: Vec<(String, Vec<[f64; 2]>)>,
    losses: Vec<[f64; 2]>,
}

/// What the filtered timeline was computed from: recomputed when it changes.
#[derive(Clone, PartialEq)]
struct FilterKey {
    generation: u64,
    period: Period,
    visible: Vec<bool>,
    tool: Option<Tool>,
    target: String,
    problems_only: bool,
}

pub(super) struct ConsoleTab {
    store: Option<Arc<Store>>,
    /// Bumped on every new store.
    generation: u64,
    loading: bool,
    /// Imported station whose removal awaits confirmation.
    remove_confirm: Option<usize>,
    /// Log folder, "include this PC" and station ID of the last load.
    loaded_with: Option<(String, bool, String)>,
    /// Per station: shown everywhere, and whether some of its times are approximate.
    visible: Vec<bool>,
    approx: Vec<bool>,
    choice: Choice,
    custom_from: String,
    custom_to: String,
    around_time: String,
    around_margin_min: u32,
    tool: Option<Tool>,
    target: String,
    problems_only: bool,
    /// Indices in `store.events` of the timeline rows.
    rows: Vec<u32>,
    rows_key: Option<FilterKey>,
    incidents: Vec<Incident>,
    graph: Graph,
    view_key: Option<ViewKey>,
    /// Scroll the timeline to this time on the next frame (incident clicked).
    scroll_to: Option<(Period, i64)>,
    message: Option<String>,
    error: Option<String>,
}

impl Default for ConsoleTab {
    fn default() -> Self {
        ConsoleTab {
            store: None,
            generation: 0,
            loading: false,
            remove_confirm: None,
            loaded_with: None,
            visible: Vec::new(),
            approx: Vec::new(),
            choice: Choice::Preset(1),
            custom_from: String::new(),
            custom_to: String::new(),
            around_time: String::new(),
            around_margin_min: 5,
            tool: None,
            target: String::new(),
            problems_only: false,
            rows: Vec::new(),
            rows_key: None,
            incidents: Vec::new(),
            graph: Graph {
                lines: Vec::new(),
                losses: Vec::new(),
            },
            view_key: None,
            scroll_to: None,
            message: None,
            error: None,
        }
    }
}

impl ConsoleTab {
    pub(super) fn is_busy(&self) -> bool {
        self.loading
    }

    pub(super) fn on_exported(&mut self, message: String) {
        self.message = Some(message);
    }

    pub(super) fn on_event(&mut self, ev: LoadEvent, shared: &Shared) {
        match ev {
            LoadEvent::Loaded(store, skipped) => {
                self.loading = false;
                if !skipped.is_empty() {
                    self.error = Some(format!(
                        "Skipped in the imports folder: {}",
                        skipped.join("; ")
                    ));
                }
                self.approx = store.approx.clone();
                // Keep the choices made for stations still there.
                self.visible.resize(store.stations.len(), true);
                self.store = Some(Arc::from(store));
                self.generation += 1;
            }
            LoadEvent::Imported(Ok(id)) => {
                self.message = Some(format!(
                    "Imported {id}: kept in {}, loaded again at every start.",
                    crate::logzip::imports_dir(&shared.config.log_dir).display()
                ));
                self.reload(shared);
            }
            LoadEvent::Imported(Err(e)) => {
                self.loading = false;
                self.error = Some(e);
            }
        }
    }

    /// Reads this PC's logs again, plus every import, in the background.
    fn reload(&mut self, shared: &Shared) {
        self.loading = true;
        self.loaded_with = Some(load_key(shared));
        let log_dir = shared.config.log_dir.clone();
        let local = StationInfo::this_pc(&shared.config);
        let include_local = shared.config.console_include_local;
        let tx = shared.tx.clone();
        std::thread::spawn(move || {
            let (zips, skipped) = crate::logzip::load_imports(&log_dir);
            let imports: Vec<Arc<ImportedZip>> = zips.into_iter().map(Arc::new).collect();
            let store = console::build(&log_dir, local, &imports, include_local);
            let _ = tx.send(Event::Console(LoadEvent::Loaded(Box::new(store), skipped)));
        });
    }

    fn import(&mut self, shared: &Shared) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Import logs exported from another PC")
            .add_filter("Zip", &["zip"])
            .pick_file()
        else {
            return;
        };
        self.loading = true;
        self.error = None;
        let tx = shared.tx.clone();
        let log_dir = shared.config.log_dir.clone();
        let me = StationInfo::this_pc(&shared.config);
        std::thread::spawn(move || {
            let result = crate::logzip::store_import(&path, &log_dir, &me).map(|s| s.id);
            let _ = tx.send(Event::Console(LoadEvent::Imported(result)));
        });
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        // Also after the settings changed (log folder, reset to defaults...).
        if !self.loading && self.loaded_with != Some(load_key(shared)) {
            self.reload(shared);
        }
        egui::CentralPanel::default()
            .frame(theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                self.toolbar(ui, shared);
                let Some(store) = self.store.clone() else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Loading logs…");
                    });
                    return;
                };
                self.stations_ui(ui, &store, shared);
                let period = self.period_ui(ui, &store);
                ui.separator();
                let Some(period) = period else {
                    ui.colored_label(theme::DANGER, "Enter a valid period.");
                    return;
                };
                if !ui.input(|i| i.pointer.any_down()) || self.view_key.is_none() {
                    self.refresh_view(&store, period, shared);
                }
                self.incidents_ui(ui, &store, shared);
                self.graph_ui(ui);
                ui.separator();
                self.timeline_ui(ui, &store, period);
            });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        ui.horizontal(|ui| {
            ui.heading("Console");
            ui.add_space(12.0);
            ui.add_enabled_ui(!self.loading, |ui| {
                if ui
                    .button("⟳ Reload")
                    .on_hover_text("Read this PC's logs and the imports folder again")
                    .clicked()
                {
                    self.message = None;
                    self.error = None;
                    self.reload(shared);
                }
                if ui
                    .button("📥 Import zip")
                    .on_hover_text("Logs exported from another PC (Settings > Export logs)")
                    .clicked()
                {
                    self.import(shared);
                }
            });
            if ui
                .button("📦 Export logs (zip)")
                .on_hover_text("This PC's logs, to import on another PC")
                .clicked()
                && super::export_logs(shared)
            {
                self.message = Some("Exporting logs…".to_string());
            }
            if ui
                .button("📂 Imports folder")
                .on_hover_text(
                    "Where imported PCs' zips are kept; a zip dropped there loads on Reload",
                )
                .clicked()
            {
                let dir = crate::logzip::imports_dir(&shared.config.log_dir);
                match std::fs::create_dir_all(&dir) {
                    Ok(()) => crate::util::open_in_file_manager(&dir),
                    Err(e) => self.error = Some(format!("cannot open {}: {e}", dir.display())),
                }
            }
            if self.loading {
                ui.spinner();
            }
        });
        if let Some(m) = &self.message {
            ui.weak(m);
        }
        error_label(ui, self.error.as_deref());
    }

    fn stations_ui(&mut self, ui: &mut egui::Ui, store: &Store, shared: &mut Shared) {
        const APPROX_HELP: &str = "Some logs of this station were written before RustyTools noted the UTC offset: they are read in the station's time zone, and the hour repeated at the DST change is ambiguous.";
        let mut include_changed = false;
        let me = shared.config.station_name();
        let local = store.stations.iter().position(|s| s.local);
        let imported: Vec<usize> = (0..store.stations.len())
            .filter(|i| Some(*i) != local)
            .collect();
        // What the closed list says: the names when few, else a count.
        let mut shown: Vec<String> = Vec::new();
        if shared.config.console_include_local {
            shown.push(format!("{me} (this PC)"));
        }
        shown.extend(
            imported
                .iter()
                .filter(|i| self.visible[**i])
                .map(|i| store.stations[*i].info.id.clone()),
        );
        let total = imported.len() + 1;
        let summary = match shown.len() {
            0 => "None".to_string(),
            1 | 2 => shown.join(", "),
            n => format!("{n} of {total} stations"),
        };
        let approx_shown = (0..store.stations.len())
            .any(|i| self.approx[i] && (Some(i) == local || self.visible[i]));
        ui.horizontal(|ui| {
            ui.label("Stations:");
            egui::ComboBox::from_id_salt("console_stations")
                .selected_text(summary)
                .width(260.0)
                .height(420.0)
                // Stays open while ticking several stations.
                .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                .show_ui(ui, |ui| {
                    // This PC is loaded only when asked: it is often just the
                    // desk where clients' logs are analysed.
                    ui.horizontal(|ui| {
                        include_changed = ui
                            .checkbox(&mut shared.config.console_include_local, format!("{me} (this PC)"))
                            .on_hover_text(
                                "Include this computer's own logs. Leave it off when this PC is not part of the test.",
                            )
                            .changed();
                        if local.is_some_and(|i| self.approx[i]) {
                            ui.colored_label(theme::WARN, "⚠").on_hover_text(APPROX_HELP);
                        }
                    });
                    ui.separator();
                    if imported.is_empty() {
                        ui.weak("No imported PC yet: Import zip.");
                        return;
                    }
                    ui.horizontal(|ui| {
                        if ui.small_button("All").clicked() {
                            imported.iter().for_each(|i| self.visible[*i] = true);
                        }
                        if ui.small_button("None").clicked() {
                            imported.iter().for_each(|i| self.visible[*i] = false);
                        }
                    });
                    for &i in &imported {
                        let station = &store.stations[i];
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.visible[i], station.info.id.clone()).on_hover_text(format!(
                                "{} · {} · RustyTools {} · UTC{}",
                                station.info.hostname, station.info.os, station.info.version, station.info.utc_offset
                            ));
                            if self.approx[i] {
                                ui.colored_label(theme::WARN, "⚠").on_hover_text(APPROX_HELP);
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .small_button("✖")
                                    .on_hover_text("Remove this PC and its imported logs")
                                    .clicked()
                                {
                                    self.remove_confirm = Some(i);
                                }
                            });
                        });
                    }
                });
            if approx_shown {
                ui.colored_label(theme::WARN, "⚠ approximate time").on_hover_text(APPROX_HELP);
            }
        });
        if include_changed {
            shared.config_changed();
            self.reload(shared);
        }
        if store.stations.is_empty() {
            ui.weak(
                "No station loaded: import the zips exported from the PCs to compare (Import zip), or tick this PC to include its own logs.",
            );
        }
        let Some(i) = self.remove_confirm else { return };
        let Some(station) = store.stations.get(i) else {
            self.remove_confirm = None;
            return;
        };
        ui.horizontal(|ui| {
            ui.colored_label(
                theme::WARN,
                format!("Remove {} and its imported logs?", station.info.id),
            );
            if ui.button("Remove").clicked() {
                let dir = &shared.config.log_dir;
                match crate::logzip::remove_import(dir, &station.source_id, &station.info.hostname)
                {
                    Ok(n) => {
                        self.message = Some(format!(
                            "Removed {} ({n} zip file{}).",
                            station.info.id,
                            if n == 1 { "" } else { "s" }
                        ))
                    }
                    Err(e) => self.error = Some(e),
                }
                self.remove_confirm = None;
                self.reload(shared);
            }
            if ui.button("Cancel").clicked() {
                self.remove_confirm = None;
            }
        });
    }

    /// The period bar. None when the custom or "around" fields are not valid.
    fn period_ui(&mut self, ui: &mut egui::Ui, store: &Store) -> Option<Period> {
        let last = store.events.last().map_or(0, |e| e.at_ms);
        ui.horizontal_wrapped(|ui| {
            ui.label("Period:");
            for (i, (label, _)) in PRESETS.iter().enumerate() {
                ui.selectable_value(&mut self.choice, Choice::Preset(i), *label);
            }
            ui.separator();
            let typed = (self.custom_from.clone(), self.custom_to.clone());
            let range_selected = matches!(self.choice, Choice::Range(_));
            if ui
                .selectable_label(self.choice == Choice::Custom || range_selected, "From")
                .clicked()
            {
                self.choice = Choice::Custom;
            }
            let from = date_field(
                ui,
                &mut self.custom_from,
                self.choice == Choice::Custom,
                "2026-12-06 18:25:00",
            );
            ui.label("to");
            let to = date_field(
                ui,
                &mut self.custom_to,
                self.choice == Choice::Custom,
                "2026-12-06 18:40:00",
            );
            if typed != (self.custom_from.clone(), self.custom_to.clone()) {
                self.choice = Choice::Custom;
            }
            ui.separator();
            ui.selectable_value(&mut self.choice, Choice::Around, "Around");
            let at = time_field(
                ui,
                &mut self.around_time,
                self.choice == Choice::Around,
                last,
            );
            ui.label("±");
            ui.add(
                egui::DragValue::new(&mut self.around_margin_min)
                    .range(1..=1440)
                    .suffix(" min"),
            );
            match self.choice {
                Choice::Preset(i) => Some(match PRESETS[i].1 {
                    Some(secs) => console::preset(last, Duration::from_secs(secs)),
                    None => Period {
                        from_ms: i64::MIN,
                        to_ms: i64::MAX,
                    },
                }),
                Choice::Custom => Some(Period {
                    from_ms: from?,
                    to_ms: to?,
                }),
                Choice::Range(period) => Some(period),
                Choice::Around => Some(console::around(
                    at?,
                    Duration::from_secs(u64::from(self.around_margin_min) * 60),
                )),
            }
        })
        .inner
    }

    /// Recomputes incidents and graphs when the store, period, stations or
    /// thresholds change.
    fn refresh_view(&mut self, store: &Store, period: Period, shared: &Shared) {
        let t = thresholds(&shared.config);
        let key = ViewKey {
            generation: self.generation,
            period,
            visible: self.visible.clone(),
            thresholds: (
                t.window_ms,
                t.spike_factor.to_bits(),
                t.spike_min_ms.to_bits(),
            ),
        };
        if self.view_key.as_ref() == Some(&key) {
            return;
        }
        self.incidents = console::incidents(store, &self.visible, period.from_ms, period.to_ms, &t);
        self.graph = graph(store, &self.visible, period);
        self.view_key = Some(key);
    }

    fn incidents_ui(&mut self, ui: &mut egui::Ui, store: &Store, shared: &mut Shared) {
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("Incidents ({})", self.incidents.len()));
            ui.add_space(12.0);
            let cfg = &mut shared.config;
            let mut changed = false;
            ui.weak("grouped within");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.console_window_s).range(0.1..=60.0).speed(0.1).suffix(" s"))
                .on_hover_text("Problems closer than this are one incident. Also covers the clock difference between two PCs.")
                .changed();
            ui.weak("· latency spike above");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.console_spike_factor).range(1.5..=20.0).speed(0.1).suffix("×"))
                .changed();
            ui.weak("the median of the minute before, and");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.console_spike_min_ms).range(1.0..=5000.0).suffix(" ms"))
                .changed();
            ui.weak("above it");
            if changed {
                shared.config_changed();
            }
        });
        if self.incidents.is_empty() {
            ui.weak("No incident in this period.");
            return;
        }
        let mut clicked = None;
        // Rows wrap (long explanations), so no fixed-height rows: the list
        // is capped instead, most severe first.
        egui::ScrollArea::vertical()
            .id_salt("console_incidents")
            .max_height(140.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, inc) in self.incidents.iter().enumerate().take(MAX_INCIDENT_ROWS) {
                    let (mark, color) = match inc.scope {
                        Scope::AllTargetsManyStations | Scope::AllTargetsOneStation => {
                            ("⚠", theme::DANGER)
                        }
                        Scope::SameTargetManyStations => ("■", theme::WARN),
                        Scope::SomeTargetsOneStation => ("·", theme::TEXT_MUTED),
                    };
                    let start = local_time(inc.start_ms)
                        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                        .unwrap_or_default();
                    let hit: Vec<&str> = inc
                        .targets
                        .iter()
                        .chain(&inc.dns_servers)
                        .map(|id| store.name(*id))
                        .collect();
                    let stations: Vec<&str> = inc
                        .stations
                        .iter()
                        .map(|s| store.stations[usize::from(*s)].info.id.as_str())
                        .collect();
                    let mut hover = format!(
                        "Stations: {}
Click to show the logs around this incident",
                        stations.join(", ")
                    );
                    if let Some((target, hop)) = inc.origin_hop {
                        hover.push_str(&format!(
                            "
Traceroute toward {}: loss starts at hop {hop}",
                            store.name(target)
                        ));
                    }
                    let text = format!(
                        "{mark}  {start}   {:>8}   {:<7}  {}  —  {}",
                        fmt_duration(inc.end_ms - inc.start_ms),
                        problem_label(inc.problem),
                        hit.join(", "),
                        inc.explanation
                    );
                    if ui
                        .selectable_label(false, egui::RichText::new(text).color(color))
                        .on_hover_text(hover)
                        .clicked()
                    {
                        clicked = Some(i);
                    }
                }
                if self.incidents.len() > MAX_INCIDENT_ROWS {
                    ui.weak(format!(
                        "{} more, less severe: narrow the period to see them.",
                        self.incidents.len() - MAX_INCIDENT_ROWS
                    ));
                }
            });
        if let Some(i) = clicked {
            let inc = &self.incidents[i];
            let margin = (inc.end_ms - inc.start_ms).max(5 * 60_000);
            let fmt = |ms: i64| {
                local_time(ms)
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_default()
            };
            let period = Period {
                from_ms: inc.start_ms - margin,
                to_ms: inc.end_ms + margin,
            };
            self.custom_from = fmt(period.from_ms);
            self.custom_to = fmt(period.to_ms);
            self.choice = Choice::Range(period);
            self.scroll_to = Some((period, inc.start_ms));
        }
    }

    fn graph_ui(&self, ui: &mut egui::Ui) {
        if self.graph.lines.is_empty() && self.graph.losses.is_empty() {
            return;
        }
        Plot::new("console_plot")
            .legend(Legend::default())
            .include_y(0.0)
            .height(170.0)
            .x_axis_formatter(|mark, range| axis_time(mark.value, range.end() - range.start()))
            .label_formatter(|name, value| {
                let t = axis_time(value.x, 0.0);
                if name.is_empty() {
                    format!("{t} — {:.1} ms", value.y)
                } else {
                    format!("{name}\n{t} — {:.1} ms", value.y)
                }
            })
            .show(ui, |plot_ui| {
                for (i, (name, points)) in self.graph.lines.iter().enumerate() {
                    let color = GRAPH_COLORS[i % GRAPH_COLORS.len()];
                    plot_ui.line(
                        Line::new(PlotPoints::from(points.clone()))
                            .color(color)
                            .name(name),
                    );
                }
                if !self.graph.losses.is_empty() {
                    plot_ui.points(
                        Points::new(PlotPoints::from(self.graph.losses.clone()))
                            .color(theme::DANGER)
                            .shape(MarkerShape::Cross)
                            .radius(5.0_f32)
                            .name("packet loss"),
                    );
                }
            });
    }

    fn timeline_ui(&mut self, ui: &mut egui::Ui, store: &Store, period: Period) {
        ui.horizontal(|ui| {
            ui.strong("Timeline");
            ui.add_space(8.0);
            egui::ComboBox::from_id_salt("console_tool")
                .selected_text(self.tool.map_or("All tools", tool_label))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.tool, None, "All tools");
                    for tool in ALL_TOOLS {
                        ui.selectable_value(&mut self.tool, Some(tool), tool_label(tool));
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut self.target)
                    .hint_text("target contains…")
                    .margin(theme::TEXT_EDIT_MARGIN)
                    .desired_width(160.0),
            );
            ui.checkbox(&mut self.problems_only, "Problems only");
        });
        let key = FilterKey {
            generation: self.generation,
            period,
            visible: self.visible.clone(),
            tool: self.tool,
            target: self.target.trim().to_lowercase(),
            problems_only: self.problems_only,
        };
        if self.rows_key.as_ref() != Some(&key) {
            self.rows = filter_rows(store, &key);
            self.rows_key = Some(key);
        }
        if self.rows.is_empty() {
            ui.weak("No logs in this period.");
            return;
        }
        ui.weak(format!("{} lines", self.rows.len()));
        let row_height = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
        let mut area = egui::ScrollArea::both().id_salt("console_timeline");
        // Only once the rows are those of the clicked incident's period.
        if let Some((_, at)) = self.scroll_to.take_if(|(p, _)| *p == period) {
            let row = self
                .rows
                .partition_point(|&i| store.events[i as usize].at_ms < at);
            // A few lines of context above the incident.
            let stride = row_height + ui.spacing().item_spacing.y;
            area = area.vertical_scroll_offset(row.saturating_sub(3) as f32 * stride);
        }
        area.auto_shrink([false, false])
            .show_rows(ui, row_height, self.rows.len(), |ui, range| {
                egui::Grid::new("console_rows")
                    .striped(true)
                    .num_columns(5)
                    .min_col_width(60.0)
                    .start_row(range.start)
                    .show(ui, |ui| {
                        for &i in &self.rows[range] {
                            row_ui(ui, store, &store.events[i as usize]);
                            ui.end_row();
                        }
                    });
            });
    }
}

const ALL_TOOLS: [Tool; 10] = [
    Tool::Ping,
    Tool::Trace,
    Tool::TraceDiscovery,
    Tool::DnsMonitor,
    Tool::Dns,
    Tool::Arp,
    Tool::Mtu,
    Tool::Packet,
    Tool::NetConfig,
    Tool::Speedtest,
];

fn tool_label(tool: Tool) -> &'static str {
    match tool {
        Tool::Ping => "Ping",
        Tool::Trace => "Traceroute",
        Tool::TraceDiscovery => "Traceroute discovery",
        Tool::Dns => "DNS",
        Tool::DnsMonitor => "DNS monitoring",
        Tool::Arp => "ARP",
        Tool::Mtu => "MTU",
        Tool::Packet => "Packet sender",
        Tool::NetConfig => "Network config",
        Tool::Speedtest => "Speedtest",
    }
}

/// What a load of the Console depends on in the settings.
fn load_key(shared: &Shared) -> (String, bool, String) {
    let cfg = &shared.config;
    (
        cfg.log_dir.clone(),
        cfg.console_include_local,
        cfg.station_name(),
    )
}

fn thresholds(cfg: &crate::settings::AppConfig) -> Thresholds {
    Thresholds {
        window_ms: (cfg.console_window_s.max(0.1) * 1000.0) as i64,
        spike_factor: f64::from(cfg.console_spike_factor),
        spike_min_ms: f64::from(cfg.console_spike_min_ms),
    }
}

fn problem_label(p: Problem) -> &'static str {
    match p {
        Problem::Loss => "loss",
        Problem::Dns => "DNS",
        Problem::Latency => "latency",
    }
}

fn fmt_duration(ms: i64) -> String {
    let s = ms / 1000;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {:02} s", s / 60, s % 60),
        _ => format!("{} h {:02} min", s / 3600, s / 60 % 60),
    }
}

/// An x value of the graph (UTC seconds) in this PC's local time; with the
/// date when the visible range spans more than a day.
fn axis_time(secs: f64, span: f64) -> String {
    let Some(t) = local_time((secs * 1000.0) as i64) else {
        return String::new();
    };
    if span > 86_400.0 {
        t.format("%m-%d %H:%M").to_string()
    } else {
        t.format("%H:%M:%S").to_string()
    }
}

/// Keeps at most `max` points, in order: the highest of each bucket, so
/// that spikes stay visible.
fn downsample(points: &[[f64; 2]], max: usize) -> Vec<[f64; 2]> {
    if points.len() <= max {
        return points.to_vec();
    }
    (0..max)
        .filter_map(|i| {
            let bucket = &points[i * points.len() / max..(i + 1) * points.len() / max];
            bucket.iter().copied().max_by(|a, b| a[1].total_cmp(&b[1]))
        })
        .collect()
}

fn graph(store: &Store, visible: &[bool], period: Period) -> Graph {
    use std::collections::BTreeMap;
    let mut lines: BTreeMap<(u16, u32), Vec<[f64; 2]>> = BTreeMap::new();
    let mut lost_x = Vec::new();
    let first = store.events.partition_point(|e| e.at_ms < period.from_ms);
    for e in store.events[first..]
        .iter()
        .take_while(|e| e.at_ms <= period.to_ms)
    {
        if !visible
            .get(usize::from(e.station))
            .copied()
            .unwrap_or(false)
            || !console::is_target_sample(e)
        {
            continue;
        }
        let x = e.at_ms as f64 / 1000.0;
        match e.kind {
            Kind::Ok { rtt_us } => lines
                .entry((e.station, e.target))
                .or_default()
                .push([x, f64::from(rtt_us) / 1000.0]),
            Kind::Lost => lost_x.push(x),
            _ => {}
        }
    }
    let many_stations = lines
        .keys()
        .map(|(s, _)| s)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        > 1;
    let top = lines.values().flatten().map(|p| p[1]).fold(1.0, f64::max) * 1.05;
    let losses: Vec<[f64; 2]> = lost_x.into_iter().map(|x| [x, top]).collect();
    Graph {
        lines: lines
            .into_iter()
            .map(|((station, target), points)| {
                let name = if many_stations {
                    format!(
                        "{} · {}",
                        store.stations[usize::from(station)].info.id,
                        store.name(target)
                    )
                } else {
                    store.name(target).to_string()
                };
                (name, downsample(&points, MAX_LINE_POINTS))
            })
            .collect(),
        losses: downsample(&losses, MAX_LINE_POINTS * 2),
    }
}

fn is_problem(e: &LogEvent) -> bool {
    matches!(e.kind, Kind::Lost | Kind::DnsFail)
}

fn filter_rows(store: &Store, key: &FilterKey) -> Vec<u32> {
    // Few target names: test each once.
    let mut matches: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
    let first = store
        .events
        .partition_point(|e| e.at_ms < key.period.from_ms);
    store.events[first..]
        .iter()
        .enumerate()
        .take_while(|(_, e)| e.at_ms <= key.period.to_ms)
        .filter(|(_, e)| {
            key.visible
                .get(usize::from(e.station))
                .copied()
                .unwrap_or(false)
        })
        .filter(|(_, e)| key.tool.is_none_or(|t| t == e.tool))
        .filter(|(_, e)| !key.problems_only || is_problem(e))
        .filter(|(_, e)| {
            key.target.is_empty()
                || *matches
                    .entry(e.target)
                    .or_insert_with(|| store.name(e.target).to_lowercase().contains(&key.target))
        })
        .map(|(i, _)| (first + i) as u32)
        .collect()
}

fn local_time(at_ms: i64) -> Option<chrono::DateTime<chrono::Local>> {
    chrono::DateTime::from_timestamp_millis(at_ms).map(|t| t.with_timezone(&chrono::Local))
}

/// The text of a timeline row, built from what the line recorded.
fn message(store: &Store, e: &LogEvent) -> String {
    let text = e.text.map(|id| store.name(id)).unwrap_or("");
    let hop = match (e.tool, e.hop) {
        (Tool::Trace, Some(hop)) => format!("hop {hop} {text}  "),
        _ => String::new(),
    };
    match e.kind {
        Kind::Ok { rtt_us } if e.tool == Tool::DnsMonitor => {
            format!("{text} ({:.1} ms)", f64::from(rtt_us) / 1000.0)
        }
        Kind::Ok { rtt_us } => format!("{hop}{:.3} ms", f64::from(rtt_us) / 1000.0),
        Kind::Lost if e.tool == Tool::Ping && !text.is_empty() => text.to_string(),
        Kind::Lost => format!("{hop}lost"),
        Kind::TooBig => "too big for the path MTU (Don't Fragment)".to_string(),
        Kind::DnsFail | Kind::Text => text.to_string(),
    }
}

fn row_ui(ui: &mut egui::Ui, store: &Store, e: &LogEvent) {
    let station = &store.stations[usize::from(e.station)];
    let time = local_time(e.at_ms)
        .map(|t| crate::util::display_time(&t))
        .unwrap_or_default();
    let utc = chrono::DateTime::from_timestamp_millis(e.at_ms)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string())
        .unwrap_or_default();
    // With the offset the line was written with (DST season included).
    let origin = chrono::FixedOffset::east_opt(i32::from(e.offset_min) * 60)
        .and_then(|o| chrono::DateTime::from_timestamp_millis(e.at_ms).map(|t| t.with_timezone(&o)))
        .map(|t| {
            format!(
                "{} at {}",
                t.format("%Y-%m-%d %H:%M:%S%.3f %:z"),
                station.info.id
            )
        })
        .unwrap_or_default();
    let approx = if e.approx_time {
        "\napproximate: written without UTC offset"
    } else {
        ""
    };
    ui.monospace(time)
        .on_hover_text(format!("{utc}\n{origin}{approx}"));
    ui.label(&station.info.id);
    ui.label(tool_label(e.tool));
    ui.label(store.name(e.target));
    let text = message(store, e);
    let first_line = text.lines().next().unwrap_or("").to_string();
    let color = if is_problem(e) {
        theme::DANGER
    } else {
        theme::TEXT
    };
    let label = ui.colored_label(color, first_line.as_str());
    if text.len() > first_line.len() {
        label.on_hover_text(egui::RichText::new(text).monospace());
    }
}

/// `YYYY-MM-DD HH:MM:SS` in this PC's time zone. Red when invalid.
fn date_field(ui: &mut egui::Ui, text: &mut String, active: bool, hint: &str) -> Option<i64> {
    let value = parse_local_datetime(text);
    let color = if active && value.is_none() {
        theme::DANGER
    } else {
        theme::TEXT
    };
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .text_color(color)
            .margin(theme::TEXT_EDIT_MARGIN)
            .desired_width(150.0),
    );
    value
}

/// `HH:MM` or `HH:MM:SS` on the day of the last loaded event.
fn time_field(ui: &mut egui::Ui, text: &mut String, active: bool, last_ms: i64) -> Option<i64> {
    let value = parse_around(text, last_ms);
    let color = if active && value.is_none() {
        theme::DANGER
    } else {
        theme::TEXT
    };
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text("18:31")
            .text_color(color)
            .margin(theme::TEXT_EDIT_MARGIN)
            .desired_width(70.0),
    );
    value
}

fn local_ms(naive: chrono::NaiveDateTime) -> Option<i64> {
    use chrono::TimeZone;
    // The hour skipped by the spring DST change does not exist: an hour later.
    chrono::Local
        .from_local_datetime(&naive)
        .earliest()
        .or_else(|| {
            chrono::Local
                .from_local_datetime(&(naive + chrono::Duration::hours(1)))
                .earliest()
        })
        .map(|t| t.timestamp_millis())
}

fn parse_local_datetime(s: &str) -> Option<i64> {
    let s = s.trim();
    let naive = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M"))
        .ok()?;
    local_ms(naive)
}

fn parse_around(s: &str, last_ms: i64) -> Option<i64> {
    let s = s.trim();
    let time = chrono::NaiveTime::parse_from_str(s, "%H:%M:%S")
        .or_else(|_| chrono::NaiveTime::parse_from_str(s, "%H:%M"))
        .ok()?;
    local_ms(local_time(last_ms)?.date_naive().and_time(time))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downsampling_keeps_spikes() {
        let mut pts: Vec<[f64; 2]> = (0..10_000).map(|i| [i as f64, 10.0]).collect();
        pts[4321][1] = 500.0;
        let out = downsample(&pts, 2000);
        assert_eq!(out.len(), 2000);
        assert!(out.iter().any(|p| p[1] == 500.0));
        assert!(
            out.windows(2).all(|w| w[0][0] < w[1][0]),
            "x stays in order"
        );
        assert_eq!(downsample(&pts[..100], 2000).len(), 100);
    }

    #[test]
    fn around_uses_the_day_of_the_last_event() {
        let last = parse_local_datetime("2026-12-06 23:50:00").unwrap();
        assert_eq!(
            parse_around("18:31", last),
            parse_local_datetime("2026-12-06 18:31:00")
        );
        assert_eq!(
            parse_around("18:31:20", last),
            parse_local_datetime("2026-12-06 18:31:20")
        );
        assert_eq!(parse_around("25:00", last), None);
        assert_eq!(parse_local_datetime("2026-12-06"), None);
        // The hour skipped by the spring DST change still gives a time.
        assert!(parse_local_datetime("2026-03-29 02:30:00").is_some());
    }
}
