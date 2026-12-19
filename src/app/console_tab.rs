//! Console page: this PC's logs and zips imported from other PCs, on one
//! timeline. A chart of each station's targets with the incidents across
//! them, and every raw line in a tab of its own.

use std::sync::Arc;
use std::time::Duration;

use eframe::egui;

use super::{error_label, Shared};
use crate::app::Event;
use crate::console::{
    self, Incident, Kind, Lane, LoadEvent, LogEvent, Period, Problem, Scope, Store, Thresholds,
    Tool,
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
}

#[derive(Clone, Copy, PartialEq)]
enum View {
    Timeline,
    Logs,
}

/// Raw logs shown around an incident: this much before and after it.
const AROUND_INCIDENT_MS: i64 = 30_000;
/// DNS monitoring failures on the chart.
const DNS_FAIL: egui::Color32 = egui::Color32::from_rgb(0x6A, 0xA7, 0xFF);
/// A target answering, on the chart.
const ANSWERING: egui::Color32 = egui::Color32::from_rgb(0x2F, 0x3B, 0x34);
/// What the incidents were computed from.
#[derive(Clone, PartialEq)]
struct ViewKey {
    generation: u64,
    period: Period,
    visible: Vec<bool>,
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
    window: Option<(i64, i64)>,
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
    view: View,
    /// Raw logs limited to this window around an incident (from, to, which).
    around: Option<(i64, i64, String)>,
    /// Where a drag on the chart started (x), to zoom on what it spans.
    drag_from: Option<f32>,
    /// Indices in `store.events` of the raw log rows.
    rows: Vec<u32>,
    rows_key: Option<FilterKey>,
    /// By start time: the chart numbers them in this order.
    incidents: Vec<Incident>,
    /// Hosts that never answered: no band (it would cover the whole
    /// period), their rows are grey and open them.
    silent: Vec<Incident>,
    lanes: Vec<Lane>,
    /// Incident whose explanation is shown. A copy, found again in the list
    /// computed after the period changes.
    selected: Option<Incident>,
    view_key: Option<ViewKey>,
    /// Scroll the timeline to this time on the next frame (incident clicked).
    scroll_to: Option<i64>,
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
            view: View::Timeline,
            around: None,
            drag_from: None,
            rows: Vec::new(),
            rows_key: None,
            incidents: Vec::new(),
            silent: Vec::new(),
            lanes: Vec::new(),
            selected: None,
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
                self.selected = None;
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
                    self.refresh_view(&store, period);
                }
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.view, View::Timeline, "Timeline");
                    ui.selectable_value(&mut self.view, View::Logs, "Raw logs");
                });
                match self.view {
                    View::Timeline => self.chart_ui(ui, &store, period),
                    View::Logs => self.logs_ui(ui, &store, period),
                }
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
            if ui
                .selectable_label(self.choice == Choice::Custom, "From")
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
                Choice::Around => Some(console::around(
                    at?,
                    Duration::from_secs(u64::from(self.around_margin_min) * 60),
                )),
            }
        })
        .inner
    }

    /// Recomputes the incidents when the store, period or stations change.
    fn refresh_view(&mut self, store: &Store, period: Period) {
        let t = Thresholds::default();
        let key = ViewKey {
            generation: self.generation,
            period,
            visible: self.visible.clone(),
        };
        if self.view_key.as_ref() == Some(&key) {
            return;
        }
        let mut all = console::incidents(store, &self.visible, period.from_ms, period.to_ms, &t);
        all.sort_by_key(|i| i.start_ms);
        let lanes = console::lanes(store, &self.visible, period.from_ms, period.to_ms);
        (self.silent, self.incidents) = all.into_iter().partition(|inc| {
            let mut touched = lanes.iter().filter(|l| touches(inc, l)).peekable();
            touched.peek().is_some() && touched.all(|l| !l.answered)
        });
        // An incident ends on its last bad sample, a lost stretch on the next
        // good one: widen the band so it covers the red it is about.
        for inc in &mut self.incidents {
            let (start, end) = (inc.start_ms, inc.end_ms);
            let stretches: Vec<(i64, i64)> = lanes
                .iter()
                .filter(|l| l.answered && touches(inc, l))
                .flat_map(|l| l.down.iter().copied())
                .filter(|(a, b)| *b >= start && *a <= end)
                .collect();
            for (a, b) in stretches {
                inc.start_ms = inc.start_ms.min(a);
                inc.end_ms = inc.end_ms.max(b);
            }
        }
        self.lanes = lanes;
        // An incident outside the new period would stay open, unnumbered.
        self.selected = self.selected.take().filter(|s| {
            self.incidents
                .iter()
                .chain(&self.silent)
                .any(|i| same_incident(s, i))
        });
        self.view_key = Some(key);
    }

    /// Each station's targets over the period, the incidents across them,
    /// and the selected one explained underneath.
    fn chart_ui(&mut self, ui: &mut egui::Ui, store: &Store, period: Period) {
        const LABEL_W: f32 = 170.0;
        // Two rows of incident numbers, so that close ones both show.
        const HEAD_H: f32 = 48.0;
        const STATION_H: f32 = 24.0;
        const ROW_H: f32 = 18.0;
        const AXIS_H: f32 = 22.0;
        const DRAWER_H: f32 = 160.0;
        if self.lanes.is_empty() {
            ui.weak("No ping, traceroute or DNS monitoring in this period.");
            return;
        }
        legend_ui(ui);
        // The period cut to the logs loaded: "All" is unbounded.
        let (Some(first), Some(last)) = (store.events.first(), store.events.last()) else {
            return;
        };
        let t0 = period.from_ms.max(first.at_ms);
        let t1 = period.to_ms.min(last.at_ms).max(t0 + 1000);
        let groups = 1 + self
            .lanes
            .windows(2)
            .filter(|w| w[0].station != w[1].station)
            .count();
        let height = HEAD_H + groups as f32 * STATION_H + self.lanes.len() as f32 * ROW_H + AXIS_H;
        let selected = self
            .selected
            .as_ref()
            .and_then(|s| self.incidents.iter().position(|i| same_incident(s, i)));
        let mut clicked = None;
        let mut zoom = None;
        egui::ScrollArea::vertical()
            .id_salt("console_chart")
            .max_height((ui.available_height() - DRAWER_H).max(120.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let (rect, response) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), height),
                    egui::Sense::click_and_drag(),
                );
                let painter = ui.painter_at(rect);
                let left = rect.left() + LABEL_W;
                let width = (rect.right() - 8.0 - left).max(1.0);
                let span = (t1 - t0) as f32;
                let x_of = |ms: i64| left + (ms - t0) as f32 / span * width;
                let t_of = |x: f32| t0 + (((x - left) / width).clamp(0.0, 1.0) * span) as i64;
                let top = rect.top() + HEAD_H;
                let bottom = rect.bottom() - AXIS_H;
                // (incident, x from, x to)
                let bands: Vec<(usize, f32, f32)> = self
                    .incidents
                    .iter()
                    .enumerate()
                    .filter(|(_, inc)| inc.end_ms >= t0 && inc.start_ms <= t1)
                    .map(|(i, inc)| {
                        let x0 = x_of(inc.start_ms.max(t0));
                        (i, x0, x_of(inc.end_ms.min(t1)).max(x0 + 4.0))
                    })
                    .collect();
                for &(i, x0, x1) in &bands {
                    let color = problem_color(self.incidents[i].problem).gamma_multiply(0.18);
                    let band = egui::Rect::from_x_y_ranges(x0..=x1, top..=bottom);
                    painter.rect_filled(band, 3.0, color);
                }
                let mut y = top;
                let mut station = None;
                // (row top, lane)
                let mut rows = Vec::with_capacity(self.lanes.len());
                for lane in &self.lanes {
                    if station != Some(lane.station) {
                        station = Some(lane.station);
                        painter.text(
                            egui::pos2(rect.left(), y + STATION_H / 2.0),
                            egui::Align2::LEFT_CENTER,
                            &store.stations[usize::from(lane.station)].info.id,
                            egui::FontId::proportional(14.0),
                            theme::TEXT,
                        );
                        y += STATION_H;
                    }
                    let name = store.name(lane.target);
                    let label = if lane.dns {
                        format!("DNS {name}")
                    } else {
                        name.to_string()
                    };
                    painter.text(
                        egui::pos2(rect.left() + 14.0, y + ROW_H / 2.0),
                        egui::Align2::LEFT_CENTER,
                        truncate(&label, 20),
                        egui::FontId::monospace(12.0),
                        theme::TEXT_MUTED,
                    );
                    let bar =
                        egui::Rect::from_x_y_ranges(left..=left + width, y + 5.0..=y + ROW_H - 5.0);
                    painter.rect_filled(
                        bar,
                        2.0,
                        if lane.answered {
                            ANSWERING
                        } else {
                            theme::HINT
                        },
                    );
                    let down = if lane.dns { DNS_FAIL } else { theme::DANGER };
                    for &(a, b) in lane.down.iter().filter(|(a, b)| *b >= t0 && *a <= t1) {
                        if !lane.answered {
                            break;
                        }
                        let xa = x_of(a.max(t0));
                        let xb = x_of(b.min(t1)).max(xa + 2.0);
                        painter.rect_filled(
                            egui::Rect::from_x_y_ranges(xa..=xb, bar.y_range()),
                            1.0,
                            down,
                        );
                    }
                    rows.push((y, lane));
                    y += ROW_H;
                }
                // Numbers on top: on the second row where they would
                // overlap, skipped only when both rows are taken there.
                let mut last_badge = [f32::MIN; 2];
                for &(i, x0, x1) in &bands {
                    let is_selected = selected == Some(i);
                    if is_selected {
                        let band = egui::Rect::from_x_y_ranges(x0..=x1, top..=bottom);
                        let stroke = egui::Stroke::new(1.5_f32, theme::ACCENT);
                        painter.rect_stroke(band, 3.0, stroke, egui::StrokeKind::Outside);
                    }
                    let cx = (x0 + x1) / 2.0;
                    let free = (0..2).find(|r| cx - last_badge[*r] >= 22.0);
                    let Some(level) = free.or(is_selected.then_some(0)) else {
                        continue;
                    };
                    last_badge[level] = cx;
                    let center = egui::pos2(cx, rect.top() + 12.0 + level as f32 * 22.0);
                    let ring = if is_selected {
                        theme::ACCENT
                    } else {
                        theme::TEXT_MUTED
                    };
                    painter.circle(
                        center,
                        9.0,
                        theme::BG_SURFACE,
                        egui::Stroke::new(1.0_f32, ring),
                    );
                    painter.text(
                        center,
                        egui::Align2::CENTER_CENTER,
                        (i + 1).to_string(),
                        egui::FontId::proportional(11.0),
                        ring,
                    );
                }
                time_axis(&painter, t0, t1, bottom, &x_of);
                // Hover: the incident under the pointer, else the row and time.
                let band_at = |x: f32| {
                    bands
                        .iter()
                        .filter(|(_, x0, x1)| (*x0..=*x1).contains(&x))
                        .min_by(|a, b| (a.2 - a.1).total_cmp(&(b.2 - b.1)))
                        .map(|(i, _, _)| *i)
                };
                if let Some(pos) = response.hover_pos() {
                    let hit = (pos.x >= left).then(|| band_at(pos.x)).flatten();
                    let row = rows.iter().find(|(y, _)| (*y..*y + ROW_H).contains(&pos.y));
                    let tip = match (hit, row) {
                        (Some(i), _) => {
                            let inc = &self.incidents[i];
                            Some(format!(
                                "#{} {}\n{} · {}",
                                i + 1,
                                inc.headline,
                                fmt_time(inc.start_ms, false, false),
                                fmt_duration(inc.end_ms - inc.start_ms)
                            ))
                        }
                        (None, Some((_, lane))) if pos.x >= left => Some(format!(
                            "{} · {}{}\n{}",
                            store.stations[usize::from(lane.station)].info.id,
                            store.name(lane.target),
                            if lane.answered {
                                ""
                            } else {
                                " · never answered in this period: click for details"
                            },
                            fmt_time(t_of(pos.x), false, false)
                        )),
                        _ => None,
                    };
                    if let Some(tip) = tip {
                        response.clone().on_hover_text_at_pointer(tip);
                    }
                    if response.clicked() {
                        let silent = row.filter(|(_, l)| !l.answered).and_then(|(_, l)| {
                            self.silent.iter().find(|inc| touches(inc, l)).cloned()
                        });
                        clicked = hit.map(|i| self.incidents[i].clone()).or(silent);
                    }
                }
                // Drag across the chart: zoom the period on what it spans.
                let pointer = response.interact_pointer_pos().or(response.hover_pos());
                if response.drag_started() {
                    self.drag_from = pointer.map(|p| p.x.max(left));
                }
                if let (Some(x0), Some(p)) = (self.drag_from, pointer) {
                    let x1 = p.x.clamp(left, left + width);
                    if response.dragged() {
                        let span =
                            egui::Rect::from_x_y_ranges(x0.min(x1)..=x0.max(x1), top..=bottom);
                        painter.rect_filled(span, 2.0, theme::ACCENT.gamma_multiply(0.15));
                    }
                    if response.drag_stopped() {
                        self.drag_from = None;
                        if (x1 - x0).abs() > 8.0 {
                            zoom = Some((t_of(x0.min(x1)), t_of(x0.max(x1))));
                        }
                    }
                }
            });
        if clicked.is_some() {
            self.selected = clicked;
        }
        if let Some((from, to)) = zoom {
            self.custom_from = fmt_time(from, true, false);
            // Whole seconds: round the end up so it stays inside.
            self.custom_to = fmt_time(to + 999, true, false);
            self.choice = Choice::Custom;
        }
        self.drawer_ui(ui, store);
    }

    /// The selected incident, its neighbours and its raw logs.
    fn drawer_ui(&mut self, ui: &mut egui::Ui, store: &Store) {
        let index = self
            .selected
            .as_ref()
            .and_then(|s| self.incidents.iter().position(|i| same_incident(s, i)));
        let mut go = None;
        ui.add_space(6.0);
        theme::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let Some(inc) = &self.selected else {
                let silent = match self.lanes.iter().filter(|l| !l.answered).count() {
                    0 => String::new(),
                    1 => ", and a host that never answered (grey row)".to_string(),
                    n => format!(", and {n} hosts that never answered (grey rows)"),
                };
                ui.weak(format!(
                    "{} incidents in this period{silent}. Click a band or a grey row to explain it; drag across the chart to zoom.",
                    self.incidents.len()
                ));
                if !self.incidents.is_empty() && ui.button("First incident").clicked() {
                    go = Some(0);
                }
                return;
            };
            let (_, color) = severity(inc.scope);
            let number = index.map_or(String::new(), |i| format!("#{} ", i + 1));
            ui.label(
                egui::RichText::new(format!("{number}{}", inc.headline))
                    .color(color)
                    .size(16.0)
                    .strong(),
            );
            let stations = inc
                .stations
                .iter()
                .map(|s| store.stations[usize::from(*s)].info.id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let targets = inc
                .targets
                .iter()
                .chain(&inc.dns_servers)
                .map(|id| store.name(*id))
                .collect::<Vec<_>>()
                .join(", ");
            ui.weak(format!(
                "{} · {} · {} – {} · {stations} · {targets}",
                problem_label(inc.problem),
                fmt_duration(inc.end_ms - inc.start_ms),
                fmt_time(inc.start_ms, true, false),
                fmt_time(inc.end_ms, false, false),
            ));
            ui.label(&inc.explanation);
            ui.horizontal(|ui| {
                let i = index.unwrap_or(0);
                if ui.add_enabled(index.is_some_and(|i| i > 0), egui::Button::new("Previous")).clicked() {
                    go = Some(i - 1);
                }
                if ui
                    .add_enabled(index.is_some_and(|i| i + 1 < self.incidents.len()), egui::Button::new("Next"))
                    .clicked()
                {
                    go = Some(i + 1);
                }
                if ui.button("Raw logs around it").clicked() {
                    let which = index.map_or(inc.headline.clone(), |i| format!("incident #{}", i + 1));
                    self.around = Some((
                        inc.start_ms - AROUND_INCIDENT_MS,
                        inc.end_ms + AROUND_INCIDENT_MS,
                        which,
                    ));
                    self.scroll_to = Some(inc.start_ms);
                    self.view = View::Logs;
                }
            });
        });
        if let Some(i) = go {
            self.selected = self.incidents.get(i).cloned();
        }
    }

    fn logs_ui(&mut self, ui: &mut egui::Ui, store: &Store, period: Period) {
        ui.horizontal(|ui| {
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
            if let Some((_, _, which)) = &self.around {
                ui.colored_label(theme::ACCENT, format!("Around {which} · ±30 s"));
                if ui
                    .small_button("✖")
                    .on_hover_text("Show the whole period")
                    .clicked()
                {
                    self.around = None;
                }
            }
        });
        let key = FilterKey {
            generation: self.generation,
            period,
            visible: self.visible.clone(),
            tool: self.tool,
            target: self.target.trim().to_lowercase(),
            problems_only: self.problems_only,
            window: self.around.as_ref().map(|(from, to, _)| (*from, *to)),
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
        let dated = spans_days(
            [self.rows.first(), self.rows.last()]
                .into_iter()
                .flatten()
                .map(|&i| store.events[i as usize].at_ms),
        );
        let widths = [if dated { 200.0 } else { 104.0 }, 120.0, 120.0, 170.0];
        let header = ["Time", "Station", "Tool", "Target", "Result"];
        table_row(ui, &widths, |ui, col| {
            ui.weak(header[col]);
        });
        let row_height = ui.spacing().interact_size.y;
        let mut area = egui::ScrollArea::both().id_salt("console_timeline");
        if let Some(at) = self.scroll_to.take() {
            let row = self
                .rows
                .partition_point(|&i| store.events[i as usize].at_ms < at);
            // A few lines of context above the incident.
            let stride = row_height + ui.spacing().item_spacing.y;
            area = area.vertical_scroll_offset(row.saturating_sub(3) as f32 * stride);
        }
        area.auto_shrink([false, false])
            .show_rows(ui, row_height, self.rows.len(), |ui, range| {
                for &i in &self.rows[range] {
                    row_ui(ui, store, &store.events[i as usize], &widths, dated);
                }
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

/// One table row: a cell per width, the last cell takes the rest.
fn table_row(ui: &mut egui::Ui, widths: &[f32], mut cell: impl FnMut(&mut egui::Ui, usize)) {
    ui.horizontal(|ui| {
        for (col, w) in widths.iter().enumerate() {
            let size = egui::vec2(*w, ui.spacing().interact_size.y);
            ui.allocate_ui_with_layout(
                size,
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_width(*w);
                    cell(ui, col);
                },
            );
        }
        cell(ui, widths.len());
    });
}

/// Whether these times fall on more than one local day.
fn spans_days(times: impl Iterator<Item = i64>) -> bool {
    let mut days = times.filter_map(|ms| local_time(ms).map(|t| t.date_naive()));
    let first = days.next();
    days.any(|d| Some(d) != first)
}

/// Local time; with the date when the list spans days, and milliseconds
/// for log lines.
fn fmt_time(at_ms: i64, dated: bool, millis: bool) -> String {
    let format = match (dated, millis) {
        (true, true) => "%Y-%m-%d %H:%M:%S%.3f",
        (true, false) => "%Y-%m-%d %H:%M:%S",
        (false, true) => "%H:%M:%S%.3f",
        (false, false) => "%H:%M:%S",
    };
    local_time(at_ms)
        .map(|t| t.format(format).to_string())
        .unwrap_or_default()
}

/// The same incident, found again in a list computed over another period.
fn same_incident(a: &Incident, b: &Incident) -> bool {
    (a.start_ms, a.problem, &a.stations) == (b.start_ms, b.problem, &b.stations)
}

fn severity(scope: Scope) -> (&'static str, egui::Color32) {
    match scope {
        Scope::AllTargetsManyStations | Scope::AllTargetsOneStation => ("⚠", theme::DANGER),
        Scope::SameTargetManyStations => ("■", theme::WARN),
        Scope::SomeTargetsOneStation => ("·", theme::TEXT_MUTED),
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

/// Whether this incident is about this row's station and target.
fn touches(inc: &Incident, lane: &Lane) -> bool {
    let targets = if lane.dns {
        &inc.dns_servers
    } else {
        &inc.targets
    };
    inc.stations.contains(&lane.station) && targets.contains(&lane.target)
}

fn problem_color(p: Problem) -> egui::Color32 {
    match p {
        Problem::Loss => theme::DANGER,
        Problem::Latency => theme::WARN,
        Problem::Dns => DNS_FAIL,
    }
}

fn legend_ui(ui: &mut egui::Ui) {
    ui.horizontal_wrapped(|ui| {
        for (color, text) in [
            (ANSWERING, "Answering"),
            (theme::DANGER, "Lost"),
            (DNS_FAIL, "DNS failure"),
            (theme::HINT, "Never answered"),
            (theme::WARN, "Latency spike (band)"),
        ] {
            ui.label(egui::RichText::new("■").color(color));
            ui.weak(text);
            ui.add_space(8.0);
        }
    });
}

/// At most `max` characters, with an ellipsis when cut.
fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// Local time ticks under the chart, about eight of them.
fn time_axis(painter: &egui::Painter, t0: i64, t1: i64, y: f32, x_of: &dyn Fn(i64) -> f32) {
    const STEPS_S: [i64; 13] = [
        10,
        30,
        60,
        120,
        300,
        600,
        900,
        1800,
        3600,
        3 * 3600,
        6 * 3600,
        12 * 3600,
        86_400,
    ];
    let span_s = (t1 - t0) / 1000;
    let step = STEPS_S
        .into_iter()
        .find(|s| span_s / s <= 8)
        .unwrap_or(7 * 86_400)
        * 1000;
    let format = match step {
        ..60_000 => "%H:%M:%S",
        86_400_000.. => "%m-%d",
        _ if spans_days([t0, t1].into_iter()) => "%m-%d %H:%M",
        _ => "%H:%M",
    };
    let mut t = (t0.div_euclid(step) + 1) * step;
    while t <= t1 {
        let x = x_of(t);
        painter.line_segment(
            [egui::pos2(x, y), egui::pos2(x, y + 4.0)],
            egui::Stroke::new(1.0_f32, theme::BORDER),
        );
        if let Some(local) = local_time(t) {
            painter.text(
                egui::pos2(x, y + 5.0),
                egui::Align2::CENTER_TOP,
                local.format(format).to_string(),
                egui::FontId::proportional(11.0),
                theme::TEXT_MUTED,
            );
        }
        t += step;
    }
}

fn is_problem(e: &LogEvent) -> bool {
    matches!(e.kind, Kind::Lost | Kind::DnsFail)
}

fn filter_rows(store: &Store, key: &FilterKey) -> Vec<u32> {
    // Few target names: test each once.
    let mut matches: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
    let (from_ms, to_ms) = key.window.unwrap_or((key.period.from_ms, key.period.to_ms));
    let first = store.events.partition_point(|e| e.at_ms < from_ms);
    store.events[first..]
        .iter()
        .enumerate()
        .take_while(|(_, e)| e.at_ms <= to_ms)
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

/// The result column of a timeline row, built from what the line recorded.
fn message(store: &Store, e: &LogEvent) -> String {
    let text = e.text.map(|id| store.name(id)).unwrap_or("");
    let hop = match (e.tool, e.hop) {
        (Tool::Trace, Some(hop)) => format!("hop {hop} {text}  "),
        _ => String::new(),
    };
    let ms = |rtt_us: u32| f64::from(rtt_us) / 1000.0;
    match e.kind {
        Kind::Ok { rtt_us } if e.tool == Tool::DnsMonitor => {
            format!("OK  {:.1} ms  {text}", ms(rtt_us))
        }
        Kind::Ok { rtt_us } => format!("{hop}OK  {:.1} ms", ms(rtt_us)),
        Kind::Lost if e.tool == Tool::Ping && !text.is_empty() => format!("LOST  {text}"),
        Kind::Lost => format!("{hop}LOST"),
        Kind::TooBig => "TOO BIG for the path MTU (Don't Fragment)".to_string(),
        Kind::DnsFail => format!("FAILED  {text}"),
        Kind::Text => text.to_string(),
    }
}

fn row_ui(ui: &mut egui::Ui, store: &Store, e: &LogEvent, widths: &[f32], dated: bool) {
    let station = &store.stations[usize::from(e.station)];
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
    let text = message(store, e);
    let result = text.lines().next().unwrap_or("").to_string();
    // Good answers fade out so that problems stand out.
    let (color, result_color) = match e.kind {
        Kind::Lost | Kind::DnsFail => (theme::TEXT, theme::DANGER),
        Kind::Ok { .. } => (theme::TEXT_MUTED, theme::TEXT_MUTED),
        Kind::TooBig | Kind::Text => (theme::TEXT, theme::TEXT),
    };
    let cells = [
        fmt_time(e.at_ms, dated, true),
        station.info.id.clone(),
        tool_label(e.tool).to_string(),
        store.name(e.target).to_string(),
        result,
    ];
    table_row(ui, widths, |ui, col| {
        let rich =
            egui::RichText::new(&cells[col]).color(if col == 4 { result_color } else { color });
        let rich = if col == 0 { rich.monospace() } else { rich };
        let label = ui.add(egui::Label::new(rich).truncate());
        if col == 0 {
            label.on_hover_text(format!("{utc}\n{origin}{approx}"));
        } else if col == 4 && text.len() > cells[4].len() {
            label.on_hover_text(egui::RichText::new(&text).monospace());
        }
    });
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
