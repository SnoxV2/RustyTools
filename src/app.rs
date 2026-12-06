//! Application shell: navigation, event routing and the state every page
//! shares. Each page lives in its own module and owns its own state.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui;

use crate::arp::ArpEvent;
use crate::dns::DnsEvent;
use crate::netconfig::NetReport;
use crate::settings::AppConfig;
use crate::{ping, theme, traceroute, util};

mod arp_tab;
mod console_tab;
mod dns_tab;
mod home_tab;
mod mtu_tab;
mod netconfig_tab;
mod packet_tab;
mod ping_tab;
mod publicip_tab;
mod settings_tab;
mod speedtest_tab;
mod trace_tab;

use arp_tab::ArpTab;
use console_tab::ConsoleTab;
use dns_tab::DnsTab;
use home_tab::HomeTab;
use mtu_tab::MtuTab;
use netconfig_tab::NetTab;
use packet_tab::PacketTab;
use ping_tab::PingTab;
use publicip_tab::PublicIpTab;
use settings_tab::SettingsTab;
use speedtest_tab::SpeedTab;
use trace_tab::TraceTab;

pub enum Event {
    Ping(ping::PingEvent),
    Trace(traceroute::TraceEvent),
    Mtu(crate::mtu::MtuEvent),
    Speed(crate::speedtest::SpeedEvent),
    Dns(DnsEvent),
    Arp(ArpEvent),
    /// One result line of the packet sender.
    Packet(String),
    /// A freshly gathered network configuration report.
    NetConfig(NetReport),
    PublicIp(crate::publicip::PublicIpReport),
    Home(crate::home::HomeReport),
    Update(crate::update::UpdateEvent),
    Console(crate::console::LoadEvent),
    /// Result of a log export.
    Exported(String),
}

/// How long the settings must stay unchanged before they are written.
const CONFIG_SAVE_DELAY: Duration = Duration::from_millis(500);

/// Room kept at the bottom of the rail for Settings and the version.
const NAV_BOTTOM_HEIGHT: f32 = 60.0;

/// One navigation entry: page, icon, label.
type NavItem = (Tab, &'static str, &'static str);

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Home,
    Ping,
    Traceroute,
    Mtu,
    Speed,
    Dns,
    Arp,
    Packet,
    NetConfig,
    PublicIp,
    Console,
    Settings,
}

// ---------------------------------------------------------------------------
// State shared by every page
// ---------------------------------------------------------------------------

/// What every page needs: the settings, the event channel, the detected
/// network interfaces and the log-deletion confirmation.
struct Shared {
    tx: Sender<Event>,
    config: AppConfig,
    /// When the settings were last changed and not saved yet.
    config_changed_at: Option<Instant>,
    save_error: Option<String>,
    ifaces: Vec<IfaceChoice>,
    /// Log subfolder whose deletion awaits confirmation (one at a time).
    delete_confirm: Option<&'static str>,
    logs_message: Option<String>,
    /// A log export is being written.
    exporting: bool,
}

impl Shared {
    /// Marks the settings as changed; `save_config` writes them once they
    /// settle (dragging a value changes it on every frame).
    fn config_changed(&mut self) {
        self.config_changed_at = Some(Instant::now());
    }

    /// Writes pending settings changes that are older than `CONFIG_SAVE_DELAY`
    /// (or all of them with `now`). Returns the time left before a pending
    /// change is due.
    fn save_config(&mut self, now: bool) -> Option<Duration> {
        let changed_at = self.config_changed_at?;
        let elapsed = changed_at.elapsed();
        if !now && elapsed < CONFIG_SAVE_DELAY {
            return Some(CONFIG_SAVE_DELAY - elapsed);
        }
        self.save_error = self.config.save().err();
        self.config_changed_at = None;
        None
    }

    /// Drops a pending save (the settings file was just deleted on purpose).
    fn discard_pending_save(&mut self) {
        self.config_changed_at = None;
    }

    /// Log action buttons added inline to the current row: open the page's
    /// log subfolder, and delete its logs (two-step confirmation, disabled
    /// while a session is writing). The status message is shown by
    /// `logs_message_ui`.
    fn log_action_buttons(&mut self, ui: &mut egui::Ui, sub: &'static str, enabled: bool) {
        if ui
            .button("📂 Open folder")
            .on_hover_text(format!("Open {sub}/ in the file manager"))
            .clicked()
        {
            match util::ensure_log_dir(&self.config.log_dir, sub) {
                Ok(path) => util::open_in_file_manager(&path),
                Err(e) => self.logs_message = Some(format!("cannot open {sub}/: {e}")),
            }
        }
        if self.delete_confirm == Some(sub) {
            ui.colored_label(theme::DANGER, format!("Delete all files in {sub}/?"));
            if ui.button("Yes, delete").clicked() {
                self.logs_message = Some(match util::clear_log_files(&self.config.log_dir, sub) {
                    Ok(n) => format!("{n} log file(s) deleted."),
                    Err(e) => e,
                });
                self.delete_confirm = None;
            }
            if ui.button("Cancel").clicked() {
                self.delete_confirm = None;
            }
        } else if ui
            .add_enabled(enabled, egui::Button::new("🗑 Delete log files"))
            .on_disabled_hover_text("Stop the running session first")
            .clicked()
        {
            self.delete_confirm = Some(sub);
            self.logs_message = None;
        }
    }

    fn logs_message_ui(&self, ui: &mut egui::Ui) {
        if self.delete_confirm.is_none() {
            if let Some(msg) = &self.logs_message {
                ui.weak(msg.clone());
            }
        }
    }

    /// Stacked log actions (own row + message) for the vertical side panels.
    fn delete_logs_ui(&mut self, ui: &mut egui::Ui, sub: &'static str, enabled: bool) {
        ui.horizontal(|ui| self.log_action_buttons(ui, sub, enabled));
        self.logs_message_ui(ui);
    }

    /// "Advanced" section of the feature pages: probe source selection.
    fn advanced_source_ui(
        &mut self,
        ui: &mut egui::Ui,
        id: &str,
        src: &mut SourceUi,
        enabled: bool,
        default_open: bool,
        note: Option<&str>,
    ) {
        egui::CollapsingHeader::new("Advanced")
            .id_salt(format!("{id}_adv"))
            .default_open(default_open)
            .show(ui, |ui| {
                ui.add_enabled_ui(enabled, |ui| {
                    src.ui(ui, id, &self.ifaces);
                    if let Some(note) = note {
                        ui.weak(note);
                    }
                    if ui.small_button("🔄 Refresh interface list").clicked() {
                        self.ifaces = gather_ifaces();
                    }
                });
            });
    }
}

// ---------------------------------------------------------------------------
// Probe source selection (Advanced section)
// ---------------------------------------------------------------------------

/// The chosen source. An interface is remembered by name, not by its
/// position in the list, so refreshing the list can never silently switch
/// to another interface.
#[derive(PartialEq, Clone, Default)]
enum SourceSel {
    #[default]
    Default,
    Iface(String),
    CustomIp,
}

/// "Advanced > Source" selector state (one per feature page).
#[derive(Default)]
struct SourceUi {
    sel: SourceSel,
    custom_ip: String,
}

struct IfaceChoice {
    label: String,
    source: util::IfaceSource,
}

fn gather_ifaces() -> Vec<IfaceChoice> {
    let mut out = Vec::new();
    for itf in netdev::get_interfaces() {
        let mut addrs: Vec<IpAddr> = itf.ipv4.iter().map(|n| IpAddr::V4(n.addr())).collect();
        addrs.extend(itf.ipv6.iter().map(|n| IpAddr::V6(n.addr())));
        if addrs.is_empty() {
            continue;
        }
        let display = addrs.iter().find(|a| a.is_ipv4()).unwrap_or(&addrs[0]);
        out.push(IfaceChoice {
            // On Windows `name` is the adapter GUID; the friendly name is "Wi-Fi".
            label: format!(
                "{} ({display})",
                itf.friendly_name.as_deref().unwrap_or(&itf.name)
            ),
            source: util::IfaceSource {
                name: itf.name.clone(),
                index: itf.index,
                addrs,
            },
        });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

impl SourceUi {
    /// Draws the source selector; default keeps the OS routing behavior.
    fn ui(&mut self, ui: &mut egui::Ui, id: &str, ifaces: &[IfaceChoice]) {
        const DEFAULT: &str = "Default (system routing)";
        const CUSTOM: &str = "Custom IP…";
        ui.horizontal(|ui| {
            ui.label("Source:");
            let selected = match &self.sel {
                SourceSel::Default => DEFAULT.to_string(),
                SourceSel::Iface(name) => ifaces
                    .iter()
                    .find(|c| &c.source.name == name)
                    .map(|c| c.label.clone())
                    .unwrap_or_else(|| format!("{name} (unavailable)")),
                SourceSel::CustomIp => CUSTOM.to_string(),
            };
            egui::ComboBox::from_id_salt(id.to_string())
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.sel, SourceSel::Default, DEFAULT);
                    for choice in ifaces {
                        let value = SourceSel::Iface(choice.source.name.clone());
                        ui.selectable_value(&mut self.sel, value, &choice.label);
                    }
                    ui.selectable_value(&mut self.sel, SourceSel::CustomIp, CUSTOM);
                });
        });
        if self.sel == SourceSel::CustomIp {
            ui.horizontal(|ui| {
                ui.label("Source IP:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_ip)
                        .margin(theme::TEXT_EDIT_MARGIN)
                        .desired_width(160.0)
                        .hint_text(egui::RichText::new("192.168.1.10").color(theme::HINT)),
                );
            });
        }
    }

    /// Converts the selector state into the engine-side source config.
    fn config(&self, ifaces: &[IfaceChoice]) -> Result<util::SourceConfig, String> {
        match &self.sel {
            SourceSel::Default => Ok(util::SourceConfig::default()),
            SourceSel::Iface(name) => {
                let choice = ifaces
                    .iter()
                    .find(|c| &c.source.name == name)
                    .ok_or_else(|| {
                        format!("interface {name} is no longer available — reselect the source")
                    })?;
                Ok(util::SourceConfig {
                    ip: None,
                    iface: Some(choice.source.clone()),
                })
            }
            SourceSel::CustomIp => {
                let text = self.custom_ip.trim();
                let ip = text
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid source IP: {text:?}"))?;
                Ok(util::SourceConfig {
                    ip: Some(ip),
                    iface: None,
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Probe statistics (ping targets and traceroute hops)
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Stats {
    sent: u64,
    received: u64,
    /// Probes refused as larger than the path MTU (Don't Fragment set):
    /// an answer about the path, not packet loss.
    too_big: u64,
    last_rtt: Option<Duration>,
    min_rtt: Option<Duration>,
    max_rtt: Option<Duration>,
    sum_rtt: Duration,
    last_jitter: Option<Duration>,
    sum_jitter: Duration,
    jitter_count: u64,
    last_status: String,
}

impl Stats {
    fn record_ok(&mut self, rtt: Duration, jitter: Option<Duration>) {
        self.sent += 1;
        self.received += 1;
        self.last_rtt = Some(rtt);
        self.sum_rtt += rtt;
        self.min_rtt = Some(self.min_rtt.map_or(rtt, |m| m.min(rtt)));
        self.max_rtt = Some(self.max_rtt.map_or(rtt, |m| m.max(rtt)));
        self.last_jitter = jitter;
        if let Some(j) = jitter {
            self.sum_jitter += j;
            self.jitter_count += 1;
        }
        self.last_status = "OK".to_string();
    }

    fn record_timeout(&mut self) {
        self.sent += 1;
        self.last_status = "TIMEOUT".to_string();
    }

    fn record_too_big(&mut self) {
        self.sent += 1;
        self.too_big += 1;
        self.last_status = "TOO BIG".to_string();
    }

    /// A probe was sent and failed (counts as sent, not received).
    fn record_error(&mut self, msg: &str) {
        self.sent += 1;
        self.last_status = format!("ERROR: {msg}");
    }

    /// Nothing could be sent (e.g. the name did not resolve).
    fn record_setup_error(&mut self, msg: &str) {
        self.last_status = format!("ERROR: {msg}");
    }

    /// Share of the probes that got no answer at all ("too big" replies are
    /// answers, so they are not loss).
    fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            let lost = self.sent - self.received - self.too_big;
            lost as f64 * 100.0 / self.sent as f64
        }
    }

    fn avg_rtt(&self) -> Option<Duration> {
        (self.received > 0).then(|| self.sum_rtt / self.received as u32)
    }

    fn avg_jitter(&self) -> Option<Duration> {
        (self.jitter_count > 0).then(|| self.sum_jitter / self.jitter_count as u32)
    }
}

// ---------------------------------------------------------------------------
// The application
// ---------------------------------------------------------------------------

pub struct RustyToolsApp {
    tab: Tab,
    rx: Receiver<Event>,
    shared: Shared,
    home: HomeTab,
    ping: PingTab,
    trace: TraceTab,
    mtu: MtuTab,
    speed: SpeedTab,
    dns: DnsTab,
    arp: ArpTab,
    packet: PacketTab,
    net: NetTab,
    public_ip: PublicIpTab,
    console: ConsoleTab,
    settings: SettingsTab,
    /// Logo texture, built once from the rendered RGBA buffer.
    logo_tex: egui::TextureHandle,
}

impl RustyToolsApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        crate::arp::warm_oui_db();
        let logo_size = 64;
        let logo_image = egui::ColorImage::from_rgba_unmultiplied(
            [logo_size, logo_size],
            &crate::logo::render_rgba(logo_size as u32),
        );
        let logo_tex = cc
            .egui_ctx
            .load_texture("logo", logo_image, egui::TextureOptions::LINEAR);
        let (tx, rx) = channel();
        Self {
            tab: Tab::Home,
            rx,
            shared: Shared {
                tx,
                config: AppConfig::load(),
                config_changed_at: None,
                save_error: None,
                ifaces: gather_ifaces(),
                delete_confirm: None,
                logs_message: None,
                exporting: false,
            },
            home: HomeTab::default(),
            ping: PingTab::default(),
            trace: TraceTab::default(),
            mtu: MtuTab::default(),
            speed: SpeedTab::default(),
            dns: DnsTab::default(),
            arp: ArpTab::default(),
            packet: PacketTab::default(),
            net: NetTab::default(),
            public_ip: PublicIpTab::default(),
            console: ConsoleTab::default(),
            settings: SettingsTab::default(),
            logo_tex,
        }
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.rx.try_recv() {
            match event {
                Event::Ping(ev) => self.ping.on_event(ev),
                Event::Trace(ev) => self.trace.on_event(ev),
                Event::Mtu(ev) => self.mtu.on_event(ev),
                Event::Speed(ev) => self.speed.on_event(ev),
                Event::Dns(ev) => self.dns.on_event(ev),
                Event::Arp(ev) => self.arp.on_event(ev, &self.shared.tx),
                Event::Packet(line) => self.packet.on_line(line),
                Event::NetConfig(report) => self.net.on_report(report),
                Event::PublicIp(report) => self.public_ip.on_report(report),
                Event::Home(report) => self.home.on_report(report),
                Event::Update(ev) => self.settings.on_update(ev),
                Event::Console(ev) => self.console.on_event(ev, &self.shared),
                Event::Exported(message) => {
                    self.shared.exporting = false;
                    self.settings.on_exported(message.clone());
                    self.console.on_exported(message);
                }
            }
        }
    }

    /// Whether any page has background work in progress.
    fn busy(&self) -> bool {
        self.ping.is_running()
            || self.trace.is_running()
            || self.mtu.is_running()
            || self.speed.is_busy()
            || self.dns.is_busy()
            || self.arp.is_busy()
            || self.packet.is_running()
            || self.net.is_busy()
            || self.public_ip.is_busy()
            || self.home.is_busy()
            || self.console.is_busy()
            || self.shared.exporting
    }

    /// Logo, the pages in two groups, then Settings and the version at the
    /// bottom of the rail.
    fn nav_contents(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                self.logo_tex.id(),
                egui::vec2(34.0, 34.0),
            )));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(
                    egui::RichText::new("RustyTools")
                        .family(egui::FontFamily::Name(theme::ZILLA_BOLD.into()))
                        .size(19.0)
                        .color(theme::TEXT),
                );
                ui.label(
                    egui::RichText::new("Network diagnostics")
                        .size(11.5)
                        .color(theme::NAV_TEXT),
                );
            });
        });
        ui.add_space(20.0);
        if nav_item(ui, self.tab == Tab::Home, "🏠", "Home") {
            self.tab = Tab::Home;
        }
        ui.add_space(14.0);

        let groups: [(&str, &[NavItem]); 2] = [
            (
                "DIAGNOSTICS",
                &[
                    (Tab::Ping, "📡", "Ping"),
                    (Tab::Traceroute, "\u{1F5FA}", "Traceroute"),
                    (Tab::Mtu, "📏", "MTU test"),
                    (Tab::Speed, "🚀", "Speedtest"),
                    (Tab::Dns, "🌐", "DNS"),
                    (Tab::PublicIp, "🌍", "Public IP"),
                    (Tab::Packet, "📨", "Packet sender"),
                    (Tab::Console, "📋", "Console"),
                ],
            ),
            (
                "LOCAL NETWORK",
                &[
                    (Tab::Arp, "📇", "ARP"),
                    (Tab::NetConfig, "🖧", "Network config"),
                ],
            ),
        ];
        // Scrolls in a short window instead of running under Settings.
        egui::ScrollArea::vertical()
            .id_salt("nav_groups")
            .max_height((ui.available_height() - NAV_BOTTOM_HEIGHT).max(0.0))
            .show(ui, |ui| {
                for (title, items) in groups {
                    nav_section(ui, title);
                    for &(tab, icon, label) in items {
                        if nav_item(ui, self.tab == tab, icon, label) {
                            self.tab = tab;
                        }
                    }
                    ui.add_space(14.0);
                }
            });

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.add_space(12.0);
                ui.label(
                    egui::RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                        .size(11.0)
                        .color(theme::NAV_TEXT.gamma_multiply(0.6)),
                );
            });
            ui.add_space(4.0);
            if nav_item(ui, self.tab == Tab::Settings, "⚙", "Settings") {
                self.tab = Tab::Settings;
            }
        });
    }

    /// Fixed navigation rail on the brand aubergine.
    fn nav_rail(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("nav_rail")
            .exact_width(200.0)
            .resizable(false)
            .frame(
                egui::Frame::default()
                    .fill(theme::NAV_BG)
                    .inner_margin(egui::Margin::symmetric(10, 12)),
            )
            .show(ctx, |ui| self.nav_contents(ui));
    }
}

impl eframe::App for RustyToolsApp {
    /// Don't persist egui memory across runs (panel sizes, etc.) so the layout
    /// always starts from our defined defaults — our own settings are saved
    /// separately in settings.json.
    fn persist_egui_memory(&self) -> bool {
        false
    }

    /// Clear to the window background so any uncovered sliver between panels
    /// blends in instead of showing as a black bar.
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        theme::BG_WINDOW.to_normalized_gamma_f32()
    }

    /// A change made just before closing must not be lost to the save delay.
    #[cfg(windows)]
    fn on_exit(&mut self) {
        self.shared.save_config(true);
    }

    /// Same as above: eframe adds a parameter with its OpenGL renderer.
    #[cfg(not(windows))]
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shared.save_config(true);
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.settings.restart_if_updated(ctx, &mut self.shared);
        self.nav_rail(ctx);

        let busy = self.busy();
        let shared = &mut self.shared;
        match self.tab {
            Tab::Home => self.home.ui(ctx, shared),
            Tab::Ping => self.ping.ui(ctx, shared),
            Tab::Traceroute => self.trace.ui(ctx, shared),
            Tab::Mtu => self.mtu.ui(ctx, shared),
            Tab::Speed => self.speed.ui(ctx, shared),
            Tab::Dns => self.dns.ui(ctx, shared),
            Tab::Arp => self.arp.ui(ctx, shared),
            Tab::Packet => self.packet.ui(ctx, shared),
            Tab::NetConfig => self.net.ui(ctx, shared),
            Tab::PublicIp => self.public_ip.ui(ctx, shared),
            Tab::Console => self.console.ui(ctx, shared),
            Tab::Settings => self.settings.ui(ctx, shared, busy),
        }
        if let Some(due_in) = self.shared.save_config(false) {
            // Wake up to save even if nothing else happens meanwhile.
            ctx.request_repaint_after(due_in);
        }

        if busy {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else if self.arp.wants_periodic_refresh() || self.net.wants_periodic_refresh() {
            ctx.request_repaint_after(Duration::from_millis(750));
        }
    }
}

// ---------------------------------------------------------------------------
// Widgets and formatting helpers shared by the pages
// ---------------------------------------------------------------------------

fn parse_targets(text: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for line in text.lines() {
        let t = line.trim().to_string();
        if !t.is_empty() && !targets.contains(&t) {
            targets.push(t);
        }
    }
    targets
}

fn push_capped(buf: &mut VecDeque<String>, line: String, cap: usize) {
    buf.push_back(line);
    while buf.len() > cap {
        buf.pop_front();
    }
}

/// A multiline text box with a dim placeholder. egui places the hint exactly
/// where typed text goes; only its color is ours (the default one is too
/// bright — see theme::HINT).
fn multiline_input(
    ui: &mut egui::Ui,
    text: &mut String,
    enabled: bool,
    rows: usize,
    hint: &str,
) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::TextEdit::multiline(text)
            .margin(theme::TEXT_EDIT_MARGIN)
            .desired_rows(rows)
            .desired_width(f32::INFINITY)
            .hint_text(egui::RichText::new(hint).color(theme::HINT)),
    )
}

/// A duration field in seconds (0.1 s steps, at least 0.1 s). Returns
/// whether the value changed.
fn seconds_field(ui: &mut egui::Ui, enabled: bool, value: &mut f32, max: f32) -> bool {
    ui.add_enabled(
        enabled,
        egui::DragValue::new(value)
            .range(0.1..=max)
            .speed(0.1)
            .fixed_decimals(1),
    )
    .changed()
}

/// The page's main button: `start_label` when idle, Stop while running.
/// Returns whether it was clicked.
fn run_button(ui: &mut egui::Ui, running: bool, start_label: &str) -> bool {
    let (label, fill, text) = if running {
        ("⏹ Stop", theme::DANGER_FILL, theme::TEXT)
    } else {
        (start_label, theme::ACCENT, theme::ON_ACCENT)
    };
    let button = egui::Button::new(egui::RichText::new(label).color(text).strong()).fill(fill);
    ui.add_sized([ui.available_width(), 34.0], button).clicked()
}

/// Asks where to save, then zips every log in the background (Settings and
/// Console); `Event::Exported` brings the result. False when cancelled.
fn export_logs(shared: &mut Shared) -> bool {
    let station = crate::logzip::StationInfo::this_pc(&shared.config);
    let Some(dest) = rfd::FileDialog::new()
        .set_title("Export logs")
        .set_file_name(crate::logzip::default_file_name(
            &station,
            chrono::Utc::now(),
        ))
        .add_filter("Zip", &["zip"])
        .save_file()
    else {
        return false;
    };
    shared.exporting = true;
    let log_dir = shared.config.log_dir.clone();
    let tx = shared.tx.clone();
    std::thread::spawn(move || {
        let message = match crate::logzip::export_zip(&log_dir, &dest, &station) {
            Ok(n) => format!("{n} log files exported to {}", dest.display()),
            Err(e) => e,
        };
        let _ = tx.send(Event::Exported(message));
    });
    true
}

/// Small caps title of a group of navigation entries.
fn nav_section(ui: &mut egui::Ui, title: &str) {
    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.label(
            egui::RichText::new(title)
                .size(10.5)
                .strong()
                .color(theme::NAV_TEXT.gamma_multiply(0.6)),
        );
    });
    ui.add_space(2.0);
}

/// One navigation row: icon and label, highlighted on hover, with an
/// accent bar on the current page. Returns whether it was clicked.
fn nav_item(ui: &mut egui::Ui, selected: bool, icon: &str, label: &str) -> bool {
    let size = egui::vec2(ui.available_width(), 34.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    // Painted by hand, so name it for screen readers.
    resp.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, label)
    });
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let fill = if selected {
            theme::NAV_SELECTED
        } else if resp.hovered() || resp.has_focus() {
            theme::NAV_HOVER
        } else {
            egui::Color32::TRANSPARENT
        };
        painter.rect_filled(rect, egui::CornerRadius::same(6), fill);
        if selected {
            let bar = egui::Rect::from_min_size(
                rect.left_top() + egui::vec2(0.0, 8.0),
                egui::vec2(3.0, rect.height() - 16.0),
            );
            painter.rect_filled(bar, egui::CornerRadius::same(2), theme::ACCENT);
        }
        let (icon_color, text_color) = if selected {
            (theme::ACCENT, theme::TEXT)
        } else {
            (theme::NAV_TEXT, theme::NAV_TEXT)
        };
        let center = rect.left_center();
        painter.text(
            center + egui::vec2(14.0, 0.0),
            egui::Align2::LEFT_CENTER,
            icon,
            egui::FontId::proportional(14.5),
            icon_color,
        );
        painter.text(
            center + egui::vec2(40.0, 0.0),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(14.0),
            text_color,
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn error_label(ui: &mut egui::Ui, error: Option<&str>) {
    if let Some(err) = error {
        ui.add_space(6.0);
        ui.colored_label(theme::DANGER, err);
    }
}

/// The log files the running session writes to.
fn log_files_ui(ui: &mut egui::Ui, paths: &[PathBuf]) {
    if paths.is_empty() {
        return;
    }
    ui.add_space(10.0);
    ui.label(if paths.len() == 1 {
        "Log file:"
    } else {
        "Log files:"
    });
    for path in paths {
        ui.monospace(path.display().to_string());
    }
}

/// Read-only, selectable raw output of a system tool.
fn raw_output(ui: &mut egui::Ui, text: &str) {
    let mut text = text;
    ui.add(
        egui::TextEdit::multiline(&mut text)
            .margin(theme::TEXT_EDIT_MARGIN)
            .font(egui::TextStyle::Monospace)
            .desired_width(f32::INFINITY),
    );
}

fn loss_color(loss: f64) -> egui::Color32 {
    if loss > 5.0 {
        theme::DANGER
    } else if loss > 0.0 {
        theme::WARN
    } else {
        theme::OK
    }
}

fn status_label(ui: &mut egui::Ui, status: &str) {
    if status.starts_with("ERROR") {
        ui.colored_label(theme::DANGER, status);
    } else if status == "TIMEOUT" || status == "TOO BIG" {
        ui.colored_label(theme::WARN, status);
    } else {
        ui.label(status);
    }
}

fn fmt_ms(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
}

fn fmt_ms_opt(d: Option<Duration>) -> String {
    d.map(fmt_ms).unwrap_or_else(|| "—".to_string())
}

fn fmt_mmss(seconds: f64) -> String {
    let s = seconds.max(0.0) as u64;
    format!("{}:{:02}", s / 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_count_as_sent_only_when_a_probe_left() {
        let mut stats = Stats::default();
        stats.record_setup_error("DNS resolution failed");
        assert_eq!(stats.sent, 0);
        stats.record_error("send failed");
        assert_eq!(stats.sent, 1);
        assert_eq!(stats.loss_pct(), 100.0);
    }

    #[test]
    fn too_big_is_not_packet_loss() {
        let mut stats = Stats::default();
        stats.record_ok(Duration::from_millis(10), None);
        stats.record_too_big();
        stats.record_too_big();
        stats.record_timeout();
        assert_eq!(stats.sent, 4);
        assert_eq!(stats.too_big, 2);
        assert_eq!(stats.loss_pct(), 25.0);
    }

    #[test]
    fn a_missing_source_interface_is_an_error_not_another_interface() {
        let ifaces = vec![IfaceChoice {
            label: "eth1 (10.0.0.2)".to_string(),
            source: util::IfaceSource {
                name: "eth1".to_string(),
                index: 3,
                addrs: vec!["10.0.0.2".parse().unwrap()],
            },
        }];
        let mut src = SourceUi {
            sel: SourceSel::Iface("eth0".to_string()),
            custom_ip: String::new(),
        };
        assert!(src.config(&ifaces).is_err());
        src.sel = SourceSel::Iface("eth1".to_string());
        let cfg = src.config(&ifaces).unwrap();
        assert_eq!(cfg.iface.unwrap().name, "eth1");
    }
}
