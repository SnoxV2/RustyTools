use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Global application settings, persisted as JSON in the platform config
/// directory so they survive application restarts.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct AppConfig {
    /// Names this PC in log exports and in the Console; empty = hostname.
    pub station_id: String,
    pub log_dir: String,
    pub ping_interval_s: f32,
    pub ping_timeout_s: f32,
    pub ping_size: u16,
    pub ping_dont_fragment: bool,
    pub trace_max_hops: u8,
    pub trace_interval_s: f32,
    pub trace_timeout_s: f32,
    pub trace_resolve_names: bool,
    pub dns_use_system: bool,
    pub dns_custom_servers: String,
    pub dns_record_type: String,
    pub dns_monitor_interval_s: f32,
    pub mtu_target: String,
    pub mtu_max: u16,
    pub mtu_attempts: u8,
    pub mtu_timeout_s: f32,
    /// "" = Auto, a `speedtest::FR_SERVERS` host, or "custom".
    pub speed_server: String,
    /// The custom iperf3 server (`host[:port]`).
    pub speed_iperf_server: String,
    pub speed_streams: u8,
    /// Per direction.
    pub speed_duration_s: u8,
    pub speed_udp: bool,
    /// UDP target rate, Mbit/s.
    pub speed_udp_mbps: u32,
    /// Download and upload at the same time.
    pub speed_bidir: bool,
    /// Server mode.
    pub speed_server_port: u16,
    /// Console: load this PC's own logs too (off: only imported PCs).
    pub console_include_local: bool,
    /// Console: problems closer than this are one incident.
    pub console_window_s: f32,
    /// Console: a latency spike is above this x the median of the minute before...
    pub console_spike_factor: f32,
    /// ...and at least this many ms above it.
    pub console_spike_min_ms: f32,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            station_id: String::new(),
            log_dir: default_log_dir(),
            ping_interval_s: 1.0,
            ping_timeout_s: 2.0,
            ping_size: 32,
            ping_dont_fragment: false,
            trace_max_hops: 30,
            trace_interval_s: 1.0,
            trace_timeout_s: 1.0,
            trace_resolve_names: false,
            dns_use_system: true,
            // One public resolver to compare with the system DNS (which
            // often already is 1.1.1.1 or the router).
            dns_custom_servers: "8.8.8.8".to_string(),
            dns_record_type: "A".to_string(),
            dns_monitor_interval_s: 5.0,
            mtu_target: "1.1.1.1".to_string(),
            mtu_max: 1500,
            mtu_attempts: 3,
            mtu_timeout_s: 1.0,
            speed_server: String::new(),
            speed_iperf_server: String::new(),
            speed_streams: 4,
            speed_duration_s: 10,
            speed_udp: false,
            speed_udp_mbps: 100,
            speed_bidir: false,
            speed_server_port: crate::speedtest::IPERF_PORT,
            console_include_local: false,
            console_window_s: 2.0,
            console_spike_factor: 3.0,
            console_spike_min_ms: 50.0,
        }
    }
}

/// Where each system keeps application logs (#25). Configs saved before
/// keep their Documents/RustyTools/logs until their config file is deleted.
fn default_log_dir() -> String {
    let dirs = directories::BaseDirs::new();
    #[cfg(windows)]
    let dir = dirs.map(|d| d.data_local_dir().join("RustyTools").join("logs"));
    #[cfg(target_os = "macos")]
    let dir = dirs.map(|d| d.home_dir().join("Library").join("Logs").join("RustyTools"));
    #[cfg(not(any(windows, target_os = "macos")))]
    let dir = dirs.map(|d| {
        let state = d.state_dir().map(Path::to_path_buf);
        state
            .unwrap_or_else(|| d.home_dir().join(".local").join("state"))
            .join("rustytools")
    });
    dir.unwrap_or_else(|| PathBuf::from("logs"))
        .to_string_lossy()
        .into_owned()
}

pub fn config_path() -> PathBuf {
    directories::ProjectDirs::from("com", "RustyTools", "RustyTools")
        .map(|d| d.config_dir().join("config.json"))
        .unwrap_or_else(|| PathBuf::from("rustytools-config.json"))
}

/// Where an unreadable config file is kept (`config.json.bak`), and where a
/// save is written before it replaces the config (`config.json.tmp`).
fn sibling(path: &Path, ext: &str) -> PathBuf {
    path.with_extension(format!("json.{ext}"))
}

impl AppConfig {
    pub fn station_name(&self) -> String {
        match self.station_id.trim() {
            "" => gethostname::gethostname().to_string_lossy().into_owned(),
            id => id.to_string(),
        }
    }

    pub fn load() -> Self {
        Self::load_from(&config_path())
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_to(&config_path())
    }

    fn load_from(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_else(|_| {
            // Keep the unreadable file: the next save would overwrite it.
            let _ = std::fs::rename(path, sibling(path, "bak"));
            Self::default()
        })
    }

    fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create config directory: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        // Write then rename: a crash mid-write leaves the old config intact.
        let tmp = sibling(path, "tmp");
        std::fs::write(&tmp, json)
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("failed to write {}: {e}", path.display()))
    }
}

/// Removes what the application wrote on this machine: the log subfolders
/// and the config file. Everything is deleted by exact name or with a
/// non-recursive `remove_dir`, so a file we did not create is never touched.
pub fn remove_traces(log_dir: &str) -> Result<(), String> {
    crate::util::delete_log_dir(log_dir)?;
    // Default folders sit in a RustyTools folder (now AppData/Local, before
    // Documents): drop it too once empty. A custom folder's parent is not ours.
    if let Some(parent) = Path::new(log_dir.trim()).parent() {
        remove_empty_app_dirs(parent);
    }

    let path = config_path();
    for file in [path.clone(), sibling(&path, "bak"), sibling(&path, "tmp")] {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot delete {}: {e}", file.display())),
        }
    }
    if let Some(dir) = path.parent() {
        remove_empty_app_dirs(dir);
    }
    Ok(())
}

/// Removes `dir` and then its parents, as long as each one is empty and is
/// named after the application (Windows nests RustyTools/RustyTools/config).
/// Stops at the first folder that is not ours, e.g. AppData/Roaming.
fn remove_empty_app_dirs(dir: &Path) {
    let ours = |p: &Path| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().to_lowercase().contains("rustytools"))
    };
    // The config folder itself is ours even when it is just called "config".
    let mut current = Some(dir).filter(|d| ours(d) || d.parent().is_some_and(ours));
    while let Some(d) = current {
        if std::fs::remove_dir(d).is_err() {
            break; // not empty (or already gone): leave everything above alone
        }
        current = d.parent().filter(|p| ours(p));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn station_name_defaults_to_the_hostname() {
        let mut cfg = AppConfig::default();
        assert_eq!(
            cfg.station_name(),
            gethostname::gethostname().to_string_lossy()
        );
        cfg.station_id = "  Salon ".into();
        assert_eq!(cfg.station_name(), "Salon");
    }

    #[test]
    fn an_unreadable_config_is_kept_aside_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("rt_cfg_load_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");

        // Saved settings come back as they were.
        let cfg = AppConfig {
            mtu_target: "9.9.9.9".to_string(),
            ..Default::default()
        };
        cfg.save_to(&path).unwrap();
        assert_eq!(AppConfig::load_from(&path).mtu_target, "9.9.9.9");
        assert!(!sibling(&path, "tmp").exists());

        // A broken file gives the defaults, and the file is kept as .bak.
        std::fs::write(&path, "{ \"mtu_target\": \"9.9.9.9\", oops").unwrap();
        assert_eq!(
            AppConfig::load_from(&path).mtu_target,
            AppConfig::default().mtu_target
        );
        let kept = std::fs::read_to_string(sibling(&path, "bak")).unwrap();
        assert!(kept.contains("oops"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn old_configs_get_speedtest_defaults() {
        // v1.3.0 saved a `speed_method` field: it must not make the file unreadable.
        let cfg: AppConfig = serde_json::from_str(r#"{"speed_method": "cloudflare"}"#).unwrap();
        assert_eq!(cfg.speed_server, "");
        assert_eq!(cfg.speed_iperf_server, "");
        assert_eq!(cfg.speed_streams, 4);
        assert_eq!(cfg.speed_duration_s, 10);
    }

    #[test]
    fn only_empty_app_folders_are_removed() {
        let root = std::env::temp_dir().join(format!("rt_cfg_test_{}", std::process::id()));
        let config = root.join("RustyTools").join("RustyTools").join("config");
        std::fs::create_dir_all(&config).unwrap();

        // A foreign file in the middle folder stops the cleanup there.
        let foreign = root.join("RustyTools").join("notes.txt");
        std::fs::write(&foreign, "mine").unwrap();
        remove_empty_app_dirs(&config);
        assert!(!root.join("RustyTools").join("RustyTools").exists());
        assert!(foreign.exists());

        // Once empty, the app folders go, but never the folder above them.
        std::fs::remove_file(&foreign).unwrap();
        std::fs::create_dir_all(&config).unwrap();
        remove_empty_app_dirs(&config);
        assert!(!root.join("RustyTools").exists());
        assert!(root.exists(), "a folder that is not ours was removed");

        // A folder unrelated to the app is never touched, even when empty.
        let other = root.join("other");
        std::fs::create_dir_all(&other).unwrap();
        remove_empty_app_dirs(&other);
        assert!(other.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
