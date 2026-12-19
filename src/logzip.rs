//! Log export to a zip, and reading such a zip back in the Console.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::settings::AppConfig;
use crate::util;

const STATION_FILE: &str = "station.json";
/// Imported zips come from another PC: never inflate more than this.
const MAX_UNZIPPED: u64 = 2 << 30;

/// Who wrote the logs of a zip. Old logs have no UTC offset in their
/// timestamps: `utc_offset` is how the Console reads them.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct StationInfo {
    pub id: String,
    pub hostname: String,
    pub os: String,
    /// "+01:00" at export time.
    pub utc_offset: String,
    pub version: String,
    /// RFC 3339, UTC.
    pub exported_utc: String,
}

impl StationInfo {
    pub fn this_pc(cfg: &AppConfig) -> StationInfo {
        StationInfo {
            id: cfg.station_name(),
            hostname: gethostname::gethostname().to_string_lossy().into_owned(),
            os: std::env::consts::OS.to_string(),
            utc_offset: chrono::Local::now().format("%:z").to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            exported_utc: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    }
}

/// `rustytools-logs-Salon-20261206T1530Z.zip`
pub fn default_file_name(station: &StationInfo, now: chrono::DateTime<chrono::Utc>) -> String {
    format!(
        "rustytools-logs-{}-{}.zip",
        util::sanitize_filename(&station.id),
        now.format("%Y%m%dT%H%MZ")
    )
}

/// Writes every log file RustyTools wrote under `log_dir` to `dest`, at
/// `<subfolder>/<file name>`, plus `station.json`. Returns the number of
/// log files.
pub fn export_zip(log_dir: &str, dest: &Path, station: &StationInfo) -> Result<usize, String> {
    let files = util::log_files(log_dir);
    let out = std::fs::File::create(dest)
        .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    let mut zip = zip::ZipWriter::new(out);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let err = |e: &dyn std::fmt::Display| format!("cannot write {}: {e}", dest.display());
    let json = serde_json::to_vec_pretty(station).map_err(|e| err(&e))?;
    zip.start_file(STATION_FILE, options).map_err(|e| err(&e))?;
    zip.write_all(&json).map_err(|e| err(&e))?;
    for (sub, path) in &files {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let content =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        zip.start_file(format!("{sub}/{name}"), options)
            .map_err(|e| err(&e))?;
        zip.write_all(&content).map_err(|e| err(&e))?;
    }
    zip.finish().map_err(|e| err(&e))?;
    Ok(files.len())
}

/// A zip exported by RustyTools, read in memory.
#[derive(Debug)]
pub struct ImportedZip {
    pub station: StationInfo,
    /// (subfolder, file name, content)
    pub files: Vec<(String, String, String)>,
    /// SHA-256 of the zip: the same zip is not loaded twice.
    pub digest: [u8; 32],
}

pub fn read_zip(path: &Path) -> Result<ImportedZip, String> {
    read_zip_capped(path, MAX_UNZIPPED)
}

/// Reads only `station.json` and `<known subfolder>/<our log name>`
/// entries; everything else is skipped. Nothing is written to disk.
fn read_zip_capped(path: &Path, cap: u64) -> Result<ImportedZip, String> {
    let too_large = || {
        format!(
            "{} is too large (over {} MB unzipped)",
            path.display(),
            cap >> 20
        )
    };
    // Checked before reading: a big backup zip picked by mistake must not
    // be loaded into memory first.
    let size = std::fs::metadata(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .len();
    if size > cap {
        return Err(too_large());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("{} is not a valid zip: {e}", path.display()))?;
    let mut left = cap;
    let mut station = None;
    let mut files = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("{} is damaged: {e}", path.display()))?;
        // A name that is not UTF-8 is none of ours.
        let Ok(name) = entry.name().map(|n| n.to_string()) else {
            continue;
        };
        let wanted = match name.split('/').collect::<Vec<_>>()[..] {
            [STATION_FILE] => Some(None),
            [sub, file] if util::is_our_log(sub, file) => {
                Some(Some((sub.to_string(), file.to_string())))
            }
            _ => None,
        };
        let Some(log) = wanted else { continue };
        // Counts what really inflates: declared sizes can lie.
        let mut content = Vec::new();
        (&mut entry)
            .take(left + 1)
            .read_to_end(&mut content)
            .map_err(|e| format!("{} is damaged: {e}", path.display()))?;
        if content.len() as u64 > left {
            return Err(too_large());
        }
        left -= content.len() as u64;
        match log {
            None => station = Some(content),
            Some((sub, file)) => {
                // Valid UTF-8 is kept as is, without a copy.
                let text = String::from_utf8(content)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                files.push((sub, file, text))
            }
        }
    }
    let station: StationInfo = station
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or_else(|| {
            format!(
                "{} is not a RustyTools export (no station.json)",
                path.display()
            )
        })?;
    // Old logs without offset are read with it: a wrong one would shift them silently.
    if station.utc_offset.parse::<chrono::FixedOffset>().is_err() {
        return Err(format!(
            "{} has no valid UTC offset in station.json ({:?})",
            path.display(),
            station.utc_offset
        ));
    }
    Ok(ImportedZip {
        station,
        files,
        digest,
    })
}

/// Where imported PCs' zips are kept: `<log folder>/imports`.
pub fn imports_dir(log_dir: &str) -> PathBuf {
    let base = if log_dir.trim().is_empty() {
        "logs"
    } else {
        log_dir.trim()
    };
    Path::new(base).join(util::IMPORTS)
}

fn sha256_file(path: &Path) -> Option<[u8; 32]> {
    let bytes = std::fs::read(path).ok()?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
    Some(digest)
}

/// The zips in the imports folder, by name.
fn import_files(log_dir: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(imports_dir(log_dir)) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("zip")))
        .collect();
    files.sort();
    files
}

/// Checks `src` and copies it to the imports folder, where it is loaded
/// again at every start. Returns the station it holds.
pub fn store_import(src: &Path, log_dir: &str, me: &StationInfo) -> Result<StationInfo, String> {
    let zip = read_zip(src)?;
    if zip.station.id == me.id && zip.station.hostname == me.hostname {
        return Err("This zip is this PC's own export: its logs are already here.".to_string());
    }
    if import_files(log_dir)
        .iter()
        .any(|p| sha256_file(p) == Some(zip.digest))
    {
        return Err(format!("{} is already imported.", src.display()));
    }
    let dir = imports_dir(log_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let hex: String = zip.digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    let dest = dir.join(format!(
        "import_{}_{}_{hex}.zip",
        util::sanitize_filename(&zip.station.id),
        util::sanitize_filename(&zip.station.hostname)
    ));
    std::fs::copy(src, &dest).map_err(|e| format!("cannot copy to {}: {e}", dest.display()))?;
    Ok(zip.station)
}

/// Every zip of the imports folder, and why the unreadable ones were skipped.
pub fn load_imports(log_dir: &str) -> (Vec<ImportedZip>, Vec<String>) {
    let mut zips = Vec::new();
    let mut errors = Vec::new();
    for path in import_files(log_dir) {
        match read_zip(&path) {
            Ok(zip) => zips.push(zip),
            Err(e) => errors.push(e),
        }
    }
    (zips, errors)
}

/// Only `station.json`, without inflating the logs.
fn read_station(path: &Path) -> Option<StationInfo> {
    let file = std::fs::File::open(path).ok()?;
    let mut archive = zip::ZipArchive::new(file).ok()?;
    let entry = archive.by_name(STATION_FILE).ok()?;
    let mut json = Vec::new();
    entry.take(1 << 20).read_to_end(&mut json).ok()?;
    serde_json::from_slice(&json).ok()
}

/// Deletes the imported zips of one PC. Returns how many.
pub fn remove_import(log_dir: &str, id: &str, hostname: &str) -> Result<usize, String> {
    let mut removed = 0;
    for path in import_files(log_dir) {
        if read_station(&path).is_some_and(|s| s.id == id && s.hostname == hostname) {
            std::fs::remove_file(&path)
                .map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rt_logzip_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn station() -> StationInfo {
        StationInfo {
            id: "Salon".into(),
            hostname: "PC-SALON".into(),
            os: "windows".into(),
            utc_offset: "+01:00".into(),
            version: "1.6.0".into(),
            exported_utc: "2026-12-06T15:30:00Z".into(),
        }
    }

    /// A zip holding `entries` (name, content).
    fn zip_of(path: &Path, entries: &[(&str, &[u8])]) {
        let mut w = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
        for (name, content) in entries {
            w.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(content).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn export_then_import_round_trips() {
        let dir = temp("roundtrip");
        let logs = dir.join("logs");
        for (sub, name, content) in [
            ("ping", "ping_x.csv", "timestamp;target\n"),
            ("dns", "dnsmon_y.csv", "timestamp;server\n"),
            ("ping", "notes.txt", "not ours"),
        ] {
            std::fs::create_dir_all(logs.join(sub)).unwrap();
            std::fs::write(logs.join(sub).join(name), content).unwrap();
        }
        let zip_path = dir.join("out.zip");
        let n = export_zip(logs.to_str().unwrap(), &zip_path, &station()).unwrap();
        assert_eq!(n, 2);
        let back = read_zip(&zip_path).unwrap();
        assert_eq!(back.station.id, "Salon");
        assert_eq!(back.files.len(), 2, "notes.txt is not exported");
        assert!(back
            .files
            .iter()
            .any(|(s, n, c)| s == "ping" && n == "ping_x.csv" && c.starts_with("timestamp;")));
        assert_eq!(read_zip(&zip_path).unwrap().digest, back.digest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_or_broken_zips_are_refused() {
        let dir = temp("refused");
        let no_station = dir.join("a.zip");
        zip_of(&no_station, &[("ping/ping_x.csv", b"x")]);
        assert!(read_zip(&no_station)
            .unwrap_err()
            .contains("not a RustyTools export"));

        let garbage = dir.join("b.zip");
        std::fs::write(&garbage, b"this is not a zip").unwrap();
        assert!(read_zip(&garbage).is_err());

        let big = dir.join("c.zip");
        let json = serde_json::to_vec(&station()).unwrap();
        zip_of(
            &big,
            &[
                ("station.json", &json),
                ("ping/ping_x.csv", &vec![b'0'; 2 << 20]),
            ],
        );
        assert!(read_zip_capped(&big, 1 << 20)
            .unwrap_err()
            .contains("too large"));
        assert!(read_zip_capped(&big, 4 << 20).is_ok());

        let odd = dir.join("e.zip");
        let mut bad = station();
        bad.utc_offset = "Paris".into();
        zip_of(
            &odd,
            &[("station.json", &serde_json::to_vec(&bad).unwrap())],
        );
        assert!(read_zip(&odd).unwrap_err().contains("UTC offset"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entries_outside_our_log_names_are_ignored() {
        let dir = temp("ignored");
        let path = dir.join("d.zip");
        let json = serde_json::to_vec(&station()).unwrap();
        zip_of(
            &path,
            &[
                ("station.json", &json),
                ("../ping/ping_x.csv", b"x"),
                ("ping/sub/ping_x.csv", b"x"),
                ("evil/ping_x.csv", b"x"),
                ("ping/ping_ok.csv", b"ok"),
            ],
        );
        let back = read_zip(&path).unwrap();
        assert_eq!(
            back.files,
            vec![("ping".into(), "ping_ok.csv".into(), "ok".into())]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn imports_are_kept_in_the_log_folder() {
        let dir = temp("imports");
        let logs = dir.join("logs");
        let logs = logs.to_str().unwrap();
        let json = |id: &str, host: &str| {
            let mut s = station();
            s.id = id.into();
            s.hostname = host.into();
            serde_json::to_vec(&s).unwrap()
        };
        let bureau = dir.join("bureau.zip");
        zip_of(
            &bureau,
            &[
                ("station.json", &json("Bureau", "PC-B")),
                ("ping/ping_a.csv", b"x"),
            ],
        );
        let me = StationInfo {
            id: "Salon".into(),
            hostname: "PC-SALON".into(),
            ..station()
        };

        assert_eq!(store_import(&bureau, logs, &me).unwrap().id, "Bureau");
        assert!(store_import(&bureau, logs, &me)
            .unwrap_err()
            .contains("already imported"));
        let own = dir.join("own.zip");
        zip_of(&own, &[("station.json", &json("Salon", "PC-SALON"))]);
        assert!(store_import(&own, logs, &me)
            .unwrap_err()
            .contains("own export"));

        // A zip dropped in the folder by hand is loaded too.
        let site = dir.join("site.zip");
        zip_of(&site, &[("station.json", &json("Site-B", "PC-S"))]);
        std::fs::copy(&site, imports_dir(logs).join("from-mail.zip")).unwrap();
        let (zips, errors) = load_imports(logs);
        let mut ids: Vec<&str> = zips.iter().map(|z| z.station.id.as_str()).collect();
        ids.sort();
        assert_eq!((ids, errors.len()), (vec!["Bureau", "Site-B"], 0));

        assert_eq!(remove_import(logs, "Bureau", "PC-B").unwrap(), 1);
        assert_eq!(load_imports(logs).0.len(), 1);

        // Deleting every log removes the imports RustyTools wrote, not the others.
        store_import(&bureau, logs, &me).unwrap();
        crate::util::delete_log_dir(logs).unwrap();
        let left: Vec<String> = std::fs::read_dir(imports_dir(logs))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["from-mail.zip"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_zip_in_the_folder_is_reported_not_fatal() {
        let dir = temp("imports_bad");
        let logs = dir.join("logs");
        let logs = logs.to_str().unwrap();
        std::fs::create_dir_all(imports_dir(logs)).unwrap();
        std::fs::write(imports_dir(logs).join("broken.zip"), b"not a zip").unwrap();
        let (zips, errors) = load_imports(logs);
        assert_eq!((zips.len(), errors.len()), (0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_name_is_safe_and_utc() {
        let t = chrono::Utc
            .with_ymd_and_hms(2026, 12, 6, 15, 30, 0)
            .unwrap();
        let s = StationInfo {
            id: "PC/Salon".into(),
            ..station()
        };
        assert_eq!(
            default_file_name(&s, t),
            "rustytools-logs-PC_Salon-20261206T1530Z.zip"
        );
    }
}
