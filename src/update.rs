//! Update check and self-update from the GitHub releases. Nothing runs on
//! its own: both start from a button in Settings.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_PAGE: &str = "https://github.com/SnoxV2/RustyTools/releases";
const LATEST: &str = "https://api.github.com/repos/SnoxV2/RustyTools/releases/latest";

/// The release zip of this system, by the end of its name (see release.yml).
#[cfg(windows)]
const ASSET_SUFFIX: Option<&str> = Some("-windows-x86_64.zip");
#[cfg(target_os = "macos")]
const ASSET_SUFFIX: Option<&str> = Some("-macos-universal.zip");
#[cfg(not(any(windows, target_os = "macos")))]
const ASSET_SUFFIX: Option<&str> = None;

/// The program inside the zip. Windows and macOS (APFS by default) paths
/// ignore case: the updater of 1.5.0, which looks for rustytools.exe or
/// rustytools, still finds it.
#[cfg(windows)]
const BIN_NAME: &str = "RustyTools.exe";
#[cfg(not(windows))]
const BIN_NAME: &str = "RustyTools";

pub struct Asset {
    name: String,
    url: String,
    size: u64,
    /// Hex SHA-256 that GitHub computed when the file was uploaded.
    sha256: String,
}

pub struct Release {
    /// "1.5.0".
    pub version: String,
    pub notes: String,
    pub page: String,
    /// None: no build for this system, or GitHub gave no checksum for it.
    pub asset: Option<Asset>,
}

impl Release {
    pub fn is_newer(&self) -> bool {
        is_newer(&self.version, CURRENT)
    }
}

pub enum UpdateEvent {
    Checked(Result<Release, String>),
    /// The path of the new program, to restart.
    Installed(Result<PathBuf, String>),
}

fn agent() -> ureq::Agent {
    let timeout = Some(Duration::from_secs(15));
    ureq::Agent::config_builder()
        .timeout_connect(timeout)
        .timeout_recv_response(timeout)
        .timeout_per_read(timeout)
        .user_agent(concat!("RustyTools/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn http_error(e: ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(403 | 429) => {
            "GitHub refused: too many checks from this address, try again in an hour".to_string()
        }
        ureq::Error::StatusCode(404) => "no release published yet".to_string(),
        e => e.to_string(),
    }
}

pub fn check() -> Result<Release, String> {
    let body = agent()
        .get(LATEST)
        .header("Accept", "application/vnd.github+json")
        .call()
        .and_then(|mut r| r.body_mut().read_to_string())
        .map_err(http_error)?;
    let v: Value =
        serde_json::from_str(&body).map_err(|_| "unexpected answer from GitHub".to_string())?;
    parse_release(&v, ASSET_SUFFIX)
}

fn parse_release(v: &Value, suffix: Option<&str>) -> Result<Release, String> {
    let tag = v["tag_name"]
        .as_str()
        .ok_or("unexpected answer from GitHub")?;
    let asset = suffix.and_then(|suffix| {
        let a = v["assets"]
            .as_array()?
            .iter()
            .find(|a| a["name"].as_str().is_some_and(|n| n.ends_with(suffix)))?;
        Some(Asset {
            name: a["name"].as_str()?.to_string(),
            url: a["browser_download_url"].as_str()?.to_string(),
            size: a["size"].as_u64()?,
            sha256: a["digest"].as_str()?.strip_prefix("sha256:")?.to_string(),
        })
    });
    Ok(Release {
        version: tag.trim_start_matches('v').to_string(),
        // Shown as plain text: without the Markdown marks.
        notes: v["body"]
            .as_str()
            .unwrap_or("")
            .replace("## ", "")
            .replace("**", "")
            .trim()
            .to_string(),
        page: v["html_url"].as_str().unwrap_or(RELEASES_PAGE).to_string(),
        asset,
    })
}

/// "1.10.0" > "1.9.2". Anything that is not three numbers is never newer.
fn is_newer(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> Option<(u32, u32, u32)> {
        let mut parts = s.trim_start_matches('v').split('.').map(|p| p.parse().ok());
        let version = (parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    };
    matches!((parse(latest), parse(current)), (Some(l), Some(c)) if l > c)
}

/// Downloads `asset`, checks it, and puts its program in place of the one
/// running. Returns the program to start.
pub fn install(asset: &Asset) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    install_to(asset, &exe)?;
    Ok(exe)
}

fn install_to(asset: &Asset, exe: &Path) -> Result<(), String> {
    let bytes = download(asset)?;
    let work = std::env::temp_dir().join(format!("rustytools-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let result = (|| {
        fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
        let zip = work.join(&asset.name);
        fs::write(&zip, &bytes).map_err(|e| format!("cannot write {}: {e}", zip.display()))?;
        unzip(&zip, &work)?;
        let new_bin = work.join(BIN_NAME);
        if !new_bin.is_file() {
            return Err(format!("{} has no {BIN_NAME} inside", asset.name));
        }
        replace(exe, &new_bin)
    })();
    let _ = fs::remove_dir_all(&work);
    result
}

fn download(asset: &Asset) -> Result<Vec<u8>, String> {
    let bytes = agent()
        .get(&asset.url)
        .call()
        .and_then(|mut r| {
            r.body_mut()
                .with_config()
                .limit(200 * 1024 * 1024)
                .read_to_vec()
        })
        .map_err(http_error)?;
    if bytes.len() as u64 != asset.size {
        return Err("the download is incomplete".to_string());
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if !hex.eq_ignore_ascii_case(&asset.sha256) {
        return Err(
            "the download does not match the checksum GitHub publishes: nothing was installed"
                .to_string(),
        );
    }
    Ok(bytes)
}

/// Windows' own tar (bsdtar, since Windows 10 1803) reads zip files. By full
/// path: Git's GNU tar, often first in PATH, does not.
#[cfg(windows)]
fn unzip(zip: &Path, dir: &Path) -> Result<(), String> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let tar = Path::new(&root).join("System32").join("tar.exe");
    let mut cmd = crate::util::os_command(&tar.to_string_lossy());
    run(cmd.arg("-xf").arg(zip).arg("-C").arg(dir))
}

#[cfg(target_os = "macos")]
fn unzip(zip: &Path, dir: &Path) -> Result<(), String> {
    run(crate::util::os_command("ditto")
        .args(["-x", "-k"])
        .arg(zip)
        .arg(dir))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn unzip(_zip: &Path, _dir: &Path) -> Result<(), String> {
    Err("no ready-made build for this system".to_string())
}

#[cfg(any(windows, target_os = "macos"))]
fn run(cmd: &mut std::process::Command) -> Result<(), String> {
    let out = cmd
        .output()
        .map_err(|e| format!("cannot extract the download: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = crate::util::decode_console(&out.stderr);
        Err(format!("cannot extract the download: {}", err.trim()))
    }
}

/// Where the replaced program waits to be deleted (Windows cannot delete a
/// running program, but can rename it).
fn old_path(exe: &Path) -> PathBuf {
    exe.with_extension("old")
}

/// Startup: deletes the program an update replaced.
pub fn remove_previous() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = fs::remove_file(old_path(&exe));
    }
}

/// Copies the new program next to `exe` first (same disk, so the renames
/// below are instant and a failed copy leaves `exe` untouched), then swaps.
fn replace(exe: &Path, new_bin: &Path) -> Result<(), String> {
    let staged = exe.with_extension("new");
    let no_access = |e: std::io::Error| {
        format!(
            "cannot write in {}: {e}. Download the update by hand instead.",
            exe.parent().unwrap_or(exe).display()
        )
    };
    if let Err(e) = fs::copy(new_bin, &staged) {
        let _ = fs::remove_file(&staged);
        return Err(no_access(e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).map_err(no_access)?;
        // Atomic: the running program keeps its file until it exits.
        fs::rename(&staged, exe).map_err(no_access)
    }
    #[cfg(not(unix))]
    {
        let old = old_path(exe);
        let _ = fs::remove_file(&old);
        if let Err(e) = fs::rename(exe, &old) {
            let _ = fs::remove_file(&staged);
            return Err(no_access(e));
        }
        if let Err(e) = fs::rename(&staged, exe) {
            // Put the running program back where it was.
            let _ = fs::rename(&old, exe);
            let _ = fs::remove_file(&staged);
            return Err(no_access(e));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(is_newer("1.5.0", "1.4.0"));
        assert!(is_newer("v1.10.0", "1.9.2"));
        assert!(is_newer("2.0.0", "1.99.99"));
        assert!(!is_newer("1.4.0", "1.4.0"));
        assert!(!is_newer("1.3.9", "1.4.0"));
        assert!(!is_newer("1.5.0-beta", "1.4.0"));
        assert!(!is_newer("1.5", "1.4.0"));
        assert!(!is_newer("1.5.0.1", "1.4.0"));
    }

    #[test]
    fn github_release_is_parsed() {
        let v: Value = serde_json::from_str(
            r#"{"tag_name":"v1.5.0","body":"New:\n- x\n","html_url":"https://example/v1.5.0",
                "assets":[
                  {"name":"rustytools-v1.5.0-macos-universal.zip","size":10,
                   "browser_download_url":"https://example/mac.zip","digest":"sha256:aa"},
                  {"name":"rustytools-v1.5.0-windows-x86_64.zip","size":20,
                   "browser_download_url":"https://example/win.zip","digest":"sha256:bb"}]}"#,
        )
        .unwrap();
        let r = parse_release(&v, Some("-windows-x86_64.zip")).unwrap();
        assert_eq!(r.version, "1.5.0");
        assert_eq!(r.notes, "New:\n- x");
        let a = r.asset.unwrap();
        assert_eq!(
            (a.url.as_str(), a.size, a.sha256.as_str()),
            ("https://example/win.zip", 20, "bb")
        );
        // No build for this system: check only.
        assert!(parse_release(&v, None).unwrap().asset.is_none());
        let md = serde_json::json!({"tag_name": "v2.0.0", "body": "## New\n- **Home**: x"});
        assert_eq!(parse_release(&md, None).unwrap().notes, "New\n- Home: x");
        assert!(parse_release(&serde_json::json!({"message": "Not Found"}), None).is_err());
    }

    #[test]
    fn a_failed_swap_leaves_the_program_in_place() {
        let dir = std::env::temp_dir().join(format!("rustytools_swap_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(BIN_NAME);
        fs::write(&exe, "old").unwrap();
        // The new program is missing: the copy fails before anything moves.
        assert!(replace(&exe, &dir.join("missing")).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
        assert!(!exe.with_extension("new").exists());

        let new_bin = dir.join("new_bin");
        fs::write(&new_bin, "new").unwrap();
        replace(&exe, &new_bin).unwrap();
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Windows cannot overwrite a running program: the swap renames it.
    #[cfg(windows)]
    #[test]
    fn a_running_program_is_replaced() {
        let dir = std::env::temp_dir().join(format!("rustytools_running_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(BIN_NAME);
        let root = std::env::var("SystemRoot").unwrap();
        fs::copy(Path::new(&root).join(r"System32\PING.EXE"), &exe).unwrap();
        let mut running = std::process::Command::new(&exe)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let new_bin = dir.join("new_bin");
        fs::write(&new_bin, "new").unwrap();
        let swapped = replace(&exe, &new_bin);
        let _ = running.kill();
        let _ = running.wait();
        swapped.unwrap();
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        assert!(old_path(&exe).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Installs the latest release over a dummy file:
    /// `cargo test -- --ignored real_update --nocapture`
    #[test]
    #[ignore = "needs Internet access"]
    fn real_update() {
        let release = check().expect("latest release");
        eprintln!("latest: {} newer={}", release.version, release.is_newer());
        let Some(asset) = &release.asset else {
            eprintln!("no build for this system");
            return;
        };
        let dir = std::env::temp_dir().join(format!("rustytools_update_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(BIN_NAME);
        fs::write(&exe, "dummy").unwrap();
        install_to(asset, &exe).expect("install");
        let installed = fs::read(&exe).unwrap();
        eprintln!("installed {} bytes", installed.len());
        assert!(installed.len() > 1_000_000);
        fs::remove_dir_all(&dir).unwrap();
    }
}
