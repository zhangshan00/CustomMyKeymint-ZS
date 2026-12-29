use std::{
    ffi::CString,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use kmr_common::{
    consts::{KEYSTORE_GID, KEYSTORE_UID},
    crypto::Sha256,
    runtime::fs::atomic_replace_preserving_metadata,
};
use kmr_crypto_boring::sha256::BoringSha256;
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use ureq::http::Uri;

use crate::{
    keybox, root_path, security_patch,
    webui_http::{self, DownloadPolicy},
};

const CONFIG_PATH: &str = root_path!("data/keybox_updater.toml");
const STATE_PATH: &str = root_path!("data/keybox_update_state.json");
const BACKUP_DIR: &str = root_path!("data/keybox_backups");
const MAX_CONFIG_BYTES: u64 = 8 * 1024;
const MAX_STATE_BYTES: u64 = 8 * 1024;
const MAX_KEYBOX_LIST_BYTES: usize = 256 * 1024;
const MAX_DOWNLOAD_RESPONSE_BYTES: usize = 8 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_DELAY: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_secs(60);
const FAILURE_RETRY_SECONDS: u64 = 60 * 60;
const MAX_ERROR_CHARS: usize = 240;

const DEFAULT_CONFIG: &str = r#"# Private TAKR-compatible test-keybox updater.
# Point base_url at a repository that serves only your own generated test keyboxes.
enabled = false
base_url = "https://keybox.example.invalid"
check_interval_hours = 24
"#;

static UPDATER_STARTED: OnceLock<()> = OnceLock::new();
static UPDATE_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdaterConfig {
    enabled: bool,
    base_url: String,
    check_interval_hours: u64,
}

impl UpdaterConfig {
    fn validate(&self) -> Result<()> {
        if self.enabled && !(1..=24 * 7).contains(&self.check_interval_hours) {
            bail!("keybox updater check_interval_hours must be between 1 and 168");
        }
        if self.enabled {
            self.base_uri()?;
        }
        Ok(())
    }

    fn base_uri(&self) -> Result<Uri> {
        let value = self.base_url.trim();
        if value.is_empty() || value.len() > 2048 || value.chars().any(char::is_control) {
            bail!("keybox updater base_url is invalid");
        }
        let uri: Uri = value.parse().context("keybox updater base_url is invalid")?;
        if uri.scheme_str() != Some("https")
            || uri.query().is_some()
            || value.contains('#')
            || uri.authority().is_none()
        {
            bail!("keybox updater base_url must be an HTTPS URL without query or fragment");
        }
        let authority = uri.authority().expect("authority checked").as_str();
        if authority.contains('@') {
            bail!("keybox updater base_url must not contain user information");
        }
        Ok(uri)
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(self.check_interval_hours.saturating_mul(60 * 60))
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct UpdateState {
    installed_id: Option<u64>,
    installed_sha256: Option<String>,
    last_check_unix: Option<u64>,
    next_check_unix: Option<u64>,
    last_result: Option<String>,
    last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeyboxListResponse {
    keyboxes: Vec<KeyboxListEntry>,
}

#[derive(Debug, Deserialize)]
struct KeyboxListEntry {
    id: u64,
    status: String,
    #[serde(default)]
    display: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct DownloadResponse {
    url: String,
}

#[derive(Debug, Serialize)]
struct UpdateOutcome {
    checked_at: u64,
    keybox_id: u64,
    changed: bool,
    result: &'static str,
}

struct InstallReport {
    keybox_id: u64,
    sha256: String,
    changed: bool,
}

pub fn initialize() {
    if let Err(error) = ensure_config_file_at(Path::new(CONFIG_PATH)) {
        error!("failed to seed the private keybox updater config: {error:#}");
        return;
    }
    UPDATER_STARTED.get_or_init(|| {
        let spawned = thread::Builder::new().name("omk-keybox-updater".to_string()).spawn(|| {
            crate::global::await_boot_completed();
            thread::sleep(STARTUP_DELAY);
            let mut retry_at = std::time::Instant::now();
            loop {
                match load_config_at(Path::new(CONFIG_PATH)) {
                    Ok(config) if config.enabled => {
                        let state = load_state_at(Path::new(STATE_PATH)).unwrap_or_default();
                        let now = now_unix().unwrap_or(0);
                        if std::time::Instant::now() >= retry_at
                            && state.next_check_unix.is_none_or(|next| now >= next)
                        {
                            match run_update(&config) {
                                Ok(outcome) => {
                                    info!(
                                        "private keybox update completed: id={} changed={}",
                                        outcome.keybox_id, outcome.changed
                                    );
                                }
                                Err(error) => {
                                    warn!("private keybox update failed: {error:#}");
                                    retry_at = std::time::Instant::now()
                                        + Duration::from_secs(FAILURE_RETRY_SECONDS);
                                }
                            }
                        }
                    }
                    Ok(_) => retry_at = std::time::Instant::now(),
                    Err(error) => warn!("invalid private keybox updater config: {error:#}"),
                }
                thread::sleep(POLL_INTERVAL);
            }
        });
        if let Err(error) = spawned {
            error!("failed to start the private keybox updater: {error}");
        }
    });
}

pub fn check_now() -> Result<String> {
    ensure_config_file_at(Path::new(CONFIG_PATH))?;
    let config = load_config_at(Path::new(CONFIG_PATH))?;
    if !config.enabled {
        bail!("private keybox updater is disabled in {CONFIG_PATH}");
    }
    let outcome = run_update(&config)?;
    serde_json::to_string(&outcome).context("failed to encode the keybox update result")
}

pub fn status_json() -> Result<String> {
    ensure_config_file_at(Path::new(CONFIG_PATH))?;
    let config = load_config_at(Path::new(CONFIG_PATH))?;
    let state = load_state_at(Path::new(STATE_PATH)).unwrap_or_default();
    serde_json::to_string(&serde_json::json!({
        "enabled": config.enabled,
        "base_url": config.base_url,
        "check_interval_hours": config.check_interval_hours,
        "installed_id": state.installed_id,
        "installed_sha256": state.installed_sha256,
        "last_check_unix": state.last_check_unix,
        "next_check_unix": state.next_check_unix,
        "last_result": state.last_result,
        "last_error": state.last_error,
        "config_path": CONFIG_PATH,
        "state_path": STATE_PATH,
        "backup_dir": BACKUP_DIR,
    }))
    .context("failed to encode the keybox updater status")
}

pub fn set_config(enabled: bool, base_url: &str) -> Result<String> {
    ensure_config_file_at(Path::new(CONFIG_PATH))?;
    let mut config = load_config_at(Path::new(CONFIG_PATH)).unwrap_or_else(|_| UpdaterConfig {
        enabled: false,
        base_url: String::new(),
        check_interval_hours: 24,
    });
    config.enabled = enabled;
    let base_url = base_url.trim();
    if !base_url.is_empty() {
        config.base_url = base_url.to_string();
    }
    config.validate()?;
    let contents =
        toml::to_string(&config).context("failed to encode the keybox updater config")?;
    if contents.len() as u64 > MAX_CONFIG_BYTES {
        bail!("encoded keybox updater config exceeds the 8 KiB limit");
    }
    atomic_write(Path::new(CONFIG_PATH), contents.as_bytes(), 0o600)?;
    status_json()
}

/// Install a keybox from a one-shot download URL that the user obtained
/// interactively in the embedded source page. That page completes any human
/// verification itself; this only fetches the URL it hands back. The URL must
/// be HTTPS on the configured host, but redirects may cross hosts because
/// repositories commonly hand out signed storage links.
pub fn install_keybox_from_url(raw_url: &str) -> Result<String> {
    ensure_config_file_at(Path::new(CONFIG_PATH))?;
    let config = load_config_at(Path::new(CONFIG_PATH))?;
    let base = config.base_uri()?;
    let raw_url = raw_url.trim();
    let uri: Uri = raw_url.parse().context("keybox download URL is invalid")?;
    if raw_url.contains('#') || !same_authority(&uri, &base) {
        bail!("keybox download URL must be an HTTPS URL on the configured host");
    }
    let xml = webui_http::download_https_utf8(
        uri,
        &DownloadPolicy {
            resource: "keybox XML",
            redirect_allowlist: "an HTTPS host",
            max_bytes: keybox::MAX_KEYBOX_XML_BYTES,
            max_size_label: "64 KiB",
            max_redirects: 2,
            timeout: REQUEST_TIMEOUT,
            connect_timeout: REQUEST_CONNECT_TIMEOUT,
        },
        |next| next.scheme_str() == Some("https"),
    )?;
    keybox::KeyBox::from_xml_str(&xml).context("downloaded keybox.xml failed validation")?;
    let sha256 = sha256_hex(xml.as_bytes())?;
    let current = fs::read(keybox::KEYBOX_PATH).ok();
    let changed = current.as_deref() != Some(xml.as_bytes());
    if changed {
        if let Some(contents) = current.as_deref() {
            backup_current_keybox(contents, 0, &sha256)?;
        }
        keybox::install_keybox_xml(xml.as_bytes())?;
    }
    serde_json::to_string(&serde_json::json!({ "changed": changed, "sha256": sha256 }))
        .context("failed to encode the keybox install result")
}

fn run_update(config: &UpdaterConfig) -> Result<UpdateOutcome> {
    let _update_guard = UPDATE_MUTEX.lock().unwrap();
    let _data_guard = security_patch::acquire_data_operation_lock(Path::new(STATE_PATH))?;
    let checked_at = now_unix()?;
    let mut state = match load_state_at(Path::new(STATE_PATH)) {
        Ok(state) => state,
        Err(error) => {
            warn!("discarding invalid private keybox update state: {error:#}");
            UpdateState::default()
        }
    };
    state.last_check_unix = Some(checked_at);

    match fetch_and_install(config, &state) {
        Ok(report) => {
            state.installed_id = Some(report.keybox_id);
            state.installed_sha256 = Some(report.sha256.clone());
            state.next_check_unix = Some(checked_at.saturating_add(config.interval().as_secs()));
            state.last_result = Some(if report.changed { "updated" } else { "unchanged" }.into());
            state.last_error = None;
            save_state_at(Path::new(STATE_PATH), &state)?;
            Ok(UpdateOutcome {
                checked_at,
                keybox_id: report.keybox_id,
                changed: report.changed,
                result: if report.changed { "updated" } else { "unchanged" },
            })
        }
        Err(error) => {
            state.next_check_unix = Some(checked_at.saturating_add(FAILURE_RETRY_SECONDS));
            state.last_result = Some("error".to_string());
            state.last_error = Some(sanitize_error(&error));
            if let Err(save_error) = save_state_at(Path::new(STATE_PATH), &state) {
                warn!("failed to save private keybox update state: {save_error:#}");
            }
            Err(error)
        }
    }
}

fn fetch_and_install(config: &UpdaterConfig, state: &UpdateState) -> Result<InstallReport> {
    let list = fetch_keybox_list(config)?;
    let candidate = list
        .keyboxes
        .iter()
        .filter(|entry| entry.status == "valid" && entry.display != Some(false))
        .max_by_key(|entry| entry.id)
        .context("private keybox repository returned no valid entries")?;

    if state.installed_id == Some(candidate.id) {
        let current = fs::read(keybox::KEYBOX_PATH).ok();
        let current_sha256 = current.as_deref().map(sha256_hex).transpose()?;
        let installed_state = keybox::installed_keybox_state().ok();
        if current_sha256.as_deref() == state.installed_sha256.as_deref()
            && matches!(installed_state, Some(keybox::KeyboxFileState::Custom))
        {
            return Ok(InstallReport {
                keybox_id: candidate.id,
                sha256: current_sha256.expect("state hash requires current keybox"),
                changed: false,
            });
        }
    }

    let download = request_download_url(config, candidate.id)?;
    let xml = download_keybox_xml(config, &download.url)?;
    keybox::KeyBox::from_xml_str(&xml).context("downloaded keybox.xml failed validation")?;
    let sha256 = sha256_hex(xml.as_bytes())?;

    let current = fs::read(keybox::KEYBOX_PATH).ok();
    if current.as_deref() == Some(xml.as_bytes()) {
        return Ok(InstallReport { keybox_id: candidate.id, sha256, changed: false });
    }
    if let Some(contents) = current.as_deref() {
        backup_current_keybox(contents, candidate.id, &sha256)?;
    }
    keybox::install_keybox_xml(xml.as_bytes())?;
    Ok(InstallReport { keybox_id: candidate.id, sha256, changed: true })
}

fn fetch_keybox_list(config: &UpdaterConfig) -> Result<KeyboxListResponse> {
    let uri = api_uri(config, "")?;
    let base = config.base_uri()?;
    let contents = webui_http::download_https_utf8(
        uri,
        &DownloadPolicy {
            resource: "private keybox list",
            redirect_allowlist: "the configured private keybox host",
            max_bytes: MAX_KEYBOX_LIST_BYTES,
            max_size_label: "256 KiB",
            max_redirects: 0,
            timeout: REQUEST_TIMEOUT,
            connect_timeout: REQUEST_CONNECT_TIMEOUT,
        },
        |uri| is_allowed_api_uri(uri, &base),
    )?;
    serde_json::from_str(&contents).context("private keybox list response is invalid")
}

fn request_download_url(config: &UpdaterConfig, id: u64) -> Result<DownloadResponse> {
    let uri = api_uri(config, &format!("/{id}/download"))?;
    let mut response = webui_http::download_agent()
        .post(uri)
        .config()
        .timeout_connect(Some(REQUEST_CONNECT_TIMEOUT))
        .timeout_global(Some(REQUEST_TIMEOUT))
        .build()
        .header("User-Agent", concat!("CustomMyKeymint/", env!("CARGO_PKG_VERSION")))
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .send_empty()
        .context("failed to request a private keybox download URL")?;
    if !response.status().is_success() {
        bail!("private keybox download request returned HTTP {}", response.status());
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit((MAX_DOWNLOAD_RESPONSE_BYTES + 1) as u64)
        .read_to_vec()
        .context("failed to read the private keybox download response")?;
    if bytes.len() > MAX_DOWNLOAD_RESPONSE_BYTES {
        bail!("private keybox download response exceeds the 8 KiB limit");
    }
    serde_json::from_slice(&bytes).context("private keybox download response is invalid")
}

fn download_keybox_xml(config: &UpdaterConfig, location: &str) -> Result<String> {
    let base = config.base_uri()?;
    let uri = webui_http::resolve_redirect(&base, location, "private keybox XML")?;
    webui_http::download_https_utf8(
        uri,
        &DownloadPolicy {
            resource: "private keybox XML",
            redirect_allowlist: "the configured private keybox host",
            max_bytes: keybox::MAX_KEYBOX_XML_BYTES,
            max_size_label: "64 KiB",
            max_redirects: 0,
            timeout: REQUEST_TIMEOUT,
            connect_timeout: REQUEST_CONNECT_TIMEOUT,
        },
        |uri| is_allowed_download_uri(uri, &base),
    )
}

fn api_uri(config: &UpdaterConfig, suffix: &str) -> Result<Uri> {
    let base = config.base_uri()?;
    let url =
        format!("{}{}{}", config.base_url.trim().trim_end_matches('/'), "/api/keyboxes", suffix);
    let uri: Uri = url.parse().context("private keybox API URL is invalid")?;
    if !is_allowed_api_uri(&uri, &base) {
        bail!("private keybox API URL is outside the configured host");
    }
    Ok(uri)
}

fn api_prefix(base: &Uri) -> String {
    let path = base.path().trim_end_matches('/');
    if path.is_empty() || path == "/" {
        String::new()
    } else {
        path.to_string()
    }
}

fn is_allowed_api_uri(uri: &Uri, base: &Uri) -> bool {
    if !same_authority(uri, base) || uri.query().is_some() {
        return false;
    }
    let expected = format!("{}/api/keyboxes", api_prefix(base));
    uri.path() == expected || uri.path().starts_with(&format!("{expected}/"))
}

fn is_allowed_download_uri(uri: &Uri, base: &Uri) -> bool {
    if !same_authority(uri, base) || uri.query().is_some() {
        return false;
    }
    let prefixed = format!("{}/download/", api_prefix(base));
    uri.path().starts_with("/download/") || uri.path().starts_with(&prefixed)
}

fn same_authority(uri: &Uri, base: &Uri) -> bool {
    uri.scheme_str() == Some("https")
        && uri.authority().map(|authority| authority.as_str())
            == base.authority().map(|authority| authority.as_str())
}

fn ensure_config_file_at(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            if metadata.len() > MAX_CONFIG_BYTES {
                bail!("keybox updater config exceeds the 8 KiB limit");
            }
            Ok(())
        }
        Ok(_) => bail!("keybox updater config is not a regular file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            atomic_write(path, DEFAULT_CONFIG.as_bytes(), 0o600)
                .context("failed to seed the keybox updater config")
        }
        Err(error) => Err(error).context("failed to inspect the keybox updater config"),
    }
}

fn load_config_at(path: &Path) -> Result<UpdaterConfig> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_CONFIG_BYTES {
        bail!("keybox updater config is not a regular file within the size limit");
    }
    let contents =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let config: UpdaterConfig =
        toml::from_str(&contents).context("keybox updater config is invalid TOML")?;
    config.validate()?;
    Ok(config)
}

fn load_state_at(path: &Path) -> Result<UpdateState> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(UpdateState::default()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
        }
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_STATE_BYTES {
        bail!("keybox update state is not a regular file within the size limit");
    }
    let contents = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_slice(&contents).context("keybox update state is invalid")
}

fn save_state_at(path: &Path, state: &UpdateState) -> Result<()> {
    let contents =
        serde_json::to_vec_pretty(state).context("failed to encode keybox update state")?;
    if contents.len() as u64 > MAX_STATE_BYTES {
        bail!("encoded keybox update state exceeds the 8 KiB limit");
    }
    atomic_write(path, &contents, 0o600)
        .with_context(|| format!("failed to save {}", path.display()))
}

fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let (uid, gid) = if path.starts_with(Path::new(root_path!())) {
        (KEYSTORE_UID, KEYSTORE_GID)
    } else {
        (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
    };
    atomic_replace_preserving_metadata(path, contents, mode, uid, gid)
        .with_context(|| format!("failed to atomically replace {}", path.display()))
}

fn ensure_backup_dir() -> Result<()> {
    let path = Path::new(BACKUP_DIR);
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => bail!("keybox backup path is not a regular directory"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).context("failed to create the keybox backup directory")?;
        }
        Err(error) => return Err(error).context("failed to inspect the keybox backup directory"),
    }
    let metadata =
        fs::symlink_metadata(path).context("failed to reinspect the keybox backup directory")?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!("keybox backup path is not a regular directory");
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .context("failed to chmod the keybox backup directory")?;
    if metadata.uid() != KEYSTORE_UID || metadata.gid() != KEYSTORE_GID {
        let c_path = CString::new(BACKUP_DIR).expect("static backup path has no NUL");
        if unsafe { libc::chown(c_path.as_ptr(), KEYSTORE_UID, KEYSTORE_GID) } != 0 {
            return Err(io::Error::last_os_error())
                .context("failed to chown the keybox backup directory");
        }
    }
    Ok(())
}

fn backup_current_keybox(contents: &[u8], id: u64, sha256: &str) -> Result<PathBuf> {
    ensure_backup_dir()?;
    let backup = Path::new(BACKUP_DIR).join(format!("keybox-{id}-{}.xml", &sha256[..16]));
    atomic_write(&backup, contents, 0o600)
        .with_context(|| format!("failed to save the previous keybox to {}", backup.display()))?;
    Ok(backup)
}

fn sha256_hex(contents: &[u8]) -> Result<String> {
    BoringSha256 {}
        .hash(contents)
        .map(hex::encode)
        .map_err(|error| anyhow!("failed to hash keybox contents: {error:?}"))
}

fn now_unix() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .context("system clock is earlier than the Unix epoch")
}

fn sanitize_error(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_ERROR_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_requires_https_and_no_user_info() {
        let config = UpdaterConfig {
            enabled: true,
            base_url: "https://keybox.example.test".to_string(),
            check_interval_hours: 24,
        };
        assert!(config.validate().is_ok());

        for url in [
            "http://keybox.example.test",
            "https://user:key@example.test",
            "https://example.test/path?x=1",
            "https://example.test/path#fragment",
        ] {
            let config = UpdaterConfig {
                enabled: true,
                base_url: url.to_string(),
                check_interval_hours: 24,
            };
            assert!(config.validate().is_err(), "{url}");
        }
    }

    #[test]
    fn candidate_selection_uses_highest_valid_displayed_id() {
        let list = KeyboxListResponse {
            keyboxes: vec![
                KeyboxListEntry { id: 2, status: "valid".into(), display: Some(true) },
                KeyboxListEntry { id: 9, status: "revoked".into(), display: Some(true) },
                KeyboxListEntry { id: 8, status: "valid".into(), display: Some(false) },
                KeyboxListEntry { id: 7, status: "valid".into(), display: None },
            ],
        };
        let selected = list
            .keyboxes
            .iter()
            .filter(|entry| entry.status == "valid" && entry.display != Some(false))
            .max_by_key(|entry| entry.id)
            .unwrap();
        assert_eq!(selected.id, 7);
    }

    #[test]
    fn uri_allowlists_keep_api_and_downloads_on_the_configured_host() {
        let base: Uri = "https://repo.example.test/private".parse().unwrap();
        assert!(is_allowed_api_uri(
            &"https://repo.example.test/private/api/keyboxes".parse().unwrap(),
            &base
        ));
        assert!(is_allowed_api_uri(
            &"https://repo.example.test/private/api/keyboxes/7/download".parse().unwrap(),
            &base
        ));
        assert!(is_allowed_download_uri(
            &"https://repo.example.test/download/token".parse().unwrap(),
            &base
        ));
        assert!(is_allowed_download_uri(
            &"https://repo.example.test/private/download/token".parse().unwrap(),
            &base
        ));
        for uri in [
            "https://other.example.test/private/api/keyboxes",
            "https://repo.example.test/other/api/keyboxes",
            "https://repo.example.test/private/api/keyboxes?x=1",
        ] {
            let uri: Uri = uri.parse().unwrap();
            assert!(!is_allowed_api_uri(&uri, &base), "{uri}");
        }
        for uri in [
            "https://other.example.test/download/token",
            "https://repo.example.test/private/other/token",
            "https://repo.example.test/download/token?x=1",
        ] {
            let uri: Uri = uri.parse().unwrap();
            assert!(!is_allowed_download_uri(&uri, &base), "{uri}");
        }
    }

    #[test]
    fn state_round_trips_and_is_bounded() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let state = UpdateState {
            installed_id: Some(7),
            installed_sha256: Some("a".repeat(64)),
            last_check_unix: Some(100),
            next_check_unix: Some(200),
            last_result: Some("updated".into()),
            last_error: None,
        };
        save_state_at(&path, &state).unwrap();
        let expected_sha256 = "a".repeat(64);
        assert_eq!(load_state_at(&path).unwrap().installed_id, Some(7));
        assert_eq!(
            load_state_at(&path).unwrap().installed_sha256.as_deref(),
            Some(expected_sha256.as_str())
        );
    }
}
