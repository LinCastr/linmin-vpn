//! App settings, the network service and the login autostart entry.

use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Where a package puts the network service, and where [`set_service`] does.
const PACKAGED: &str = "/usr/lib/linmin-vpn/linmin-vpnd";
const INSTALLED: &str = if cfg!(target_os = "macos") {
    "/Library/PrivilegedHelperTools/io.github.lincastr.linmin-vpnd"
} else {
    "/usr/local/libexec/linmin-vpn/linmin-vpnd"
};
/// `set_service` error when the user closes the password dialog.
pub const CANCELLED: &str = "cancelled";

// Config ---------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Config {
    /// "simple" (the compact window) or "full".
    pub ui_mode: String,
    /// "default" or "wallust".
    pub theme: String,
    /// "auto", "en" or "pt".
    pub language: String,
    /// Start hidden in the tray when the session starts.
    pub autostart: bool,
    /// Turn the VPN on when the app starts from the session.
    pub connect_on_login: bool,
    /// Say so when somebody comes online and the window is closed.
    pub notify_online: bool,
    /// What the VPN does besides connecting.
    pub network: linmin_ipc::Options,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ui_mode: "simple".into(),
            theme: "default".into(),
            language: "auto".into(),
            autostart: false,
            connect_on_login: false,
            notify_online: true,
            network: linmin_ipc::Options::default(),
        }
    }
}

fn config_path() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".config"))
        .join("linmin-vpn/config.json")
}

pub fn load() -> Config {
    fs::read_to_string(config_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn settings_lock(p: &Path) -> Result<fs::File> {
    fs::create_dir_all(p.parent().unwrap())?;
    let file = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(p)?;
    loop {
        // SAFETY: the live file descriptor is held until the caller finishes.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
}

fn update_at(path: &Path, change: impl FnOnce(&mut Config) -> Result<()>) -> Result<Config> {
    let _lock = settings_lock(&path.with_extension("lock"))?;
    let mut config = match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).context("read saved settings")?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e.into()),
    };
    change(&mut config)?;
    let data = serde_json::to_vec_pretty(&config)?;
    let tmp = path.with_extension("json.tmp");
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
    file.write_all(&data)?;
    fs::rename(tmp, path)?;
    Ok(config)
}

#[cfg(feature = "desktop")]
pub fn update(change: impl FnOnce(&mut Config)) -> Result<Config> {
    update_at(&config_path(), |config| {
        change(config);
        Ok(())
    })
}

fn update_network_at(
    path: &Path,
    change: impl FnOnce(&mut linmin_ipc::Options) -> Result<()>,
    apply: impl FnOnce(linmin_ipc::Options) -> Result<()>,
) -> Result<()> {
    // Keep saves and apply calls ordered across GUI and CLI processes. Other
    // settings only need the shorter read/modify/write lock in update_at.
    let _network = settings_lock(&path.with_extension("network.lock"))?;
    let config = update_at(path, |config| change(&mut config.network))?;
    apply(config.network)
}

pub fn update_network(
    change: impl FnOnce(&mut linmin_ipc::Options) -> Result<()>,
    apply: impl FnOnce(linmin_ipc::Options) -> Result<()>,
) -> Result<()> {
    update_network_at(&config_path(), change, apply)
}

#[cfg(feature = "desktop")]
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SavedNetProps {
    pub allow_without_password: bool,
    pub block_new_members: bool,
}

#[cfg(feature = "desktop")]
fn networks_cache_path() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".config"))
        .join("linmin-vpn/networks.json")
}

#[cfg(feature = "desktop")]
pub fn load_networks_cache() -> std::collections::HashMap<String, SavedNetProps> {
    fs::read_to_string(networks_cache_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

#[cfg(feature = "desktop")]
pub fn save_network_cache(id: &str, allow_without_password: bool, block_new_members: bool) {
    let mut cache = load_networks_cache();
    cache.insert(
        id.to_string(),
        SavedNetProps {
            allow_without_password,
            block_new_members,
        },
    );
    let p = networks_cache_path();
    if let Some(dir) = p.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = p.with_extension("json.tmp");
    if let Ok(data) = serde_json::to_string_pretty(&cache)
        && fs::write(&tmp, data).is_ok() {
            let _ = fs::rename(tmp, p);
        }
}

// Network service ------------------------------------------------------------

/// `linmin-vpnd`, the root service that creates the VPN interface.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ServiceState {
    Missing,
    /// Installed by another version of this app.
    Outdated,
    Installed,
    /// The distribution's package takes care of it.
    Packaged,
}

#[cfg(feature = "desktop")]
impl ServiceState {
    pub fn ready(self) -> bool {
        matches!(self, Self::Installed | Self::Packaged)
    }
}

/// Inside Flatpak: the host's files are out of sight and out of reach.
pub fn in_flatpak() -> bool {
    Path::new("/.flatpak-info").exists()
}

fn service_on_the_bus() -> bool {
    let names = zbus::blocking::Connection::system()
        .and_then(|bus| Ok(zbus::blocking::fdo::DBusProxy::new(&bus)?.list_activatable_names()?));
    names.is_ok_and(|names| names.iter().any(|n| n.as_str() == "io.github.lincastr.LinminVpn1"))
}

pub fn service_state() -> ServiceState {
    if in_flatpak() {
        return if service_on_the_bus() { ServiceState::Packaged } else { ServiceState::Missing };
    }
    if Path::new(PACKAGED).exists() {
        return ServiceState::Packaged;
    }
    let Ok(installed) = fs::read(INSTALLED) else { return ServiceState::Missing };
    let ours = linmin_ipc::find_component("linmin-vpnd").and_then(|p| fs::read(p).ok());
    // Without one of our own there is nothing to compare with, nor to update to.
    if ours.is_none_or(|ours| ours == installed) { ServiceState::Installed } else { ServiceState::Outdated }
}

/// Runs the program as root after macOS asked for the password. The shell that
/// AppleScript puts in between gets both words quoted.
const AS_ADMINISTRATOR: &str = "on run argv
do shell script quoted form of (item 1 of argv) & space & quoted form of (item 2 of argv) with administrator privileges
end run";

/// Installs or removes the service, with one administrator prompt. The program
/// does that itself; on Linux no shell runs as root.
pub fn set_service(install: bool) -> Result<()> {
    if in_flatpak() {
        bail!(crate::tr!(
            "Flatpak apps cannot install it",
            "aplicativos Flatpak não podem instalá-lo",
            "las aplicaciones Flatpak no pueden instalarlo",
            "приложения Flatpak не могут её установить",
            "les applications Flatpak ne peuvent pas l'installer",
            "Flatpak-Apps können ihn nicht installieren"
        ));
    }
    let program = linmin_ipc::find_component("linmin-vpnd")
        .or_else(|| Some(PathBuf::from(INSTALLED)).filter(|p| p.exists()))
        .context("linmin-vpnd is not installed next to linmin-vpn")?;
    let program = fs::canonicalize(program)?;
    let action = if install { "install" } else { "uninstall" };
    let is_root = unsafe { libc::geteuid() } == 0;
    if cfg!(target_os = "macos") && !is_root {
        let out = Command::new("osascript")
            .args(["-e", AS_ADMINISTRATOR])
            .arg(&program)
            .arg(action)
            .stdin(Stdio::null())
            .output()
            .context("osascript")?;
        let error = String::from_utf8_lossy(&out.stderr);
        // AppleScript's number for "the user cancelled".
        if error.contains("(-128)") {
            bail!(CANCELLED);
        }
        if !out.status.success() {
            bail!("{}", error.trim());
        }
        return Ok(());
    }
    let mut command = Command::new(if is_root { program.as_path() } else { Path::new("pkexec") });
    if !is_root {
        command.arg(&program);
    }
    let out = command.arg(action).stdin(Stdio::null()).output().context("pkexec")?;
    let error = String::from_utf8_lossy(&out.stderr);
    // pkexec: 126 means the user dismissed the dialog.
    if !is_root && out.status.code() == Some(126) {
        bail!(CANCELLED);
    }
    if error.contains("authentication agent") {
        let program = program.display();
        bail!(crate::tr!(
            "this session has no polkit agent to ask for the password; run `sudo {program} {action}` once",
            "esta sessão não tem um agente do polkit para pedir a senha; rode `sudo {program} {action}` uma vez",
            "esta sesión no tiene un agente de polkit que pida la contraseña; ejecuta `sudo {program} {action}` una vez",
            "в этом сеансе нет агента polkit для запроса пароля; выполните один раз `sudo {program} {action}`",
            "cette session n'a pas d'agent polkit pour demander le mot de passe ; exécutez `sudo {program} {action}` une fois",
            "diese Sitzung hat keinen Polkit-Agenten, der nach dem Passwort fragt; führe einmal `sudo {program} {action}` aus"
        ));
    }
    if !out.status.success() {
        bail!("{}: {}", out.status, error.trim());
    }
    Ok(())
}

// Autostart ------------------------------------------------------------------

/// The entry for the session's own way of starting programs.
#[cfg(feature = "desktop")]
fn autostart_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        return crate::home().join("Library/LaunchAgents/io.github.lincastr.linmin-vpn.plist");
    }
    config_path().parent().unwrap().with_file_name("autostart").join("linmin-vpn.desktop")
}

#[cfg(feature = "desktop")]
fn user_binds_path() -> PathBuf {
    crate::home().join(".config/hypr/user-binds.lua")
}

#[cfg(feature = "desktop")]
fn hyprland_conf_path() -> PathBuf {
    crate::home().join(".config/hypr/hyprland.conf")
}

#[cfg(feature = "desktop")]
fn is_hyprland() -> bool {
    std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
        || std::env::var("XDG_CURRENT_DESKTOP")
            .map(|d| d.to_ascii_lowercase().contains("hyprland"))
            .unwrap_or(false)
}

/// The running binary, also right after a self-update replaced it on disk
/// (Linux then reports "<path> (deleted)").
#[cfg(feature = "desktop")]
pub fn exe_path() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let s = exe.to_string_lossy();
    Ok(match s.strip_suffix(" (deleted)") {
        Some(p) => PathBuf::from(p),
        None => exe,
    })
}

/// Hyprland does not run XDG autostart entries by itself, so the entry also
/// goes into its config. Only files that already exist are edited.
#[cfg(feature = "desktop")]
fn set_hyprland_autostart(on: bool) -> Result<()> {
    // Turning it off always cleans up, whatever session we are in now.
    if on && !is_hyprland() {
        return Ok(());
    }
    // Absolute path: a session started by the display manager often lacks
    // ~/.local/bin in its PATH. Single quotes for the shell that runs it.
    let exe = exe_path()?.to_string_lossy().replace('\'', r"'\''");

    // 1. hollow-wired rice (Lua config, user-binds.lua)
    let user_binds = user_binds_path();
    if user_binds.is_file() {
        let content = fs::read_to_string(&user_binds).unwrap_or_default();
        let lua_exe = exe.replace('\\', "\\\\").replace('"', "\\\"");
        let marker_start = "-- >>> linmin-vpn autostart >>>";
        let marker_end = "-- <<< linmin-vpn autostart <<<";
        let mut lines: Vec<&str> = Vec::new();
        let mut in_block = false;
        for line in content.lines() {
            if line.trim() == marker_start {
                in_block = true;
                continue;
            }
            if line.trim() == marker_end {
                in_block = false;
                continue;
            }
            if !in_block {
                lines.push(line);
            }
        }
        let mut new_content = lines.join("\n");
        if on {
            if !new_content.ends_with('\n') && !new_content.is_empty() {
                new_content.push('\n');
            }
            new_content.push_str(&format!(
                "{marker_start}\nhl.on(\"hyprland.start\", function()\n    hl.exec_cmd(\"'{lua_exe}' --tray\")\nend)\n{marker_end}\n"
            ));
        }
        if new_content != content {
            fs::write(&user_binds, new_content)?;
        }
        return Ok(());
    }

    // 2. Plain Hyprland (hyprland.conf)
    let conf = hyprland_conf_path();
    if conf.is_file() {
        let content = fs::read_to_string(&conf).unwrap_or_default();
        let marker_start = "# >>> linmin-vpn autostart >>>";
        let marker_end = "# <<< linmin-vpn autostart <<<";
        let mut lines: Vec<&str> = Vec::new();
        let mut in_block = false;
        for line in content.lines() {
            if line.trim() == marker_start {
                in_block = true;
                continue;
            }
            if line.trim() == marker_end {
                in_block = false;
                continue;
            }
            if !in_block {
                lines.push(line);
            }
        }
        let mut new_content = lines.join("\n");
        if on {
            if !new_content.ends_with('\n') && !new_content.is_empty() {
                new_content.push('\n');
            }
            new_content.push_str(&format!(
                "{marker_start}\nexec-once = '{exe}' --tray\n{marker_end}\n"
            ));
        }
        if new_content != content {
            fs::write(&conf, new_content)?;
        }
    }

    Ok(())
}

/// What launchd runs when the user logs in.
#[cfg(feature = "desktop")]
fn launch_agent(exe: &str) -> String {
    let exe = exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>io.github.lincastr.linmin-vpn</string>
	<key>ProgramArguments</key>
	<array>
		<string>{exe}</string>
		<string>--tray</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
"#
    )
}

#[cfg(feature = "desktop")]
pub fn set_autostart(on: bool) -> Result<()> {
    let p = autostart_path();
    if !on {
        let _ = fs::remove_file(p);
    } else {
        let exe = exe_path()?;
        fs::create_dir_all(p.parent().unwrap())?;
        if cfg!(target_os = "macos") {
            fs::write(p, launch_agent(&exe.to_string_lossy()))?;
            return Ok(());
        }
        fs::write(
            p,
            format!(
                "[Desktop Entry]\nType=Application\nName=Linmin VPN\nExec=\"{}\" --tray\nIcon=network-vpn\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
                exe.display()
            ),
        )?;
    }
    let _ = set_hyprland_autostart(on);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::mpsc;
    use std::time::Duration;

    #[cfg(feature = "desktop")]
    #[test]
    fn a_launch_agent_survives_any_path() {
        let text = launch_agent("/Users/a & b/<x>/linmin-vpn");
        assert!(text.contains("<string>/Users/a &amp; b/&lt;x&gt;/linmin-vpn</string>"));
        assert!(text.trim_end().ends_with("</plist>"));
    }

    #[test]
    fn existing_port_mapping_preferences_still_round_trip() {
        for enabled in [false, true] {
            let config: Config = serde_json::from_value(serde_json::json!({
                "network": { "port_mapping": enabled }
            })).unwrap();
            assert_eq!(config.network.port_mapping, enabled);
            assert_eq!(serde_json::to_value(config).unwrap()["network"]["port_mapping"], enabled);
        }
        let config: Config = serde_json::from_value(serde_json::json!({"network": {}})).unwrap();
        assert!(config.network.port_mapping);
        assert_eq!(config.ui_mode, "simple");
        assert!(!config.network.force_relay);
        let full = Config { ui_mode: "full".into(), ..config };
        let saved: Config = serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(saved.ui_mode, "full");
    }

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linmin-settings-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir.join("config.json")
    }

    #[test]
    fn failed_save_does_not_apply_network_preferences() {
        let path = fixture("failed-save");
        update_at(&path, |_| Ok(())).unwrap();
        fs::create_dir(path.with_extension("json.tmp")).unwrap();
        let change = |options: &mut linmin_ipc::Options| {
            options.lan_broadcast = true;
            Ok(())
        };
        assert!(update_network_at(&path, change, |_| panic!("applied after failed save")).is_err());
        let saved: Config = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(!saved.network.lan_broadcast);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn unrelated_preferences_can_be_saved_while_network_apply_waits() {
        let path = fixture("parallel-save");
        std::thread::scope(|scope| {
            let (started, wait_for_start) = mpsc::channel();
            let (complete, wait_for_completion) = mpsc::channel();
            let p = &path;
            let pending = scope.spawn(move || {
                update_network_at(p, |options| {
                    options.lan_broadcast = true;
                    Ok(())
                }, |options| {
                    started.send(()).unwrap();
                    wait_for_completion.recv_timeout(Duration::from_secs(3)).unwrap();
                    assert!(options.lan_broadcast);
                    Ok(())
                }).unwrap();
            });
            wait_for_start.recv_timeout(Duration::from_secs(3)).unwrap();
            let saved = update_at(&path, |config| {
                config.notify_online = false;
                Ok(())
            }).unwrap();
            assert!(!saved.notify_online && saved.network.lan_broadcast);
            complete.send(()).unwrap();
            pending.join().unwrap();
        });
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
