//! App settings, the network service and the login autostart entry.

use std::fs;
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

pub fn save(c: &Config) -> Result<()> {
    let p = config_path();
    fs::create_dir_all(p.parent().unwrap())?;
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(c)?)?;
    fs::rename(tmp, p)?;
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SavedNetProps {
    pub allow_without_password: bool,
    pub block_new_members: bool,
}

fn networks_cache_path() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".config"))
        .join("linmin-vpn/networks.json")
}

pub fn load_networks_cache() -> std::collections::HashMap<String, SavedNetProps> {
    fs::read_to_string(networks_cache_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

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
fn autostart_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        return crate::home().join("Library/LaunchAgents/io.github.lincastr.linmin-vpn.plist");
    }
    config_path().parent().unwrap().with_file_name("autostart").join("linmin-vpn.desktop")
}

fn user_binds_path() -> PathBuf {
    crate::home().join(".config/hypr/user-binds.lua")
}

fn hyprland_conf_path() -> PathBuf {
    crate::home().join(".config/hypr/hyprland.conf")
}

fn is_hyprland() -> bool {
    std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
        || std::env::var("XDG_CURRENT_DESKTOP")
            .map(|d| d.to_ascii_lowercase().contains("hyprland"))
            .unwrap_or(false)
}

/// The running binary, also right after a self-update replaced it on disk
/// (Linux then reports "<path> (deleted)").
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

    #[test]
    fn a_launch_agent_survives_any_path() {
        let text = launch_agent("/Users/a & b/<x>/linmin-vpn");
        assert!(text.contains("<string>/Users/a &amp; b/&lt;x&gt;/linmin-vpn</string>"));
        assert!(text.trim_end().ends_with("</plist>"));
    }
}
