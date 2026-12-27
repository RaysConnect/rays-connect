use serde::{Deserialize, Serialize};
use tauri::Manager;

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct StartupSettings {
    pub start_on_startup: bool,
    pub auto_connect_on_start: bool,
    pub start_minimized: bool,
    pub minimize_on_close: bool,
}

impl Default for StartupSettings {
    fn default() -> Self {
        Self {
            start_on_startup: false,
            auto_connect_on_start: false,
            start_minimized: false,
            minimize_on_close: true,
        }
    }
}

pub fn read(app: &tauri::AppHandle) -> Result<StartupSettings, String> {
    let path = super::client_preferences_path(app)?.with_file_name("startup.json");
    if path.exists() {
        super::validate_private_path(&path, false)?;
    }
    match std::fs::read(&path) {
        Ok(bytes) if bytes.len() <= 4096 => {
            serde_json::from_slice(&bytes).map_err(|_| "Cannot read startup settings".into())
        }
        Ok(_) => Err("Startup settings are too large".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(StartupSettings::default())
        }
        Err(_) => Err("Cannot read startup settings".into()),
    }
}

#[tauri::command]
pub fn get_startup_settings(app: tauri::AppHandle) -> Result<StartupSettings, String> {
    let settings = read(&app)?;
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        use tauri_plugin_autostart::ManagerExt;
        let mut settings = settings;
        settings.start_on_startup = app.autolaunch().is_enabled().map_err(|e| e.to_string())?;
        Ok(settings)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    Ok(settings)
}

#[tauri::command]
pub fn set_startup_settings(
    app: tauri::AppHandle,
    settings: StartupSettings,
) -> Result<StartupSettings, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if settings.start_on_startup || settings.start_minimized {
        return Err("Startup and tray options are available on desktop".into());
    }
    let previous = read(&app)?;
    let path = super::client_preferences_path(&app)?.with_file_name("startup.json");
    super::write_private_file(
        &path,
        &serde_json::to_vec(&settings).map_err(|e| e.to_string())?,
    )?;
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        use tauri_plugin_autostart::ManagerExt;
        let result = (|| {
            if app.autolaunch().is_enabled()? != settings.start_on_startup {
                if settings.start_on_startup {
                    app.autolaunch().enable()?;
                } else {
                    app.autolaunch().disable()?;
                }
            }
            Ok::<(), tauri_plugin_autostart::Error>(())
        })();
        if let Err(error) = result {
            let _ = super::write_private_file(
                &path,
                &serde_json::to_vec(&previous).map_err(|e| e.to_string())?,
            );
            return Err(error.to_string());
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = previous;
    Ok(settings)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn apply_window(app: &tauri::AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("main") {
        if read(app)?.start_minimized {
            window.hide().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_settings_do_not_enable_startup_actions() {
        let value: StartupSettings = serde_json::from_str("{}").unwrap();
        assert!(!value.start_on_startup && !value.auto_connect_on_start && !value.start_minimized);
        assert!(value.minimize_on_close);
    }
    #[test]
    fn existing_settings_enable_close_to_tray_without_overwriting_other_choices() {
        let value: StartupSettings = serde_json::from_str(
            r#"{"startOnStartup":true,"autoConnectOnStart":true,"startMinimized":false}"#,
        )
        .unwrap();
        assert!(value.minimize_on_close && value.start_on_startup && value.auto_connect_on_start);
        assert!(!value.start_minimized);
    }

    #[test]
    fn explicit_close_preference_survives_serialization() {
        let value: StartupSettings = serde_json::from_str(r#"{"minimizeOnClose":false}"#).unwrap();
        assert!(!value.minimize_on_close);
        let saved = serde_json::to_string(&value).unwrap();
        assert!(
            !serde_json::from_str::<StartupSettings>(&saved)
                .unwrap()
                .minimize_on_close
        );
    }
}
