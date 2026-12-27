//! Secure storage for the admin UI password.
//!
//! Desktop macOS stores entries in the user's Keychain. Other targets expose the
//! same commands but report that secure storage is unavailable.

use std::net::IpAddr;
use url::Url;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
const SERVICE: &str = "com.rays.connect.admin-password";
const MAX_ORIGIN_LENGTH: usize = 2048;
const MAX_PASSWORD_LENGTH: usize = 4096;

fn normalized_origin(origin: &str) -> Result<String, String> {
    if origin.is_empty() || origin.len() > MAX_ORIGIN_LENGTH {
        return Err("Admin origin must be between 1 and 2048 bytes".into());
    }

    let url = Url::parse(origin).map_err(|_| "Admin origin is not a valid URL".to_string())?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Admin origin must contain only an HTTP(S) origin".into());
    }

    if url.scheme() == "http" {
        let host = url.host_str().unwrap_or_default();
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(|address| address.is_loopback())
                .unwrap_or(false);
        if !is_loopback {
            return Err("HTTP admin origins are allowed only on localhost".into());
        }
    }

    Ok(url.origin().ascii_serialization())
}

fn validate_password(password: &str) -> Result<(), String> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LENGTH {
        return Err("Admin password must be between 1 and 4096 bytes".into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn save(origin: &str, password: &str) -> Result<(), String> {
    use security_framework::passwords::set_generic_password;

    set_generic_password(SERVICE, origin, password.as_bytes())
        .map_err(|error| format!("Could not save admin password in Keychain: {error}"))
}

#[cfg(not(target_os = "macos"))]
fn save(_origin: &str, _password: &str) -> Result<(), String> {
    Err("Secure admin password storage is unavailable on this platform".into())
}

#[cfg(target_os = "macos")]
fn load(origin: &str) -> Result<Option<String>, String> {
    use security_framework::passwords::get_generic_password;
    const ITEM_NOT_FOUND: i32 = -25300;

    match get_generic_password(SERVICE, origin) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "Stored admin password is not valid UTF-8".into()),
        Err(error) if error.code() == ITEM_NOT_FOUND => Ok(None),
        Err(error) => Err(format!(
            "Could not load admin password from Keychain: {error}"
        )),
    }
}

#[cfg(not(target_os = "macos"))]
fn load(_origin: &str) -> Result<Option<String>, String> {
    Err("Secure admin password storage is unavailable on this platform".into())
}

#[cfg(target_os = "macos")]
fn clear(origin: &str) -> Result<(), String> {
    use security_framework::passwords::delete_generic_password;
    const ITEM_NOT_FOUND: i32 = -25300;

    match delete_generic_password(SERVICE, origin) {
        Ok(()) => Ok(()),
        Err(error) if error.code() == ITEM_NOT_FOUND => Ok(()),
        Err(error) => Err(format!(
            "Could not clear admin password from Keychain: {error}"
        )),
    }
}

#[cfg(not(target_os = "macos"))]
fn clear(_origin: &str) -> Result<(), String> {
    Err("Secure admin password storage is unavailable on this platform".into())
}

#[tauri::command]
pub fn save_admin_password(origin: String, password: String) -> Result<(), String> {
    let origin = normalized_origin(&origin)?;
    let password = Zeroizing::new(password);
    validate_password(&password)?;
    save(&origin, &password)
}

#[tauri::command]
pub fn load_admin_password(origin: String) -> Result<Option<String>, String> {
    let origin = normalized_origin(&origin)?;
    load(&origin)
}

#[tauri::command]
pub fn clear_admin_password(origin: String) -> Result<(), String> {
    let origin = normalized_origin(&origin)?;
    clear(&origin)
}

#[tauri::command]
pub fn admin_password_storage_available() -> bool {
    cfg!(target_os = "macos")
}

#[cfg(test)]
mod tests {
    use super::normalized_origin;

    #[test]
    fn normalizes_https_origin_and_default_port() {
        assert_eq!(
            normalized_origin("https://Admin.Example.COM:443/").unwrap(),
            "https://admin.example.com"
        );
    }

    #[test]
    fn allows_http_only_for_loopback() {
        assert_eq!(
            normalized_origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalized_origin("http://admin.example.com").is_err());
    }

    #[test]
    fn rejects_credentials_paths_queries_and_fragments() {
        for invalid in [
            "https://user:pass@example.com",
            "https://example.com/admin",
            "https://example.com?token=x",
            "https://example.com#fragment",
        ] {
            assert!(normalized_origin(invalid).is_err(), "accepted {invalid}");
        }
    }
}
