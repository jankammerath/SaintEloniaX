use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1:8787/callback";
const CREDENTIALS_DIR: &str = ".sainteloniax";
const CREDENTIALS_FILE: &str = "credentials.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Credentials {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default = "default_redirect_uri")]
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix timestamp (seconds) when the access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

fn default_redirect_uri() -> String {
    DEFAULT_REDIRECT_URI.to_string()
}

impl Credentials {
    pub fn is_expired(&self) -> bool {
        match self.expires_at {
            // Treat as expired 60 seconds early to avoid race conditions
            Some(ts) => Utc::now().timestamp() >= ts - 60,
            None => false,
        }
    }

    pub fn has_access_token(&self) -> bool {
        self.access_token
            .as_deref()
            .map(|t| !t.is_empty())
            .unwrap_or(false)
    }
}

/// Returns the default credentials file path: `~/.sainteloniax/credentials.json`.
pub fn credentials_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not determine user's home directory")?;
    Ok(home.join(CREDENTIALS_DIR).join(CREDENTIALS_FILE))
}

pub fn load_credentials() -> Result<Option<Credentials>> {
    let path = credentials_path()?;
    load_credentials_from(&path)
}

pub fn load_credentials_from(path: &Path) -> Result<Option<Credentials>> {
    if !path.exists() {
        return Ok(None);
    }
    let contents = fs::read_to_string(path)
        .with_context(|| format!("Failed to read credentials from {}", path.display()))?;
    let creds: Credentials = serde_json::from_str(&contents)
        .with_context(|| format!("Failed to parse credentials JSON in {}", path.display()))?;
    Ok(Some(creds))
}

pub fn save_credentials(creds: &Credentials) -> Result<PathBuf> {
    let path = credentials_path()?;
    save_credentials_to(&path, creds)?;
    Ok(path)
}

pub fn save_credentials_to(path: &Path, creds: &Credentials) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
        set_dir_permissions(parent)?;
    }

    let json = serde_json::to_string_pretty(creds).context("Failed to serialize credentials")?;
    fs::write(path, json)
        .with_context(|| format!("Failed to write credentials to {}", path.display()))?;
    set_file_permissions(path)?;
    Ok(())
}

pub fn delete_credentials() -> Result<bool> {
    let path = credentials_path()?;
    if path.exists() {
        fs::remove_file(&path)
            .with_context(|| format!("Failed to delete credentials at {}", path.display()))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(unix)]
fn set_dir_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_dir_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn round_trip_credentials() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(".sainteloniax").join("credentials.json");

        assert!(load_credentials_from(&path).unwrap().is_none());

        let creds = Credentials {
            client_id: "test-client-id".into(),
            client_secret: Some("test-secret".into()),
            redirect_uri: DEFAULT_REDIRECT_URI.into(),
            access_token: Some("access-123".into()),
            refresh_token: Some("refresh-456".into()),
            expires_at: Some(Utc::now().timestamp() + 3600),
            user_id: Some("42".into()),
            username: Some("elonia".into()),
        };

        save_credentials_to(&path, &creds).unwrap();
        let loaded = load_credentials_from(&path).unwrap().unwrap();
        assert_eq!(creds, loaded);
        assert!(!loaded.is_expired());
        assert!(loaded.has_access_token());
    }

    #[test]
    fn detects_expired_token() {
        let creds = Credentials {
            client_id: "id".into(),
            client_secret: None,
            redirect_uri: DEFAULT_REDIRECT_URI.into(),
            access_token: Some("tok".into()),
            refresh_token: None,
            expires_at: Some(Utc::now().timestamp() + 30), // within 60s buffer
            user_id: None,
            username: None,
        };
        assert!(creds.is_expired());
    }
}
