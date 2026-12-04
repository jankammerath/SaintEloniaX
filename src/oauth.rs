use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use crate::credentials::Credentials;

const AUTHORIZE_URL: &str = "https://x.com/i/oauth2/authorize";
const TOKEN_URL: &str = "https://api.x.com/2/oauth2/token";
const SCOPES: &str = "tweet.read users.read follows.read follows.write offline.access";

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub scope: Option<String>,
}

/// Generates a cryptographically random URL-safe string for PKCE verifier or OAuth state.
pub fn generate_random_token(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Computes the S256 PKCE code_challenge from a code_verifier.
pub fn pkce_code_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Builds the X OAuth 2.0 PKCE authorization URL.
pub fn build_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
) -> Result<String> {
    let mut url = Url::parse(AUTHORIZE_URL).context("Invalid authorize URL")?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", SCOPES)
        .append_pair("state", state)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.to_string())
}

/// Runs the interactive OAuth 2.0 PKCE authorization flow using a local callback server.
pub async fn authorize_interactive(
    http: &Client,
    client_id: String,
    client_secret: Option<String>,
    redirect_uri: String,
) -> Result<Credentials> {
    let parsed_redirect =
        Url::parse(&redirect_uri).context("Invalid redirect URI (expected http://host:port/path)")?;
    let host = parsed_redirect
        .host_str()
        .ok_or_else(|| anyhow!("Redirect URI must include a host"))?;
    let port = parsed_redirect
        .port_or_known_default()
        .ok_or_else(|| anyhow!("Redirect URI must include a port"))?;
    let expected_path = parsed_redirect.path().to_string();

    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("Failed to bind local OAuth callback server on {bind_addr}"))?;

    let code_verifier = generate_random_token(48);
    let code_challenge = pkce_code_challenge(&code_verifier);
    let state = generate_random_token(24);

    let auth_url = build_authorize_url(&client_id, &redirect_uri, &state, &code_challenge)?;

    println!("Opening your browser to authorize SaintEloniaX with X...");
    println!("If the browser does not open automatically, visit:\n\n  {auth_url}\n");
    let _ = open::that(&auth_url);

    println!("Waiting for OAuth callback on {redirect_uri} ...");
    let auth_code = wait_for_callback(&listener, &expected_path, &state).await?;

    println!("Authorization code received. Exchanging for access token...");
    let token = exchange_code_for_token(
        http,
        &client_id,
        client_secret.as_deref(),
        &redirect_uri,
        &auth_code,
        &code_verifier,
    )
    .await?;

    let expires_at = token
        .expires_in
        .map(|secs| Utc::now().timestamp() + secs);

    Ok(Credentials {
        client_id,
        client_secret,
        redirect_uri,
        access_token: Some(token.access_token),
        refresh_token: token.refresh_token,
        expires_at,
        user_id: None,
        username: None,
    })
}

/// Waits for the browser redirect on the local TCP listener and extracts the `code` query param.
async fn wait_for_callback(
    listener: &TcpListener,
    expected_path: &str,
    expected_state: &str,
) -> Result<String> {
    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .context("Failed to accept OAuth callback connection")?;

        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .await
            .context("Failed to read OAuth callback HTTP request")?;
        if n == 0 {
            continue;
        }

        let request = String::from_utf8_lossy(&buf[..n]);
        let request_line = request.lines().next().unwrap_or("");
        let target = request_line.split_whitespace().nth(1).unwrap_or("/");

        // Ignore favicon or unrelated requests
        let dummy_url = Url::parse(&format!("http://localhost{target}"))
            .context("Failed to parse callback request target")?;
        if dummy_url.path() != expected_path {
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            continue;
        }

        let params: HashMap<String, String> = dummy_url.query_pairs().into_owned().collect();

        if let Some(err) = params.get("error") {
            let desc = params
                .get("error_description")
                .map(|s| s.as_str())
                .unwrap_or("No description provided");
            let body = format!(
                "<html><body><h2>Authorization Failed</h2><p>{err}: {desc}</p></body></html>"
            );
            send_html_response(&mut stream, "400 Bad Request", &body).await;
            bail!("X OAuth authorization failed: {err} ({desc})");
        }

        let received_state = params
            .get("state")
            .ok_or_else(|| anyhow!("Missing 'state' parameter in OAuth callback"))?;
        if received_state != expected_state {
            let body = "<html><body><h2>Authorization Failed</h2><p>Invalid state parameter.</p></body></html>";
            send_html_response(&mut stream, "400 Bad Request", body).await;
            bail!("OAuth state mismatch (possible CSRF); aborting");
        }

        let code = params
            .get("code")
            .cloned()
            .ok_or_else(|| anyhow!("Missing 'code' parameter in OAuth callback"))?;

        let body = "<html><body style=\"font-family: sans-serif; padding: 2rem;\"><h2>SaintEloniaX Authorized!</h2><p>You can close this tab and return to your terminal.</p></body></html>";
        send_html_response(&mut stream, "200 OK", body).await;

        return Ok(code);
    }
}

async fn send_html_response(stream: &mut tokio::net::TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Exchanges an authorization code + PKCE verifier for an access token.
pub async fn exchange_code_for_token(
    http: &Client,
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ];

    let mut req = http.post(TOKEN_URL);
    if let Some(secret) = client_secret.filter(|s| !s.is_empty()) {
        req = req.basic_auth(client_id, Some(secret));
    } else {
        form.push(("client_id", client_id));
    }

    let resp = req
        .form(&form)
        .send()
        .await
        .context("Failed to contact X OAuth token endpoint")?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("Token exchange failed ({status}): {text}");
    }

    serde_json::from_str(&text)
        .with_context(|| format!("Failed to parse token response: {text}"))
}

/// Refreshes an expired OAuth 2.0 access token using the stored refresh token.
pub async fn refresh_access_token(http: &Client, creds: &Credentials) -> Result<Credentials> {
    let refresh_token = creds
        .refresh_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("No refresh token available. Please run `sainteloniax auth` again."))?;

    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];

    let mut req = http.post(TOKEN_URL);
    if let Some(secret) = creds.client_secret.as_deref().filter(|s| !s.is_empty()) {
        req = req.basic_auth(&creds.client_id, Some(secret));
    } else {
        form.push(("client_id", creds.client_id.as_str()));
    }

    let resp = req
        .form(&form)
        .send()
        .await
        .context("Failed to contact X OAuth token refresh endpoint")?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("Token refresh failed ({status}): {text}. Please run `sainteloniax auth` again.");
    }

    let token: TokenResponse = serde_json::from_str(&text)
        .with_context(|| format!("Failed to parse refresh token response: {text}"))?;

    let mut updated = creds.clone();
    updated.access_token = Some(token.access_token);
    if let Some(rt) = token.refresh_token {
        updated.refresh_token = Some(rt);
    }
    updated.expires_at = token
        .expires_in
        .map(|secs| Utc::now().timestamp() + secs);
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_code_challenge(verifier), expected);
    }

    #[test]
    fn authorize_url_contains_required_params() {
        let url = build_authorize_url(
            "my-client",
            "http://127.0.0.1:8787/callback",
            "state-xyz",
            "challenge-abc",
        )
        .unwrap();
        let parsed = Url::parse(&url).unwrap();
        let params: HashMap<_, _> = parsed.query_pairs().into_owned().collect();

        assert_eq!(parsed.host_str(), Some("x.com"));
        assert_eq!(params.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(params.get("client_id").map(String::as_str), Some("my-client"));
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some("http://127.0.0.1:8787/callback")
        );
        assert_eq!(params.get("state").map(String::as_str), Some("state-xyz"));
        assert_eq!(
            params.get("code_challenge").map(String::as_str),
            Some("challenge-abc")
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let scope = params.get("scope").unwrap();
        assert!(scope.contains("tweet.read"));
        assert!(scope.contains("users.read"));
        assert!(scope.contains("follows.read"));
        assert!(scope.contains("follows.write"));
        assert!(scope.contains("offline.access"));
    }
}
