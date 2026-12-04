use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use rand::Rng;
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use std::time::Duration;

use crate::credentials::{save_credentials, Credentials};
use crate::models::{
    FollowRequest, FollowResponse, FollowState, User, UserMeResponse, UsersListResponse,
};
use crate::oauth::refresh_access_token;

const API_BASE: &str = "https://api.x.com/2";
const USER_FIELDS: &str = "public_metrics,description";
const MAX_RESULTS_PER_PAGE: &str = "1000";
const MAX_RATE_LIMIT_RETRIES: u32 = 5;
const FALLBACK_RETRY_SECS: u64 = 60;
const JITTER_MIN_MS: u64 = 500;
const JITTER_MAX_MS: u64 = 2_500;

/// Rate-limit metadata parsed from every X API HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RateLimitInfo {
    /// Value of `x-rate-limit-remaining`.
    pub remaining: Option<u32>,
    /// Value of `x-rate-limit-reset` (Unix timestamp in seconds).
    pub reset_at: Option<i64>,
    /// Value of `retry-after` converted to seconds.
    pub retry_after_secs: Option<u64>,
}

impl RateLimitInfo {
    pub fn from_headers(headers: &HeaderMap, now: DateTime<Utc>) -> Self {
        let remaining = headers
            .get("x-rate-limit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u32>().ok());

        let reset_at = headers
            .get("x-rate-limit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<i64>().ok());

        let retry_after_secs = headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_retry_after(s.trim(), now));

        Self {
            remaining,
            reset_at,
            retry_after_secs,
        }
    }

    /// Computes how long to sleep on a 429 response: exact duration until `x-rate-limit-reset`
    /// (or `retry-after`, whichever is longer) plus a small jitter.
    pub fn wait_duration(&self, now: DateTime<Utc>, jitter: Duration) -> Duration {
        let reset_delta = self
            .reset_at
            .map(|ts| (ts - now.timestamp()).max(0) as u64);

        let base_secs = match (reset_delta, self.retry_after_secs) {
            (Some(r), Some(ra)) => r.max(ra),
            (Some(r), None) => r,
            (None, Some(ra)) => ra,
            (None, None) => FALLBACK_RETRY_SECS,
        };

        Duration::from_secs(base_secs) + jitter
    }
}

fn parse_retry_after(raw: &str, now: DateTime<Utc>) -> Option<u64> {
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        let delta = (dt.with_timezone(&Utc) - now).num_seconds().max(0) as u64;
        return Some(delta);
    }
    None
}

fn random_jitter() -> Duration {
    let ms = rand::thread_rng().gen_range(JITTER_MIN_MS..=JITTER_MAX_MS);
    Duration::from_millis(ms)
}

pub struct XClient {
    http: Client,
    creds: Credentials,
    last_rate_limit: Option<RateLimitInfo>,
}

impl XClient {
    pub fn new(http: Client, creds: Credentials) -> Self {
        Self {
            http,
            creds,
            last_rate_limit: None,
        }
    }

    /// Ensures we have a valid access token, refreshing it if expired.
    async fn ensure_valid_token(&mut self) -> Result<String> {
        if !self.creds.has_access_token() {
            bail!("Not authenticated. Run `sainteloniax auth` first.");
        }

        if self.creds.is_expired() && self.creds.refresh_token.is_some() {
            let refreshed = refresh_access_token(&self.http, &self.creds).await?;
            save_credentials(&refreshed)?;
            self.creds = refreshed;
        }

        self.creds
            .access_token
            .clone()
            .ok_or_else(|| anyhow!("Missing access token. Run `sainteloniax auth` first."))
    }

    /// Sends an authenticated JSON request:
    /// - Parses rate-limit headers (`x-rate-limit-remaining`, `x-rate-limit-reset`, `retry-after`) on every response.
    /// - Automatically refreshes the token once on 401 if a refresh token is available.
    /// - Sleeps until reset (+ small jitter) and retries on 429.
    async fn send_authed<T: DeserializeOwned>(
        &mut self,
        method: Method,
        url: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        let mut refreshed_on_401 = false;
        let mut rate_limit_retries = 0u32;

        loop {
            let token = self.ensure_valid_token().await?;
            let resp = self
                .execute_request(method.clone(), url, &token, query, body.clone())
                .await?;

            let now = Utc::now();
            let rate_limit = RateLimitInfo::from_headers(resp.headers(), now);
            self.last_rate_limit = Some(rate_limit.clone());

            let status = resp.status();

            if status == StatusCode::UNAUTHORIZED
                && !refreshed_on_401
                && self.creds.refresh_token.is_some()
            {
                refreshed_on_401 = true;
                let refreshed = refresh_access_token(&self.http, &self.creds).await?;
                save_credentials(&refreshed)?;
                self.creds = refreshed;
                continue;
            }

            if status == StatusCode::TOO_MANY_REQUESTS {
                if rate_limit_retries >= MAX_RATE_LIMIT_RETRIES {
                    return parse_response(resp, &rate_limit).await;
                }
                rate_limit_retries += 1;

                let wait = rate_limit.wait_duration(now, random_jitter());
                let reset_desc = rate_limit
                    .reset_at
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .map(|dt| format!(" (resets at {dt})"))
                    .unwrap_or_default();
                let rem_desc = rate_limit
                    .remaining
                    .map(|r| format!(", remaining: {r}"))
                    .unwrap_or_default();
                eprintln!(
                    "Rate limited (429){reset_desc}{rem_desc}. Sleeping {:.1}s before retry {rate_limit_retries}/{MAX_RATE_LIMIT_RETRIES}...",
                    wait.as_secs_f64()
                );

                // Drain/drop response body before sleeping
                drop(resp);
                tokio::time::sleep(wait).await;
                continue;
            }

            return parse_response(resp, &rate_limit).await;
        }
    }

    async fn execute_request(
        &self,
        method: Method,
        url: &str,
        token: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<Response> {
        let mut req = self.http.request(method, url).bearer_auth(token);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(json_body) = body {
            req = req.json(&json_body);
        }
        req.send()
            .await
            .with_context(|| format!("HTTP request to {url} failed"))
    }

    /// Fetches the authenticated user's profile (`GET /2/users/me`).
    pub async fn get_me(&mut self) -> Result<User> {
        let url = format!("{API_BASE}/users/me");
        let resp: UserMeResponse = self
            .send_authed(Method::GET, &url, &[("user.fields", USER_FIELDS)], None)
            .await?;
        Ok(resp.data)
    }

    /// Ensures `user_id` is known (fetches `/2/users/me` and persists it if not cached).
    pub async fn ensure_user_id(&mut self) -> Result<String> {
        if let Some(id) = self.creds.user_id.clone() {
            return Ok(id);
        }
        let me = self.get_me().await?;
        self.creds.user_id = Some(me.id.clone());
        self.creds.username = Some(me.username.clone());
        save_credentials(&self.creds)?;
        Ok(me.id)
    }

    /// Fetches all accounts the given user is following (`GET /2/users/:id/following`).
    pub async fn get_all_following(&mut self, user_id: &str) -> Result<Vec<User>> {
        let url = format!("{API_BASE}/users/{user_id}/following");
        self.fetch_paginated_users(&url).await
    }

    /// Fetches all accounts following the given user (`GET /2/users/:id/followers`).
    pub async fn get_all_followers(&mut self, user_id: &str) -> Result<Vec<User>> {
        let url = format!("{API_BASE}/users/{user_id}/followers");
        self.fetch_paginated_users(&url).await
    }

    async fn fetch_paginated_users(&mut self, url: &str) -> Result<Vec<User>> {
        let mut all_users = Vec::new();
        let mut pagination_token: Option<String> = None;

        loop {
            let mut query: Vec<(&str, &str)> = vec![
                ("max_results", MAX_RESULTS_PER_PAGE),
                ("user.fields", USER_FIELDS),
            ];
            if let Some(ref tok) = pagination_token {
                query.push(("pagination_token", tok.as_str()));
            }

            let page: UsersListResponse = self
                .send_authed(Method::GET, url, &query, None)
                .await?;
            all_users.extend(page.data);

            match page.meta.and_then(|m| m.next_token) {
                Some(next) if !next.is_empty() => pagination_token = Some(next),
                _ => break,
            }
        }

        Ok(all_users)
    }

    /// Follows a target user (`POST /2/users/:id/following`).
    pub async fn follow_user(
        &mut self,
        source_user_id: &str,
        target_user_id: &str,
    ) -> Result<FollowState> {
        let url = format!("{API_BASE}/users/{source_user_id}/following");
        let payload = serde_json::to_value(FollowRequest { target_user_id })?;
        let resp: FollowResponse = self
            .send_authed(Method::POST, &url, &[], Some(payload))
            .await?;
        Ok(resp.data)
    }

    /// Unfollows a target user (`DELETE /2/users/:source_user_id/following/:target_user_id`).
    pub async fn unfollow_user(
        &mut self,
        source_user_id: &str,
        target_user_id: &str,
    ) -> Result<FollowState> {
        let url = format!("{API_BASE}/users/{source_user_id}/following/{target_user_id}");
        let resp: FollowResponse = self
            .send_authed(Method::DELETE, &url, &[], None)
            .await?;
        Ok(resp.data)
    }
}

async fn parse_response<T: DeserializeOwned>(
    resp: Response,
    rate_limit: &RateLimitInfo,
) -> Result<T> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();

    if status == StatusCode::TOO_MANY_REQUESTS {
        let reset_hint = rate_limit
            .reset_at
            .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
            .map(|dt| format!(" Rate limit resets at {dt}."))
            .unwrap_or_default();
        let retry_hint = rate_limit
            .retry_after_secs
            .map(|s| format!(" Retry-After: {s}s."))
            .unwrap_or_default();
        bail!("X API rate limit exceeded (429).{reset_hint}{retry_hint} Response: {text}");
    }

    if !status.is_success() {
        bail!("X API error ({status}): {text}");
    }

    serde_json::from_str(&text)
        .with_context(|| format!("Failed to deserialize X API response: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn parses_rate_limit_and_integer_retry_after_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-rate-limit-remaining", HeaderValue::from_static("14"));
        headers.insert("x-rate-limit-reset", HeaderValue::from_static("1700000300"));
        headers.insert("retry-after", HeaderValue::from_static("45"));

        let now = DateTime::<Utc>::from_timestamp(1700000000, 0).unwrap();
        let info = RateLimitInfo::from_headers(&headers, now);

        assert_eq!(info.remaining, Some(14));
        assert_eq!(info.reset_at, Some(1700000300));
        assert_eq!(info.retry_after_secs, Some(45));
    }

    #[test]
    fn parses_http_date_retry_after() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "retry-after",
            HeaderValue::from_static("Fri, 04 Dec 2026 16:35:00 GMT"),
        );

        let now = DateTime::parse_from_rfc2822("Fri, 04 Dec 2026 16:30:00 GMT")
            .unwrap()
            .with_timezone(&Utc);
        let info = RateLimitInfo::from_headers(&headers, now);

        assert_eq!(info.retry_after_secs, Some(300));
    }

    #[test]
    fn wait_duration_uses_exact_reset_plus_jitter() {
        let now = DateTime::<Utc>::from_timestamp(1700000000, 0).unwrap();
        let info = RateLimitInfo {
            remaining: Some(0),
            reset_at: Some(1700000120),
            retry_after_secs: None,
        };
        let jitter = Duration::from_millis(1250);

        assert_eq!(
            info.wait_duration(now, jitter),
            Duration::from_secs(120) + Duration::from_millis(1250)
        );
    }

    #[test]
    fn wait_duration_uses_max_of_reset_and_retry_after() {
        let now = DateTime::<Utc>::from_timestamp(1700000000, 0).unwrap();
        let info = RateLimitInfo {
            remaining: Some(0),
            reset_at: Some(1700000030),
            retry_after_secs: Some(90),
        };
        let jitter = Duration::from_millis(750);

        assert_eq!(
            info.wait_duration(now, jitter),
            Duration::from_secs(90) + Duration::from_millis(750)
        );
    }

    #[test]
    fn wait_duration_handles_past_reset_and_missing_headers() {
        let now = DateTime::<Utc>::from_timestamp(1700000100, 0).unwrap();
        let jitter = Duration::from_millis(500);

        let past = RateLimitInfo {
            remaining: Some(0),
            reset_at: Some(1700000050),
            retry_after_secs: None,
        };
        assert_eq!(past.wait_duration(now, jitter), Duration::from_millis(500));

        let empty = RateLimitInfo::default();
        assert_eq!(
            empty.wait_duration(now, jitter),
            Duration::from_secs(FALLBACK_RETRY_SECS) + jitter
        );
    }
}
