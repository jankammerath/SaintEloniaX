use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use reqwest::{Client, Method, Response, StatusCode};
use serde::de::DeserializeOwned;

use crate::credentials::{save_credentials, Credentials};
use crate::models::{FollowRequest, FollowResponse, FollowState, User, UserMeResponse, UsersListResponse};
use crate::oauth::refresh_access_token;

const API_BASE: &str = "https://api.x.com/2";
const USER_FIELDS: &str = "public_metrics,description";
const MAX_RESULTS_PER_PAGE: &str = "1000";

pub struct XClient {
    http: Client,
    creds: Credentials,
}

impl XClient {
    pub fn new(http: Client, creds: Credentials) -> Self {
        Self { http, creds }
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

    /// Sends an authenticated JSON request, automatically retrying once after a token refresh on 401.
    async fn send_authed<T: DeserializeOwned>(
        &mut self,
        method: Method,
        url: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        let token = self.ensure_valid_token().await?;
        let resp = self
            .execute_request(method.clone(), url, &token, query, body.clone())
            .await?;

        let resp = if resp.status() == StatusCode::UNAUTHORIZED
            && self.creds.refresh_token.is_some()
        {
            let refreshed = refresh_access_token(&self.http, &self.creds).await?;
            save_credentials(&refreshed)?;
            self.creds = refreshed;
            let new_token = self
                .creds
                .access_token
                .clone()
                .ok_or_else(|| anyhow!("Missing access token after refresh"))?;
            self.execute_request(method, url, &new_token, query, body)
                .await?
        } else {
            resp
        };

        parse_response(resp).await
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

async fn parse_response<T: DeserializeOwned>(resp: Response) -> Result<T> {
    let status = resp.status();
    let rate_limit_reset = resp
        .headers()
        .get("x-rate-limit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());

    let text = resp.text().await.unwrap_or_default();

    if status == StatusCode::TOO_MANY_REQUESTS {
        let reset_hint = rate_limit_reset
            .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
            .map(|dt| format!(" Rate limit resets at {dt}."))
            .unwrap_or_default();
        bail!("X API rate limit exceeded (429).{reset_hint} Response: {text}");
    }

    if !status.is_success() {
        bail!("X API error ({status}): {text}");
    }

    serde_json::from_str(&text)
        .with_context(|| format!("Failed to deserialize X API response: {text}"))
}
