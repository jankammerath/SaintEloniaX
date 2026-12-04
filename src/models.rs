use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub name: String,
    pub username: String,
    #[serde(default)]
    pub public_metrics: PublicMetrics,
    #[serde(default)]
    pub description: Option<String>,
}

impl User {
    pub fn followers_count(&self) -> u64 {
        self.public_metrics.followers_count
    }

    pub fn following_count(&self) -> u64 {
        self.public_metrics.following_count
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicMetrics {
    #[serde(default)]
    pub followers_count: u64,
    #[serde(default)]
    pub following_count: u64,
    #[serde(default)]
    pub tweet_count: u64,
    #[serde(default)]
    pub listed_count: u64,
}

#[derive(Debug, Deserialize)]
pub struct UserMeResponse {
    pub data: User,
}

#[derive(Debug, Deserialize)]
pub struct UsersListResponse {
    #[serde(default)]
    pub data: Vec<User>,
    #[serde(default)]
    pub meta: Option<PaginationMeta>,
}

#[derive(Debug, Deserialize)]
pub struct PaginationMeta {
    #[serde(default)]
    #[allow(dead_code)]
    pub result_count: usize,
    #[serde(default)]
    pub next_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FollowRequest<'a> {
    pub target_user_id: &'a str,
}

#[derive(Debug, Deserialize)]
pub struct FollowResponse {
    pub data: FollowState,
}

#[derive(Debug, Deserialize)]
pub struct FollowState {
    pub following: bool,
    #[serde(default)]
    pub pending_follow: bool,
}
