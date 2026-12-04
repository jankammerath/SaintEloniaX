use clap::ValueEnum;
use std::collections::HashSet;

use crate::models::User;

/// Recommended maximum number of follows or unfollows per batch.
pub const RECOMMENDED_MAX_BATCH: usize = 50;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum SortOrder {
    /// Highest follower count first
    Desc,
    /// Lowest follower count first
    Asc,
}

/// Returns accounts that the user follows, who do NOT follow the user back,
/// sorted by follower count.
pub fn not_following_back(following: &[User], followers: &[User], order: SortOrder) -> Vec<User> {
    let follower_ids: HashSet<&str> = followers.iter().map(|u| u.id.as_str()).collect();
    let mut result: Vec<User> = following
        .iter()
        .filter(|u| !follower_ids.contains(u.id.as_str()))
        .cloned()
        .collect();
    sort_by_followers(&mut result, order);
    result
}

/// Returns accounts that follow the user, whom the user does NOT follow back ("fans"),
/// sorted by follower count.
pub fn fans_not_followed_back(
    following: &[User],
    followers: &[User],
    order: SortOrder,
) -> Vec<User> {
    let following_ids: HashSet<&str> = following.iter().map(|u| u.id.as_str()).collect();
    let mut result: Vec<User> = followers
        .iter()
        .filter(|u| !following_ids.contains(u.id.as_str()))
        .cloned()
        .collect();
    sort_by_followers(&mut result, order);
    result
}

/// Sorts users in-place by follower count (with case-insensitive username tie-breaker).
pub fn sort_by_followers(users: &mut [User], order: SortOrder) {
    users.sort_by(|a, b| {
        let count_cmp = match order {
            SortOrder::Desc => b.followers_count().cmp(&a.followers_count()),
            SortOrder::Asc => a.followers_count().cmp(&b.followers_count()),
        };
        count_cmp.then_with(|| {
            a.username
                .to_ascii_lowercase()
                .cmp(&b.username.to_ascii_lowercase())
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PublicMetrics;

    fn make_user(id: &str, username: &str, followers: u64) -> User {
        User {
            id: id.into(),
            name: username.into(),
            username: username.into(),
            public_metrics: PublicMetrics {
                followers_count: followers,
                ..Default::default()
            },
            description: None,
        }
    }

    #[test]
    fn computes_non_followers_sorted_desc() {
        let following = vec![
            make_user("1", "mutual", 500),
            make_user("2", "small_celeb", 1_200),
            make_user("3", "mega_celeb", 1_000_000),
            make_user("4", "tiny", 10),
        ];
        let followers = vec![
            make_user("1", "mutual", 500),
            make_user("5", "fan_a", 300),
        ];

        let non_followers = not_following_back(&following, &followers, SortOrder::Desc);
        let usernames: Vec<&str> = non_followers.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(usernames, vec!["mega_celeb", "small_celeb", "tiny"]);
    }

    #[test]
    fn computes_fans_sorted_asc() {
        let following = vec![make_user("1", "mutual", 500)];
        let followers = vec![
            make_user("1", "mutual", 500),
            make_user("2", "fan_big", 50_000),
            make_user("3", "fan_small", 25),
            make_user("4", "fan_mid", 250),
        ];

        let fans = fans_not_followed_back(&following, &followers, SortOrder::Asc);
        let usernames: Vec<&str> = fans.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(usernames, vec!["fan_small", "fan_mid", "fan_big"]);
    }

    #[test]
    fn breaks_ties_alphabetically() {
        let mut users = vec![
            make_user("1", "zoe", 100),
            make_user("2", "Alice", 100),
            make_user("3", "bob", 100),
        ];
        sort_by_followers(&mut users, SortOrder::Desc);
        let usernames: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(usernames, vec!["Alice", "bob", "zoe"]);
    }
}
