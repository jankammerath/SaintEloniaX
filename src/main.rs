mod analysis;
mod api;
mod credentials;
mod models;
mod oauth;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use reqwest::Client;
use std::io::{self, Write};
use std::time::Duration;

use crate::analysis::{
    fans_not_followed_back, not_following_back, SortOrder, RECOMMENDED_MAX_BATCH,
};
use crate::api::XClient;
use crate::credentials::{
    credentials_path, delete_credentials, load_credentials, save_credentials, DEFAULT_REDIRECT_URI,
};
use crate::models::User;
use crate::oauth::authorize_interactive;

#[derive(Parser, Debug)]
#[command(
    name = "sainteloniax",
    version,
    about = "OAuth with X, list non-followers & fans sorted by follower count, and batch follow/unfollow"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Authenticate with your X account via OAuth 2.0 (PKCE) and store credentials in your home directory
    Auth {
        /// X App OAuth 2.0 Client ID (reuses saved client_id or prompts if omitted)
        #[arg(long, env = "X_CLIENT_ID")]
        client_id: Option<String>,

        /// Optional X App OAuth 2.0 Client Secret (only required for confidential clients)
        #[arg(long, env = "X_CLIENT_SECRET")]
        client_secret: Option<String>,

        /// Local callback redirect URI registered in your X Developer App
        #[arg(long, default_value = DEFAULT_REDIRECT_URI)]
        redirect_uri: String,
    },

    /// Show current authentication status and credentials file location
    Status,

    /// Remove stored X credentials from your home directory
    Logout,

    /// List accounts you follow who don't follow back, and accounts who follow you that you don't follow back
    List {
        /// Which list(s) to display
        #[arg(long, value_enum, default_value_t = ListFilter::All)]
        only: ListFilter,

        /// Sort order by follower count
        #[arg(long, value_enum, default_value_t = SortOrder::Desc)]
        order: SortOrder,

        /// Maximum number of accounts to display per list
        #[arg(long)]
        limit: Option<usize>,

        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },

    /// Unfollow accounts that do not follow you back (recommended max batch: 50)
    Unfollow {
        /// Number of accounts to unfollow in this batch (recommended max: 50)
        #[arg(long, default_value_t = RECOMMENDED_MAX_BATCH)]
        batch: usize,

        /// Sort order by follower count before taking the batch
        #[arg(long, value_enum, default_value_t = SortOrder::Desc)]
        order: SortOrder,

        /// Preview which accounts would be unfollowed without making changes
        #[arg(long)]
        dry_run: bool,

        /// Skip confirmation prompts
        #[arg(short, long)]
        yes: bool,

        /// Delay in milliseconds between API requests
        #[arg(long, default_value_t = 500)]
        delay_ms: u64,
    },

    /// Follow back accounts that follow you (recommended max batch: 50)
    FollowBack {
        /// Number of accounts to follow back in this batch (recommended max: 50)
        #[arg(long, default_value_t = RECOMMENDED_MAX_BATCH)]
        batch: usize,

        /// Sort order by follower count before taking the batch
        #[arg(long, value_enum, default_value_t = SortOrder::Desc)]
        order: SortOrder,

        /// Preview which accounts would be followed without making changes
        #[arg(long)]
        dry_run: bool,

        /// Skip confirmation prompts
        #[arg(short, long)]
        yes: bool,

        /// Delay in milliseconds between API requests
        #[arg(long, default_value_t = 500)]
        delay_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ListFilter {
    All,
    NonFollowers,
    Fans,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let http = Client::builder()
        .user_agent(format!("SaintEloniaX/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("Failed to initialize HTTP client")?;

    match cli.command {
        Commands::Auth {
            client_id,
            client_secret,
            redirect_uri,
        } => cmd_auth(&http, client_id, client_secret, redirect_uri).await,
        Commands::Status => cmd_status(),
        Commands::Logout => cmd_logout(),
        Commands::List {
            only,
            order,
            limit,
            json,
        } => cmd_list(&http, only, order, limit, json).await,
        Commands::Unfollow {
            batch,
            order,
            dry_run,
            yes,
            delay_ms,
        } => cmd_batch_action(&http, BatchAction::Unfollow, batch, order, dry_run, yes, delay_ms).await,
        Commands::FollowBack {
            batch,
            order,
            dry_run,
            yes,
            delay_ms,
        } => cmd_batch_action(&http, BatchAction::FollowBack, batch, order, dry_run, yes, delay_ms).await,
    }
}

async fn cmd_auth(
    http: &Client,
    client_id: Option<String>,
    client_secret: Option<String>,
    redirect_uri: String,
) -> Result<()> {
    let existing = load_credentials()?;

    let client_id = match client_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => match existing.as_ref().map(|c| c.client_id.clone()) {
            Some(saved) if !saved.is_empty() => {
                println!("Using saved OAuth 2.0 Client ID.");
                saved
            }
            _ => prompt_line("Enter your X App OAuth 2.0 Client ID: ")?,
        },
    };

    if client_id.is_empty() {
        bail!("Client ID cannot be empty.");
    }

    let client_secret = client_secret.or_else(|| existing.and_then(|c| c.client_secret));

    let mut creds = authorize_interactive(http, client_id, client_secret, redirect_uri).await?;
    let mut client = XClient::new(http.clone(), creds.clone());

    match client.get_me().await {
        Ok(me) => {
            creds.user_id = Some(me.id.clone());
            creds.username = Some(me.username.clone());
            let path = save_credentials(&creds)?;
            println!(
                "Authenticated as @{} ({}) — {} followers, {} following.",
                me.username,
                me.name,
                format_number(me.followers_count()),
                format_number(me.following_count())
            );
            println!("Credentials saved to {}", path.display());
        }
        Err(err) => {
            let path = save_credentials(&creds)?;
            println!("Tokens saved to {}, but failed to fetch /2/users/me: {err}", path.display());
        }
    }

    Ok(())
}

fn cmd_status() -> Result<()> {
    let path = credentials_path()?;
    println!("Credentials file: {}", path.display());

    match load_credentials()? {
        None => {
            println!("Status: Not authenticated. Run `sainteloniax auth` to log in.");
        }
        Some(creds) => {
            let user_display = creds
                .username
                .as_deref()
                .map(|u| format!("@{u}"))
                .unwrap_or_else(|| "(unknown user)".to_string());
            let id_display = creds.user_id.as_deref().unwrap_or("unknown");
            let token_state = if !creds.has_access_token() {
                "missing token"
            } else if creds.is_expired() {
                if creds.refresh_token.is_some() {
                    "expired (will auto-refresh)"
                } else {
                    "expired (re-auth required)"
                }
            } else {
                "active"
            };
            println!("Account: {user_display} (id: {id_display})");
            println!("Token status: {token_state}");
            println!(
                "Refresh token: {}",
                if creds.refresh_token.is_some() {
                    "present"
                } else {
                    "not present"
                }
            );
        }
    }

    Ok(())
}

fn cmd_logout() -> Result<()> {
    let path = credentials_path()?;
    if delete_credentials()? {
        println!("Removed credentials from {}", path.display());
    } else {
        println!("No credentials found at {}", path.display());
    }
    Ok(())
}

async fn load_authed_client(http: &Client) -> Result<(XClient, String)> {
    let creds = load_credentials()?
        .context("No credentials found. Run `sainteloniax auth` first.")?;
    let mut client = XClient::new(http.clone(), creds);
    let user_id = client.ensure_user_id().await?;
    Ok((client, user_id))
}

async fn fetch_relationships(client: &mut XClient, user_id: &str) -> Result<(Vec<User>, Vec<User>)> {
    eprintln!("Fetching accounts you follow...");
    let following = client.get_all_following(user_id).await?;
    eprintln!("Fetched {} following.", following.len());

    eprintln!("Fetching your followers...");
    let followers = client.get_all_followers(user_id).await?;
    eprintln!("Fetched {} followers.", followers.len());

    Ok((following, followers))
}

async fn cmd_list(
    http: &Client,
    only: ListFilter,
    order: SortOrder,
    limit: Option<usize>,
    json: bool,
) -> Result<()> {
    let (mut client, user_id) = load_authed_client(http).await?;
    let (following, followers) = fetch_relationships(&mut client, &user_id).await?;

    let mut non_followers = not_following_back(&following, &followers, order);
    let mut fans = fans_not_followed_back(&following, &followers, order);

    let total_non_followers = non_followers.len();
    let total_fans = fans.len();

    if let Some(max) = limit {
        non_followers.truncate(max);
        fans.truncate(max);
    }

    if json {
        let output = match only {
            ListFilter::All => serde_json::json!({
                "following_count": following.len(),
                "followers_count": followers.len(),
                "not_following_back_count": total_non_followers,
                "fans_not_followed_back_count": total_fans,
                "not_following_back": non_followers,
                "fans_not_followed_back": fans,
            }),
            ListFilter::NonFollowers => serde_json::json!({
                "not_following_back_count": total_non_followers,
                "not_following_back": non_followers,
            }),
            ListFilter::Fans => serde_json::json!({
                "fans_not_followed_back_count": total_fans,
                "fans_not_followed_back": fans,
            }),
        };
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(());
    }

    if only == ListFilter::All || only == ListFilter::NonFollowers {
        println!(
            "\n=== Not Following Back ({total_non_followers} total, sorted by followers {:?}) ===",
            order
        );
        print_users_table(&non_followers);
        if total_non_followers > RECOMMENDED_MAX_BATCH {
            println!(
                "Tip: Run `sainteloniax unfollow --batch {RECOMMENDED_MAX_BATCH}` to unfollow in recommended batches of max {RECOMMENDED_MAX_BATCH}."
            );
        }
    }

    if only == ListFilter::All || only == ListFilter::Fans {
        println!(
            "\n=== Following You, Not Followed Back ({total_fans} total, sorted by followers {:?}) ===",
            order
        );
        print_users_table(&fans);
        if total_fans > RECOMMENDED_MAX_BATCH {
            println!(
                "Tip: Run `sainteloniax follow-back --batch {RECOMMENDED_MAX_BATCH}` to follow back in recommended batches of max {RECOMMENDED_MAX_BATCH}."
            );
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchAction {
    Unfollow,
    FollowBack,
}

async fn cmd_batch_action(
    http: &Client,
    action: BatchAction,
    batch: usize,
    order: SortOrder,
    dry_run: bool,
    yes: bool,
    delay_ms: u64,
) -> Result<()> {
    if batch == 0 {
        println!("Batch size is 0; nothing to do.");
        return Ok(());
    }

    if batch > RECOMMENDED_MAX_BATCH {
        eprintln!(
            "Warning: Requested batch size ({batch}) exceeds the recommended maximum of {RECOMMENDED_MAX_BATCH} follows/unfollows per batch."
        );
        eprintln!(
            "Large batches can trigger X API rate limits or anti-spam restrictions."
        );
        if !yes && !dry_run {
            let proceed = confirm(&format!(
                "Continue with batch size {batch} anyway? (Tip: use --batch {RECOMMENDED_MAX_BATCH}) [y/N]: "
            ))?;
            if !proceed {
                println!("Aborted.");
                return Ok(());
            }
        }
    }

    let (mut client, user_id) = load_authed_client(http).await?;
    let (following, followers) = fetch_relationships(&mut client, &user_id).await?;

    let mut targets = match action {
        BatchAction::Unfollow => not_following_back(&following, &followers, order),
        BatchAction::FollowBack => fans_not_followed_back(&following, &followers, order),
    };

    if targets.is_empty() {
        match action {
            BatchAction::Unfollow => println!("Everyone you follow follows you back!"),
            BatchAction::FollowBack => println!("You already follow back all of your followers!"),
        }
        return Ok(());
    }

    let total_candidates = targets.len();
    targets.truncate(batch);

    let verb = match action {
        BatchAction::Unfollow => "unfollow",
        BatchAction::FollowBack => "follow back",
    };

    println!(
        "\nSelected {} of {} candidate account(s) to {verb} (sorted by followers {:?}):",
        targets.len(),
        total_candidates,
        order
    );
    print_users_table(&targets);

    if dry_run {
        println!("Dry run complete. No changes were made.");
        return Ok(());
    }

    if !yes {
        let ok = confirm(&format!(
            "Proceed to {verb} these {} account(s)? [y/N]: ",
            targets.len()
        ))?;
        if !ok {
            println!("Aborted.");
            return Ok(());
        }
    }

    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let delay = Duration::from_millis(delay_ms);

    for (idx, user) in targets.iter().enumerate() {
        let step = idx + 1;
        let result = match action {
            BatchAction::Unfollow => client.unfollow_user(&user_id, &user.id).await,
            BatchAction::FollowBack => client.follow_user(&user_id, &user.id).await,
        };

        match result {
            Ok(state) => {
                succeeded += 1;
                match action {
                    BatchAction::Unfollow => {
                        let status = if state.following {
                            " (still following)"
                        } else {
                            ""
                        };
                        println!(
                            "[{step}/{}] Unfollowed @{} ({} followers){status}",
                            targets.len(),
                            user.username,
                            format_number(user.followers_count())
                        );
                    }
                    BatchAction::FollowBack => {
                        let suffix = if state.pending_follow {
                            " (follow request pending)"
                        } else if !state.following {
                            " (not following)"
                        } else {
                            ""
                        };
                        println!(
                            "[{step}/{}] Followed @{} ({} followers){suffix}",
                            targets.len(),
                            user.username,
                            format_number(user.followers_count())
                        );
                    }
                }
            }
            Err(err) => {
                failed += 1;
                eprintln!(
                    "[{step}/{}] Failed to {verb} @{}: {err}",
                    targets.len(),
                    user.username
                );
            }
        }

        if step < targets.len() && delay_ms > 0 {
            tokio::time::sleep(delay).await;
        }
    }

    println!("\nDone: {succeeded} succeeded, {failed} failed.");
    let remaining = total_candidates.saturating_sub(targets.len());
    if remaining > 0 {
        println!(
            "{remaining} candidate account(s) remaining. Run again later in batches of up to {RECOMMENDED_MAX_BATCH}."
        );
    }

    Ok(())
}

fn print_users_table(users: &[User]) {
    if users.is_empty() {
        println!("  (none)");
        return;
    }

    println!(
        "{:>4}  {:<22}  {:>12}  {:>12}  {}",
        "#", "Username", "Followers", "Following", "Name"
    );
    println!("{}", "-".repeat(78));

    for (idx, user) in users.iter().enumerate() {
        let handle = format!("@{}", user.username);
        let name = truncate_str(&user.name, 26);
        println!(
            "{:>4}  {:<22}  {:>12}  {:>12}  {}",
            idx + 1,
            truncate_str(&handle, 22),
            format_number(user.followers_count()),
            format_number(user.following_count()),
            name
        );
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else if max_chars <= 1 {
        chars.into_iter().take(max_chars).collect()
    } else {
        let mut out: String = chars.into_iter().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

fn confirm(prompt: &str) -> Result<bool> {
    let answer = prompt_line(prompt)?;
    Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_numbers_with_commas() {
        assert_eq!(format_number(0), "0");
        assert_eq!(format_number(42), "42");
        assert_eq!(format_number(999), "999");
        assert_eq!(format_number(1_000), "1,000");
        assert_eq!(format_number(12_345_678), "12,345,678");
    }

    #[test]
    fn truncates_unicode_safely() {
        assert_eq!(truncate_str("hello", 10), "hello");
        assert_eq!(truncate_str("hello world", 5), "hell…");
        assert_eq!(truncate_str("🚀✨🔥🎉", 3), "🚀✨…");
    }
}
