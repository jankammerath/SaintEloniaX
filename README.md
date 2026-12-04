# SaintEloniaX

SaintEloniaX is a simple CLI app in Rust that allows a user to OAuth with his X account, and then lists accounts the user follows, but who don't follow back. Also lists accounts that follow the user but he does not follow back. Sorts them by follower count. Allows to remove those who do not follow back, and follow those back who follow. Max batches of 50 follows/unfollows recommended by the cli app.

## Credentials

Credentials are stored in the user's home directory at `~/.sainteloniax/credentials.json` (with `0600` permissions on Unix).

## Setup

1. Create an App in the [X Developer Portal](https://developer.x.com/) with **OAuth 2.0** enabled (User authentication settings).
2. Add `http://127.0.0.1:8787/callback` as a Callback / Redirect URI.
3. Build the CLI:

```bash
cargo build --release
```

## Usage

### 1. Authenticate with X (OAuth 2.0 PKCE)

```bash
cargo run -- auth --client-id YOUR_CLIENT_ID
```

If your X App is configured as a confidential client, also pass `--client-secret YOUR_CLIENT_SECRET` (or set `X_CLIENT_ID` / `X_CLIENT_SECRET` environment variables).

Other account commands:

```bash
cargo run -- status
cargo run -- logout
```

### 2. List Non-Followers & Fans (Sorted by Follower Count)

```bash
# Show both lists, highest follower count first (default)
cargo run -- list

# Filter to one list, sort ascending, limit output, or export JSON
cargo run -- list --only non-followers --order asc --limit 50
cargo run -- list --only fans --json
```

### 3. Unfollow Non-Followers (Recommended Max Batch: 50)

```bash
# Preview the first 50 non-followers (sorted by follower count)
cargo run -- unfollow --batch 50 --dry-run

# Unfollow up to 50 non-followers (asks for confirmation)
cargo run -- unfollow --batch 50

# Unfollow lowest follower count first
cargo run -- unfollow --batch 50 --order asc
```

### 4. Follow Back Fans (Recommended Max Batch: 50)

```bash
# Preview the first 50 fans to follow back
cargo run -- follow-back --batch 50 --dry-run

# Follow back up to 50 fans (asks for confirmation)
cargo run -- follow-back --batch 50
```

> **Note:** Batches larger than 50 trigger a warning and confirmation prompt because X enforces strict rate limits and anti-spam controls on bulk follows/unfollows.
