# SaintEloniaX

SaintEloniaX is a simple CLI app in Rust that allows a user to OAuth with his X account, and then lists accounts the user follows, but who don't follow back. Also lists accounts that follow the user but he does not follow back. Sorts them by follower count. Allows to remove those who do not follow back, and follow those back who follow. Max batches of 50 follows/unfollows recommended by the cli app.

# Credentials

Credentials are stored in user's home directory.