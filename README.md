# NoiseIRC

A mobile-first IRC web app that works offline, plus the server that stays connected to one or more IRC networks at a time for it, like an IRC bouncer.  It seamlessly syncs messages across all of a user's mobile and desktop devices, despite power saving and network interruptions.  The server is designed to run on a very modest server or VPS, including AWS EC2 nano instances, and tries to be privacy-friendly and easy to deploy.  It automatically gets and renews its own TLS certificate from Let's Encrypt.

Created by [AI Sloperator](https://www.aisloperator.com/) with Claude Code.

Portions Copyright.  No license is given.

<p>
  <img src="web/icons/icon.svg" alt="NoiseIRC icon" width="200" align="top">
  &nbsp;&nbsp;&nbsp;&nbsp;
  <img src="screenshot-phone.png" alt="NoiseIRC on a phone, in a channel, with the dark theme" height="400" align="top">
</p>

## What it is

- **One Rust binary** (`noiseirc`) that:
  - serves HTTPS on port 443 (TLS only, nothing else is listened on), and gets and renews its own certificate from Let's Encrypt;
  - serves a greeting page at `/`, with a button to launch the app and instructions for adding it to a phone's home screen;
  - serves the app itself at `/app`: static files compiled into the binary, with a service worker so it opens offline;
  - offers a JSON API under `/api/`, authenticated to the user;
  - keeps each user's IRC networks connected while the app is closed, holding recent messages in RAM for a limited time, and replays what the app missed when it comes back.
- **One SQLite file** holds all persistent state: users (with administrators), sessions, IRC networks and their servers, which networks are connected, joined channels, open private chats, and the TLS certificate with its private key.  No message logs or analytics are stored.  The schema is migrated automatically at startup.

## Building

```sh
cargo build --release
```

The binary is `target/release/noiseirc`.  SQLite is compiled in, so there is no runtime dependency on a system SQLite or anything else.

### 64-bit ARM (AWS EC2 Graviton)

To cross-compile on x86_64 Debian:

```sh
rustup target add aarch64-unknown-linux-gnu
sudo apt install gcc-aarch64-linux-gnu
cargo build --release --target aarch64-unknown-linux-gnu
```

The binary is `target/aarch64-unknown-linux-gnu/release/noiseirc`.  `.cargo/config.toml` sets the cross linker.  The binary needs glibc 2.34 or later, so it runs on Amazon Linux 2023, Ubuntu 22.04 and later, and Debian 12 and later.

Crate dependencies: `tokio`, `rustls` + `tokio-rustls` (with the *ring* crypto backend, which also provides password hashing and randomness), `webpki-roots` (CA certificates for connecting to IRC servers and Let's Encrypt over TLS), `rusqlite` (bundled SQLite), `serde` + `serde_json`, and `libc` (only for turning off echo at the password prompt).  HTTP, WebSocket, IRC and ACME (the Let's Encrypt protocol) are implemented in this crate.

## Installing on a server

1. Copy the `noiseirc` binary to the server, for example `/opt/noiseirc/noiseirc`.
2. Point the server's domain name at it in DNS, and let the Internet connect to its port 443 (on AWS, in the security group).  A public IP address also works, without a domain name.
3. Create the database, the first administrator and the certificate settings:

   ```sh
   /opt/noiseirc/noiseirc --config
   ```

   This prompts for an administrator username and password, and the server's domain name or public IP address (or several, separated by commas), and asks you to agree to Let's Encrypt's Subscriber Agreement.  Run it again at any time to reset an administrator's password or change the names; restart the server after changing names.
4. Run the server: `/opt/noiseirc/noiseirc`.  It logs `got a TLS certificate` when HTTPS is ready, usually within a minute.

The database is `noiseirc.sqlite` in the same directory as the executable.  If it isn't there (or, for `--config`, if that directory isn't writable), the user's data directory is used: `$XDG_DATA_HOME/noiseirc/` or `~/.local/share/noiseirc/` on Linux, `~/Library/Application Support/noiseirc/` on macOS, `%APPDATA%\noiseirc\` on Windows.  `--db PATH` overrides both.

### Debian package

Releases include a `.deb` for Debian 13, for amd64 and for arm64 (64-bit ARM, such as AWS Graviton).  Do step 2 above first, and then:

```sh
sudo apt install ./noiseirc_VERSION-1_amd64.deb     # or _arm64.deb
```

The installer asks for the same things as `noiseirc --config`, and then starts the server as a systemd service, `noiseirc`, which runs as the user `noiseirc`.  To reset an administrator's password or change the names later, run `sudo dpkg-reconfigure noiseirc`.  If you leave the username empty in a new installation, or debconf can't ask questions, the server doesn't start until you do that.

The database is `/var/lib/noiseirc/noiseirc.sqlite`: the service sets `XDG_DATA_HOME` to `/var/lib`, the standard place for the data of system services.  Only the `noiseirc` user and root have access to it.  Start and stop the server with `sudo systemctl start noiseirc` and `sudo systemctl stop noiseirc`; its log is in `journalctl -u noiseirc`.  Upgrading or removing the package keeps it; **purging the package deletes it**.

For unattended installation, preseed `noiseirc/username`, `noiseirc/password`, `noiseirc/password-again`, `noiseirc/names` and `noiseirc/agree` with `debconf-set-selections`.

### HTTPS certificate

The server requests its certificate from [Let's Encrypt](https://letsencrypt.org/) when it first starts, and renews it without a restart: with a third of its lifetime left, or half for lifetimes under ten days.  Certificates that include an IP address last only about six days, because that is all Let's Encrypt offers for them.

Let's Encrypt checks each name by connecting to it on port 443 (the TLS-ALPN-01 challenge), so port 80 is not used.  Every configured name and address must therefore reach this server directly, not through a proxy that handles TLS itself.  If a request fails, the reason is logged, and the server retries after 1, 10 and 100 minutes, and then every 12 hours.  Restarting the server retries at once.

To try things out without using up Let's Encrypt's rate limits, use its staging server, whose certificates browsers don't trust: `--acme-directory https://acme-staging-v02.api.letsencrypt.org/directory`.

To use certificate files from elsewhere instead, pass `--cert` and `--key`, and restart the server when they are renewed.  File paths configured with earlier versions keep working until a domain name or IP address is configured.

### If no administrator can log in

Administrators can remove administrator privileges, also their own, in the app under ☰ → **Users**.  The app doesn't let the last administrator do that, but it can't know whether the others can still log in.  To give the privileges to an existing user, run this on the server:

```sh
noiseirc --make-admin USERNAME
```

With the Debian package, run it as the server's user, and say where the database is:

```sh
sudo runuser -u noiseirc -- noiseirc --make-admin USERNAME --db /var/lib/noiseirc/noiseirc.sqlite
```

It changes the database directly, and works while the server is running, without a restart.  The user's password stays the same.  To reset a forgotten password, or create a new administrator, use `noiseirc --config`, or `sudo dpkg-reconfigure noiseirc` with the Debian package.

### systemd

The Debian package includes a unit like this one.  The server never runs as root: `AmbientCapabilities` lets it listen on port 443 as the `noiseirc` user, and the two lines after that keep it from getting any other privilege.

```ini
# /etc/systemd/system/noiseirc.service
[Unit]
Description=NoiseIRC
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/noiseirc/noiseirc
User=noiseirc
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The `noiseirc` user must own the database file and be able to write to its directory (SQLite writes a temporary journal file next to it).  The database holds private keys and passwords, so the server removes other users' access to it.

## Command line

```
noiseirc [--db PATH] [--listen ADDR] [--cert PEM --key PEM]
         [--acme-directory URL] [--acme-ca PEM]
noiseirc --config [--db PATH]
noiseirc --make-admin USERNAME [--db PATH]
noiseirc --config-batch --db PATH
noiseirc --config-names --db PATH
```

`--listen` defaults to `[::]:443` (falling back to `0.0.0.0:443` without IPv6).  Other ports are for development only, for example `--listen 127.0.0.1:8443`.

`--make-admin` is described under **If no administrator can log in**.

`--config-batch` and `--config-names` are for the Debian package's scripts, in `packaging/debian/`: the first reads the answers to `--config` from standard input, and the second prints the configured names.

## Using the app

Open `https://your-server/`, tap **Open NoiseIRC**, log in, and add a network from the ☰ menu.  The top row has the menu and a tab for each network, channel and private chat.  The bottom row shows your nick (tap it to change it) and the message field.

Commands typed in the message field: `/join #channel [key]`, `/part [#channel] [reason]`, `/close` (leave the channel, or close the private chat), `/clear` or `/c` (delete the tab's messages), `/msg nick text`, `/query nick`, `/me action`, `/notice target text`, `/nick newnick`, `/topic [new topic]`, `/away [message]`, `/connect`, `/disconnect`, and `/quote raw IRC line`.  Other `/commands` are sent to the IRC server as they are.  Start a message with `//` to send a literal `/`.

When the server has a newer version of the app than the one that is running, a bar at the top says so.  Tap **Update** to load the new version; what you were typing is kept.

The app has a light and a dark theme.  Choose one under ☰ → **Theme**, or leave it on **Auto** (the default) to follow the phone's or computer's own setting; if the browser doesn't tell the app what that is, Auto is light.  The choice is kept on each device separately, and logging out doesn't change it.

### Logging in to a network with SASL

Some networks require you to log in to your account while connecting, when the connection comes from a cloud or hosting provider's address.  [Libera.Chat](https://libera.chat/guides/sasl) does this for many of them.  It is also a good way to log in to your account on any network that has SASL.

1. Register an account on the network once, with any IRC client, from an address where that is allowed (such as at home).  On Libera.Chat, this is `/msg NickServ REGISTER password email`, and then what the e-mail says to do.
2. In NoiseIRC, add or edit the network, and set **SASL account** (usually the nick you registered) and **SASL password**.  Every server of the network needs TLS.
3. Connect; if it was already connected, disconnect first.  From then on, the server logs in every time it connects.

If the login doesn't work, NoiseIRC doesn't connect without it.  It tries again later, but if the account or password is refused three times in a row, it stops until you connect again.  The mechanism is `PLAIN`.  To stop using SASL, empty **SASL account**; this also deletes the password from the server.

## How long the server keeps messages

The server is only a temporary buffer for messages, in RAM and never on disk.  Every hour, it deletes the messages that:

- at least one of the user's devices has received, and that were stored at least 24 hours ago (so that the user's other devices have a day to get them too); or
- were stored at least 30 days ago, received or not (`message_max_days`).

It also keeps at most 100 messages for each tab of each user (`tab_max_messages`), deleting the oldest when a new one comes in.  Other events, such as people joining, are kept in the same way, but counted separately.  All of a user's tabs together are limited to 10,000 messages and events, or 4 MiB.

When a user leaves a channel or closes a private chat, in any of their apps, its tab closes in all of them, and everything saved about it is deleted right away: on the server, and in each app (one that is offline does so when it next connects).  If the tab is opened again later, it starts out empty.  Being kicked or disconnected doesn't close a tab.

`/clear`, or ☰ → **Clear**, deletes the messages of the tab you are looking at, in the same way, but keeps the tab open.  What the server has about someone quitting or changing nicks can be about several tabs, so it stays until it expires, but isn't shown in the cleared tab.

Administrators can change the two named numbers in the app, under ☰ → **Server settings**.  Changes apply immediately.

When messages were deleted before a device got them, the app shows "…some messages were missed…" in that tab.

Administrators can also see everything that the server has about their own account, to look into problems with syncing or with how long messages are kept: ☰ → **Debug information**.  It has the account's sessions, networks, channels and private chats, the live IRC state, and every buffered message and event.  It leaves out passwords, channel keys and session tokens, and has nothing about other users' accounts.

## How the app talks to the bouncer

The app opens a WebSocket to `/api/ws` and sends `{"type":"hello","token":…,"since":N,"epoch":…}`, where `since` is the last event sequence number it has stored.  The server answers with a `state` snapshot (networks, connection status, joined channels with topics and members, and open private chats), replays every buffered event after `since`, sends `{"type":"replayed","seq":N}`, and then sends events live.  The app acknowledges what it has stored with `{"type":"ack","seq":N}`.  When it has heard nothing for a while, it sends `{"type":"ping"}`, and if the server doesn't answer with `{"type":"pong"}` in time, it reconnects.  The `state` lists the tabs where the app missed messages in `missed`, and has `gap` set if the server restarted since the app last connected, which loses all buffered messages.  Each network's `opened` has the time that each channel's and private chat's tab was opened or last cleared, and under an empty name, the time that the network's own tab was last cleared, if it was.  The app deletes any older lines that it has for that tab.  Apps that are connected when a tab is cleared get a `clear` event.  The state's `client_version` is the version of the app that the server has, so that the app can offer to update itself.

The app's copy of topics, members, nicks and connection status always comes from the latest `state`, plus the live events after it; replayed events only add lines to tabs.  So it is right again after every reconnect, whatever the app missed.  Live events have consecutive sequence numbers: if one is skipped, or the app fails to process one, the app reconnects to get the `state` again.  If a connection falls too far behind, the server sends a new `state` by itself.

The server decides which tab an event's text belongs to when the event happens: if there is no tab for its channel or nick then, its target is empty, which means the network's own tab.  The app ignores text for a tab that has been closed since, such as by another device.

The HTTP API (all except login take `Authorization: Bearer <token>`):

| Method and path | Purpose |
|---|---|
| `POST /api/login` | `{username, password}` → `{token, user}` |
| `POST /api/logout` | End this session |
| `GET /api/me` | The current user |
| `PUT /api/me/password` | `{old, new}` |
| `GET, POST /api/networks` | List, or create (`{name, nick, username, realname, password, sasl_account, sasl_password, servers: [{host, port, tls}], connect}`) |
| `GET, PUT, DELETE /api/networks/{id}` | Read, edit or delete one network |
| `POST /api/networks/{id}/connect`, `/disconnect` | Connect or disconnect |
| `GET, POST /api/users`, `PUT, DELETE /api/users/{id}` | Manage users (administrators only) |
| `GET, PUT /api/settings` | `{message_max_days, tab_max_messages}` (administrators only) |
| `GET /api/debug` | Everything the server has about the current user, as plain text (administrators only) |

## Development

- `cargo test` runs the unit tests.  `cargo test -- --ignored` also checks request signing against Let's Encrypt's staging server (without creating an account).
- `--acme-directory` and `--acme-ca` point the server at a local ACME test server.
- The web app is plain HTML, CSS and JavaScript in `web/`, with no build step; it is compiled into the binary with `include_bytes!`, so rebuild after changing it.
- When changing the app (anything in `web/` except the greeting page, `index.html` and `site.css`), set `CLIENT_VERSION` in `web/app.js` to the version of the next release.  It is always the server version in which the app last changed, so releases that only change the server leave it alone.  `tools/build-deb.sh` refuses to build a release where it is wrong.
- `tools/build-deb.sh vX.Y.Z` builds the Debian packages of a tagged release, for amd64 and arm64.  Every GitHub release includes both.  It cross-compiles, so it needs the arm64 packages listed under **Building**.
- `tools/make-icons.py` regenerates the app icons using only the Python standard library.
