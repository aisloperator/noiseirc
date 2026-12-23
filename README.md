# NoiseIRC

A mobile-first IRC web app that works offline, plus the server that stays connected to IRC for it, like an IRC bouncer.

Created by [AI Sloperator](https://www.aisloperator.com/) with Claude Code.

Portions Copyright.  No license is given.

## What it is

- **One Rust binary** (`noiseirc`) that:
  - serves HTTPS on port 443 (TLS only, nothing else is listened on);
  - serves a greeting page at `/`, with a button to launch the app and instructions for adding it to a phone's home screen;
  - serves the app itself at `/app`: static files compiled into the binary, with a service worker so it opens offline;
  - offers a JSON API under `/api/`, authenticated to the user;
  - keeps each user's IRC networks connected while the app is closed, holding events the app hasn't received yet in RAM (bounded), and replays them when the app comes back.
- **One SQLite file** holds all persistent state: users (with administrators), sessions, IRC networks and their servers, which networks are connected, joined channels, and open private chats.  No message logs or analytics are stored.  The schema is migrated automatically at startup.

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

Crate dependencies: `tokio`, `rustls` + `tokio-rustls` (with the *ring* crypto backend, which also provides password hashing and randomness), `webpki-roots` (CA certificates for connecting to IRC servers over TLS), `rusqlite` (bundled SQLite), `serde` + `serde_json`, and `libc` (only for turning off echo at the password prompt).  HTTP, WebSocket and IRC are implemented in this crate.

## Installing on a server

1. Copy the `noiseirc` binary to the server, for example `/opt/noiseirc/noiseirc`.
2. Get a TLS certificate for the server's domain name, for example with Let's Encrypt (`certbot certonly --standalone -d chat.example.com`).
3. Create the database, the first administrator and the certificate settings:

   ```sh
   /opt/noiseirc/noiseirc --config
   ```

   This prompts for an administrator username and password, and the paths of the certificate chain and private key PEM files (such as `/etc/letsencrypt/live/chat.example.com/fullchain.pem` and `privkey.pem`).  Run it again at any time to reset an administrator's password or change the certificate paths.
4. Run the server: `/opt/noiseirc/noiseirc`.

The database is `noiseirc.sqlite` in the same directory as the executable.  If it isn't there (or, for `--config`, if that directory isn't writable), the user's data directory is used: `$XDG_DATA_HOME/noiseirc/` or `~/.local/share/noiseirc/` on Linux, `~/Library/Application Support/noiseirc/` on macOS, `%APPDATA%\noiseirc\` on Windows.  `--db PATH` overrides both.

### systemd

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
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The `noiseirc` user needs read access to the certificate files, and write access to the database file and its directory (SQLite writes a temporary journal file next to it).  Restart the service after the certificate is renewed.

## Command line

```
noiseirc [--db PATH] [--cert PEM] [--key PEM] [--listen ADDR]
noiseirc --config [--db PATH]
```

`--listen` defaults to `[::]:443` (falling back to `0.0.0.0:443` without IPv6).  Other ports are for development only, for example `--listen 127.0.0.1:8443`.

## Using the app

Open `https://your-server/`, tap **Open NoiseIRC**, log in, and add a network from the ☰ menu.  The top row has the menu and a tab for each network, channel and private chat.  The bottom row shows your nick (tap it to change it) and the message field.

Commands typed in the message field: `/join #channel [key]`, `/part [#channel] [reason]`, `/close` (leave the channel, or close the private chat), `/msg nick text`, `/query nick`, `/me action`, `/notice target text`, `/nick newnick`, `/topic [new topic]`, `/away [message]`, `/connect`, `/disconnect`, and `/quote raw IRC line`.  Other `/commands` are sent to the IRC server as they are.  Start a message with `//` to send a literal `/`.

## How the app talks to the bouncer

The app opens a WebSocket to `/api/ws` and sends `{"type":"hello","token":…,"since":N,"epoch":…,"client":…}`, where `since` is the last event sequence number it has stored.  The server answers with a `state` snapshot (networks, connection status, joined channels with topics and members, and open private chats), replays every buffered event after `since`, and then sends events live.  The app acknowledges what it has stored with `{"type":"ack","seq":N}`.  Each user's buffer drops events once every app instance seen in the last week has acknowledged them, and is capped at 10,000 events or 4 MiB.  If events were dropped before an app got them, or the server restarted, the app is told some messages may be missing.

The HTTP API (all except login take `Authorization: Bearer <token>`):

| Method and path | Purpose |
|---|---|
| `POST /api/login` | `{username, password}` → `{token, user}` |
| `POST /api/logout` | End this session |
| `GET /api/me` | The current user |
| `PUT /api/me/password` | `{old, new}` |
| `GET, POST /api/networks` | List, or create (`{name, nick, username, realname, password, servers: [{host, port, tls}], connect}`) |
| `GET, PUT, DELETE /api/networks/{id}` | Read, edit or delete one network |
| `POST /api/networks/{id}/connect`, `/disconnect` | Connect or disconnect |
| `GET, POST /api/users`, `PUT, DELETE /api/users/{id}` | Manage users (administrators only) |

## Development

- `cargo test` runs the unit tests.
- The web app is plain HTML, CSS and JavaScript in `web/`, with no build step; it is compiled into the binary with `include_bytes!`, so rebuild after changing it.
- `tools/make-icons.py` regenerates the app icons using only the Python standard library.
