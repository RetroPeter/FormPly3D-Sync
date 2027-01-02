<p align="center">
  <img src="docs/img/formply3d-sync-lockup-light.svg" alt="FormPly3D Sync" width="420">
</p>

<h1 align="center">FormPly3D Sync</h1>

<p align="center">🇩🇪 <a href="README.md">Deutsch</a> | 🇬🇧 <b>English</b></p>

<p align="center"><a href="https://www.FormPly3D.de">www.FormPly3D.de</a></p>

<p align="center"><a href="https://www.buymeacoffee.com/RetroPeter"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" width="217"></a></p>

**FormPly3D Sync** is the self-hosted sync server for
[FormPly3D](https://github.com/RetroPeter/FormPly3D), the parametric CAD for Windows, macOS, iPad and
iPhone, and for [FormPly3D Vault](https://github.com/RetroPeter/FormPly3D-Vault), the library for 3D printing files. It keeps designs and
models in step across all your devices and runs as a small Docker container on a NAS, a home
server or a Raspberry Pi.

> Everything is encrypted on your devices before it reaches the server. The server stores
> ciphertext only: neither it nor an admin can read it.

<p align="center">
  <img src="docs/img/screenshot.png" alt="The FormPly3D Sync overview with designs, deleted designs and Vault files" width="900">
</p>

## Channels

Both apps share the same accounts, the same sync passphrase and the same encryption, but keep
their data in separate **channels**:

| Channel | App | History | Trash |
|---|---|---|---|
| `design` | FormPly3D (Windows, Mac, iPad, iPhone, Android) | last 10 versions | restorable for 60 days |
| `vault` | FormPly3D Vault | last 3 versions | restorable for 60 days |

- An app only sees its own channel: changes, live updates and downloads
- Every item stays in the channel it was created in
- The channel is also stored inside the encrypted metadata, so the apps notice if a server
  moves an item into another channel
- Apps without channel support automatically use the `design` channel
- The Vault's history and trash can be changed with `FORMPLY_VAULT_KEEP_REVISIONS` and
  `FORMPLY_VAULT_TRASH_DAYS`
- When the Vault library itself lies on a NAS (a network drive), the Vault uploads **no
  files** to the server, so nothing is stored twice. The PCs then share tags, notes and the
  rest directly through the library folder. The server is only needed for libraries that lie
  locally on each PC

## Features

- **End-to-end encrypted:** contents, file names and folders are encrypted on the device with
  AES-256-GCM. The key comes from the sync passphrase, which only you know
- **Web interface:** first-run setup of the admin account, overview of storage and devices,
  server address and fingerprint to copy, change your own password; light or dark, switchable
  at the top right (the choice is kept in the browser)
- **Account management for admins:** create accounts, set passwords, grant or revoke admin
  rights, reset the sync passphrase, delete accounts, block any account's devices
- **Two apps, one account:** FormPly3D syncs designs (`.formply`), 3D models (STEP, IGES, STL,
  3MF, OBJ, glTF) and DXF, FormPly3D Vault the whole model library with previews, photos and
  instructions. Each in its own [channel](#channels)
- **Trash for designs and the Vault:** deleted designs and Vault files stay restorable for
  60 days, then the server cleans them up by itself. Designs deleted by mistake come back
  under "Deleted designs" in the web interface and return to the devices at the next sync.
  Both trashes can be emptied there right away
- **Empty Vault data:** once the library lives on a NAS, a button in the web interface removes
  all Vault files of the account from the server. The files on the devices and the FormPly3D
  designs stay
- **No data loss on conflicts:** if the same file was changed on two devices, both versions
  are kept
- **Live sync and history:** devices learn about changes at once. The last 10 versions of
  each design and the last 3 of each Vault file stay encrypted on the server
- **Made for big libraries:** every change is written as a short journal entry instead of
  rewriting the whole index each time
- **Secure transport:** HTTPS in the container with a self-signed certificate (the app shows
  its fingerprint to compare), your own certificate, a reverse proxy, or LAN-only
- **Small and hardened:** a static Go program without third-party dependencies, running
  without root on a read-only file system. Images for amd64 and arm64

## Install

You need Docker with Compose. Ready-made images are at `ghcr.io/retropeter/formply3d-sync`.

```bash
mkdir formply3d-sync && cd formply3d-sync
curl -fsSLO https://raw.githubusercontent.com/RetroPeter/FormPly3D-Sync/main/docker-compose.yml
```

Put your server's IP address (and name, if you like) into `FORMPLY_TLS_HOSTS` in
[`docker-compose.yml`](docker-compose.yml) and start it:

```bash
docker compose up -d
```

Then open **`https://<address>:9090`** in a browser. On the first visit the browser warns
about the self-signed certificate; that is expected. If port 9090 is taken, use for example
`"9091:9090"` under `ports` and open `https://<address>:9091`.

## First run and web interface

On the first start the page asks for the **admin account**, suggesting the name `Admin`. The
form only appears while there is no admin account, and only from the home network.

| Area | Who | What |
|---|---|---|
| **Overview** | every account | one row of tiles each for FormPly3D (designs, revisions, server) and FormPly3D Vault (files, revisions, trash) with "Empty trash" and "Empty Vault data" (each asks first), "Deleted designs" to restore (only while something is in it), storage with history, version, server address and fingerprint for the app, signed-in devices with their app (block); admins in the home network can reset the fingerprint |
| **My account** | every account | change your own password (other devices are signed out), sync passphrase status |
| **Accounts** | admins | create accounts, set passwords, grant/revoke admin rights, reset the passphrase, delete, unfold and block devices |

So nobody locks themselves out: admins change their own account under "My account", the last
admin account always stays, and deleting an account means typing its name. The browser
sign-in only lasts for the tab. The interface speaks German or English, by the browser's language.

## Connect the app

In FormPly3D and in FormPly3D Vault, tap the cloud icon at the top right and enter:

- **Server:** `<address>:9090`, for example `192.168.178.30:9090`. The app tries https
  first. It takes unencrypted http only in your own network and VPN (private IPs, device
  names, `.local`, `.lan`, `.home.arpa`, `.internal`); everywhere else https is required
- **User**, **password** and a **device name**
- **Sync passphrase:** the first device of an account sets it (at least 12 characters); all
  other devices need the same one, in both apps

On the first connection the app shows the **fingerprint** of the server certificate. Compare
it with the status page (Overview, card "In der App verbinden") and tap **"It matches: trust
and connect"**.

> **Important:** only you know the sync passphrase. If it is lost, nobody, not even the
> admin, can recover the designs. Keep it in a password manager.

## Modes

| File | Mode | For |
|---|---|---|
| [`docker-compose.yml`](docker-compose.yml) | `https` | **Recommended:** NAS or home server, access at home or via VPN |
| [`deploy/docker-compose.caddy.yml`](deploy/docker-compose.caddy.yml) | `proxy` | access from the internet with your own domain and a Let's Encrypt certificate |
| [`deploy/docker-compose.lan.yml`](deploy/docker-compose.lan.yml) | `lan` | home network only, no TLS (designs stay encrypted anyway) |

On the road, a VPN such as WireGuard or Tailscale with the `https` mode is safest, with
`FORMPLY_ALLOWED_CIDRS="192.168.178.0/24,100.64.0.0/10"`.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `FORMPLY_MODE` | `https` | `https`, `lan` or `proxy` |
| `FORMPLY_LISTEN` | `:9090` | address and port in the container |
| `FORMPLY_DATA` | `/data` | data directory |
| `FORMPLY_TLS_HOSTS` | empty | names and IPs for the self-signed certificate, comma-separated |
| `FORMPLY_TLS_CERT`, `FORMPLY_TLS_KEY` | empty | your own certificate; empty = self-signed in `/data/tls` |
| `FORMPLY_ALLOWED_CIDRS` | `lan`: private networks | only accept these client networks |
| `FORMPLY_TRUSTED_PROXIES` | private networks | who may connect in `proxy` mode; the proxy must set `X-Forwarded-Proto` and `X-Forwarded-For` (Caddy and Traefik do so by default) |
| `FORMPLY_WEB` | `lan` | web interface: `lan` (home and allowed networks), `on` (everywhere) or `off` |
| `FORMPLY_MAX_BLOB_MB` | `1024` | largest file in MiB |
| `FORMPLY_KEEP_REVISIONS` | `10` | versions kept per design (channel `design`) |
| `FORMPLY_VAULT_KEEP_REVISIONS` | `3` | versions kept per Vault file |
| `FORMPLY_VAULT_TRASH_DAYS` | `60` | days in the Vault trash; `0` turns it off |

## A folder instead of a volume (Synology & co.)

The server runs as user `65532` in the container, not as root. If you mount a folder instead
of the Docker volume, that user must be able to write there. Either once via SSH:

```bash
sudo mkdir -p /volume1/docker/formply3d-sync/data
sudo chown -R 65532:65532 /volume1/docker/formply3d-sync/data
```

or run the container as your NAS user, who already owns the folder: add `user: "1026:100"`
under `formply3d-sync:` (on a Synology usually the first user and the group `users`; `id` in a
terminal shows the numbers). Either way:

```yaml
    volumes:
      - /volume1/docker/formply3d-sync/data:/data
```

## Command line

Everything the web interface does also works in the container:

```bash
docker exec -it formply3d-sync formply-sync user add --admin Admin    # create an admin account
docker exec -it formply3d-sync formply-sync user add anna             # create an account
docker exec -it formply3d-sync formply-sync user passwd anna          # change a password
docker exec -it formply3d-sync formply-sync user admin anna on        # admin rights (off: revoke)
docker exec -it formply3d-sync formply-sync user list
docker exec -it formply3d-sync formply-sync user delete anna
docker exec -it formply3d-sync formply-sync user reset-passphrase anna
docker exec -it formply3d-sync formply-sync device list [name]
docker exec -it formply3d-sync formply-sync device revoke <device-id>
docker exec    formply3d-sync formply-sync tls fingerprint
```

Passwords are read without echo. Scripts can use `FORMPLY_PASSWORD` or a pipe.

## Backup and update

Everything lives in the data directory `/data`: `state.json` (accounts and devices),
`users/…` (encrypted designs and Vault files, index and journal) and `tls/` (certificate). Since the designs are encrypted, a
backup may be stored with a third-party provider.

```bash
docker run --rm -v formply3d-sync_formply-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/formply3d-sync-$(date +%F).tar.gz -C /data .
```

Update:

```bash
docker compose pull && docker compose up -d
```

## Troubleshooting

- **`Error response from daemon: Head "https://ghcr.io/v2/…": denied`:** there is no image
  of that name, or it is not public. The name is `ghcr.io/retropeter/formply3d-sync`.
- **`permission denied` in the log:** the data folder does not belong to the container's
  user, see [a folder instead of a volume](#a-folder-instead-of-a-volume-synology--co).
- **"Site can't be reached":** type `https://`, and `ports` must point to the port in the
  container (`"9090:9090"`). There is no `https` in `lan` mode.
- **The web interface shows "404 page not found":** the request does not come from the home
  network. For a VPN, add its network to `FORMPLY_ALLOWED_CIDRS`.
- **A file is not uploaded ("too large for the server"):** it is larger than
  `FORMPLY_MAX_BLOB_MB` (default 1024 MiB). The app skips it and syncs the rest; raise the
  value and restart the container for larger files.
- **The app reports a different certificate:** the fingerprint only changes when an admin
  reset it on the status page or `/data/tls` was deleted. Renewing the certificate (expiry,
  changed `FORMPLY_TLS_HOSTS`) keeps it. Compare with the status page and trust it again.

## Security

- The web interface and account management are reachable from private networks only by
  default; the first-run setup only ever from the home network
- This relies on the server seeing the sender's real address. Some Docker setups pass on the
  address of the Docker network instead (Docker Desktop, rootless Docker, IPv6 through the
  port forwarding); every access would then look like one from the home network. If the
  server can be reached from the internet, check in the log (`docker logs formply3d-sync`)
  that `client=` shows your real address. If it does not: use `network_mode: host` or set
  `FORMPLY_WEB: "off"`
- Passwords are stored with PBKDF2-SHA256 (600,000 rounds). After too many failed attempts
  the server blocks the address for 15 minutes
- Every account change is logged with the admin's name and address (`docker logs formply3d-sync`)
- The page loads nothing from other servers and runs under a strict Content Security Policy

Please do not report security issues as public issues; contact the author directly.

## Build (GitHub Actions)

`.github/workflows/release.yml` checks the code (`go vet`, `go test`) and builds the image for
amd64 and arm64. A push to `main` that changes the server (not README edits) only runs the
checks. The image is built and published for a version tag `v1.2.3` and manually via "Run
workflow", so no automatic update gets an untested state.

The image is named after the repository (`ghcr.io/retropeter/formply3d-sync`) and gets the
tags `latest`, the version from the tag (by hand: from the file `VERSION`, for example `1.0.0`)
and `1.0`. For a new version, bump `VERSION`, push and set the tag.

## Build it yourself

```bash
git clone https://github.com/RetroPeter/FormPly3D-Sync.git && cd FormPly3D-Sync
docker compose build          # with "build: ." in docker-compose.yml
# or without Docker (Go 1.27):
go test -race ./...
FORMPLY_DATA=./data FORMPLY_MODE=lan go run ./cmd/formply-sync serve
```

Protocol and encryption format for app clients: [docs/PROTOCOL.md](docs/PROTOCOL.md) (German),
test vectors in `pkg/e2ee/testdata/vectors.json`. The command-line client `formply-sync-cli`
syncs a folder just like the apps; with `--channel vault` like FormPly3D Vault.

The apps' Rust client in `rust/formply-sync` is checked with `cargo test`; with
`FORMPLY_SYNC_BIN=<path to the built formply-sync>` its tests also run against the real server.

## Project layout

```
cmd/formply-sync       server and administration (serve, user, device, tls)
cmd/formply-sync-cli   command-line client (reference for app clients)
internal/server        HTTP API, channels, trash, live updates, account management, web interface (web/)
internal/store         accounts, devices, encrypted storage with index and journal
internal/netguard      modes and allowed networks
internal/tlsutil       self-signed certificate and fingerprint
pkg/e2ee               encryption (as in the apps)
pkg/client, pkg/syncer client library and folder sync
rust/formply-sync      Rust client for FormPly3D and FormPly3D Vault (encryption, API, folder sync)
deploy/                more Compose variants, Caddyfile
docs/                  protocol, logo
```

## Intended use

FormPly3D Sync is a free, non-commercial open-source server for the encrypted sync of
FormPly3D and FormPly3D Vault. It is no backup: please also back up designs and library on
another drive. Without the sync passphrase nobody can recover encrypted data, not even the
server. Please report problems in the
[issues](https://github.com/RetroPeter/FormPly3D-Sync/issues).

## Support

FormPly3D, FormPly3D Sync and FormPly3D Vault are free of charge and free. If you would like
to support the project, I am happy about a coffee.

<p align="center"><a href="https://www.buymeacoffee.com/RetroPeter"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" width="217"></a></p>

## License

© 2026 Peter Schäfer (RetroPeter) · [www.FormPly3D.de](https://www.FormPly3D.de) · [www.RetroPeter.de](https://www.RetroPeter.de)

FormPly3D Sync is free software under the
[GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later).

**Name and logo** "FormPly3D", "FormPly3D Sync", "FormPly3D Vault" and the FormPly logo are
excluded (AGPL-3.0, section 7 c and e): anyone who passes FormPly3D Sync on must use a name and logo
of their own and must not present their version as the original. Official versions are
published only by the author. Details are in [`NOTICE.md`](NOTICE.md).

The web interface ships the apps' font (Ubuntu Light, Ubuntu Font Licence). The server has no
dependencies besides the Go standard library (BSD-3-Clause); its license, the font's and a note
on the packages of the Docker base image are in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
