[English](README.md) | [简体中文](README.zh-CN.md)

# andey-proxy

A lightweight, all-in-one network toolkit for routers and low-power devices. It runs as a single binary with no runtime dependencies and ships with a built-in web console.

## Features

- **Web service / reverse proxy** — multiple site listeners, dispatch by hostname + path prefix
  - Dedicated HTTP/2 backend connection pools, round-robin across multiple backends, WebSocket, SSE and long-lived connections
  - Automatic trusted-proxy headers, Host passthrough, write-only custom request headers, Basic Auth, self-signed TLS to backends
  - Hot reload of child rules, connect/response timeouts, path-prefix stripping, backend connection testing
  - Optional rate limiting per direct client IP, request body size cap, Location and Cookie Domain/Path rewriting
  - Per-site "force HTTPS" switch: plaintext/TLS sniffing on the same port, plaintext requests get a 301
  - Per-site traffic panel: request count, status-code distribution, inbound/outbound bytes (in-memory, cleared on restart)
  - 301/302 redirects
  - Static file serving
- **HTTPS certificates** — ACME issuance and renewal (DNS-01, wildcards supported), certificates selected by SNI, falling back to a self-signed certificate when nothing matches
  - Providers: Alibaba Cloud, Cloudflare, DNSPod
- **Port forwarding** — TCP/UDP layer-4 forwarding with live logs
  - Per-rule `idleTimeout` for TCP (default 600s, API/config field only)
- **DDNS** — periodically detects IP changes and updates DNS records
  - IP source: network interface or custom API
  - IPv4/IPv6; Alibaba Cloud, Cloudflare, DNSPod
- **Cloudflare Tunnel** — create remotely managed tunnels or import an existing Tunnel token, manage multiple connectors, hostname routes, process status and logs
  - Publish project web sites through a private Unix socket, retaining authentication, visitor-IP rate limits and traffic statistics; or connect directly to HTTP/HTTPS services
  - Optional external `cloudflared` 2025.4.0+, installed manually or from the official release using the architecture-aware download button; no bundled binary or mandatory installation dependency. See [setup and behavior](docs/cloudflare-tunnel.md)
- **Access control** — IP allow/deny lists (CIDR supported) and User-Agent allow/deny lists, shared by port forwarding and the web service
- **Admin console** — Vue 3 + Element Plus, embedded into the binary with `go:embed`, nothing extra to deploy
- **Operations console** — health overview, firewall, manual updates and recent errors in one place
- **Log center** — structured query, download and audit, with a disk usage cap of about 5 MiB
- **Notification center** — manage channels and event subscriptions independently; currently Telegram Bot, filterable by certificate / DDNS / site / forwarding / tunnel event type
- **Config backup** — export and import an encrypted backup from the dashboard (passphrase-derived key, movable across devices)
- **Account security** — optional Google Authenticator two-factor authentication, one-time recovery codes and on-device reset

## Quick start

### Download

Grab the `.run` installer for your architecture from [Releases](https://github.com/wubin0532/Reverse_Proxy/releases):

| Architecture | Target devices |
|------|---------|
| x86_64 | Standard Linux servers / x86 soft routers |
| arm64 | ARM64 routers, Raspberry Pi 4+ |
| armv7 | 32-bit ARM devices |
| mips / mipsle | MIPS routers such as MT7621 (softfloat) |

### Run

```bash
./andey-proxy                      # default admin port 16606, config dir ./andey-proxy-conf
./andey-proxy -p 8080              # use a different admin port
./andey-proxy -listen 192.168.1.1  # bind to one interface only (defaults to all interfaces)
./andey-proxy -cd /etc/andey-proxy # use a specific config directory
```

Then open `https://<device-ip>:16606`. When no ACME certificate matches, a self-signed one is used and the browser will ask you to confirm it on first visit. The default account is `admin`; the one-time random password is generated on first start and written with mode `0600` to `<config-dir>/initial-password`. It is printed to the console only when stderr is an interactive terminal — procd/systemd redirect stdout/stderr into the system log, so the file is the authoritative copy. Read it over SSH/console or from the LuCI settings page, and change it immediately after logging in; the file is deleted once the password is changed, after which neither place shows it.

If you must support legacy clients that cannot do HTTPS, pass `-admin-http` explicitly. That mode keeps a high-risk warning on the dashboard at all times.

### Build from source

Requires the Go version pinned in `go.mod` plus Node.js:

```bash
make build              # build frontend + local binary (outputs andey-proxy)
./scripts/build-all.sh  # cross-compile every architecture (outputs dist/)
```

Frontend assets are embedded into the binary via `go:embed`, so `make web` (or `cd web && npm ci && npm run build`) has to run before building the Go code.

### Installation and environment checks

v1.6.1 distributes signed `.run` installers for five architectures only. No `.ipk`, `.apk` or standalone binary downloads are published. Download the matching file and verify it against `checksums.txt`:

```bash
sh andey-proxy_1.6.1_linux_x86_64.run --check
sudo sh andey-proxy_1.6.1_linux_x86_64.run
```

`--check` verifies Linux/CPU compatibility, MIPS endianness, archive/hash tools, system CA certificates, temporary/install disk space, the signed file listing and per-file digests. It does not replace files, change configuration, stop/start services or execute the payload. The Go binary is statically compiled; Go, Node.js and an additional libc are not required. `cloudflared` remains an optional dependency for Tunnel functionality.

The whole payload — binary, init script, LuCI pages, rpcd ACL and uninstaller — is covered by a per-file SHA-256 listing whose own digest is part of the Ed25519-signed `manifest.json`; the installer verifies every extracted file against it and rejects archive members with absolute or `..` paths before extraction. An installer cannot be its own trust anchor, so to verify authenticity as well, obtain the release public key out of band and pass `--pubkey <file>`; with `openssl` present the signature is then checked and a mismatch aborts the installation. Without `--pubkey` only digests are verified, and the installer says so.

The installer uses procd on OpenWrt/ImmortalWrt and installs LuCI files when LuCI is present. Install `ca-bundle` on OpenWrt, or `ca-certificates` on Debian/Ubuntu, if CA roots are missing. Systemd hosts receive a service unit; other Linux hosts receive manual startup instructions. Upgrades retain accounts, configuration, device keys and certificates, and keep the previous binary at `/usr/bin/andey-proxy.previous`. Default UCI settings are created only on first installation.

## Repository layout

```
├── main.go              # entry point: load config, start modules and the admin HTTP server
├── internal/
│   ├── webproxy/        # web service / reverse proxy core (site listeners, child rule dispatch, access logs)
│   ├── forward/         # TCP/UDP port forwarding
│   ├── ddns/            # DDNS scheduler and DNS provider implementations
│   ├── tunnel/          # external cloudflared supervisor, Cloudflare API and route/DNS synchronization
│   ├── acme/            # ACME issuance, renewal and SNI certificate serving (built on lego)
│   ├── guard/           # IP / User-Agent allow and deny lists
│   ├── adminweb/        # embedded frontend static assets
│   ├── api/             # admin REST API
│   ├── auth/            # login authentication
│   ├── logcenter/       # structured logs, rotation, download and audit
│   ├── notify/          # event bus, notification channel management, Telegram Bot delivery
│   └── config/          # AES-256-GCM encrypted config with atomic transactions
├── web/                 # frontend source (Vue 3 + Vite + Element Plus)
├── package/openwrt/     # OpenWrt service scripts and LuCI files
└── scripts/build-all.sh # multi-architecture cross compilation
```

## Configuration

All configuration is stored as a single AES-256-GCM encrypted blob. The device key is stored separately; on OpenWrt it defaults to `/etc/andey-proxy.key` with mode `0600`. DNS tokens, Basic Auth passwords and custom request headers are write-only fields — the API never returns them in plaintext.

Security notes: the config directory must be owned by the account running the service and must not be group- or world-writable; an existing directory is never re-chmod'ed, so pointing `-cd` at a system directory cannot damage it. The one-time password is shown on the LuCI settings page until the admin password is changed, at which point the program deletes the file and the page stops showing it. Any account holding the `luci-app-andeyproxy` ACL can read it, so grant that ACL only to administrators; to hide it from read-only accounts, remove the `/etc/andey-proxy/initial-password` line from the ACL's file read grant. (rpcd scopes ACLs per ubus method, so `luci.setInitAction` also permits starting and stopping other init scripts.) The uninstaller removes the directory named by `uci get andey-proxy.main.confdir` together with its `.key` file.

When backing up or migrating the config directory, the `.key` file (the config encryption key) is as sensitive as the config itself. Protect it, and never let it leak with a backup. Lose the `.key` and the existing encrypted config can no longer be decrypted. Dashboard backup export uses its own passphrase-derived key and is unaffected by `.key`. When you first reach the admin console through a self-signed certificate, compare the browser's certificate fingerprint against the SHA-256 fingerprint printed in the startup log before trusting it.

### Proxy behavior and resource limits

- Automatic backend failover retries only apply to bodyless GET, HEAD and OPTIONS, and switch backends at most once. Failed POST, PUT, PATCH and DELETE requests return an error directly so operations are never executed twice. Retries preserve the original path, query string and public Host information.
- Ambiguous paths containing `.` / `..` segments, repeated slashes or backslashes (including after decoding) are rejected with 400 before child rules and authentication are matched. Percent-encoding is preserved when stripping a path prefix.
- Static file serving is confined to the configured root directory and refuses symlinks that point outside it. Symlinks inside the root, hidden files and directory listings remain accessible, so only put content in the root that you intend to publish.
- Same-port HTTP/TLS sniffing keeps at most 128 pending connections per site with a 10-second wait for the first byte; beyond that, new connections are closed.
- Layer-4 port forwarding shares a global cap of 256 TCP connections and 256 active UDP sessions across all rules. At the cap, new TCP connections are closed and new UDP session packets are dropped, while existing sessions keep running. Each UDP rule's session index is also capped at 256 entries. These are fixed limits in the current version.
- Hot rule reload only rebuilds the handlers and connection pools that changed. Requests holding an old rule snapshot that have not yet acquired a handler may receive a 503; subsequent requests use the new config.
- Config backup v1 accepts only the fixed scrypt parameters the program uses when exporting (about 32 MiB of derivation memory). Import and export are mutually exclusive and return 409 while another operation is running. Malformed encrypted fields are rejected before the key is derived. Backup import accepts request bodies up to 64 MiB so an export can always be restored.
- Request-side WAF (Coraza + OWASP CRS) is opt-in per protection policy. At most 8 WAF transactions run concurrently per process: further requests are rejected immediately with 503 (there is no queueing), and the inspected request body is buffered in memory up to the policy's `bodyLimitKiB` (default 256 KiB, maximum 1 MiB). Bodies are read (10-second total limit) before a transaction slot is taken, so slow uploads cannot occupy the slots. At most 256 bodies globally and 8 per source (IPv6 aggregated to /64) may be in the process of being read or forwarded, with at most 16 MiB buffered in total; excess requests receive 503. The allowance is returned once the buffer has been forwarded or the request ends.
- Basic Auth failures are counted per rule and source (IPv6 aggregated to /64): 10 different wrong credentials within 5 minutes lock that source out for 5 minutes with 429, even for the correct password. Requests without credentials and consecutive repeats of the same wrong credentials are not counted. Users behind one NAT address share the counter.
- The TCP forwarding idle timeout applies to the whole connection: traffic in either direction keeps it alive. WebDAV uploads have no total time limit while data keeps arriving; they time out after 60 seconds without progress.
- Saving a site or forwarding rule is rolled back only when that same site or rule fails to start. Existing failures elsewhere are shown only in their own status.
- Rate-limit token buckets and CC counters are bounded at 4096 entries each. Expired entries are pruned on an interval, not on every request, so saturation cannot turn into per-request whole-table scans. When a table is full, a low-count source is evicted instead of rejecting new visitors. CC counters aggregate IPv6 to /64.
- TCP forwarding with several targets starts at a random one and tries the others when a connection fails. Request headers whose names contain underscores are not passed to CGI, so source information cannot be spoofed. HTTP health checks do not follow redirects; 3xx counts as alive.
- All sites together share a connection limit derived from memory: 256 up to 160 MiB of RAM, 512 up to 320 MiB, 1024 up to 640 MiB, 2048 up to about 2 GiB and 8192 above that, and never more than about half of the available file descriptors. When it is reached, the longest-idle keep-alive connection is closed first; new connections are refused only if none is idle. One client address (IPv6: one /64) may use at most half of the limit; loopback is exempt.
- Uploads through reverse proxy rules with a declared length are dropped after 120 seconds without progress. Requests of unknown length, such as gRPC streams, are not affected.
- Access logs are written to disk by default. **Logs → Keep access logs in memory only** keeps just the latest 2,000 entries in RAM to reduce flash wear; system and error logs are always written to disk.
- Backups include uploaded and issued certificates, private keys and the ACME account key. On import, a certificate already on the device is kept when it covers the same domains and expires later. Backups made by earlier versions can still be imported, but contain no certificate files; uploaded certificates that are missing are listed after import.
- New CGI rules run as the unprivileged user `nobody`, so the directory and entry file must be readable and executable by other users. Existing CGI rules keep running as the service until you change **Run as**. When a CGI script times out or fails while running, it is stopped together with the child processes it started; children that move themselves to another process group or session are not covered.
- Disabling or deleting a rule, or changing its entry point, backends or access control, closes its established WebSocket and other upgraded connections. Changes to only the name, rate limit, response headers or pool nodes keep them.
- Hostname targets of UDP forwarding are resolved in the background and refreshed every 30 seconds; the previous address is kept when a refresh fails. Packets arriving before the first resolution completes are dropped.

### Google Authenticator two-factor authentication

Open **Account security** in the top-right of the admin panel and enter your current password to bind Google Authenticator or any other RFC 6238-compatible authenticator. Two-factor authentication is off by default; enabling it, disabling it or regenerating recovery codes invalidates all existing sessions and requires logging in again.

The 10 recovery codes generated during binding are shown once — download them or store them offline. Because the admin console can be served over plaintext HTTP, the second login step and all two-factor management endpoints are rejected in that mode, so the code and the binding secret cannot be eavesdropped on.

If both the authenticator and the recovery codes are lost, stop the service on the device itself and run a one-time reset:

```bash
/etc/init.d/andey-proxy stop
/usr/bin/andey-proxy -cd /etc/andey-proxy -reset-totp
/etc/init.d/andey-proxy start
```

The reset command confirms through the config lock that the service has stopped and refuses to modify the config while it is still running. It only disables two-factor authentication; the admin password and other settings are untouched.

## Manual update

Main-program updates remain manual; the installer script in an uploaded package is never executed. Optional cloudflared checks and binary downloads are available separately on the Tunnel page after administrator confirmation. Download the signed `.run` package for your architecture yourself, then use **Upload package to update manually** under **Settings → Updates & backups**: verify the signature, digest, Linux/CPU/ELF architecture and version before entering the admin password to install.

Before replacing the program, the update checks free space and test-runs the new binary. The startup script, LuCI pages and uninstaller covered by the signed file list are updated together with it. A startup script, systemd unit or LuCI ACL that you have edited is left as it is and reported. The update counts as successful after the new version has run for 20 seconds; if it fails to start three times, the previous program, support files and configuration are restored automatically. Versions up to 1.5.1 update only the program itself, so run the `.run` installer once when moving from those versions to get the new startup script and systemd unit.

The `.run` installer also keeps a startup script, systemd unit or LuCI ACL that you have edited. It prints a notice and saves the new version as a `.new` file in `/usr/share/doc/andey-proxy/` for comparison. The v1.6.0 installer and earlier ones overwrite these files.

Release packages are signed with Ed25519. Building a `.run` requires the release private key through `RELEASE_SIGNING_KEY` and the matching public key through `RELEASE_SIGNING_PUBLIC_KEY`; the build refuses to run without the public key so every package is self-verified before it is written. GitHub Actions reads them from the protected secrets `RELEASE_SIGNING_PRIVATE_KEY` and `RELEASE_SIGNING_PUBLIC_KEY`. Neither key may be committed to the repository or written into build artifacts.

## CI

On every push to `main` or `v*` tag, GitHub Actions reads the Go version from `go.mod` and runs frontend tests and build, `go vet ./...`, `go test -race ./...`, a dependency vulnerability scan, and builds all five architecture variants. Builds fail when the program exceeds 19.5 MB or a package exceeds 7.5 MB (`scripts/check-size.sh`). Tag builds additionally produce signed `.run` packages and checksums for all five architectures (see [Actions](https://github.com/wubin0532/Reverse_Proxy/actions)).

## Security deployment notes

- Use a dedicated hostname and port for the admin console instead of sharing a domain with public sites, to reduce scanning and cross-site attack surface.
- In production, use `-listen` to bind the admin console to an internal address rather than exposing it to the internet. Binding to all interfaces by default prints a warning in the startup log.
- The process and everything it starts run with `no_new_privs`, so setuid programs such as `sudo` do not work inside CGI scripts. The systemd unit also drops unused capabilities. To add options such as `-listen`, use `systemctl edit andey-proxy`, so that the unit itself keeps receiving updates.
- The read-only ACL for the OpenWrt LuCI interface grants status queries only. Reading `/etc/andey-proxy/initial-password` requires write permission for this plugin, so read-only LuCI accounts cannot see it. That file exists only for the first login and is deleted automatically once the administrator changes the password.
- Verify downloads against `checksums.txt`; manual updates in the administration UI also verify the embedded Ed25519 signature.

## License

[Apache-2.0](LICENSE)
