# Tier-Drop

**Zero-knowledge, end-to-end encrypted copy/paste and ephemeral file drop between administrative tiers (Tier 0, Tier 1, and Tier 2).**

- **Website:** https://pjlammertyn.github.io/tier-drop/
- **Container image:** `ghcr.io/pjlammertyn/tier-drop:latest`
- **License / Runtime:** Single zero-dependency Go 1.21+ static binary serving a hardened browser client

---

## Why Tier-Drop?

In an Enterprise Access / Administrative Tiering model, credentials and management sessions are strictly separated:

| Tier | Scope | Typical Assets |
| :--- | :--- | :--- |
| **Tier 0** | Identity & control plane | Active Directory Domain Controllers, PKI, Entra ID / identity admins, PAWs |
| **Tier 1** | Enterprise servers & apps | Member servers, application hosts, databases, virtualization, CI/CD |
| **Tier 2** | Workstations & user devices | End-user laptops, jump clients, support consoles |

Shared clipboards, SMB file shares, chat apps, and email bridge these tiers by exposing plaintext to intermediate systems or storing copies indefinitely. **Tier-Drop** gives operators a fast, ephemeral browser channel between Tier 0, Tier 1, and Tier 2 where:

- Every character and file is encrypted in the browser **before** leaving the device.
- The relay server routes **opaque ciphertext only** in memory — it never sees the room name, password, plaintext text, or file contents.
- Shared files auto-expire after **5 minutes** in the client, and idle rooms are pruned after **30 minutes** in server memory.

### Real-World Workflow: Daily Driver (AI) → PAW

A common scenario is drafting or troubleshooting a **PowerShell script** with an AI assistant on your daily driver workstation (Tier 2) and needing to bring that code onto your **Privileged Access Workstation (PAW / Tier 0)** securely. Tier-Drop bridges that gap without enabling cross-tier clipboard redirection, exposing sensitive snippets to **clipboard hijacking** or **keyloggers / clipboard scrapers** on shared jump channels, or pasting through untrusted third-party pastebins.

---

## Security & Cryptographic Design

- **Client-side key derivation (PBKDF2-HMAC-SHA256):**
  - `600,000` iterations with domain-separated salt `tier-drop-v1:<roomName>`.
  - Outputs **512 bits**: the first 256 bits become a non-extractable `AES-GCM` key; the remaining 256 bits are base64url-encoded as the opaque `serverRoomId`.
  - The server only receives `serverRoomId` — never the user's room name or password.
- **Authenticated encryption (AES-256-GCM):**
  - Every CRDT update and file share uses a fresh 96-bit random IV (`crypto.getRandomValues`), a 128-bit authentication tag, and `serverRoomId` bound as Additional Authenticated Data (AAD).
- **Zero server persistence & minimal browser storage:**
  - All rooms and message fan-out live strictly in memory via Server-Sent Events (SSE) and `POST /api/send`.
  - Active room credentials are stored in `sessionStorage` only (cleared on tab close or leaving the room); legacy `localStorage` keys are purged on startup.
- **Hardened HTTP & static serving:**
  - Strict `Content-Security-Policy` (no `'unsafe-inline'` in `script-src`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy`, `Referrer-Policy: no-referrer`, and HSTS on HTTPS requests (direct TLS or trusted reverse proxy).
  - `noListFS` disables directory listings on `./public`.
- **Safe rendering & file handling:**
  - Syntax highlighting renders exclusively with DOM `Text` nodes and allowlisted `<span>` class names (no `innerHTML` injection path).
  - Downloaded files are validated against a strict base64 data-URL allowlist, filename-sanitized, and rewritten to `data:application/octet-stream;base64,...` so HTML/SVG payloads cannot execute when opened.
- **Abuse protection & fail-closed limits:**
  - Per-IP token-bucket rate limiters (with IPv6 `/64` collapsing and trusted-proxy `X-Forwarded-For` handling), bounded tracked-IP table (fail-closed when full), upload concurrency semaphore, strict JSON compaction/framing, and eviction of slow SSE clients.
- **Zero-knowledge structured logging (`log/slog`):**
  - Request bodies, relayed payloads, and raw query strings are never logged.
  - Room IDs are truncated to an 8-character prefix (`roomTag`), and untrusted header/path values are sanitized against control-character/log injection.

---

## Features

- **Real-time shared text pad:** Conflict-free collaborative editing powered by Yjs CRDTs with word wrap, line numbers, cursor stats, maximize view (`Esc` to restore), Tab indentation, and copy button.
- **Automatic syntax highlighting:** Fast, linear-time language detection (PowerShell, Go, HTML/XML, JSON, Python, CSS, TypeScript, Bash, Markdown, JavaScript) with Prism tokenization and a safe built-in fallback highlighter.
- **Ephemeral file sharing:** Drag-and-drop or browse to share files up to **10 MB** raw (`20 MiB` encrypted body), optional browser notifications (requested only after user gesture), in-app toast banners, and automatic **5-minute** expiration.
- **High-entropy generators:** Built-in CSPRNG generators for 22-character room names (128-bit) and 24-character passwords (144-bit).
- **Minimal deployment footprint:** Zero external Go dependencies (`go.mod` uses stdlib only) and a non-root `distroless` container image.

---

## Quick Start

### Run with Docker or Podman

```sh
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/pjlammertyn/tier-drop:latest
```

To build the container locally from [Dockerfile](Dockerfile):

```sh
docker build -t tier-drop:local .
docker run --rm -p 127.0.0.1:8080:8080 tier-drop:local
```

### Run from source

Requires Go 1.21+ (built and tested in CI with Go 1.27):

```sh
ADDR=127.0.0.1:8080 go run .
```

Then open `http://127.0.0.1:8080` in your browser.

> **Secure context requirement:** The Web Crypto API (`crypto.subtle`) requires either a loopback URL (`http://localhost` / `http://127.0.0.1`) or **HTTPS**. For production deployments across tiers, terminate TLS at a reverse proxy (e.g., Caddy, nginx, Traefik) and set `TRUSTED_PROXIES` to the proxy's CIDR so client IP rate limiting and HSTS work correctly.

---

## Configuration

All environment variables are optional:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADDR` | `:8080` | TCP listen address for the HTTP server. |
| `ALLOWED_ORIGINS` | *(empty — same-origin only)* | Comma-separated exact origins allowed for CORS requests. |
| `TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy CIDRs whose `X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted. |
| `LOG_LEVEL` | `info` | Structured console log level: `debug`, `info`, `warn`, or `error`. |
| `LOG_FORMAT` | `text` | Structured console log format: `text` or `json`. |

### Built-in Limits

| Limit | Value |
| :--- | :--- |
| Max raw file size | `10 MB` (`20 MiB` encrypted HTTP body) |
| Max text CRDT body size | `256 KiB` |
| Text send rate limit | `120` requests/second per client key |
| File send rate limit | `1` file per `20` seconds per client key |
| SSE connection rate limit | `10` connections/minute per client key |
| Concurrent SSE connections | `10` per client key |
| Max active rooms | `500` |
| Max clients per room | `32` |
| File ephemeral TTL | `5` minutes (client-side) |
| Idle room cleanup | `30` minutes |

---

## Project Structure

```text
.
├── main.go                 # Server entrypoint, signal handling, graceful shutdown
├── config.go               # Operational constants and environment configuration
├── logging.go              # Structured log/slog setup, request logger, sanitization
├── ratelimit.go            # Token-bucket rate limiters and SSE connection tracking
├── room.go                 # Room/client state, room validation, idle pruning
├── security.go             # Trusted proxy IP resolution, CORS/origin checks, CSP, noListFS
├── handlers.go             # GET /api/events (SSE) and POST /api/send handlers
├── *_test.go               # Zero-dependency Go unit and HTTP integration tests
├── public/                 # Browser client (index.html, app.js, style.css, favicon.svg)
├── test/                   # Node.js built-in web unit and asset security tests
├── website/                # Static project website deployed to GitHub Pages
├── Dockerfile              # Multi-stage static Go build on distroless nonroot image
└── .github/workflows/      # CI/release (build, test, scans, GHCR) and GitHub Pages deploy
```

---

## Development & Testing

```sh
# Go formatting, vet, race-enabled tests with coverage, staticcheck, and gosec
gofmt -s -l .
go vet -mod=readonly ./...
go test -mod=readonly -race -shuffle=on -count=1 -cover ./...
staticcheck ./...
gosec -quiet -severity medium -confidence medium -exclude-generated ./...

# Web syntax checks and unit/asset tests (Node.js)
node --check public/app.js
node --check website/main.js
node --test test/*.test.mjs
```

### GitHub Pages

The static website under [website/](website/) is automatically deployed to GitHub Pages via [.github/workflows/pages.yml](.github/workflows/pages.yml) on pushes to `main` touching `website/**`. In repository settings, set **Pages → Build and deployment → Source** to **GitHub Actions**.
