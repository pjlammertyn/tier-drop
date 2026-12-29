# Tier-Drop

**An ephemeral, end-to-end encrypted transfer channel designed for privileged administrative workflows across Tier 0, Tier 1, and Tier 2.**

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
- Shared files auto-expire after **5 minutes** in the client, and idle rooms are pruned after **5 minutes** in server memory.

### Real-World Workflow: Daily Driver (AI) → PAW

A common scenario is drafting or troubleshooting a **PowerShell script** with an AI assistant on your daily driver workstation (Tier 2) and needing to bring that code onto your **Privileged Access Workstation (PAW / Tier 0)** securely. Tier-Drop bridges that gap without enabling cross-tier clipboard redirection, exposing sensitive snippets to **clipboard hijacking / scrapers** on shared jump channels, or pasting through untrusted third-party pastebins.

> **Operational guidance:** Encryption protects data in transit, not script trustworthiness. For real Tier 0 / PAW usage, host the relay inside a trusted management tier (verified by signed container digest), enable **Receive-Only (PAW) Mode** on the PAW so incoming updates require explicit **Accept** approval before replacing the pad, and review or sign scripts before running them.

---

## Security & Cryptographic Design

- **Client-side key derivation (PBKDF2-HMAC-SHA256 + HKDF-SHA256):**
  - `600,000` iterations with domain-separated salt `tier-drop-v2:<roomName>` derive **256 bits once** (1 SHA-256 PBKDF2 block — equal cost for defender and attacker).
  - HKDF-SHA256 expands that master secret with distinct `info` labels (`aes-key`, `room-id`, `room-auth`) into a non-extractable `AES-256-GCM` key, an opaque base64url `serverRoomId`, and an `X-Room-Auth` token.
  - Both `GET /api/events` (via authenticated streaming `fetch`) and `POST /api/send` send **`X-Room-Id`** and **`X-Room-Auth`** strictly in HTTP headers — never in URL query strings or reverse-proxy access logs. The server routes rooms by `SHA-256(serverRoomId || 0x00 || X-Room-Auth)`, preventing unauthenticated ciphertext harvesting and TOFU lock-out.
- **Authenticated encryption, replay protection & Trojan Source defense:**
  - Every text snapshot, sync message, and file share uses a fresh 96-bit random IV (`crypto.getRandomValues`), a 128-bit AES-GCM authentication tag, and `serverRoomId` bound as Additional Authenticated Data (AAD).
  - Initial sync requests carry a random `nonce` echoed by `sync-response` (consumed on first receipt so stale text cannot be replayed to newly joined clients). Responses carry the room's Lamport counter and `senderSeqs` even when the pad is empty, so late joiners never get stuck rejecting updates as implausible jumps.
  - Before a freshly joined client accepts a `text-snapshot` from an unverified sender, it challenges that sender with a random `liveness-ping` nonce and drops the snapshot unless a matching `liveness-pong` arrives — closing the `<5m` replay gap for newly joined clients.
  - Live `text-snapshot` messages carry a unique `id`, per-sender monotonic `seq`, bounded Lamport version `(lamport, senderId)` (resolving concurrent edits cleanly without duplicating lines, notifying both sides when a concurrent conflict occurs, and rejecting implausible Lamport jumps), and encrypted `sentAt` (5-minute window with visible clock-skew warnings).
  - File shares carry an encrypted `sentAt` timestamp (5-minute window with visible clock-skew warnings) and are deduplicated against a per-session seen-ID set.
  - Shared text strips Unicode BiDi overrides/isolates (Trojan Source), invisible tag characters (`U+E0000–U+E007F`), and non-emoji zero-width characters (preserving emoji ZWJ sequences such as `👩‍💻`), triggering a visible warning toast. Filenames strip all BiDi/zero-width/tag characters, and UTF-8 file contents are inspected for hidden Unicode (without altering bytes) with visible warning badges and toasts.
- **Zero server persistence & minimal browser storage:**
  - All rooms and message fan-out live strictly in memory over authenticated Server-Sent Events (SSE) and `POST /api/send`.
  - The room password stays in memory only (never stored in `sessionStorage` or `localStorage`). Only the room name is kept in `sessionStorage`; legacy password keys are purged on startup.
- **Self-hosted dependencies & hardened HTTP:**
  - `lit`, `@lit-labs/signals`, and `prismjs` are bundled locally into `public/` by **Vite** — zero runtime CDN calls, enabling strict `script-src 'self'; style-src 'self'` CSP and air-gapped/PAW deployments.
  - Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, `Referrer-Policy: no-referrer`, and HSTS on HTTPS requests (direct TLS or trusted reverse proxy).
  - `noListFS` disables directory listings on `./public`.
- **Safe rendering & file handling:**
  - Syntax highlighting renders exclusively with DOM `Text` nodes and allowlisted `<span>` class names (no `innerHTML` injection path).
  - Downloaded files are validated against a strict base64 data-URL allowlist, filename-sanitized, and rewritten to `data:application/octet-stream;base64,...` so HTML/SVG payloads cannot execute when opened.
- **Abuse protection & fail-closed limits:**
  - Per-IP token-bucket rate limiters (with IPv6 `/64` collapsing and trusted-proxy `X-Forwarded-For` handling), bounded tracked-IP table (fail-closed when full), upload concurrency semaphore, strict JSON compaction/framing, and eviction of slow SSE clients.
- **Zero-knowledge structured logging (`log/slog`):**
  - Request bodies, relayed payloads, and raw query strings are never logged.
  - Room IDs are sent via `X-Room-Id` (never in URL query strings), truncated to an 8-character prefix (`roomTag`) in server logs, and untrusted header/path values are sanitized against control-character/log injection.

---

## Threat Model

### Protected Assets
- Plaintext snippets, scripts (e.g., PowerShell), and files transferred between Tier 0, Tier 1, and Tier 2.
- Room name, shared password, and derived AES-256-GCM encryption key.
- Browser session integrity against XSS, Trojan Source (BiDi/zero-width spoofing), and unsafe file downloads.

### In-Scope Adversaries & Mitigations
| Adversary | Mitigation |
| :--- | :--- |
| **Passive network eavesdropper** | TLS/HTTPS required outside loopback; AES-256-GCM end-to-end encryption inside the browser. |
| **Reverse-proxy / access-log reader** | `X-Room-Id` and `X-Room-Auth` travel strictly in HTTP headers (no room IDs in URL query strings); server logs only 8-char `roomTag` prefixes. |
| **Passive or post-hoc relay server inspection** | Zero disk persistence, password kept in memory only, opaque ciphertext routing, composite room key `SHA-256(roomId \|\| 0x00 \|\| roomAuth)`. |
| **Unauthenticated external attacker** | Origin/CORS checks, `X-Room-Auth` required on both SSE and POST, constant-length validation, no TOFU room-locking, per-IP rate limiting (with IPv6 `/64` collapsing), slow-client byte caps. |
| **Malicious relay replaying/flooding frames** | Nonce-bound `sync-request`/`sync-response`, per-sender `seq` + `id` dedup, 5-minute `sentAt` window with visible clock-skew warnings, streaming SSE buffer cap. |
| **Compromised lower-tier peer holding room secret** | Bounded Lamport jumps (`MAX_LAMPORT_JUMP`, `MAX_LAMPORT_VALUE`) prevent pad-freeze DoS; `sync-request` reply coalescing prevents amplification; strict MIME rewriting (`application/octet-stream`), filename sanitization, and BiDi/zero-width stripping with alerts. |

### Out-of-Scope Trust Boundaries
- **Active server / origin compromise:** Because browsers execute JavaScript served by the relay origin, an attacker with write access to the server binary, container, or TLS proxy can serve tampered client JS to steal plaintext or keys. *Mitigation:* Host the relay in a trusted management tier and verify signed container digests (`cosign`) before deploying.
- **Compromised Tier 0 / PAW endpoint or malicious browser extension:** Once plaintext is decrypted or pasted on the destination device, endpoint security controls own its protection.
- **Traffic analysis (timing and payload size):** The relay observes connection timing, client IPs, and approximate encrypted frame sizes.
- **Low-entropy user-chosen room credentials:** Always use the built-in CSPRNG **Generate** buttons (128-bit room name, 144-bit password) when transferring sensitive scripts.

See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions.

---

## Features

- **Real-time shared text pad & Receive-Only (PAW) Mode:** Explicit Lamport-versioned snapshots (converging concurrent edits without duplicating lines, notifying both sides on conflict, and fitting ~190 KB of raw text under the `256 KiB` limit with visible error toasts). Toggle **Receive-Only (PAW) Mode** to lock editing/uploads and stage incoming updates behind explicit **Accept / Discard** approval so scripts cannot change right before you copy them. Also includes word wrap, line numbers, cursor stats, maximize view (`Esc` to restore), Tab indentation, and copy button.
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

Requires Node.js 20.19+/22.12+ (for Vite frontend build) and Go 1.21+ (built and tested in CI with Node 26 and Go 1.27):

```sh
npm ci --ignore-scripts
npm run build
ADDR=127.0.0.1:8080 go run .
```

Then open `http://127.0.0.1:8080` in your browser.

For frontend development with hot reload (proxies `/api` to the Go server on `127.0.0.1:8080`):

```sh
npm run dev
```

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
| Max text message body size | `256 KiB` (~`190 KB` raw UTF-8 text) |
| Text send rate limit | `120` requests/second per client key |
| File send rate limit | `1` file per `20` seconds per client key |
| SSE connection rate limit | `10` connections/minute per client key |
| Concurrent SSE connections | `10` per client key |
| Max active rooms | `500` |
| Max clients per room | `32` |
| File ephemeral TTL | `5` minutes (client-side) |
| Idle room cleanup | `5` minutes (evicts oldest empty room if full) |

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
├── frontend/               # Vite source (constants, state, encoding, crypto, highlight, templates, sse, app, prism, style)
├── public/                 # Generated Vite production build output (gitignored, served by Go)
├── package.json            # Frontend dependencies and Vite build scripts
├── vite.config.js          # Vite configuration (builds frontend/ -> public/, proxies /api in dev)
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

# Frontend build, syntax checks, and unit/asset tests (Node.js)
npm ci --ignore-scripts
npm run build
for f in frontend/src/*.js website/main.js; do node --check "$f"; done
node --test test/*.test.mjs
```

### GitHub Pages

The static website under [website/](website/) is automatically deployed to GitHub Pages via [.github/workflows/pages.yml](.github/workflows/pages.yml) on pushes to `main` touching `website/**`. In repository settings, set **Pages → Build and deployment → Source** to **GitHub Actions**.
