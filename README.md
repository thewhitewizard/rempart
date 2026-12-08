<p align="center"><img src="branding/logo-full.svg" alt="Rempart" height="64"></p>

<p align="center">
A modern, self-hosted web console for <a href="https://www.crowdsec.net/">CrowdSec</a>.<br>
Alerts, bans, WAF detections, allowlists and a live attack map, in a single ~8 MB Go binary.
</p>

![Rempart overview: KPIs, activity, triggered scenarios and the attack map](docs/dashboard.png)

## Why

CrowdSec is excellent at detecting and blocking attacks, but on a small server you mostly read it through
`cscli`. Rempart gives you a calm, readable dashboard that answers the questions you actually ask:
*who is attacking me, from where, what are they looking for, did it get through, and how fast was it banned?*

It is built for one administrator running CrowdSec on their own server, typically in front of Traefik.

## Features

| Screen | What you get |
|---|---|
| **Overview** | alerts, active bans, WAF detections, distinct attackers and repeat offenders, with trends against the previous period; median *time to ban*; activity per hour; triggered scenarios; **world map** of attack origins with arcs to your server; **server responses** to attackers (blocked, not found, served); most probed paths; targeted services (web, WAF, SSH); hosting providers; targeted sites; latest alerts |
| **Alerts** | full-text search (IP, country, provider, scenario, site, URL), filters by type and service, full detail: source, decisions, targets, HTTP status codes returned, raw events |
| **Decisions** | active bans with countdown, ban an IP or a range, unban (with confirmation) |
| **WAF** | detections per site and per rule, observation mode detection, *to review* signatures (generic rules, PUT/POST writes) to spot false positives before switching to blocking |
| **Allowlists** | content of CrowdSec allowlists (read only) |

Also: light and dark themes, a demo mode with realistic fake data, no external calls at all.

## Security model

- **CrowdSec credentials never leave the server.** The browser only talks to Rempart; Rempart talks to the
  CrowdSec Local API (LAPI) with its own machine account.
- Login with a password (bcrypt) **and a TOTP code**. 5 failures per IP within 15 minutes lock the login;
  a TOTP code can only be used once.
- Session cookie `HttpOnly`, `SameSite=Strict` (`Secure` behind HTTPS), 12 h maximum, 2 h idle timeout.
- CSRF protection: mandatory `X-Rempart` header and `Origin` check on every state-changing request.
- Strict headers: CSP without any external source, `frame-ancestors 'none'`, `no-referrer`. Fonts, icons and the
  world map are embedded.
- Server-side validation of every input: IP or CIDR (no wider than /16 in IPv4), duration between 1 minute and
  365 days, sanitised reason.
- Docker image: *distroless*, non-root user, read-only filesystem, no Linux capabilities, 64 MB memory limit.
- Listens on `127.0.0.1` by default: reach it through an SSH tunnel, or put it behind an authenticated
  reverse proxy.

## Requirements

- CrowdSec with its Local API reachable from Rempart (developed against 1.8.2; 1.6.8+ for the allowlists page).
- Docker and Docker Compose on a 64-bit x86 server (or Go 1.27+ and Node 24+ to build from source).
- The `deploy/docker-compose.yml` file assumes CrowdSec runs in Docker on a network called `crowdsec-net`,
  with a container named `crowdsec`. Adapt the network and `CROWDSEC_LAPI_URL` otherwise.

## Installation

All commands below run on the server that hosts CrowdSec. Replace `docker exec crowdsec cscli` with `cscli` if
CrowdSec is installed directly on the host.

### 1. Get the compose file

The image is published on the GitHub container registry (`ghcr.io/thewhitewizard/rempart`, linux/amd64).
All you need locally is the compose file:

```bash
mkdir -p rempart && cd rempart
curl -fsSLO https://raw.githubusercontent.com/thewhitewizard/rempart/main/deploy/docker-compose.yml
docker compose pull
```

### 2. Create a CrowdSec machine for Rempart

Rempart reads alerts and manages decisions through its own LAPI machine account. Generate the password on the
server so it is never displayed:

```bash
mkdir -p secrets && chmod 700 secrets
umask 077
P=$(head -c 48 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 40)
docker exec crowdsec cscli machines add rempart --password "$P" -f /dev/null
printf rempart > secrets/machine_id
printf '%s' "$P" > secrets/machine_password
unset P
docker exec crowdsec cscli machines list   # "rempart" must appear, validated
```

### 3. Choose the administrator password

The password (12 characters minimum) is read without echo and only its bcrypt hash is stored:

```bash
read -rs PW && printf '%s\n' "$PW" | docker run --rm -i ghcr.io/thewhitewizard/rempart:latest hash-password > secrets/admin_password_hash; unset PW
```

### 4. Set up two-factor authentication (TOTP)

TOTP is optional but strongly recommended. Generate a secret and store it directly in the secrets folder;
only the `otpauth://` URL is printed:

```bash
OUT=$(docker run --rm ghcr.io/thewhitewizard/rempart:latest totp-setup)
echo "$OUT" | grep otpauth
echo "$OUT" | awk -F' : ' '/^Secret/{printf "%s",$2}' > secrets/totp_secret
unset OUT
wc -c secrets/totp_secret   # must be 32
```

Add the `otpauth://` URL to your authenticator app (KeePassXC, Aegis, 2FAS, Google Authenticator…), either by
pasting it or by typing the secret it contains. Then do not keep it anywhere else: do not paste it in a chat,
a ticket or a shell history.

> **Pitfall:** the file must contain the 32-character secret, not a 6-digit code from your app.
> If you skip this step, remove the `REMPART_TOTP_SECRET_FILE` line and the `totp_secret` secret from the compose file.

### 5. Give the secrets to the container user

The image runs as uid `65532`. Once the folder belongs to that user, your shell can no longer expand
`secrets/*`, so run the whole command as root:

```bash
sudo sh -c 'chown -R 65532:65532 secrets && chmod 700 secrets && chmod 600 secrets/*'
```

### 6. Start

```bash
docker compose up -d
docker logs rempart          # "rempart started … source=lapi"
```

### 7. Open it

Rempart listens on `127.0.0.1:3000` of the server. From your computer:

```bash
ssh -N -L 3000:127.0.0.1:3000 your-server
```

then open http://localhost:3000 and log in with `admin`, your password and the TOTP code.

If you would rather expose it behind a reverse proxy, keep an authentication layer in front of it, serve it over
HTTPS and set `REMPART_COOKIE_SECURE=1`.

### Upgrading

```bash
docker compose pull && docker compose up -d
```

Sessions are kept in memory: a restart logs you out.

### Verifying the image

Every published image carries a signed build provenance, proving it was built by this repository's release
workflow from a given tag:

```bash
gh attestation verify oci://ghcr.io/thewhitewizard/rempart:latest --owner thewhitewizard
```

### Building the image yourself

```bash
git clone https://github.com/thewhitewizard/rempart.git && cd rempart
docker build -t rempart:local --build-arg VERSION=$(git describe --tags --always) .
```

then set `image: rempart:local` in the compose file.

## Configuration

Every variable also accepts a `NAME_FILE` form pointing to a file (used for Docker secrets).

| Variable | Purpose |
|---|---|
| `CROWDSEC_LAPI_URL` | LAPI URL, e.g. `http://crowdsec:8080` |
| `CROWDSEC_MACHINE_ID`, `CROWDSEC_MACHINE_PASSWORD` | machine credentials (`cscli machines add`) |
| `REMPART_ADMIN_USER` | login name (default `admin`) |
| `REMPART_ADMIN_PASSWORD_HASH` | bcrypt hash (`rempart hash-password`) |
| `REMPART_TOTP_SECRET` | TOTP secret (`rempart totp-setup`), strongly recommended |
| `REMPART_LISTEN` | listen address (default `127.0.0.1:3000`, `0.0.0.0:3000` inside the image) |
| `REMPART_COOKIE_SECURE` | `1` when served over HTTPS |
| `REMPART_HOME` | `lat,lon` of your server on the attack map (default Paris) |
| `REMPART_MOCK` | `1` for demo mode with fake data |

## Try it locally (demo data)

```bash
cd web && npm ci && npm run build          # builds the UI into server/ui/dist
cd ../server && go build -o rempart ./cmd/rempart
REMPART_MOCK=1 REMPART_LISTEN=127.0.0.1:3901 ./rempart
```

Open http://127.0.0.1:3901 and log in with `admin` / `rempart-demo` (demo mode only). Fake addresses come from
the ranges reserved for documentation (RFC 5737, RFC 3849) and fake ASNs from the private range.

For hot reload while working on the UI, keep the server above running and start `cd web && npm run dev`
(http://localhost:5173, `/api` is proxied to port 3901).

Tests: `cd server && go test ./...` (LAPI client against a fake LAPI, CSRF, sessions, TOTP, lockout, ban
validation, parsing of real alert payloads).

On SIGTERM (`docker stop`) or Ctrl-C, Rempart stops accepting connections and lets requests in flight finish
(9 s at most) before exiting.

## Good to know

- Alerts from the community blocklist (CAPI) are excluded: Rempart shows what *your* server detected.
- **Server responses** come from the `http_status` of the events that triggered an alert. A `200` on `/.env` is not
  necessarily a leak: single-page applications return their home page for any unknown path. Check the size
  of the response before worrying, and do it from the server itself, or CrowdSec will ban you.
- **Time to ban** is measured from the first to the last event of the scenario that led to the decision. The
  bouncer may need up to one more minute to apply it (stream mode).
- With the Traefik bouncer plugin in stream mode, **range bans** are accepted by CrowdSec but not enforced
  (no CIDR matching in its cache): the UI reminds you when you ban a range. Import addresses one by one instead.
- For plain HTTP scenarios, CrowdSec only knows the targeted site through `traefik_router_name`
  (`blog-https@docker`). Rempart maps router names to the full host names seen by the WAF.
- The LAPI rejects clients whose User-Agent is not `name/version` (HTTP 401 at login).

## Project layout

```
server/
  cmd/rempart/         entry point: configuration, CLI commands, graceful shutdown
  internal/crowdsec/   LAPI client, alert model and enrichment, demo data generator
  internal/stats/      figures of the overview page (trends, map, responses, time to ban)
  internal/auth/       password + TOTP login, sessions, lockout
  internal/httpapi/    JSON API, CSRF and security headers, SPA serving
  ui/                  embeds the built interface (ui/dist)
web/       Vue 3 + TypeScript + Tailwind 4 UI (hand-made SVG charts, no chart library)
web/scripts/gen-world-dots.mjs   generates the dotted world map from Natural Earth (public domain)
deploy/    docker-compose file
.github/   CI (tests, image build) and release (image published to ghcr.io on a v* tag)
branding/  logo (SVG)
```

## Releases

Pushing a tag such as `v1.2.0` runs the tests, then publishes `ghcr.io/thewhitewizard/rempart:1.2.0`, `:1.2`
and `:latest`.

## License

[MIT](LICENSE). Map data: [Natural Earth](https://www.naturalearthdata.com/) (public domain), via
[world-atlas](https://github.com/topojson/world-atlas).
