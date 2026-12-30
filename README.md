# SurfaceWatch

Attack surface management for security teams. Point it at a domain, and it
enumerates what you have exposed, fingerprints the services, correlates known
CVEs against them, and tells you what changed since last time.

Built for people doing authorised security work: internal security engineers
and pentesters with a scope agreement. See [Authorised use](#authorised-use).

---

## What it does

A scan runs as a pipeline of Celery tasks, each streaming progress to the
browser over a WebSocket:

| Stage | Module | What it does |
|---|---|---|
| Subdomain enumeration & takeover | `subdomain_enum.py`, `takeover.py` | Certificate transparency, DNS bruteforce, zone-transfer checks, dangling CNAME takeover detection |
| Port scanning | `port_scanner.py` | Open ports and service banners |
| Fingerprinting & HTTP checks | `fingerprinter.py`, `http_checks.py` | Technology stack, TLS/version probes, CORS reflection, cookie flags, sensitive path exposure (`.git`/`.env`) |
| CVE correlation | `cve_correlator.py` | Matches detected versions against known vulnerabilities |
| Change detection | `change_detector.py` | Diffs against the previous scan baseline |
| Sandbox Cyber Range | `sandbox.py` | Isolated 1-click synthetic pipeline against RFC 2606 `lab.democorp.example` (zero external traffic) |
| AI remediation | `ai_remediation.py` | Drafts remediation guidance for findings |
| Reporting & ticketing | `report_builder.py`, `jira.py` | PDF/CSV/JSON export and one-click Jira Cloud issue creation |
| Notification | `notifier.py` | Slack webhook alerts on scan completion / new findings |

Findings carry a stable fingerprint, so a nightly scan updates one row per
issue rather than creating a duplicate every night.

## Stack

- **Backend:** FastAPI, SQLAlchemy 2 (async), Celery, PostgreSQL 15+, Redis
- **Frontend:** Next.js 15.5 (App Router), React 18, TypeScript, Tailwind CSS, Motion, GSAP
- **Auth & SSO:** `HttpOnly` refresh-cookie sessions (with family reuse detection), TOTP MFA, OIDC Authorization Code + PKCE, bcrypt hashing, SQL-enforced organisation isolation
- **Observability:** Prometheus `/metrics` endpoint (`MetricsMiddleware` request counters, latency histograms, inventory gauges)

---

## Running it

You need Docker and Docker Compose. Everything else is in the images.

```bash
git clone git@github.com:wahab09033/surfacewatch.git
cd surfacewatch

cp .env.example .env
cp backend/.env.example backend/.env
```

**Now edit both files.** They ship with `change-me` placeholders. The API
refuses to start in production while `JWT_SECRET` still contains `change-me`,
and you should replace it in development too:

```bash
# A long random string. Anyone who has it can mint valid tokens for any account.
JWT_SECRET=$(openssl rand -base64 64 | tr -d '\n')

# Any strong value; it only has to match between the two files.
POSTGRES_PASSWORD=...
```

Then:

```bash
docker compose up --build
```

- Frontend: http://localhost:3000
- API docs: http://localhost:8000/docs *(development only)*
- Health: http://localhost:8000/health

Register the first account through the UI. That bootstraps an organisation and
makes you its owner.

### Running the backend directly

```bash
cd backend
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn main:app --reload
```

Postgres and Redis still need to be running (`docker compose up postgres redis`
is enough.

---

## Configuration

Everything is environment variables; `.env.example` documents all of them. The
ones worth knowing about:

| Variable | Default | Why you'd change it |
|---|---|---|
| `JWT_SECRET` | insecure dev placeholder | The app refuses to start in production while this still contains `change-me`. Set it anyway in development. |
| `ALLOW_ARBITRARY_TARGETS` | `false` | When false, you can only scan domains verified against your org. Leave it false. |
| `TRUSTED_PROXY_COUNT` | `0` | Number of reverse proxies in front of the app. See below. |
| `RATE_LIMIT_*` | varies | Per-IP and per-account throttles on auth endpoints. |
| `PASSWORD_HIBP_CHECK_ENABLED` | `false` | Check new passwords against Have I Been Pwned. Opt-in: makes registration depend on a third party. |
| `POSTGRES_BIND` / `REDIS_BIND` | `127.0.0.1` | Interface the datastores publish on. |

## Deploying for free

SurfaceWatch splits into two halves that deploy very differently:

- **The frontend:** Client-side static export (App Router) served cleanly by Nginx, Netlify, Vercel, or Node (`next start`).
- **The backend:** Requires persistent processes: Celery workers, async TCP/HTTP scanners, and WebSocket log streaming (`api`, `worker`, `beat`).

Scanning is the product, so the backend is not optional. A frontend-only deploy
gives you a dashboard that loads and then fails every request.

**Frontend (Netlify / Vercel):** `netlify.toml` at the repository root configures the
whole build, including pointing at the `frontend/` subdirectory. Connect the
repo and set one environment variable:

```
NEXT_PUBLIC_API_URL = https://<api-host>
```

It is compiled into the browser bundle at build time, so changing it requires a
redeploy. Leave it unset and every request falls back to `http://localhost:8000`
(the *visitor's* machine, not your server). It must be `https://`: an `https://`
page cannot call `http://` or open `ws://`.

**Backend (one small VM):** Everything else runs there as a single Compose
stack:

```bash
git clone <your-repo> && cd surfacewatch
cp .env.prod.example .env.prod && chmod 600 .env.prod
# fill in API_DOMAIN, ACME_EMAIL, CORS_ORIGINS, JWT_SECRET, POSTGRES_PASSWORD
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
```

`docker-compose.prod.yml` is standalone rather than an override of the
development file: Compose merges lists by appending, so layering them would
keep the dev bind mounts and the published Postgres/Redis ports. Caddy is the
only container that publishes a port; it obtains and renews Let's Encrypt
certificates automatically, which is what makes the browser able to reach the
API at all.

Point `API_DOMAIN`'s A record at the VM **before** starting the stack, or Caddy
cannot complete the ACME challenge. A free subdomain from a dynamic-DNS provider
works if you do not own a domain.

Any VM with ~1 GB of RAM runs this; the sizing defaults in `.env.prod.example`
are tuned for that. Providers' free tiers move, so check current offers rather
than trusting a list here.

**What does not work:** serverless Postgres and Redis (Neon, Upstash) have real
perpetual free tiers, but they only replace the datastores. The Celery workers
still need a machine. A frontend-plus-serverless-database stack cannot scan.

**Two settings that must agree.** `CORS_ORIGINS` on the backend must contain the
frontend's origin: the browser's `Origin` header is what is checked, never the
API's own address. Netlify gives every branch and pull-request deploy its own
origin, and those are not covered by the production one; add them or previews
fail CORS.

### `TRUSTED_PROXY_COUNT`

Rate limiting keys on client IP, which is read from `X-Forwarded-For`. That
header is trivially forged, so it is only trusted when this is set above zero,
and the client is taken as the Nth entry from the right.

**Set it to the number of proxies you actually run.** If the app is directly
exposed, leave it at `0`; otherwise anyone can bypass rate limiting by sending
a fake header.

### Datastore binding

Postgres and Redis bind to `127.0.0.1` by default. Docker inserts its publish
rules *ahead* of ufw and firewalld, so binding to `0.0.0.0` exposes them to your
whole network even with the host firewall enabled. Redis has no password at all,
so this matters.

---

## Security architecture & controls

SurfaceWatch is engineered around defence-in-depth across multi-tenant boundaries, outbound network safety, and authentication:

- **Scope & Rules of Engagement gate (`core/scoring.py`, `routes/domains.py`, `core/dns_verify.py`):**
  Every scan, schedule, and asset creation check enforces `Organisation.verified_domains` when `ALLOW_ARBITRARY_TARGETS=false`. Domains prove ownership via either:
  1. **DNS TXT** (`_surfacewatch-challenge.<domain>` or apex `surfacewatch-verification=...`), or
  2. **HTTPS / SPA proof** (`https://<domain>/.well-known/surfacewatch-verification.txt` plain text, or `<meta name="surfacewatch-verification" content="...">` inside `<head>` on `https://<domain>/`) with redirects disabled and HTML body injection rejected.
- **Authorized Sandbox Cyber Range (`workers/sandbox.py`, `POST /api/scans/sandbox`):**
  Allows evaluators to run a real Celery -> Redis Pub/Sub -> WebSocket -> Postgres pipeline end to end against `lab.democorp.example` (RFC 2606 / RFC 5737) with zero external packets while keeping strict `403` scope blocking on unverified third-party targets.
- **DNS-rebinding prevention & SSRF IP pinning (`workers/safe_http.py`):**
  Outbound scanner, takeover, HTTP check, OIDC, Jira, webhook, and `.well-known` clients resolve DNS before connecting, fail closed on any RFC 1918 / loopback / link-local / cloud metadata address, and pin sockets directly to the validated IP with original `Host` and TLS SNI preserved.
- **Session security, MFA, OIDC PKCE & encrypted secrets (`core/security.py`, `core/oidc.py`, `core/crypto.py`):**
  `HttpOnly` `SameSite=Lax` refresh cookies (`REFRESH_COOKIE_ENABLED=true`) backed by token families with reuse detection; TOTP MFA with encrypted secrets and recovery codes; OIDC Authorization Code + PKCE with PyJWT JWK verification and verified-domain tenant binding; Fernet encryption at rest for MFA, OIDC client secrets, and Jira Cloud API tokens.
- **Organisation isolation & rate limiting (`tests/test_org_isolation.py`, `core/ratelimit.py`):**
  `org_id` predicates enforced across SQL queries; per-IP and per-account Redis rate limiting that fails open cleanly on cache outages.

Never commit `.env`. It holds the JWT signing key and database password, and is
excluded in `.gitignore` at every directory level. If one is ever pushed,
deleting it later does not remove it from history: rotate the secret immediately.

---

## Tests

```bash
# Backend (PostgreSQL 15+ test database on port 55432, Redis/Celery faked in-process)
cd backend
.venv/bin/python -m pytest tests/ -q --ignore=tests/e2e_live.py --ignore=tests/test_backup_script.py

# Frontend (Vitest + typecheck + lint + build)
cd frontend
npm test && npm run typecheck && npm run lint && npm run build
```

The backend suite runs against real PostgreSQL because SQL-level tenant isolation, `pg_insert` deduplication, and Alembic schema migrations are verified directly against Postgres.

---

## Authorised use

Port scanning, subdomain enumeration, and service fingerprinting against
infrastructure you do not own or have written permission to test is illegal in
most jurisdictions.

`ALLOW_ARBITRARY_TARGETS` defaults to `false`, which restricts scanning to
domains verified against your organisation. That guard is there on purpose.
Disabling it is your decision and your liability.
