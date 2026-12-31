# Aletheia SOC SOC Portal (Read-Only Release 1)

This directory contains the read-only SOC Portal frontend (Next.js App Router) and the Docker build
definition for its dedicated read-only API listener (`iris_mcp.portal_listener`).

## Scope

- **Read-only SOC review views:** Dashboard (`/dashboard`), Cases & Alerts (`/cases`, `/cases/[id]`,
  `/alerts`), and the Portal Access Audit Log (`/admin/audit`).
- **Session-backed authorization:** Next.js forwards 9 read-only `GET` routes under `/api/v1/*` to
  `iris_mcp.portal_listener` using the browser's DFIR-IRIS session cookie. Every request verifies the
  user account, membership in exactly one SOC group (`SOC Analysts`, `SOC Leads`, or `SOC Engineers`),
  and access to the scoped IRIS customer (`lab` in this release).
- **No write operations:** Recording formal verdicts and closing cases remain in DFIR-IRIS. Local
  analyst review notes stay in page memory only and are never submitted.

## Prerequisites

- **Node.js** `>= 24` and **pnpm** (`12.31.0`, as declared in `package.json`).
- **Python 3.11+** with the contract dependencies from `python/requirements.txt` (`pydantic`, `httpx`,
  `PyYAML`) available to `python3` (or the executable named in `PYTHON`).

## Build the frontend

```sh
cd soc-portal
pnpm install --frozen-lockfile
pnpm build
```

`pnpm build` runs three steps:

1. `pnpm generate` (`node tools/generate.mjs`) generates `src/generated/api.d.ts`,
   `src/generated/routes.ts`, and `src/generated/review.d.ts` directly from
   `scripts/portal_review_contract.py` and `scripts/portal_analyst_review.py` after verifying the
   OpenAPI 3.1 contract.
2. `next build --webpack` compiles and type-checks the production bundle.
3. `node tools/check-build.mjs` verifies that no source maps or development/mock artifacts exist in
   `.next/static` or `.next/server`.

## Build the listener image

From the repository root, after `make build-agents` builds the base agents image (`AGENTS_IMAGE`):

```sh
docker build -f soc-portal/Dockerfile.listener \
  --build-arg AGENTS_IMAGE=aletheia-soc/agents:v0.1.0 \
  -t aletheia-soc/portal-listener:v0.1.0 .
```

The listener image runs `python -m iris_mcp.portal_listener` as non-root UID 1000 with a single worker
and a bounded concurrency pool (8 concurrent reads).

## Deployment and runtime configuration

- **Ingress:** Serve behind internal HTTPS on the same hostname as DFIR-IRIS on a separate port so the
  IRIS session cookie applies. Overwrite `X-Real-IP`, strip `X-Portal-Client-Address` and
  `Authorization`, allow only `GET`, and block direct access to Next.js. See
  `tools/portal-nginx.conf.example`.
- **BFF environment variables (Next.js server only):**
  - `PORTAL_ORIGIN` — HTTPS origin of the Portal (for example `https://soc.example.invalid`).
  - `IRIS_SIGN_IN_URL` — DFIR-IRIS `/login` URL on the same hostname and a different port.
  - `PORTAL_BACKEND_URL` — Private HTTP/HTTPS origin of `portal_listener`.
  - `PORTAL_CREDENTIAL_FILE` — Path to a read-only file holding the shared service bearer secret
    (32–512 printable ASCII characters) also mounted read-only into `portal_listener`. Never pass
    DFIR-IRIS API keys or ClickHouse passwords to Next.js.
- **Database setup for a fresh installation.** Provision three dedicated users with independent
  random credentials and resource limits. Set `HOST NONE` on `portal_view_definer` at creation.
  Restrict `portal_reader` and `portal_audit` to the listener address. Apply `tools/portal-access.sql`
  once, stopping on errors. Review existing grants separately for upgrades. The reader only selects
  the customer-scoped views. The audit account only selects and inserts into `soc_state.portal_access`.
  Supply `CH_PORTAL_READER_PASSWORD` and `CH_PORTAL_AUDIT_PASSWORD` to the listener alone.
  Give each replica a private persistent `PORTAL_AUDIT_MARKER` (default `/var/lib/portal/audit-gap`).
- **IRIS membership.** Use a separate trusted process with existing permission to read IRIS users.
  Set `PORTAL_MEMBERSHIP_DIR` to a private absolute directory. Run
  `PYTHONPATH=python:scripts python3 -m iris_mcp.portal_identity --user-id ID` for each approved ID
  every 30 seconds, from the repository root. Mount the directory read-only at the listener,
  using the same OS UID. Set the listener's `PORTAL_MEMBERSHIP_DIR` to that mount, `IRIS_URL` to the
  private IRIS origin and `TENANT_CUSTOMERS_DIR` to the customer mapping directory. Never give the
  listener an administrator key or Case writer credentials. Membership older than 60 seconds,
  missing files or future timestamps prevent access. Stop refreshing and remove the file on revocation.
  The user session still determines access to each individual Case.
- **Analyst membership check:** Inspect IRIS group/customer assignment with:

```sh
PYTHONPATH=python python3 -m iris_mcp.link_lab_analyst --user-id <ID> --user-uuid <UUID>
```

It is read-only by default. Passing `--apply` modifies IRIS customer membership (which also grants
write access in DFIR-IRIS) and should only be run by an administrator after verifying the account.
