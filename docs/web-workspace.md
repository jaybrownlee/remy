# Web workspace

The optional web workspace adds saved report history, organization membership, magic-link authentication, and tamper-resistant audit records on top of the same report engine as the CLI. It accepts browser requests from loopback peers only. To run it on a server, see [self-hosting.md](self-hosting.md), which keeps that boundary by tunnelling to `127.0.0.1`.

## Local setup from a checkout

From a repository checkout (Python 3.12 and uv):

```sh
make migrate
uv run python -m scripts.provision_user you@example.com "Your organization"
make dev
```

Open http://127.0.0.1:8000 and request a sign-in link for the provisioned address. Delivery is local-only: open the newest `.remy/mail/*.txt` file and paste its link into the same browser within 15 minutes. Confirm sign-in, then select **Generate sample report** or import a Prowler AWS JSON-OCSF array (up to 10 MiB and 5,000 resource observations). The bundled public Prowler example contains placeholders; it is not a live or complete HIPAA scan.

Authenticated SMTP delivery is also available with verified TLS, timeouts, and failed-link revocation. See [email setup and acceptance](runbooks/email.md). It stays off until you explicitly select SMTP and provide credentials; no external provider has been activated.

To add another person to an existing organization, run the provisioning command with `--org-id <UUID> --role member`, using the organization UUID printed by the first command. Provisioning requires trusted operator access to the database; there is no public signup or membership-management page. An email may belong to multiple organizations; use **Switch organization** in the header. Switching rotates the session and form token without extending the original expiry. Reload forms opened before switching.

Use the same hostname when requesting and opening links: cookies distinguish `localhost` from `127.0.0.1`. Set `REMY_PUBLIC_URL` if using another loopback origin. HTTPS origins use Secure cookies; plain HTTP is allowed only for this local checkpoint. `make dev` disables access logging, and confirmation queries are removed from the ASGI scope before responses. Do not enable request-body logging or proxy logs containing sign-in URLs.

For the previous unauthenticated sample workspace, run `REMY_DEMO_MODE=1 make dev`. Old demo reports remain in the demo organization; authenticated users do not inherit them. Demo mode must never be used for customer access.

Reports persist in `.remy/reports.db`. Set `REMY_DATABASE_URL` consistently for migrations, provisioning, and the server to use another SQLAlchemy database URL. For direct Python/Uvicorn launches without that variable, `REMY_DATA_DIR` changes the default SQLite directory; Makefile commands default to `.remy/reports.db`.

`make migrate` runs versioned Alembic upgrades. Stop the server and back up an existing database before upgrading. The first revision adopts compatible prototype tables without replacing reports, users, sessions, or audit records. Startup and provisioning refuse an unversioned or outdated database; they no longer create tables or replace audit triggers. Direct server launches use `uvicorn remy.api.app:create_app --factory --host 127.0.0.1 --no-access-log`. See the [database upgrade runbook](runbooks/database.md) for backup, verification, and PostgreSQL testing.

## Operations

Run `make cleanup-auth` periodically to delete up to 1,000 expired links, sessions, and rate-limit buckets per table. Repeat until counts reach zero for a backlog. Active credentials, current rate limits, reports, memberships, and audit history are retained. No background schedule is installed automatically; local mailbox files are not deleted by this command.

## What the workspace implements

- Optional server-rendered report history and detail pages with the same PDF, JSON, and ZIP exports.
- Operator-provisioned organizations and owner/member memberships, browser-bound single-use magic links, hashed session credentials, CSRF checks, and database-backed login-request limits.
- Tenant-scoped history, reports, imports, and exports. Membership is checked on every authenticated request. Login, logout, provisioning, and downloads produce audit records protected against UPDATE/DELETE by database triggers.
- Loopback-only HTTP boundary, same-origin form protection, bounded uploads, and escaped report content.

The workspace is designed for a single trusted operator and a small team, not a multi-tenant public service. Provider-specific email acceptance and production security boundaries remain unfinished. Database-backed tests pass on SQLite and PostgreSQL 16.15. Both membership roles currently have the same report permissions; membership administration remains operator-only. Raw uploaded files are not retained, but selected metadata and finding descriptions are persisted; heuristic redaction is not a comprehensive secret scanner.
