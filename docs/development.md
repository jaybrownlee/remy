# Development

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --frozen
```

## Verification

```sh
make lint
make test
make test-terraform  # Requires Terraform 1.14.0; downloads the pinned AWS provider
make coverage       # Prints framework handler coverage
```

The Terraform harness runs formatting and provider-schema validation on known, missing, and malformed identifier cases, without AWS credentials, backends, plan, or apply.

Tests cover CLI stdout/stderr and exit codes, deterministic artifacts, overwrite protection, standalone HTML escaping, normalization, malformed and duplicate records, stable identities, unsupported findings, tenant isolation, exports, HTTP upload/origin boundaries, token expiry/replay/concurrent consumption, session revocation, CSRF, audit immutability, secure cookies, and sign-in query redaction.

CI runs all of the above on every pull request, against SQLite and PostgreSQL 16, and also builds the container image, exercises the GitHub Action, and validates the [AWS deployment module](../deploy/aws/).

## Regenerating examples and coverage

```sh
uv run python -m scripts.generate_public_examples   # examples/northstar/*
uv run python -m scripts.coverage > docs/HIPAA_COVERAGE.md
```

The example generator uses fixed report IDs and timestamps and reads no AWS or customer data.

## Releasing

1. Update `version` in `pyproject.toml`, run `uv lock`, and add a `## X.Y.Z` section to `CHANGELOG.md`.
2. Merge to `main`, then tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. The tag triggers the [release](../.github/workflows/release.yml) workflow (wheel, sdist and sample reports on a GitHub release) and the [container](../.github/workflows/container.yml) workflow (multi-arch image on GHCR). After the first publish, make the GHCR package public in its package settings.

## Roadmap

1. Coverage handlers now exist for every pinned framework check. Remaining recommendation work includes customer-specific Terraform generation, broader dependency/conflict handling, and regulatory applicability review.
2. Finish authentication operations: provider-specific email acceptance, membership administration, least-privilege database roles, and production security boundaries.
3. Read-only AWS onboarding, pinned Prowler execution, queued scans, completeness tracking, and explicit PASS-based finding updates.
4. Operational readiness, customer acceptance tests, and deployment.

The complete target remains in [PLAN.md](../PLAN.md). GitHub integration, pull requests, and direct remediation are outside version 1.

Detailed framework gaps: [HIPAA_COVERAGE.md](HIPAA_COVERAGE.md). Run `uv run python -m scripts.coverage > docs/HIPAA_COVERAGE.md` after changing handlers.
