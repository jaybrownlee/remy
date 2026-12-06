# Remy

[![CI](https://github.com/jaybrownlee/remy/actions/workflows/ci.yml/badge.svg)](https://github.com/jaybrownlee/remy/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](pyproject.toml)

**Remy turns a Prowler AWS scan into a remediation report your team can act on: every failed check explained, prioritized, mapped to HIPAA safeguards, and paired with reviewable Terraform.**

![A Remy finding: S3 public access blocks, with the observation, recommended approach, impact, and suggested Terraform](docs/images/report-finding.png)

<sub>From the fictional [Northstar sample report](examples/northstar/report.html) ([live HTML](https://jaybrownlee.com/remy/examples/report.html) · [PDF](examples/northstar/report.pdf) · [JSON](examples/northstar/report.json)). All account IDs and resources are invented.</sub>

## Quickstart

```sh
prowler aws --compliance hipaa_aws --output-formats json-ocsf -o out -F prowler   # or use any saved scan
uvx --from git+https://github.com/jaybrownlee/remy@v1.0.0 remy report out/prowler.ocsf.json -o remy-report
open remy-report/report.html                                                     # also report.pdf, report.json, terraform.zip
```

No AWS credentials, database, or server are needed. Remy reads the file and writes four artifacts. Prefer containers? `docker run --rm -v "$PWD:/work" ghcr.io/jaybrownlee/remy:1.0.0 report scan.json`.

## What you get

| Artifact | For |
| --- | --- |
| `report.html` | Self-contained report to read or share in a browser |
| `report.pdf` | Portable copy for auditors and change review |
| `report.json` | Full structured snapshot for tickets, dashboards, and diffs |
| `terraform.zip` | Per-finding Terraform suggestions with a manifest and SHA-256 hashes |

- **Every failure is shown.** Unsupported checks stay visible instead of disappearing, and PASS and MANUAL counts are reported separately.
- **98 guidance handlers** cover all 95 checks in Prowler's pinned HIPAA framework. Each one gives assumptions, impact, review steps, and AWS references.
- **Stable IDs.** Item IDs derive from organization, account, check, and resource, so the same finding keeps its ID across scans.
- **Reproducible output.** With `SOURCE_DATE_EPOCH` set, identical input gives byte-identical HTML, PDF, JSON, and ZIP files.
- **Terraform is validated in CI** (Terraform 1.14, AWS provider 6) for formatting and schema, never applied automatically.
- **CI-friendly exit codes.** Code 10 means the report was written but some findings lack guidance.

## Architecture

```mermaid
flowchart LR
  scan[/"Prowler AWS<br/>JSON-OCSF"/] --> ingest["Ingest<br/>strict parse, limits,<br/>stable item IDs"]
  ingest --> guide["Guidance<br/>98 check handlers +<br/>pinned HIPAA framework"]
  guide --> coord["Coordination<br/>shared-setting overlap,<br/>priority"]
  coord --> report[("Report snapshot<br/>(immutable)")]
  report --> html["HTML"] & pdf["PDF"] & json["JSON"] & tf["Terraform ZIP"]

  subgraph entry["Ways to run it"]
    cli["remy CLI<br/>uvx · pipx · Docker"]
    gha["GitHub Action"]
    web["Web workspace<br/>FastAPI · auth · audit log"]
  end
  cli & gha --> scan
  web --> scan
  web <--> db[("SQLite / PostgreSQL<br/>tenant-scoped history")]
```

One report engine (`remy/ingest`, `remy/recommendations`, `remy/reports`) serves the CLI, the GitHub Action, and the optional web workspace. The engine is pure and deterministic. It makes no AWS calls, no network calls, and no model calls. Design decisions are recorded in [docs/decisions](docs/decisions/).

## Run it your way

| | |
| --- | --- |
| **CLI** | [docs/cli.md](docs/cli.md): install options, formats, overwrite rules, exit codes |
| **CI / GitHub Action** | `uses: jaybrownlee/remy@v1.0.0` runs the report and uploads the artifacts. See [docs/ci.md](docs/ci.md) |
| **Self-hosted workspace** | `docker compose up -d workspace`, or the [Terraform module](deploy/aws/) for a private single-tenant deployment in your AWS account. See [docs/self-hosting.md](docs/self-hosting.md) |
| **Web workspace details** | Authentication, organizations, audit records, and email: [docs/web-workspace.md](docs/web-workspace.md) |
| **Development** | Tests, Terraform harness, releasing, and roadmap: [docs/development.md](docs/development.md) |

## Scope and limits

Remy reads Prowler AWS JSON-OCSF output. It does not run Prowler or change AWS. Input is capped at 10 MiB and 5,000 observations, and malformed or duplicate records reject the whole file. HIPAA references come from Prowler's framework mapping and are drafts for a reviewer. A scan result does not establish compliance or noncompliance. Terraform suggestions are a starting point to review against your own state. They are not a deployable module. Framework gaps are tracked in [docs/HIPAA_COVERAGE.md](docs/HIPAA_COVERAGE.md).

## License

[Apache-2.0](LICENSE). Bundled Prowler framework data is also Apache-2.0. See [NOTICE](NOTICE).
