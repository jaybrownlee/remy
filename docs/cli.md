# Command-line reports

## Install

Remy needs Python 3.12. Any of these work; `uvx` and `pipx` fetch Python dependencies into an isolated environment.

```sh
uvx --from git+https://github.com/jaybrownlee/remy@v1.0.0 remy --version
pipx install git+https://github.com/jaybrownlee/remy@v1.0.0
docker run --rm -v "$PWD:/work" ghcr.io/jaybrownlee/remy:1.0.0 --version
```

The release page also carries a wheel (`pipx install remy-1.0.0-py3-none-any.whl`). From a checkout, use `uv sync --frozen` and prefix commands with `uv run`.

With Docker, files are read and written relative to the mounted `/work` directory. On Linux, add `--user "$(id -u):$(id -g)"` so generated files belong to you.

## Usage

The CLI is the simplest way to use Remy. It does not require a database, account, authentication, or running server.

```sh
uv sync --frozen
remy validate prowler-output.json
remy report prowler-output.json --output ./remy-report
```

`remy report` writes four standalone artifacts by default:

- `report.html` — self-contained report for a browser.
- `report.pdf` — portable review copy.
- `report.json` — complete structured report snapshot.
- `terraform.zip` — per-finding Terraform suggestions, manifest, hashes, and report JSON.

Select one or more outputs by repeating `--format`, for example:

```sh
remy report scan.json --format html --format json --output ./review
```

The output directory must not already exist unless `--force` is supplied. Forced generation replaces only Remy's named artifacts and preserves unrelated files. Remy generates all requested artifacts before writing them and never modifies the source scan.

Successful validation and complete report generation return exit code 0. CLI usage errors return 2, invalid scan input returns 3, output/configuration failures return 4, and a successfully generated report containing unsupported guidance returns 10. That last result allows CI to retain artifacts while detecting a recommendation-coverage gap.

Report and item IDs are stable for the same input and organization namespace. Supply `--organization-id UUID` when IDs should match a particular organization. Set [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/docs/source-date-epoch/) to a non-negative Unix timestamp for byte-identical HTML, JSON, PDF, and ZIP artifacts from identical inputs:

```sh
SOURCE_DATE_EPOCH=1770000000 remy report scan.json --output ./remy-report
```

Remy currently consumes Prowler AWS JSON-OCSF files; it does not invoke Prowler or AWS. Inputs are limited to 10 MiB, 5,000 source records, and 5,000 expanded observations. Every malformed or duplicate observation rejects the whole input rather than producing a partial report.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Validation succeeded or every requested artifact was written |
| 2 | Command-line usage error |
| 3 | Invalid scan input (malformed, duplicate, or over limits) |
| 4 | Output or configuration failure |
| 10 | Report written, but some findings have no supported guidance |

To run Remy in CI, see [ci.md](ci.md).
