# Running Remy in CI

Remy is deterministic and needs no AWS credentials, so it fits in any pipeline that already has Prowler output. Run Prowler however you do today (scheduled job, OIDC role, or a scan file downloaded from S3), then turn its JSON-OCSF file into review artifacts.

## GitHub Action

```yaml
- uses: jaybrownlee/remy@v1.0.0
  with:
    scan: output/prowler-output.ocsf.json
```

That writes `remy-report/` (HTML, PDF, JSON, Terraform ZIP) and uploads it as the `remy-report` workflow artifact.

| Input | Default | Purpose |
| --- | --- | --- |
| `scan` | required | Prowler AWS JSON-OCSF file |
| `output` | `remy-report` | Output directory |
| `formats` | `all` | Space-separated: `html pdf json terraform` |
| `organization-id` | | UUID namespace so item IDs match your organization |
| `fail-on-unsupported` | `false` | Fail when findings have no supported guidance (exit 10) |
| `upload-artifact` | `true` | Upload the output directory |
| `artifact-name` | `remy-report` | Name of the uploaded artifact |
| `retention-days` | `0` | Artifact retention; 0 uses the repository default |

Outputs: `output-dir` and `exit-code`.

### Full example: scheduled Prowler scan to Remy report

```yaml
name: Weekly HIPAA review
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:

permissions:
  id-token: write   # OIDC to AWS
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/prowler-readonly
          aws-region: us-east-1
      - name: Run Prowler
        run: |
          pipx install prowler
          prowler aws --compliance hipaa_aws --output-formats json-ocsf \
            --output-directory output --output-filename prowler || true  # non-zero when checks fail
      - uses: jaybrownlee/remy@v1.0.0
        with:
          scan: output/prowler.ocsf.json
          artifact-name: hipaa-review-${{ github.run_number }}
          retention-days: "30"
```

Treat the artifacts as sensitive: they describe your account's weaknesses. Prefer a private repository and a short retention period.

## Any other CI system

The container image needs only the scan file:

```sh
docker run --rm -v "$PWD:/work" --user "$(id -u):$(id -g)" \
  ghcr.io/jaybrownlee/remy:1.0.0 report prowler.ocsf.json --output remy-report
```

Or with uv installed:

```sh
uvx --from git+https://github.com/jaybrownlee/remy@v1.0.0 remy report prowler.ocsf.json --output remy-report
```

GitLab CI:

```yaml
remy:
  image: { name: ghcr.io/jaybrownlee/remy:1.0.0, entrypoint: [""] }
  script:
    - remy report prowler.ocsf.json --output remy-report || [ $? -eq 10 ]
  artifacts:
    paths: [remy-report/]
    expire_in: 30 days
```

`|| [ $? -eq 10 ]` keeps the job green when the report was written but some findings lack guidance; drop it to fail on coverage gaps. Set `SOURCE_DATE_EPOCH` for byte-identical artifacts across reruns of the same scan.
