# Remy on AWS (single-tenant)

Terraform for running the Remy web workspace in your own AWS account: one EC2 instance in a private subnet, with no public IP and no inbound rules. People reach it through SSM port forwarding, which keeps Remy's loopback-only boundary. See [docs/self-hosting.md](../../docs/self-hosting.md#aws-single-tenant) for the walkthrough and diagram.

```hcl
module "remy" {
  source    = "github.com/jaybrownlee/remy//deploy/aws?ref=v1.0.0"
  subnet_id = "subnet-0123456789abcdef0"
}
```

## Inputs

| Name | Default | Description |
| --- | --- | --- |
| `subnet_id` | required | Private subnet with outbound HTTPS (NAT, or SSM endpoints plus a route to ghcr.io) |
| `name` | `remy` | Resource name prefix |
| `image` | `ghcr.io/jaybrownlee/remy:1.0.0` | Container image; pin a tag or digest |
| `instance_type` | `t4g.small` | Must match `architecture` |
| `architecture` | `arm64` | `arm64` or `x86_64` (Amazon Linux 2023 AMI) |
| `data_volume_size_gb` | `20` | Encrypted gp3 data volume |
| `kms_key_arn` | `null` | Customer-managed KMS key; null uses `aws/ebs` |
| `snapshot_retention_days` | `14` | Daily DLM snapshots kept; `0` disables |
| `tags` | `{}` | Extra tags |

## Outputs

`instance_id`, `data_volume_id`, `port_forward_command`, `shell_command`.

## What it creates

- EC2 instance (IMDSv2 required, encrypted root, detailed monitoring) with an SSM-only instance role.
- Security group with no ingress and HTTPS egress.
- Separate encrypted EBS data volume holding the SQLite database and local mailbox. It survives instance replacement.
- Data Lifecycle Manager policy and role for daily snapshots.
- A `remy.service` systemd unit and a `remy-admin` helper (`migrate`, `provision`, `cleanup-auth`, `latest-mail`, `report`).

## Upgrading

Change `image` and apply. The instance is replaced (user data changes), the data volume is reattached, and migrations run before the service starts. Take a snapshot first.

Validated in CI with `terraform validate` against AWS provider 6.x. It has not been applied in a live account as part of CI.
