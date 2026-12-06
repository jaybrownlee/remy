# Self-hosting

Remy is built to run inside your own environment. Scan data never leaves the machine that runs it, and there is no hosted service to sign up for.

| Need | Use |
| --- | --- |
| Reports from a scan file, once or in CI | The CLI: `uvx`, `pipx`, or the container image ([cli.md](cli.md), [ci.md](ci.md)) |
| Shared report history for a small team on one machine | [Docker Compose](#docker-compose) |
| The workspace in your own AWS account | [Terraform module](#aws-single-tenant) |

## The loopback boundary

The web workspace accepts browser requests only from `127.0.0.1` or `::1`, and refuses non-loopback `Host` headers. Both self-hosting paths keep that boundary: the server listens on the host's loopback interface, and people reach it through an SSH or AWS SSM tunnel. Nothing is exposed on a network interface, so there is no TLS certificate, load balancer, or public DNS to manage.

## Docker Compose

Requires Docker with host networking. Linux has it by default. On Docker Desktop 4.34+, turn on **Settings → Resources → Network → Enable host networking**.

```sh
git clone https://github.com/jaybrownlee/remy && cd remy
cp .env.example .env                 # set POSTGRES_PASSWORD
docker compose up -d workspace       # PostgreSQL, migrations, then the workspace
docker compose run --rm provision you@example.com "Your organization"
```

Open http://127.0.0.1:8000 and request a sign-in link. Links go to a local mailbox in the `remy-data` volume until you [configure SMTP](runbooks/email.md):

```sh
docker compose exec workspace sh -c 'cat "$(ls -t /data/mail/*.txt | head -1)"'
```

From another machine, tunnel to the host: `ssh -L 8000:127.0.0.1:8000 your-server`.

Other operator commands:

```sh
docker compose run --rm provision teammate@example.com "Your organization" --org-id <UUID> --role member
docker compose run --rm cleanup-auth
docker compose run --rm remy report scans/prowler.json --output reports/latest   # CLI, no network
```

Upgrade by changing `REMY_IMAGE` in `.env` (or pulling the new tag), then `docker compose up -d workspace`. The `migrate` service runs first; back up PostgreSQL before upgrading ([database runbook](runbooks/database.md)).

## AWS (single-tenant)

[`deploy/aws`](../deploy/aws/) is a Terraform module that runs the workspace on one EC2 instance in a private subnet of your account:

```mermaid
flowchart LR
  you["Operator laptop<br/>http://127.0.0.1:8000"] -- "aws ssm start-session<br/>(port forwarding)" --> ssm["AWS Systems Manager"]
  subgraph vpc["Your VPC · private subnet"]
    ec2["EC2 · Amazon Linux 2023<br/>no inbound rules, IMDSv2"]
    remy["Remy container<br/>127.0.0.1:8000"]
    ebs[("Encrypted EBS<br/>SQLite + mailbox")]
    ec2 --- remy --- ebs
  end
  ssm --> ec2
  ebs -. "daily DLM snapshots" .-> snap[("EBS snapshots")]
```

- No public IP, no inbound security-group rules, HTTPS egress only.
- Access is IAM-authenticated and CloudTrail-logged through SSM Session Manager.
- Data lives on a separate encrypted (optionally customer-managed KMS) volume that survives instance replacement, with daily snapshots.

```sh
cd deploy/aws
terraform init
terraform apply -var subnet_id=subnet-0123456789abcdef0
$(terraform output -raw port_forward_command)    # then open http://127.0.0.1:8000
```

Provision the first user from an SSM shell (`terraform output -raw shell_command`):

```sh
sudo remy-admin provision you@example.com "Your organization"
sudo remy-admin latest-mail      # read the sign-in link until SMTP is configured
```

The subnet needs outbound HTTPS for SSM, Amazon Linux packages, and `ghcr.io` (a NAT gateway is simplest). See the [module README](../deploy/aws/README.md) for inputs and outputs.

Before storing data from a regulated environment, review the module against your own controls (backup retention, KMS key policy, SSM session logging, patching). Remy's HIPAA references describe scanner findings; running Remy does not make an environment compliant.
