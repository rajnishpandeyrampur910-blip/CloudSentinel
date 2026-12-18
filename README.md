# CloudSentinel

**AWS cost optimization and security hygiene, on a daily watch.** CloudSentinel scans AWS inventory with read-only API calls, estimates avoidable monthly costs, scores the findings, and provides operator-reviewed remediation commands. Its local demo runs in moto with no AWS credentials and no AWS network calls.

## Architecture

```mermaid
flowchart LR
    A[CLI / Daily SAM Lambda] --> B[Global + regional read-only checks]
    B --> C[S3 · EC2/EBS · RDS · NAT · ALB · IAM]
    B --> CW[CloudWatch CPU / traffic metrics]
    B --> D[Normalized findings]
    D --> E[Health score and savings]
    E --> F[JSON and HTML reports]
    E --> G[DynamoDB audit history]
    E --> H[SNS high-severity alerts]
    F --> I[Static web dashboard]
    J[moto demo fixtures] --> A
```

## What it checks

1. **S3 exposure** — public ACLs and missing/incomplete Public Access Block.
2. **EBS waste and encryption** — unattached volumes at **$0.08/GiB-month**, existing unencrypted volumes, regional encryption-by-default posture, and snapshots older than 90 days at **$0.05/GiB-month**.
3. **EC2 waste and right-sizing** — stopped instances retaining billable EBS, unassociated EIPs at **$3.65/month**, and running instances below **10% average CPU over 14 days** with a next-size suggestion.
4. **Network waste** — NAT Gateways with no more than 1 MB/hour average outbound traffic over 14 days (**$32.40/month** baseline), and ALBs without target groups (**$16.20/month** baseline).
5. **Exposure and encryption** — internet-open SSH/RDP/database ports plus unencrypted RDS storage.
6. **IAM hygiene** — console users without MFA, active access keys older than 90 days, and attached customer policies granting `Action="*"` on `Resource="*"`.
7. **FinOps tags** — missing `Owner`, `Environment`, or `CostCenter` on EC2 instances, EBS volumes, and S3 buckets. The report estimates untagged spend using priced EC2 instance families and EBS; S3 spend and unknown EC2 types are excluded from its coverage denominator.

By default, a scan covers **`us-east-1`, `ap-south-1`, and `eu-west-1`**. IAM is global and S3 buckets are checked in their bucket regions.

## Scoring and estimates

The score starts at 100. Each HIGH, MEDIUM, and LOW finding deducts 20, 10, and 4 points respectively, with each category clamped to 0–100. Cost and security subscores are calculated separately; governance findings affect the security subscore. The Cloud Health Score is their rounded average. A 30-day run-rate forecast uses modeled resource rates. EC2 rates use an approximate on-demand Linux table for common families and regional multipliers; unknown types are unpriced. Snapshot size is a coarse estimate because snapshot billing is incremental. NAT, ALB, and EIP rates are modeled baselines, not live prices. These values are directional, not billing data or a replacement for Cost Explorer.

Every finding includes its category, severity, evidence, a plain-language fix, estimated savings, AWS CLI command(s), Terraform snippet, and versioned CIS labels where applicable. Database-port findings are marked as a CloudSentinel custom baseline when there is no direct CIS Foundations control. All changes are advisory; review resource dependencies and retention before applying.

Benchmark labels are version-specific: for example, S3 Block Public Access is CIS **2.1.4** in v3.0.0 and **2.1.5** in v1.4.0; stale key rotation is **1.14** in v3.0.0. See the [AWS CIS version crosswalk](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html) and [AWS IAM control mappings](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html).

## Quickstart

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
cloudsentinel --demo --output-dir .
```

The demo provisions healthy and intentionally misconfigured resources inside moto, scans them, and writes:

- `cloudsentinel_report.json` — canonical dashboard-ready report.
- `cloudsentinel_report.html` — standalone, self-contained report.

The equivalent short form is `cloudsentinel --mock`. To scan a real account, configure AWS credentials and run `cloudsentinel --region us-east-1`; discovery is read-only. Specify `--json path.json` and `--html path.html` to override report paths.

### Governance and CI options

```bash
# Scan default regions and compare with a prior JSON report
cloudsentinel --compare-with reports/previous.json

# Select regions explicitly
cloudsentinel --regions us-east-1 eu-west-1

# Fail a pipeline if any HIGH finding is present
cloudsentinel --fail-on HIGH

# Preview safe additive EC2/EBS tag commands; this never mutates AWS
cloudsentinel --remediate --dry-run

# Save a Slack webhook Block Kit payload for HIGH findings
cloudsentinel --slack-preview
```

`--compare-with` adds score delta, new regressions, unchanged findings, and resolved findings to the report. `--remediate` requires `--dry-run`; only additive EC2/EBS tag operations are previewed. S3 tagging replaces the full tag set and is excluded from the safe preview.

### Sample output

```text
{
  "score": 39,
  "estimated_monthly_savings": 15.53,
  "findings": 10,
  "warnings": [],
  "json_report": "cloudsentinel_report.json",
  "html_report": "cloudsentinel_report.html"
}
```

Values can change with the demo fixtures and scanner version. The report includes category scores and per-resource evidence and remediation.

## Dashboard

Open `web/index.html` directly in a browser or publish the `web/` directory to GitHub Pages or S3. The dashboard loads the generated multi-region sample report (with a bundled demo fallback), accepts JSON uploads, shows tag-spend coverage and forecast, and includes a what-if savings simulator, CIS badges, CLI/Terraform toggles, severity filters, CSV export, print, and copy buttons. No backend or dashboard credentials are required.

## Tests and local verification

```bash
python -m pip install -e '.[test]'
pytest
python -m cloudsentinel --demo --output-dir .
```

Pytest exercises the new checks, tag-spend math, right-sizing, Terraform snippets, dry-run planning, Slack payloads, report drift, and the three-region moto fixture. CI runs these checks and refreshes `web/sample_report.json` from a fresh demo report.

## Deploy the scheduled scanner with AWS SAM

Prerequisites: AWS CLI credentials with CloudFormation/SAM deployment permissions, an S3 artifact bucket (or SAM guided deployment), and AWS SAM CLI.

```bash
python scripts/deploy.py
```

This runs `sam build` and the guided `sam deploy` in sequence. The template schedules a Python 3.12 Lambda with `rate(1 day)`, scans the default three regions, creates the `CloudSentinelAuditHistory` DynamoDB table and an SNS topic, and grants read-only EC2, S3, IAM, RDS, ELB, and CloudWatch discovery plus scoped DynamoDB/SNS writes. Subscribe an email or other endpoint to the output SNS topic to receive high-severity alerts. The first SNS subscription needs confirmation. Review generated IAM permissions and costs before deploying.

## GitHub Pages

Enable **Settings → Pages → Build and deployment → GitHub Actions**. The Pages workflow publishes `web/` on pushes to `main` and via manual dispatch. CI needs repository contents write permission to commit a refreshed sample report to the default branch.

## Project layout

```text
src/cloudsentinel/   scanner, CLI, report writers, moto demo, Lambda handler
infra/template.yaml  AWS SAM scheduled scanner, audit table, and alert topic
web/                 static dashboard and sample report
tests/               pytest and moto checks
```

## Features
- Multi-region AWS read-only scanning across S3, EC2/EBS, RDS, NAT Gateways, ALB, and IAM
- Automated FinOps waste detection (unattached EBS volumes, idle NAT gateways, unused Elastic IPs) with monthly and annual savings estimates
- CIS security posture checks and tag hygiene tracking
- Operator-reviewed Terraform remediation patch generation
- Interactive static web dashboard deployed via GitHub Actions

## Setup & Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/rajnishpandeyrampur910-blip/CloudSentinel.git
   cd CloudSentinel

 ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
## Usage
Run the local demo scan using mock fixtures (no AWS credentials required):
```bash
python -m cloudsentinel --demo
```

Run a live read-only scan against your AWS account:
```bash
python -m cloudsentinel --live
```

