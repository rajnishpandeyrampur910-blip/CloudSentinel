"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import boto3

from .demo import build_demo_report
from .governance import build_remediation_dry_run, compare_reports, make_slack_payload
from .reports import write_html, write_json
from .scanner import DEFAULT_REGIONS, scan_clients


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only AWS cost and security hygiene scan")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="run an isolated moto simulation (no AWS credentials required)")
    mode.add_argument("--mock", action="store_true", help="alias for --demo")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--region", help="scan one region (overrides --regions)")
    scope.add_argument("--regions", nargs="+", help="regions to scan; defaults to us-east-1 ap-south-1 eu-west-1")
    parser.add_argument("--output-dir", default=".", help="directory for JSON and HTML reports")
    parser.add_argument("--json", dest="json_path", help="override JSON report path")
    parser.add_argument("--html", dest="html_path", help="override HTML report path")
    parser.add_argument("--compare-with", help="compare this scan with a previous report JSON file")
    parser.add_argument("--remediate", action="store_true", help="prepare the safe remediation preview")
    parser.add_argument("--dry-run", action="store_true", help="show the remediation plan without making AWS changes")
    parser.add_argument("--fail-on", choices=("HIGH", "MEDIUM", "LOW"), help="exit nonzero if findings meet or exceed this severity")
    parser.add_argument("--slack-preview", action="store_true", help="write a Slack webhook JSON payload for HIGH findings")
    args = parser.parse_args(argv)
    if args.remediate != args.dry_run:
        parser.error("--remediate and --dry-run must be supplied together; live mutation is not enabled")
    regions = [args.region] if args.region else (args.regions or list(DEFAULT_REGIONS))
    if args.demo or args.mock:
        report = build_demo_report(regions=regions)
    else:
        session = boto3.Session(region_name=regions[0] if regions else os.getenv("AWS_REGION", "us-east-1"))
        sts = session.client("sts")
        account_id = sts.get_caller_identity()["Account"]
        clients = {
            "global": {"s3": session.client("s3", region_name=regions[0]),
                       "s3_regions": {r: session.client("s3", region_name=r) for r in regions},
                       "iam": session.client("iam")},
            "regional": {r: {"ec2": session.client("ec2", region_name=r),
                              "cloudwatch": session.client("cloudwatch", region_name=r),
                              "elbv2": session.client("elbv2", region_name=r),
                              "rds": session.client("rds", region_name=r)} for r in regions},
        }
        report = scan_clients(clients, account_id=account_id, regions=regions)
    if args.compare_with:
        previous = json.loads(Path(args.compare_with).read_text(encoding="utf-8"))
        report["drift"] = compare_reports(report, previous)
    out = Path(args.output_dir)
    json_path = write_json(report, args.json_path or out / "cloudsentinel_report.json")
    html_path = write_html(report, args.html_path or out / "cloudsentinel_report.html")
    result = {"score": report["cloud_health_score"], "estimated_monthly_savings": report["estimated_monthly_savings"],
                      "forecast_30_day_spend": report["forecast_30_day_spend"],
                      "findings": len(report["findings"]), "warnings": report["warnings"],
                      "regions": regions, "json_report": str(json_path), "html_report": str(html_path)}
    if args.remediate:
        plan = build_remediation_dry_run(report)
        result["remediation_dry_run"] = plan
        write_json(plan, out / "cloudsentinel_remediation_dry_run.json")
    if args.slack_preview:
        payload = make_slack_payload(report)
        result["slack_preview"] = str(write_json(payload, out / "cloudsentinel_slack_preview.json"))
    print(json.dumps(result, indent=2))
    if args.fail_on:
        levels = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
        if any(levels.get(f["severity"], 0) >= levels[args.fail_on] for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
