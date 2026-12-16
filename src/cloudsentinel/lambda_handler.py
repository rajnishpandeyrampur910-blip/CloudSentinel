"""Scheduled Lambda entry point for SAM deployment."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import boto3

from .scanner import DEFAULT_REGIONS, scan_clients


def handler(event, context):
    primary_region = os.environ.get("AWS_REGION", "us-east-1")
    regions = [r.strip() for r in os.environ.get("SCAN_REGIONS", ",".join(DEFAULT_REGIONS)).split(",") if r.strip()]
    account_id = boto3.client("sts", region_name=primary_region).get_caller_identity()["Account"]
    clients = {
        "global": {"s3": boto3.client("s3", region_name=primary_region),
                   "s3_regions": {r: boto3.client("s3", region_name=r) for r in regions},
                   "iam": boto3.client("iam", region_name=primary_region)},
        "regional": {r: {service: boto3.client(service, region_name=r) for service in ("ec2", "cloudwatch", "elbv2", "rds")} for r in regions},
    }
    report = scan_clients(clients, account_id=account_id, regions=regions)
    timestamp = datetime.now(timezone.utc).isoformat()
    table = boto3.resource("dynamodb", region_name=region).Table(os.environ["AUDIT_TABLE"])
    table.put_item(Item={"account_region": f"{account_id}#{region}", "scanned_at": timestamp,
                         "score": report["cloud_health_score"], "estimated_monthly_savings": str(report["estimated_monthly_savings"]),
                         "forecast_30_day_spend": str(report["forecast_30_day_spend"])})
    high = [f for f in report["findings"] if f["severity"] == "HIGH"]
    if high:
        boto3.client("sns", region_name=region).publish(
            TopicArn=os.environ["ALERT_TOPIC_ARN"], Subject="CloudSentinel high-severity findings",
            Message=json.dumps({"account_id": account_id, "regions": regions, "score": report["cloud_health_score"], "findings": high}, indent=2),
        )
    return {"statusCode": 200, "body": json.dumps({"score": report["cloud_health_score"], "findings": len(report["findings"])})}
