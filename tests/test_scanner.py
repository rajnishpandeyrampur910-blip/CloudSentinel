from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from cloudsentinel.demo import build_demo_report
from cloudsentinel.reports import render_html, write_html, write_json
from cloudsentinel.scanner import (
    check_ec2_and_eips, check_iam_mfa, check_old_snapshots, check_s3,
    check_security_groups, check_unattached_volumes, score_report,
)


@pytest.fixture
def clients():
    with mock_aws():
        session = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1")
        yield session


def test_s3_public_acl_and_missing_block_detected(clients):
    s3 = clients.client("s3")
    s3.create_bucket(Bucket="public-bucket")
    s3.put_bucket_acl(Bucket="public-bucket", ACL="public-read")
    findings = check_s3(s3)
    assert {f["check"] for f in findings} == {"s3_public_acl", "s3_missing_public_access_block"}
    s3.create_bucket(Bucket="private-bucket")
    s3.put_public_access_block(Bucket="private-bucket", PublicAccessBlockConfiguration={k: True for k in (
        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    assert all(f["resource"] == "public-bucket" for f in check_s3(s3))


def test_unattached_volume_estimate(clients):
    ec2 = clients.client("ec2")
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=125, VolumeType="gp3")
    findings = check_unattached_volumes(ec2)
    assert len(findings) == 1
    assert findings[0]["estimated_monthly_savings"] == 10.0
    assert "delete-volume" in findings[0]["cli_commands"][0]


def test_stopped_instance_and_unassociated_eip(clients):
    ec2 = clients.client("ec2")
    iid = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro")["Instances"][0]["InstanceId"]
    volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=30, VolumeType="gp3")
    ec2.attach_volume(InstanceId=iid, VolumeId=volume["VolumeId"], Device="/dev/sdf")
    ec2.stop_instances(InstanceIds=[iid])
    ec2.allocate_address(Domain="vpc")
    findings = check_ec2_and_eips(ec2)
    assert {f["check"] for f in findings} == {"stopped_instance", "unassociated_eip"}
    stopped = next(f for f in findings if f["check"] == "stopped_instance")
    assert stopped["estimated_monthly_savings"] == 3.04
    eip = next(f for f in findings if f["check"] == "unassociated_eip")
    assert eip["estimated_monthly_savings"] == 3.65


def test_sensitive_port_ingress_only(clients):
    ec2 = clients.client("ec2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid = ec2.create_security_group(GroupName="test-open", Description="test", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        for p in (22, 3389, 8080)
    ])
    all_gid = ec2.create_security_group(GroupName="test-open-all", Description="all protocols", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=all_gid, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    ])
    findings = check_security_groups(ec2)
    assert {f["resource"].split(":")[-1] for f in findings} == {"22", "3389", "3306", "5432"}
    assert all(f["severity"] == "HIGH" for f in findings)
    assert len(findings) == 6
    assert any(f["resource"].startswith(all_gid) and "--protocol -1" in f["cli_commands"][0] for f in findings)


def test_console_user_without_mfa(clients):
    iam = clients.client("iam")
    iam.create_user(UserName="console-user")
    iam.create_login_profile(UserName="console-user", Password="Temporary-123!", PasswordResetRequired=True)
    iam.create_user(UserName="api-user")
    findings = check_iam_mfa(iam)
    assert [f["resource"] for f in findings] == ["console-user"]
    assert "enable-mfa-device" in " ".join(findings[0]["cli_commands"])


def test_snapshots_older_than_90_days(clients):
    ec2 = clients.client("ec2")
    volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=80, VolumeType="gp3")
    snapshot = ec2.create_snapshot(VolumeId=volume["VolumeId"], Description="old")
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    from moto.core import DEFAULT_ACCOUNT_ID
    from moto.ec2.models import ec2_backends
    ec2_backends[DEFAULT_ACCOUNT_ID]["us-east-1"].snapshots[snapshot["SnapshotId"]].start_time = now - timedelta(days=91)
    findings = check_old_snapshots(ec2, now=now)
    assert len(findings) == 1
    assert findings[0]["estimated_monthly_savings"] == 4.0


def test_scoring_math_and_savings():
    findings = [
        {"category": "cost", "severity": "MEDIUM", "estimated_monthly_savings": 8},
        {"category": "security", "severity": "HIGH", "estimated_monthly_savings": 0},
        {"category": "cost", "severity": "LOW", "estimated_monthly_savings": 3.65},
    ]
    report = score_report(findings, scanned_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert report["breakdown"]["cost"]["score"] == 86
    assert report["breakdown"]["security"]["score"] == 80
    assert report["cloud_health_score"] == 83
    assert report["estimated_monthly_savings"] == 11.65
    assert score_report([{ "category": "security", "severity": "HIGH" }] * 6)["cloud_health_score"] == 50


def test_json_html_report_generation(tmp_path):
    report = score_report([{"id": "x", "category": "security", "severity": "HIGH", "resource": "<bucket>",
                            "title": "Public bucket", "evidence": "open", "remediation": "close",
                            "cli_commands": ["aws s3api put-public-access-block"], "estimated_monthly_savings": 0}])
    json_path = write_json(report, tmp_path / "report.json")
    html_path = write_html(report, tmp_path / "report.html")
    assert '"cloud_health_score"' in json_path.read_text()
    rendered = html_path.read_text()
    assert "Public bucket" in rendered and "&lt;bucket&gt;" in rendered
    assert "aws s3api put-public-access-block" in render_html(report)


def test_demo_report_has_all_checks_and_estimates():
    report = build_demo_report()
    checks = {finding["check"] for finding in report["findings"]}
    assert {"s3_public_acl", "unattached_ebs", "stopped_instance", "unassociated_eip",
            "open_security_group", "iam_console_without_mfa", "old_ebs_snapshot"}.issubset(checks)
    assert report["estimated_monthly_savings"] > 0
