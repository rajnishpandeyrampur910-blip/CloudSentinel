import json
from datetime import datetime, timedelta, timezone

import boto3
from moto import mock_aws

from cloudsentinel.demo import build_demo_report
from cloudsentinel import cli
from cloudsentinel.governance import build_remediation_dry_run, compare_reports, make_slack_payload
from cloudsentinel.scanner import (
    check_ebs_encryption_default, check_tag_compliance, check_unencrypted_ebs, check_unencrypted_rds, check_wildcard_admin_policies,
    check_underutilized_instances, score_report,
)


def session(region="us-east-1"):
    return boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name=region)


def test_tag_hygiene_and_untagged_spend_percentage():
    with mock_aws():
        aws = session()
        ec2, s3 = aws.client("ec2"), aws.client("s3")
        instance = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1,
                                     InstanceType="t3.micro")["Instances"][0]
        root_volume = next(mapping["Ebs"]["VolumeId"] for mapping in instance["BlockDeviceMappings"] if "Ebs" in mapping)
        ec2.create_tags(Resources=[root_volume], Tags=[{"Key":"Owner","Value":"platform"},
                            {"Key":"Environment","Value":"prod"},{"Key":"CostCenter","Value":"CC-1"}])
        volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, VolumeType="gp3")["VolumeId"]
        ec2.create_tags(Resources=[volume], Tags=[{"Key":"Owner","Value":"platform"},
                            {"Key":"Environment","Value":"prod"},{"Key":"CostCenter","Value":"CC-1"}])
        s3.create_bucket(Bucket="tag-hygiene-bucket")
        findings, assets = check_tag_compliance(ec2, s3, "us-east-1", include_s3=True)
        report = score_report(findings, spend_assets=assets)
        assert {f["resource_type"] for f in findings} == {"ec2", "s3"}
        assert report["tag_hygiene"]["resources_missing_tags"] == 2
        assert report["tag_hygiene"]["untagged_spend_percent"] == 84.1
        assert all(f["terraform_patch"] for f in findings)
        assert any("create-tags" in f["cli_commands"][0] for f in findings)


def test_unencrypted_ebs_and_rds_checks():
    with mock_aws():
        aws = session()
        ec2, rds = aws.client("ec2"), aws.client("rds")
        volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=32, VolumeType="gp3")["VolumeId"]
        assert any(f["resource"] == volume and f["cis_controls"] for f in check_unencrypted_ebs(ec2, "us-east-1"))
        default_findings = check_ebs_encryption_default(ec2, "us-east-1")
        assert "2.2.1" in default_findings[0]["cis_controls"][0]
        assert "enable-ebs-encryption-by-default" in default_findings[0]["cli_commands"][0]
        rds.create_db_instance(DBInstanceIdentifier="unencrypted-demo", AllocatedStorage=20,
                               DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="testuser",
                               MasterUserPassword="Temporary-123!", StorageEncrypted=False)
        findings = check_unencrypted_rds(rds, "us-east-1")
        assert findings[0]["resource"] == "unencrypted-demo"
        assert "2.3.1" in findings[0]["cis_controls"][0]
        assert "aws rds create-db-snapshot" in findings[0]["cli_commands"][0]
        assert "storage_encrypted = true" in findings[0]["terraform_patch"]


def test_inline_wildcard_admin_policy_is_detected():
    with mock_aws():
        iam = session().client("iam")
        iam.create_user(UserName="inline-admin")
        iam.put_user_policy(UserName="inline-admin", PolicyName="wildcard",
                            PolicyDocument=json.dumps({"Version":"2012-10-17","Statement":[
                                {"Effect":"Allow","Action":"*:*","Resource":"*"}]}))
        findings = check_wildcard_admin_policies(iam)
        assert len(findings) == 1
        assert findings[0]["resource"] == "user:inline-admin/wildcard"
        assert "delete-user-policy" in findings[0]["cli_commands"][0]
        assert findings[0]["terraform_patch"]


def test_underutilized_cpu_rightsize_and_savings():
    with mock_aws():
        aws = session()
        ec2, cw = aws.client("ec2"), aws.client("cloudwatch")
        instance = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1,
                                     InstanceType="t3.large")["Instances"][0]["InstanceId"]
        cw.put_metric_data(Namespace="AWS/EC2", MetricData=[{
            "MetricName":"CPUUtilization", "Dimensions":[{"Name":"InstanceId","Value":instance}],
            "Timestamp":datetime.now(timezone.utc)-timedelta(hours=1), "Value":4.0, "Unit":"Percent"}])
        from cloudsentinel.scanner import check_underutilized_instances
        findings = check_underutilized_instances(ec2, cw, "us-east-1")
        assert len(findings) == 1
        assert "t3.medium" in findings[0]["evidence"]
        assert findings[0]["estimated_monthly_savings"] == 30.37
        assert "aws ec2 stop-instances" in findings[0]["cli_commands"][0]
        assert 'instance_type = "t3.medium"' in findings[0]["terraform_patch"]


def test_drift_diff_score_delta_new_and_resolved():
    before = {"cloud_health_score": 82, "findings": [{"id":"keep"}, {"id":"resolved"}]}
    after = {"cloud_health_score": 68, "findings": [{"id":"keep"}, {"id":"new","severity":"HIGH"}]}
    drift = compare_reports(after, before)
    assert drift["score_delta"] == -14
    assert [f["id"] for f in drift["new_regressions"]] == ["new"]
    assert [f["id"] for f in drift["resolved_findings"]] == ["resolved"]
    assert drift["unchanged_findings"] == 1


def test_safe_remediation_dry_run_never_executes():
    report = {"findings":[
        {"id":"tag-ec2","check":"missing_required_tags","resource_type":"ec2","cli_commands":["aws ec2 create-tags ..."]},
        {"id":"tag-s3","check":"missing_required_tags","resource_type":"s3","cli_commands":["aws s3api put-bucket-tagging ..."]},
        {"id":"delete","check":"unattached_ebs","cli_commands":["aws ec2 delete-volume ..."]},
    ]}
    plan = build_remediation_dry_run(report)
    assert plan["executed"] is False
    assert [a["finding_id"] for a in plan["planned_actions"]] == ["tag-ec2"]
    assert plan["planned_actions"][0]["executed"] is False


def test_slack_preview_contains_only_high_findings():
    report = {"cloud_health_score":55,"estimated_monthly_savings":10,"findings":[
        {"title":"High one","resource":"sg-1","region":"eu-west-1","severity":"HIGH"},
        {"title":"Low one","resource":"vol-1","region":"us-east-1","severity":"LOW"}]}
    payload = make_slack_payload(report)
    assert payload["text"].startswith("CloudSentinel: 1 high-severity")
    assert "High one" in payload["blocks"][1]["text"]["text"]
    assert "Low one" not in json.dumps(payload)


def test_cli_drift_dry_run_slack_and_high_gate(tmp_path, monkeypatch):
    previous = {"cloud_health_score": 90, "findings": []}
    previous_path = tmp_path / "previous.json"
    previous_path.write_text(json.dumps(previous), encoding="utf-8")
    fixture = score_report([{"id":"new-high","check":"s3_public_acl","category":"security","severity":"HIGH",
                             "resource":"bucket","title":"Public bucket","cli_commands":["aws s3api fix"],
                             "estimated_monthly_savings":0}])
    monkeypatch.setattr(cli, "build_demo_report", lambda regions: fixture)
    status = cli.main(["--mock", "--output-dir", str(tmp_path), "--compare-with", str(previous_path),
                       "--remediate", "--dry-run", "--slack-preview", "--fail-on", "HIGH"])
    assert status == 1
    saved = json.loads((tmp_path / "cloudsentinel_report.json").read_text(encoding="utf-8"))
    assert saved["drift"]["score_delta"] == fixture["cloud_health_score"] - 90
    plan = json.loads((tmp_path / "cloudsentinel_remediation_dry_run.json").read_text(encoding="utf-8"))
    assert plan["executed"] is False
    slack = json.loads((tmp_path / "cloudsentinel_slack_preview.json").read_text(encoding="utf-8"))
    assert "Public bucket" in json.dumps(slack)


def test_multi_region_demo_has_new_findings_and_terraform_for_each():
    report = build_demo_report()
    assert report["regions"] == ["us-east-1", "ap-south-1", "eu-west-1"]
    checks = {item["check"] for item in report["findings"]}
    assert {"missing_required_tags", "underutilized_ec2", "idle_nat_gateway", "targetless_alb",
            "iam_stale_access_key", "iam_admin_policy", "unencrypted_ebs", "ebs_encryption_default", "unencrypted_rds"}.issubset(checks)
    assert report["warnings"] == []
    assert 0 <= report["tag_hygiene"]["untagged_spend_percent"] <= 100
    assert all(item["terraform_patch"] and isinstance(item["cli_commands"], list) for item in report["findings"])
    assert all(item["cis_controls"] for item in report["findings"] if item["category"] == "security")
    assert report["forecast_30_day_spend"] > 0
    snapshot_assets = [asset for asset in report["spend_assets"] if asset["resource_type"] == "Snapshot"]
    assert len(snapshot_assets) == 3
    s3_tag_finding = next(item for item in report["findings"] if item["check"] == "missing_required_tags" and item["resource_type"] == "s3")
    assert json.loads(s3_tag_finding["supporting_files"][0]["content"])["TagSet"]
