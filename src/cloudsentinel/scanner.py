"""Multi-region AWS discovery checks, cost models, and governance scoring."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

SEVERITY_DEDUCTIONS = {"HIGH": 20, "MEDIUM": 10, "LOW": 4}
SENSITIVE_PORTS = {22, 3389, 3306, 5432}
MANDATORY_TAGS = ("Owner", "Environment", "CostCenter")
DEFAULT_REGIONS = ("us-east-1", "ap-south-1", "eu-west-1")
EIP_MONTHLY_ESTIMATE = 3.65
NAT_GATEWAY_MONTHLY_ESTIMATE = 32.40
ALB_MONTHLY_ESTIMATE = 16.20
EBS_GIB_MONTHLY_ESTIMATE = 0.08
SNAPSHOT_GIB_MONTHLY_ESTIMATE = 0.05

# Approximate on-demand 730-hour run rates used only for trend/tag-allocation estimates.
# Unknown families are reported as unpriced instead of fabricating spend.
EC2_MONTHLY_ESTIMATES = {
    "t2.micro": 8.47, "t2.small": 16.79,
    "t3.nano": 3.80, "t3.micro": 7.59, "t3.small": 15.18,
    "t3.medium": 30.37, "t3.large": 60.74, "t3.xlarge": 121.47,
    "t3.2xlarge": 242.94, "t3a.micro": 6.86, "t3a.small": 13.72,
    "t3a.medium": 27.45, "t3a.large": 54.90,
    "m5.large": 70.08, "m5.xlarge": 140.16, "m5.2xlarge": 280.32,
    "c5.large": 62.05, "c5.xlarge": 124.10, "c5.2xlarge": 248.20,
}
REGION_PRICE_FACTOR = {"us-east-1": 1.0, "ap-south-1": 1.08, "eu-west-1": 1.10}


def _name(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]+", "_", value).strip("_").lower()[:48] or "resource"


def _terraform_patch(check: str, resource: str, details: dict[str, Any] | None = None) -> str:
    """Return a small Terraform resource/block suitable for adapting in a module."""
    details = details or {}
    name = _name(resource)
    if check in {"s3_public_acl", "s3_missing_public_access_block"}:
        bucket = details.get("bucket", resource)
        body = '''resource "aws_s3_bucket_public_access_block" "cloudsentinel_fix" {
  bucket                  = "''' + str(bucket) + '''"
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}'''
    elif check == "missing_required_tags":
        kind = str(details.get("resource_type", "ec2")).lower()
        missing = details.get("missing_tags", MANDATORY_TAGS)
        if kind == "s3":
            tags = dict(details.get("tags", {}))
            for key in missing:
                tags[key] = f"<{key.upper()}>"
            rows = "\n".join(f'    "{key}" = "{value}"' for key, value in sorted(tags.items()))
            body = f'''resource "aws_s3_bucket" "cloudsentinel_tags" {{
  bucket = "<BUCKET_NAME>"
  tags = {{
{rows}
  }}
}}'''
        else:
            resource_id = details.get("resource_id", resource)
            blocks = "\n".join(
                f'''resource "aws_ec2_tag" "cloudsentinel_{_name(key)}_{name}" {{
  resource_id = "{resource_id}"
  key         = "{key}"
  value       = "<{key.upper()}>"
}}'''
                for key in missing
            )
            body = blocks
    elif check == "unattached_ebs":
        body = '''# Replace the address with the current Terraform resource address.
removed {
  from = aws_ebs_volume.unused
  lifecycle { destroy = true }
}'''
    elif check == "unencrypted_ebs":
        body = '''# Existing EBS volumes cannot be encrypted in place. Snapshot, copy with encryption,
# create a replacement volume, and migrate/reattach it during a maintenance window.
resource "aws_ebs_snapshot_copy" "encrypted_copy" {
  source_snapshot_id = "<SNAPSHOT_ID>"
  source_region      = "<SOURCE_REGION>"
  encrypted          = true
}'''
    elif check == "ebs_encryption_default":
        body = '''resource "aws_ebs_encryption_by_default" "account" {
  enabled = true
}'''
    elif check == "stopped_instance" or check == "underutilized_ec2":
        suggested = details.get("suggested_instance_type", "<SUGGESTED_INSTANCE_TYPE>")
        body = '''# Replace the existing aws_instance setting in its source module; apply can stop/restart it.
resource "aws_instance" "cloudsentinel_rightsize" {
  # Preserve the existing AMI, networking, IAM profile, and storage settings.
  instance_type = "''' + str(suggested) + '''"
}'''
    elif check == "unassociated_eip":
        body = '''# Replace the address with the current Terraform resource address after confirming unused.
removed {
  from = aws_eip.unassociated
  lifecycle { destroy = true }
}'''
    elif check in {"open_security_group", "unencrypted_rds", "iam_admin_policy", "iam_stale_access_key"}:
        if check == "open_security_group":
            protocol = "-1" if details.get("all_protocols") else "tcp"
            ports = "" if protocol == "-1" else f"\n  from_port         = {details.get('port', '<SENSITIVE_PORT>')}\n  to_port           = {details.get('port', '<SENSITIVE_PORT>')}"
            group_id = details.get("group_id", "<SECURITY_GROUP_ID>")
            body = ('resource "aws_vpc_security_group_ingress_rule" "cloudsentinel_restricted" {\n'
                    f'  security_group_id = "{group_id}"\n'
                    f'  ip_protocol       = "{protocol}"{ports}\n'
                    '  cidr_ipv4         = "<TRUSTED_CIDR>"\n}')
        elif check == "unencrypted_rds":
            body = '''# RDS encryption cannot be enabled in place for an unencrypted DB. Restore an encrypted
# snapshot into a replacement DB, validate it, then cut over.
resource "aws_db_instance" "encrypted_replacement" {
  identifier        = "<NEW_DB_IDENTIFIER>"
  snapshot_identifier = "<ENCRYPTED_SNAPSHOT_IDENTIFIER>"
  storage_encrypted = true
  # Preserve engine, instance class, subnet group, security groups, and parameter group.
}'''
        elif check == "iam_stale_access_key":
            body = '''resource "aws_iam_access_key" "cloudsentinel_rotated_key" {
  user    = "<IAM_USER_NAME>"
  status  = "Inactive"
  # Rotate with overlap: create/test a replacement key before deactivating the old key.
}'''
        else:
            body = '''# Replace Action/Resource with the narrow permissions required by this workload.
data "aws_iam_policy_document" "least_privilege" {
  statement {
    effect    = "Allow"
    actions   = ["<SERVICE>:<REQUIRED_ACTION>"]
    resources = ["<RESOURCE_ARN>"]
  }
}'''
    elif check == "iam_console_without_mfa":
        body = '''# Attach this guardrail to the user's group after testing existing workflows.
data "aws_iam_policy_document" "require_mfa" {
  statement {
    sid       = "DenyConsoleActionsWithoutMFA"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}'''
    elif check == "old_ebs_snapshot":
        body = '''# Replace the address and apply only after retention approval.
removed {
  from = aws_ebs_snapshot.expired
  lifecycle { destroy = true }
}'''
    elif check == "idle_nat_gateway":
        body = '''# Replace the address after checking dependent private-subnet routes.
removed {
  from = aws_nat_gateway.unused
  lifecycle { destroy = true }
}'''
    elif check == "targetless_alb":
        body = '''resource "aws_lb_target_group_attachment" "cloudsentinel_target" {
  target_group_arn = "<TARGET_GROUP_ARN>"
  target_id        = "<TARGET_ID>"
  port             = <APPLICATION_PORT>
}'''
    else:
        body = '''# Add the required control to the existing resource configuration.
resource "terraform_data" "cloudsentinel_review" {
  input = "Review the finding and apply an approved configuration change"
}'''
    return f"# Finding: {check} on {resource}\n# Adapt/import this block into the resource's existing Terraform state.\n{body}"


def _finding(check: str, category: str, severity: str, resource: str, title: str,
             evidence: str, remediation: str, commands: list[str], savings: float = 0.0,
             *, region: str = "global", cis_controls: list[str] | None = None,
             terraform_patch: str | None = None, details: dict[str, Any] | None = None,
             spend: float | None = None) -> dict[str, Any]:
    return {
        "id": f"{check}:{region}:{resource}", "check": check, "category": category,
        "severity": severity, "resource": resource, "region": region, "title": title,
        "evidence": evidence, "remediation": remediation,
        "cli_commands": commands, "terraform_patch": terraform_patch or _terraform_patch(check, resource, details),
        "cis_controls": cis_controls or [],
        "estimated_monthly_savings": round(savings, 2),
        "estimated_monthly_spend": round(spend or 0, 2),
        "resource_type": (details or {}).get("resource_type"),
        "missing_tags": (details or {}).get("missing_tags", []),
        "supporting_files": (details or {}).get("supporting_files", []),
    }


def _tag_map(resource: dict[str, Any], key: str = "Tags") -> dict[str, str]:
    return {tag.get("Key", ""): tag.get("Value", "") for tag in resource.get(key, []) if tag.get("Key")}


def _instance_monthly(instance_type: str, region: str) -> float:
    return round(EC2_MONTHLY_ESTIMATES.get(instance_type, 0) * REGION_PRICE_FACTOR.get(region, 1.0), 2)


def _s3_bucket_region(s3: Any, name: str) -> str:
    location = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
    return {"EU": "eu-west-1"}.get(location, location or "us-east-1")


def check_s3(s3: Any, region: str | None = None,
             region_clients: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    findings = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        bucket_region = _s3_bucket_region(s3, name)
        if region and bucket_region != region:
            continue
        bucket_client = (region_clients or {}).get(bucket_region, s3)
        public_acl = False
        try:
            acl = bucket_client.get_bucket_acl(Bucket=name)
            public_acl = any(
                grant.get("Grantee", {}).get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers"))
                and grant.get("Permission") in {"READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL"}
                for grant in acl.get("Grants", [])
            )
        except Exception:
            pass
        if public_acl:
            findings.append(_finding(
                "s3_public_acl", "security", "HIGH", name, "S3 bucket has public ACL access",
                "Bucket ACL grants access to AllUsers or AuthenticatedUsers.",
                "Remove public grants and enable all S3 Block Public Access settings.",
                [f"aws s3api put-public-access-block --bucket {name} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                 f"aws s3api put-bucket-acl --bucket {name} --acl private"], region=bucket_region,
                cis_controls=["CIS AWS Foundations Benchmark v3.0.0 2.1.4", "CIS AWS Foundations Benchmark v1.4.0 2.1.5"],
                details={"bucket": name},
            ))
        try:
            pab = bucket_client.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            missing = [key for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not pab.get(key, False)]
        except Exception:
            missing = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
        if missing:
            findings.append(_finding(
                "s3_missing_public_access_block", "security", "MEDIUM", name,
                "S3 bucket is missing or has incomplete Public Access Block settings",
                "Unset settings: " + ", ".join(missing),
                "Enable all four bucket Public Access Block settings.",
                [f"aws s3api put-public-access-block --bucket {name} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"],
                region=bucket_region,
                cis_controls=["CIS AWS Foundations Benchmark v3.0.0 2.1.4", "CIS AWS Foundations Benchmark v1.4.0 2.1.5"],
                details={"bucket": name},
            ))
    return findings


def check_unattached_volumes(ec2: Any, region: str = "us-east-1") -> list[dict[str, Any]]:
    findings = []
    for page in ec2.get_paginator("describe_volumes").paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
        for volume in page.get("Volumes", []):
            volume_id, size = volume["VolumeId"], volume.get("Size", 0)
            waste = size * EBS_GIB_MONTHLY_ESTIMATE
            findings.append(_finding(
                "unattached_ebs", "cost", "MEDIUM", volume_id, "Unattached EBS volume",
                f"{size} GiB volume in available state.", "Snapshot if needed, then delete the unused volume.",
                [f"aws ec2 delete-volume --volume-id {volume_id} --region {region}"], waste, region=region, spend=waste,
            ))
    return findings


def check_ec2_and_eips(ec2: Any, region: str = "us-east-1") -> list[dict[str, Any]]:
    findings = []
    reservations = ec2.describe_instances(Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}]).get("Reservations", [])
    for reservation in reservations:
        for instance in reservation.get("Instances", []):
            iid = instance["InstanceId"]
            attached_gib = sum(
                volume.get("Size", 0)
                for page in ec2.get_paginator("describe_volumes").paginate(Filters=[{"Name": "attachment.instance-id", "Values": [iid]}])
                for volume in page.get("Volumes", [])
            )
            storage_spend = attached_gib * EBS_GIB_MONTHLY_ESTIMATE
            findings.append(_finding(
                "stopped_instance", "cost", "LOW", iid, "Stopped EC2 instance retains storage",
                f"Instance is stopped; {attached_gib} GiB of mapped EBS storage remains billable.",
                "Terminate only if no longer needed; review retained volumes separately.",
                [f"aws ec2 terminate-instances --instance-ids {iid} --region {region}"], storage_spend,
                region=region, spend=storage_spend,
            ))
    for address in ec2.describe_addresses().get("Addresses", []):
        if not address.get("AssociationId"):
            allocation = address.get("AllocationId")
            public_ip = address.get("PublicIp", "unknown")
            command = f"aws ec2 release-address --allocation-id {allocation} --region {region}" if allocation else f"aws ec2 release-address --public-ip {public_ip} --region {region}"
            findings.append(_finding(
                "unassociated_eip", "cost", "LOW", allocation or public_ip,
                "Unassociated Elastic IP address", "Elastic IP has no instance/network interface association.",
                "Release the address if it is no longer required.", [command], EIP_MONTHLY_ESTIMATE,
                region=region, spend=EIP_MONTHLY_ESTIMATE,
            ))
    return findings


def check_security_groups(ec2: Any, region: str = "us-east-1") -> list[dict[str, Any]]:
    findings = []
    for group in ec2.describe_security_groups().get("SecurityGroups", []):
        for permission in group.get("IpPermissions", []):
            from_port, to_port = permission.get("FromPort"), permission.get("ToPort")
            if from_port is None or to_port is None:
                exposed = sorted(SENSITIVE_PORTS) if permission.get("IpProtocol") == "-1" else []
            else:
                exposed = sorted(port for port in SENSITIVE_PORTS if from_port <= port <= to_port)
            if not exposed or not any(ip.get("CidrIp") == "0.0.0.0/0" for ip in permission.get("IpRanges", [])):
                continue
            gid = group["GroupId"]
            for port in exposed:
                all_protocols = permission.get("IpProtocol") == "-1"
                controls = (["CIS AWS Foundations Benchmark v3.0.0 5.2"] if port in {22, 3389} else
                            ["CloudSentinel custom baseline (no direct CIS Foundations control)"])
                findings.append(_finding(
                    "open_security_group", "security", "HIGH", f"{gid}:{port}",
                    f"Security group exposes sensitive port {port} to the internet",
                    (f"{group.get('GroupName', gid)} allows all protocols from 0.0.0.0/0, including TCP port {port}." if all_protocols
                     else f"{group.get('GroupName', gid)} allows 0.0.0.0/0 on TCP port {port}."),
                    "Restrict the inbound rule to trusted source CIDRs or remove it.",
                    ([f"aws ec2 revoke-security-group-ingress --group-id {gid} --protocol -1 --cidr 0.0.0.0/0 --region {region}"] if all_protocols
                     else [f"aws ec2 revoke-security-group-ingress --group-id {gid} --protocol tcp --port {port} --cidr 0.0.0.0/0 --region {region}"]),
                    region=region, cis_controls=controls,
                    details={"port": port, "group_id": gid, "all_protocols": all_protocols},
                ))
    return findings


def check_iam_mfa(iam: Any) -> list[dict[str, Any]]:
    findings = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except Exception as exc:
                if exc.__class__.__name__ == "NoSuchEntityException":
                    continue
                raise
            if not iam.list_mfa_devices(UserName=name).get("MFADevices", []):
                findings.append(_finding(
                    "iam_console_without_mfa", "security", "HIGH", name,
                    "IAM console user has no MFA device", "A console login profile exists but no MFA device is registered.",
                    "Require the user to enroll an MFA device before their next console session.",
                    ["aws iam list-virtual-mfa-devices", f"aws iam enable-mfa-device --user-name {name} --serial-number MFA_DEVICE_ARN --authentication-code1 CODE1 --authentication-code2 CODE2"],
                    region="global", cis_controls=["CIS AWS Foundations Benchmark v3.0.0 1.10"],
                    details={"user_name": name},
                ))
    return findings


def check_old_snapshots(ec2: Any, now: datetime | None = None, region: str = "us-east-1",
                        owner_id: str | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=90)
    findings = []
    for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
        for snapshot in page.get("Snapshots", []):
            if owner_id and snapshot.get("OwnerId") and snapshot["OwnerId"] != owner_id:
                continue
            started = snapshot.get("StartTime")
            if not started or started >= cutoff:
                continue
            sid, size = snapshot["SnapshotId"], snapshot.get("VolumeSize", 0)
            waste = size * SNAPSHOT_GIB_MONTHLY_ESTIMATE
            findings.append(_finding(
                "old_ebs_snapshot", "cost", "LOW", sid, "EBS snapshot is older than 90 days",
                f"Snapshot age exceeds 90 days; source volume size is {size} GiB.",
                "Confirm retention requirements, then delete the obsolete snapshot.",
                [f"aws ec2 delete-snapshot --snapshot-id {sid} --region {region}"], waste, region=region, spend=waste,
            ))
    return findings


def check_tag_compliance(ec2: Any, s3: Any | None = None, region: str = "us-east-1",
                         include_s3: bool = False) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Check mandatory tags and return tag findings plus priced resource spend basis."""
    findings: list[dict[str, Any]] = []
    spend_assets: list[dict[str, Any]] = []

    def add(resource_type: str, resource_id: str, tags: dict[str, str], spend: float = 0.0, detail: str = ""):
        spend_assets.append({"resource": resource_id, "resource_type": resource_type, "region": region,
                             "estimated_monthly_spend": round(spend, 2), "tagged": all(k in tags and tags[k].strip() for k in MANDATORY_TAGS)})
        missing = [key for key in MANDATORY_TAGS if not tags.get(key, "").strip()]
        if missing:
            support_files = []
            if resource_type == "S3":
                full_tag_set = dict(tags)
                for key in missing:
                    full_tag_set[key] = f"<{key.upper()}>"
                payload = json.dumps({"TagSet": [{"Key": k, "Value": v} for k, v in sorted(full_tag_set.items())]}, indent=2)
                support_files = [{"filename": f"{_name(resource_id)}-tagging.json", "content": payload}]
            findings.append(_finding(
                "missing_required_tags", "governance", "LOW", resource_id,
                f"{resource_type} resource is missing required FinOps tags",
                f"Missing tags: {', '.join(missing)}. {detail}".strip(),
                "Add Owner, Environment, and CostCenter values using your organization’s approved taxonomy.",
                [f"aws ec2 create-tags --resources {resource_id} --tags " + " ".join(f"Key={key},Value=REPLACE_{key.upper()}" for key in missing) + f" --region {region}"] if resource_type in {"EC2", "EBS"} else
                 [f"aws s3api put-bucket-tagging --bucket {resource_id} --tagging file://{_name(resource_id)}-tagging.json"],
                region=region, details={"resource_type": "s3" if resource_type == "S3" else resource_type.lower(),
                                       "resource_id": resource_id, "missing_tags": missing, "tags": tags,
                                       "supporting_files": support_files},
                spend=spend,
            ))

    reservations = ec2.describe_instances().get("Reservations", [])
    for reservation in reservations:
        for instance in reservation.get("Instances", []):
            itype = instance.get("InstanceType", "")
            state = instance.get("State", {}).get("Name")
            spend = _instance_monthly(itype, region) if state == "running" else 0.0
            add("EC2", instance["InstanceId"], _tag_map(instance), spend, f"Type {itype}; state {state}.")
    for page in ec2.get_paginator("describe_volumes").paginate():
        for volume in page.get("Volumes", []):
            add("EBS", volume["VolumeId"], _tag_map(volume), volume.get("Size", 0) * EBS_GIB_MONTHLY_ESTIMATE,
                f"{volume.get('Size', 0)} GiB volume.")
    if include_s3 and s3 is not None:
        for bucket in s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]
            if _s3_bucket_region(s3, name) != region:
                continue
            try:
                tags = _tag_map(s3.get_bucket_tagging(Bucket=name).get("TagSet", []), key="TagSet")
            except Exception:
                tags = {}
            add("S3", name, tags, 0.0, "Bucket storage/request charges are not estimated by this local rate model.")
    return findings, spend_assets


def check_unencrypted_ebs(ec2: Any, region: str) -> list[dict[str, Any]]:
    findings = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for volume in page.get("Volumes", []):
            if not volume.get("Encrypted", False):
                vid = volume["VolumeId"]
                findings.append(_finding(
                    "unencrypted_ebs", "security", "HIGH", vid, "EBS volume is not encrypted at rest",
                    f"Volume is {volume.get('Size', 0)} GiB and Encrypted=false.",
                    "Migrate through an encrypted snapshot/volume; EBS encryption cannot be enabled in place.",
                    [f"aws ec2 create-snapshot --volume-id {vid} --description 'pre-encryption migration' --region {region}",
                     f"aws ec2 copy-snapshot --source-region {region} --source-snapshot-id SNAPSHOT_ID --encrypted --region {region}"],
                    region=region, cis_controls=["CloudSentinel custom baseline (existing-volume encryption migration)"],
                    details={"volume_id": vid},
                ))
    return findings


def check_ebs_encryption_default(ec2: Any, region: str) -> list[dict[str, Any]]:
    if ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False):
        return []
    return [_finding(
        "ebs_encryption_default", "security", "HIGH", f"account:{region}",
        "EBS encryption by default is disabled in this region",
        "New EBS volumes and snapshot copies are not automatically encrypted by default.",
        "Enable regional EBS encryption by default; handle existing volumes separately.",
        [f"aws ec2 enable-ebs-encryption-by-default --region {region}"], region=region,
        cis_controls=["CIS AWS Foundations Benchmark v3.0.0 2.2.1"],
    )]


def check_unencrypted_rds(rds: Any, region: str) -> list[dict[str, Any]]:
    findings = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page.get("DBInstances", []):
            if not db.get("StorageEncrypted", False):
                dbid = db["DBInstanceIdentifier"]
                findings.append(_finding(
                    "unencrypted_rds", "security", "HIGH", dbid, "RDS DB storage is not encrypted at rest",
                    f"DB instance {dbid} has StorageEncrypted=false.",
                    "Create an encrypted snapshot and restore to an encrypted replacement DB, then validate and cut over.",
                    [f"aws rds create-db-snapshot --db-instance-identifier {dbid} --db-snapshot-identifier {dbid}-pre-encryption --region {region}",
                     f"aws rds copy-db-snapshot --source-db-snapshot-identifier {dbid}-pre-encryption --target-db-snapshot-identifier {dbid}-encrypted --kms-key-id KMS_KEY_ARN --region {region}"],
                    region=region, cis_controls=["CIS AWS Foundations Benchmark v3.0.0 2.3.1"],
                    details={"db_id": dbid},
                ))
    return findings


def _metric_average(cloudwatch: Any, namespace: str, metric_name: str, dimensions: list[dict[str, str]],
                    now: datetime, statistic: str = "Average") -> float | None:
    response = cloudwatch.get_metric_statistics(
        Namespace=namespace, MetricName=metric_name, Dimensions=dimensions,
        StartTime=now - timedelta(days=14), EndTime=now, Period=3600, Statistics=[statistic],
    )
    points = response.get("Datapoints", [])
    if not points:
        return None
    vals = [float(point[statistic]) for point in points if statistic in point]
    return (sum(vals) / len(vals)) if vals else None


def _rightsize_suggestion(instance_type: str) -> str | None:
    family_size = instance_type.split(".", 1)
    if len(family_size) != 2:
        return None
    family, size = family_size
    sequence = ["nano", "micro", "small", "medium", "large", "xlarge", "2xlarge", "4xlarge", "8xlarge", "12xlarge", "16xlarge", "24xlarge"]
    try:
        idx = sequence.index(size)
    except ValueError:
        return None
    if idx == 0:
        return None
    suggestion = f"{family}.{sequence[idx - 1]}"
    if suggestion in EC2_MONTHLY_ESTIMATES:
        return suggestion
    # For families with no medium-sized SKU, offer a T3 candidate for workload validation.
    if instance_type in {"m5.large", "c5.large"}:
        return "t3.medium"
    return None


def check_underutilized_instances(ec2: Any, cloudwatch: Any, region: str,
                                  now: datetime | None = None,
                                  missing_metrics: list[str] | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    findings = []
    for reservation in ec2.describe_instances(Filters=[{"Name": "instance-state-name", "Values": ["running"]}]).get("Reservations", []):
        for instance in reservation.get("Instances", []):
            iid, itype = instance["InstanceId"], instance.get("InstanceType", "")
            cpu = _metric_average(cloudwatch, "AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": iid}], now)
            suggestion = _rightsize_suggestion(itype)
            if cpu is None:
                if missing_metrics is not None:
                    missing_metrics.append(f"{region} EC2 instance {iid} skipped right-sizing: no 14-day CPU datapoints.")
                continue
            if cpu >= 10 or not suggestion:
                continue
            current_cost = _instance_monthly(itype, region)
            suggested_cost = _instance_monthly(suggestion, region)
            savings = max(0, current_cost - suggested_cost)
            findings.append(_finding(
                "underutilized_ec2", "cost", "MEDIUM", iid, "EC2 instance is underutilized",
                f"14-day average CPU was {cpu:.1f}% for {itype}; suggested next size is {suggestion}.",
                "Validate memory, network, and application latency before downsizing; then observe after change.",
                [f"aws ec2 stop-instances --instance-ids {iid} --region {region}",
                 f"aws ec2 modify-instance-attribute --instance-id {iid} --instance-type Value={suggestion} --region {region}",
                 f"aws ec2 start-instances --instance-ids {iid} --region {region}"], savings, region=region,
                spend=current_cost,
                details={"suggested_instance_type": suggestion},
            ))
    return findings


def check_idle_nat_gateways(ec2: Any, cloudwatch: Any, region: str,
                            now: datetime | None = None,
                            missing_metrics: list[str] | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    findings = []
    for page in ec2.get_paginator("describe_nat_gateways").paginate():
        for nat in page.get("NatGateways", []):
            if nat.get("State") not in {"available", "pending"}:
                continue
            nat_id = nat["NatGatewayId"]
            bytes_out = _metric_average(cloudwatch, "AWS/NATGateway", "BytesOutToDestination",
                                        [{"Name": "NatGatewayId", "Value": nat_id}], now, "Sum")
            if bytes_out is None:
                if missing_metrics is not None:
                    missing_metrics.append(f"{region} NAT Gateway {nat_id} skipped idle check: no 14-day traffic datapoints.")
                continue
            if bytes_out > 1_000_000:
                continue
            findings.append(_finding(
                "idle_nat_gateway", "cost", "MEDIUM", nat_id, "NAT Gateway has negligible 14-day outbound traffic",
                f"Mean hourly BytesOutToDestination was {bytes_out:,.0f} bytes (idle threshold: 1 MB/hour).",
                "Confirm no private subnet route depends on this gateway; remove its routes and gateway if unused.",
                [f"aws ec2 delete-nat-gateway --nat-gateway-id {nat_id} --region {region}"],
                NAT_GATEWAY_MONTHLY_ESTIMATE, region=region, spend=NAT_GATEWAY_MONTHLY_ESTIMATE,
            ))
    return findings


def check_targetless_albs(elbv2: Any, region: str) -> list[dict[str, Any]]:
    findings = []
    target_groups = elbv2.describe_target_groups().get("TargetGroups", [])
    for page in elbv2.get_paginator("describe_load_balancers").paginate():
        for lb in page.get("LoadBalancers", []):
            if lb.get("Type") != "application" or lb.get("State", {}).get("Code") not in {"active", "provisioning"}:
                continue
            arn, name = lb["LoadBalancerArn"], lb["LoadBalancerName"]
            targets = [target for target in target_groups if arn in target.get("LoadBalancerArns", [])]
            registered_targets = []
            for target_group in targets:
                response = elbv2.describe_target_health(TargetGroupArn=target_group["TargetGroupArn"])
                registered_targets.extend(response.get("TargetHealthDescriptions", []))
            if registered_targets:
                continue
            findings.append(_finding(
                "targetless_alb", "cost", "LOW", arn, "Application Load Balancer has no target groups",
                f"ALB {name} has no target groups with registered targets; estimated baseline charge is ${ALB_MONTHLY_ESTIMATE:.2f}/month.",
                "Attach an intended target group or delete the unused load balancer after checking DNS and listeners.",
                [f"aws elbv2 delete-load-balancer --load-balancer-arn {arn} --region {region}"],
                ALB_MONTHLY_ESTIMATE, region=region, spend=ALB_MONTHLY_ESTIMATE,
            ))
    return findings


def check_stale_iam_keys(iam: Any, now: datetime | None = None, threshold_days: int = 90) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=threshold_days)
    findings = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            name = user["UserName"]
            for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                created = key.get("CreateDate")
                if created is not None and created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                if key.get("Status") != "Active" or not created or created >= cutoff:
                    continue
                access_id = key["AccessKeyId"]
                age = (now - created).days
                findings.append(_finding(
                    "iam_stale_access_key", "security", "HIGH", access_id,
                    "Active IAM access key is older than 90 days",
                    f"Key for {name} is {age} days old and remains active.",
                    "Rotate with a new key, update consumers, validate, then deactivate and delete this key.",
                    [f"aws iam update-access-key --user-name {name} --access-key-id {access_id} --status Inactive"],
                    region="global", cis_controls=["CIS AWS Foundations Benchmark v3.0.0 1.14"],
                    details={"user_name": name, "access_key_id": access_id},
                ))
    return findings


def _is_full_admin(document: dict[str, Any]) -> bool:
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        actions = statement.get("Action", statement.get("NotAction", []))
        resources = statement.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if statement.get("Effect") == "Allow" and ({"*", "*:*"} & set(actions)) and "*" in resources:
            return True
    return False


def check_wildcard_admin_policies(iam: Any) -> list[dict[str, Any]]:
    findings = []

    def add_inline(scope: str, identity: str, name: str, document: dict[str, Any]):
        if not _is_full_admin(document):
            return
        lookup = f"{scope}:{identity}/{name}"
        if scope == "user":
            command = f"aws iam delete-user-policy --user-name {identity} --policy-name {name}"
        elif scope == "group":
            command = f"aws iam delete-group-policy --group-name {identity} --policy-name {name}"
        else:
            command = f"aws iam delete-role-policy --role-name {identity} --policy-name {name}"
        findings.append(_finding(
            "iam_admin_policy", "security", "HIGH", lookup,
            "IAM inline policy grants wildcard administrator access",
            f"{scope.title()} {identity} inline policy {name} contains Allow wildcard actions and resources.",
            "Replace the wildcard statement with minimum required actions and resource ARNs.", [command],
            region="global", cis_controls=["CIS AWS Foundations Benchmark v1.4.0 1.16"],
            details={"policy_name": name, "identity": identity},
        ))

    for page in iam.get_paginator("list_policies").paginate(Scope="Local"):
        for policy in page.get("Policies", []):
            arn = policy["Arn"]
            entities = iam.list_entities_for_policy(PolicyArn=arn)
            attached = (entities.get("PolicyUsers", []) + entities.get("PolicyGroups", []) + entities.get("PolicyRoles", []))
            if not attached:
                continue
            version = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])["PolicyVersion"]["Document"]
            if not _is_full_admin(version):
                continue
            name = policy.get("PolicyName", arn.rsplit("/", 1)[-1])
            findings.append(_finding(
                "iam_admin_policy", "security", "HIGH", arn,
                "Attached IAM policy grants wildcard administrator access",
            f"Policy {name} contains Allow Action='*' or '*:*' and Resource='*'.",
                "Replace the wildcard statement with the minimum required actions and resource ARNs.",
                [f"aws iam get-policy-version --policy-arn {arn} --version-id {policy['DefaultVersionId']}",
                 f"aws iam detach-user-policy --user-name USER_NAME --policy-arn {arn} # or detach from its attached group/role"],
                region="global", cis_controls=["CIS AWS Foundations Benchmark v1.4.0 1.16"],
                details={"policy_arn": arn},
            ))
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            user_name = user["UserName"]
            for policy_name in iam.list_user_policies(UserName=user_name).get("PolicyNames", []):
                doc = iam.get_user_policy(UserName=user_name, PolicyName=policy_name)["PolicyDocument"]
                add_inline("user", user_name, policy_name, doc)
    for page in iam.get_paginator("list_groups").paginate():
        for group in page.get("Groups", []):
            group_name = group["GroupName"]
            for policy_name in iam.list_group_policies(GroupName=group_name).get("PolicyNames", []):
                doc = iam.get_group_policy(GroupName=group_name, PolicyName=policy_name)["PolicyDocument"]
                add_inline("group", group_name, policy_name, doc)
    for page in iam.get_paginator("list_roles").paginate():
        for role in page.get("Roles", []):
            role_name = role["RoleName"]
            for policy_name in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                doc = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)["PolicyDocument"]
                add_inline("role", role_name, policy_name, doc)
    return findings


def score_report(findings: list[dict[str, Any]], region: str = "us-east-1", account_id: str = "unknown",
                 warnings: list[str] | None = None, scanned_at: datetime | None = None,
                 *, regions: list[str] | tuple[str, ...] | None = None,
                 spend_assets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    def category_score(category: str) -> int:
        deductions = sum(SEVERITY_DEDUCTIONS.get(f["severity"], 0) for f in findings
                         if ("security" if f["category"] == "governance" else f["category"]) == category)
        return max(0, 100 - deductions)

    cost_score, security_score = category_score("cost"), category_score("security")
    assets = spend_assets or []
    monthly_spend = sum(asset["estimated_monthly_spend"] for asset in assets)
    priced_tag_assets = [asset for asset in assets if asset.get("resource_type") in {"EC2", "EBS", "S3"} and asset["estimated_monthly_spend"] > 0]
    untagged_spend = sum(asset["estimated_monthly_spend"] for asset in priced_tag_assets if not asset["tagged"])
    tag_spend = sum(asset["estimated_monthly_spend"] for asset in priced_tag_assets)
    untagged_count = sum(not asset["tagged"] for asset in assets)
    return {
        "schema_version": "2.0", "scanned_at": (scanned_at or datetime.now(timezone.utc)).isoformat(),
        "account_id": account_id, "region": region, "regions": list(regions or [region]),
        "cloud_health_score": round((cost_score + security_score) / 2),
        "estimated_monthly_savings": round(sum(f.get("estimated_monthly_savings", 0) for f in findings), 2),
        "forecast_30_day_spend": round(monthly_spend, 2),
        "forecast_note": "Modeled run rate for priced EC2 families, EBS, EIPs, NAT Gateways, ALBs, and EBS snapshots. Excludes S3/RDS charges and unknown EC2 families; actual Cost Explorer data will differ.",
        "breakdown": {"cost": {"score": cost_score, "findings": sum(f["category"] == "cost" for f in findings),
                                  "estimated_monthly_savings": round(sum(f.get("estimated_monthly_savings", 0) for f in findings if f["category"] == "cost"), 2)},
                      "security": {"score": security_score, "findings": sum(f["category"] == "security" for f in findings),
                                       "estimated_monthly_savings": 0.0},
                      "governance": {"findings": sum(f["category"] == "governance" for f in findings)}},
        "tag_hygiene": {"mandatory_tags": list(MANDATORY_TAGS), "resources_assessed": len(assets),
                        "resources_missing_tags": untagged_count,
                        "estimated_priced_resource_spend_basis": round(tag_spend, 2),
                        "estimated_untagged_spend": round(untagged_spend, 2),
                        "untagged_spend_percent": round((untagged_spend / tag_spend * 100) if tag_spend else 0, 1),
                        "spend_coverage_note": "Estimated only for priced EC2 instance types and EBS volumes. S3 bucket storage/request spend and unlisted EC2 types are excluded."},
        "spend_assets": assets,
        "findings": findings, "warnings": warnings or [],
    }


def collect_additional_spend_assets(ec2: Any, elbv2: Any | None, region: str,
                                    owner_id: str | None = None) -> list[dict[str, Any]]:
    """Inventory rate-priced resources even when they are not waste findings."""
    assets = []
    for address in ec2.describe_addresses().get("Addresses", []):
        resource = address.get("AllocationId", address.get("PublicIp", "unknown"))
        assets.append({"resource": resource, "resource_type": "EIP", "region": region,
                       "estimated_monthly_spend": EIP_MONTHLY_ESTIMATE, "tagged": True})
    for page in ec2.get_paginator("describe_nat_gateways").paginate():
        for nat in page.get("NatGateways", []):
            if nat.get("State") in {"available", "pending"}:
                assets.append({"resource": nat["NatGatewayId"], "resource_type": "NAT", "region": region,
                               "estimated_monthly_spend": NAT_GATEWAY_MONTHLY_ESTIMATE, "tagged": True})
    if elbv2 is not None:
        for page in elbv2.get_paginator("describe_load_balancers").paginate():
            for lb in page.get("LoadBalancers", []):
                if lb.get("Type") == "application" and lb.get("State", {}).get("Code") in {"active", "provisioning"}:
                    assets.append({"resource": lb["LoadBalancerArn"], "resource_type": "ALB", "region": region,
                                   "estimated_monthly_spend": ALB_MONTHLY_ESTIMATE, "tagged": True})
    for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
        for snapshot in page.get("Snapshots", []):
            if owner_id and snapshot.get("OwnerId") and snapshot["OwnerId"] != owner_id:
                continue
            assets.append({"resource": snapshot["SnapshotId"], "resource_type": "Snapshot", "region": region,
                           "estimated_monthly_spend": snapshot.get("VolumeSize", 0) * SNAPSHOT_GIB_MONTHLY_ESTIMATE,
                           "tagged": True})
    return assets


def scan_clients(clients: dict[str, Any], region: str = "us-east-1", account_id: str = "unknown",
                 *, regions: list[str] | tuple[str, ...] | None = None) -> dict[str, Any]:
    """Scan service clients in one or more regions. Global IAM/S3 clients are supplied once.

    Accepted shapes: legacy service map for one region, or ``{"regional": {region: clients},
    "global": {"iam": client, "s3": client}}``.
    """
    if "regional" in clients:
        regional = clients["regional"]
        global_clients = clients.get("global", {})
        scan_regions = list(regions or regional.keys())
    else:
        regional = {r: clients for r in (regions or [region])}
        global_clients = clients
        scan_regions = list(regions or [region])
    all_findings: list[dict[str, Any]] = []
    warnings: list[str] = []
    spend_assets: list[dict[str, Any]] = []
    s3_client = global_clients.get("s3") or clients.get("s3")
    s3_region_clients = global_clients.get("s3_regions", {})
    for current_region in scan_regions:
        regional_clients = regional[current_region]
        ec2 = regional_clients["ec2"]
        checks = [
            ("ec2", check_unattached_volumes, (ec2, current_region)),
            ("ec2", check_ec2_and_eips, (ec2, current_region)),
            ("ec2", check_security_groups, (ec2, current_region)),
            ("ec2", check_old_snapshots, (ec2, None, current_region, account_id if account_id != "unknown" else None)),
            ("ec2", check_unencrypted_ebs, (ec2, current_region)),
            ("ec2", check_ebs_encryption_default, (ec2, current_region)),
            ("rds", check_unencrypted_rds, (regional_clients.get("rds"), current_region)),
            ("cloudwatch", check_underutilized_instances, (ec2, regional_clients.get("cloudwatch"), current_region)),
            ("cloudwatch", check_idle_nat_gateways, (ec2, regional_clients.get("cloudwatch"), current_region)),
            ("elbv2", check_targetless_albs, (regional_clients.get("elbv2"), current_region)),
        ]
        for service, check, args in checks:
            if args[0] is None:
                continue
            if check in (check_underutilized_instances, check_idle_nat_gateways) and regional_clients.get("cloudwatch") is None:
                continue
            try:
                if check in (check_underutilized_instances, check_idle_nat_gateways):
                    all_findings.extend(check(*args, missing_metrics=warnings))
                else:
                    all_findings.extend(check(*args))
            except Exception as exc:
                warnings.append(f"{current_region} {service} check {check.__name__} could not complete: {exc.__class__.__name__}: {exc}")
        try:
            regional_s3 = s3_region_clients.get(current_region, s3_client)
            tag_findings, assets = check_tag_compliance(ec2, regional_s3, current_region, include_s3=bool(regional_s3))
            all_findings.extend(tag_findings)
            spend_assets.extend(assets)
        except Exception as exc:
            warnings.append(f"{current_region} tag check could not complete: {exc.__class__.__name__}: {exc}")
        # Include the full priced inventory, not only resources already flagged as waste.
        by_key = {(a["resource_type"], a["region"], a["resource"]): a for a in spend_assets}
        try:
            for asset in collect_additional_spend_assets(ec2, regional_clients.get("elbv2"), current_region,
                                                        account_id if account_id != "unknown" else None):
                by_key[(asset["resource_type"], current_region, asset["resource"])] = asset
        except Exception as exc:
            warnings.append(f"{current_region} forecast inventory could not complete: {exc.__class__.__name__}: {exc}")
        spend_assets = list(by_key.values())
    if s3_client:
        try:
            all_findings.extend(check_s3(s3_client, region_clients=s3_region_clients))
        except Exception as exc:
            warnings.append(f"global S3 check could not complete: {exc.__class__.__name__}: {exc}")
    iam = global_clients.get("iam") or clients.get("iam")
    if iam:
        for check in (check_iam_mfa, check_stale_iam_keys, check_wildcard_admin_policies):
            try:
                all_findings.extend(check(iam))
            except Exception as exc:
                warnings.append(f"global IAM check {check.__name__} could not complete: {exc.__class__.__name__}: {exc}")
    return score_report(all_findings, region=scan_regions[0] if len(scan_regions) == 1 else "multi-region",
                        account_id=account_id, warnings=warnings, regions=scan_regions, spend_assets=spend_assets)
