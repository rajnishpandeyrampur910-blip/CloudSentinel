"""Provision realistic, isolated multi-region fixtures with moto only."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from moto import mock_aws

from .scanner import DEFAULT_REGIONS, MANDATORY_TAGS, scan_clients

ACCOUNT_ID = "123456789012"


def build_demo_report(regions: list[str] | tuple[str, ...] | None = None) -> dict[str, Any]:
    """Create mixed healthy/risky resources locally; this function never reaches AWS."""
    import boto3
    from moto.core import DEFAULT_ACCOUNT_ID
    from moto.ec2.models import ec2_backends

    scan_regions = list(regions or DEFAULT_REGIONS)
    with mock_aws():
        regional: dict[str, dict[str, Any]] = {}
        session = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name=scan_regions[0])
        s3_region_clients = {region: session.client("s3", region_name=region) for region in scan_regions}
        s3 = session.client("s3")
        for region in scan_regions:
            suffix = region.replace("-", "")
            bucket = f"cloudsentinel-demo-public-{suffix}"
            create_args: dict[str, Any] = {"Bucket": bucket}
            if region != "us-east-1":
                create_args["CreateBucketConfiguration"] = {"LocationConstraint": region}
            s3.create_bucket(**create_args)
            s3.put_bucket_acl(Bucket=bucket, ACL="public-read")
            if region == scan_regions[0]:
                s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
                    {"Key": "Owner", "Value": "cloud-platform"},
                    {"Key": "Environment", "Value": "demo"},
                    {"Key": "CostCenter", "Value": "CC-100"},
                ]})
            private = f"cloudsentinel-demo-private-{suffix}"
            private_args: dict[str, Any] = {"Bucket": private}
            if region != "us-east-1":
                private_args["CreateBucketConfiguration"] = {"LocationConstraint": region}
            s3.create_bucket(**private_args)
            s3.put_public_access_block(Bucket=private, PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            })
            s3.put_bucket_tagging(Bucket=private, Tagging={"TagSet": [
                {"Key": "Owner", "Value": "cloud-platform"},
                {"Key": "Environment", "Value": "demo"},
                {"Key": "CostCenter", "Value": "CC-100"},
            ]})

            ec2 = session.client("ec2", region_name=region)
            cw = session.client("cloudwatch", region_name=region)
            elbv2 = session.client("elbv2", region_name=region)
            rds = session.client("rds", region_name=region)
            vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
            sg = ec2.create_security_group(GroupName=f"demo-open-{suffix}", Description="Demo risky ingress", VpcId=vpc_id)["GroupId"]
            ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                for p in (22, 3306)
            ])
            ec2.create_volume(AvailabilityZone=f"{region}a", Size=100, VolumeType="gp3")
            now = datetime.now(timezone.utc)
            healthy = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                                        TagSpecifications=[{"ResourceType": "instance", "Tags": [
                                            {"Key": "Owner", "Value": "cloud-platform"}, {"Key": "Environment", "Value": "demo"},
                                            {"Key": "CostCenter", "Value": "CC-100"}]}])["Instances"][0]
            cw.put_metric_data(Namespace="AWS/EC2", MetricData=[{
                "MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": healthy["InstanceId"]}],
                "Timestamp": now - timedelta(hours=1), "Value": 42.0, "Unit": "Percent",
            }])
            small = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.large")["Instances"][0]
            cw.put_metric_data(Namespace="AWS/EC2", MetricData=[{
                "MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": small["InstanceId"]}],
                "Timestamp": now - timedelta(hours=1), "Value": 3.0, "Unit": "Percent",
            }])
            stopped = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro")["Instances"][0]
            retained = ec2.create_volume(AvailabilityZone=f"{region}a", Size=8, VolumeType="gp3")
            ec2.attach_volume(InstanceId=stopped["InstanceId"], VolumeId=retained["VolumeId"], Device="/dev/sdf")
            ec2.stop_instances(InstanceIds=[stopped["InstanceId"]])
            ec2.allocate_address(Domain="vpc")
            snapshot_source = ec2.create_volume(AvailabilityZone=f"{region}a", Size=20, VolumeType="gp3")
            snapshot = ec2.create_snapshot(VolumeId=snapshot_source["VolumeId"], Description="old demo backup")["SnapshotId"]
            try:
                ec2_backends[DEFAULT_ACCOUNT_ID][region].snapshots[snapshot].start_time = now - timedelta(days=120)
            except (KeyError, AttributeError):
                pass

            # Unencrypted RDS instance fixture.
            rds.create_db_instance(DBInstanceIdentifier=f"cs-demo-{suffix}", AllocatedStorage=20,
                                   DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="cloudsentinel",
                                   MasterUserPassword="DemoOnly-Password-123!", StorageEncrypted=False)

            # Idle NAT gateway has a zero-byte sample; no route mutations are made by the scanner.
            subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
            nat_eip = ec2.allocate_address(Domain="vpc")
            nat_id = ec2.create_nat_gateway(SubnetId=subnet, AllocationId=nat_eip["AllocationId"])["NatGateway"]["NatGatewayId"]
            cw.put_metric_data(Namespace="AWS/NATGateway", MetricData=[{
                "MetricName": "BytesOutToDestination", "Dimensions": [{"Name": "NatGatewayId", "Value": nat_id}],
                "Timestamp": now - timedelta(hours=1), "Value": 0, "Unit": "Bytes",
            }])

            subnets = ec2.describe_subnets()["Subnets"]
            by_az: dict[str, str] = {}
            for item in subnets:
                by_az.setdefault(item["AvailabilityZone"], item["SubnetId"])
            selected_subnets = list(by_az.values())[:2]
            if len(selected_subnets) >= 2:
                elbv2.create_load_balancer(Name=f"cs-demo-{suffix}", Subnets=selected_subnets, Scheme="internet-facing", Type="application", IpAddressType="ipv4")

            regional[region] = {"ec2": ec2, "cloudwatch": cw, "elbv2": elbv2, "rds": rds}

        iam = session.client("iam")
        user_name = "demo-stale-key-user"
        iam.create_user(UserName=user_name)
        key = iam.create_access_key(UserName=user_name)["AccessKey"]["AccessKeyId"]
        original_list_access_keys = iam.list_access_keys

        def demo_list_access_keys(**kwargs):
            result = original_list_access_keys(**kwargs)
            if kwargs.get("UserName") == user_name and result.get("AccessKeyMetadata"):
                result["AccessKeyMetadata"][0]["CreateDate"] = datetime.now(timezone.utc) - timedelta(days=130)
            return result

        iam.list_access_keys = demo_list_access_keys
        iam.create_user(UserName="demo-console-no-mfa")
        iam.create_login_profile(UserName="demo-console-no-mfa", Password="Demo-Only-Password-123!", PasswordResetRequired=True)
        policy = iam.create_policy(PolicyName="CloudSentinelDemoWildcardAdmin", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        }))
        iam.attach_user_policy(UserName=user_name, PolicyArn=policy["Policy"]["Arn"])

        clients = {"regional": regional, "global": {"s3": s3, "s3_regions": s3_region_clients, "iam": iam}}
        return scan_clients(clients, account_id=ACCOUNT_ID, regions=scan_regions)
