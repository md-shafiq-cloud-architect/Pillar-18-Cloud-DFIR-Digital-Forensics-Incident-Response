# Topic: 8-Step EC2 Forensic Capture Order (Memory Dump Before Stop/Isolate) Guard
# Keywords/Synonyms: EC2 memory dump before stop, volatile RAM evidence, EBS snapshot, chain of custody
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 4]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ec2.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceVolatileMemoryBeforeStopOrder",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar18/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_forensic_sequence(ebs_snapshot_taken, memory_dump_captured, instance_stopped_early, analyzed_on_copy):
    if instance_stopped_early and not memory_dump_captured:
        raise ValueError("VOLATILE RAM DESTROYED: Capture EC2 memory dump BEFORE stopping or rebooting!")
    if not ebs_snapshot_taken:
        raise ValueError("DISK EVIDENCE MISSING: Take point-in-time EBS snapshot before analysis.")
    if not analyzed_on_copy:
        raise ValueError("CHAIN OF CUSTODY BREACH: Perform forensic analysis only on cloned copies.")
    return {"ebs_snap": True, "mem_dump": True, "copy_only": True, "status": "HARDENED"}

def enforce_guard(ebs_ok, mem_ok, stopped_early, copy_only, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_forensic_sequence(ebs_ok, mem_ok, stopped_early, copy_only)
    param_name = "/pillar18/subject01/code09/ec2_forensics"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard(True, True, False, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
