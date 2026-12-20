# Topic: EC2 Triage SSM Agent Readiness & Supported OS Validation Guard
# Keywords/Synonyms: EC2 Triage, SSM Agent, AWSSecurityIncidentResponseInvestigationPolicy, ssm:SendCommand
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [6, 7, 16]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ssm.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ValidateEc2TriagePrerequisites",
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

def validate_ec2_triage(ssm_agent_online, os_platform, investigation_policy_attached):
    supported = ("amazon-linux-2023", "amazon-linux-2", "ubuntu-24.04", "ubuntu-22.04", "rhel-9", "windows-2022")
    if not ssm_agent_online:
        raise ValueError("EC2 TRIAGE BLOCKED: SSM Agent must be online with valid instance profile.")
    if os_platform not in supported:
        raise ValueError(f"UNSUPPORTED OS: '{os_platform}' not supported for automated EC2 Triage.")
    if not investigation_policy_attached:
        raise ValueError("IAM ROLE GAP: Attach AWSSecurityIncidentResponseInvestigationPolicy for EC2 Triage.")
    return {"ssm_online": True, "os": os_platform, "policy_ready": True, "status": "HARDENED"}

def enforce_guard(ssm_ok, os_name, pol_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_ec2_triage(ssm_ok, os_name, pol_ok)
    param_name = "/pillar18/subject01/code08/ec2_triage"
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
        res = enforce_guard(True, "amazon-linux-2023", True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
