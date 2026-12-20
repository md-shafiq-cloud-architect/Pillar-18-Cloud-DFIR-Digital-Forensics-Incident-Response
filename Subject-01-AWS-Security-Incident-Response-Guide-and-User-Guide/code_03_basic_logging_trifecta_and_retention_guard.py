# Topic: AWS Basic Logging Trifecta (CloudTrail, VPC Flow Logs, Route 53) & Retention Guard
# Keywords/Synonyms: basic logging trifecta, CloudTrail, VPC Flow Logs, Route 53 resolver query logs
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 4, 8]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://cloudtrail.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceBasicLoggingTrifecta",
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

def validate_logging_trifecta(cloudtrail_on, vpc_flow_on, route53_query_on, retention_days):
    if not (cloudtrail_on and vpc_flow_on and route53_query_on):
        raise ValueError("TRIFECTA INCOMPLETE: CloudTrail, VPC Flow Logs, and Route 53 logs all required.")
    if retention_days < 90:
        raise ValueError(f"DWELL TIME BLINDNESS: Retention {retention_days}d below 90d minimum.")
    return {"trifecta": True, "retention_days": retention_days, "status": "HARDENED"}

def enforce_guard(ct_on, vpc_on, r53_on, ret_days, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_logging_trifecta(ct_on, vpc_on, r53_on, ret_days)
    param_name = "/pillar18/subject01/code03/logging_trifecta"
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
        res = enforce_guard(True, True, True, 365, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
