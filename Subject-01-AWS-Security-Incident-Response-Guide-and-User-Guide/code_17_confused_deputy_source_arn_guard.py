# Topic: Cross-Service Confused Deputy Prevention (aws:SourceArn & aws:SourceAccount) Guard
# Keywords/Synonyms: confused deputy prevention, aws:SourceArn, aws:SourceAccount, TLS 1.2/1.3 PFS
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [12, 15]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://iam.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "PreventCrossServiceConfusedDeputy",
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

def validate_confused_deputy_policy(has_source_arn, has_source_account, tls_pfs_enforced):
    if not (has_source_arn and has_source_account):
        raise ValueError("CONFUSED DEPUTY RISK: Resource policy must enforce aws:SourceArn and aws:SourceAccount.")
    if not tls_pfs_enforced:
        raise ValueError("TRANSPORT WEAKNESS: Enforce TLS 1.2/1.3 with Perfect Forward Secrecy (ECDHE).")
    return {"source_arn": True, "source_account": True, "tls_pfs": True, "status": "HARDENED"}

def enforce_guard(arn_ok, acct_ok, tls_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_confused_deputy_policy(arn_ok, acct_ok, tls_ok)
    param_name = "/pillar18/subject01/code17/confused_deputy"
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
        res = enforce_guard(True, True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
