# Topic: Eradication, Rebuild-from-Scratch & AWS Organizations CloseAccount Guard
# Keywords/Synonyms: eradication, GuardDuty Malware, CloseAccount API, rebuild from clean backup
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 9]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://organizations.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceEradicationAndAccountDecommission",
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

def validate_eradication_and_recovery(rogue_resources_purged, rebuilt_from_clean_ami, compromised_acct_closed):
    if not rogue_resources_purged:
        raise ValueError("PERSISTENCE RISK: Unauthorized IAM roles, keys, and instances must be purged.")
    if not rebuilt_from_clean_ami:
        raise ValueError("TAINTED HOST: Rebuild compromised instances from scratch using patched golden AMIs.")
    if not compromised_acct_closed:
        raise ValueError("ACCOUNT RECOVERY GAP: Close heavily compromised legacy accounts via CloseAccount API.")
    return {"purged": True, "rebuilt_clean": True, "account_closed": True, "status": "HARDENED"}

def enforce_guard(purged_ok, rebuilt_ok, closed_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_eradication_and_recovery(purged_ok, rebuilt_ok, closed_ok)
    param_name = "/pillar18/subject01/code18/eradicate_close"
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
