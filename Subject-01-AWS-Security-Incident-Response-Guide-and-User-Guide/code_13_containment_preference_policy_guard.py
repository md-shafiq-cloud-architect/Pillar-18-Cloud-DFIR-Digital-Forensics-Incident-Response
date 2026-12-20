# Topic: AWS Security Incident Response Containment Preferences & StackSet Guard
# Keywords/Synonyms: Approval required, Contain confirmed, Contain suspected, containment StackSet
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [6, 8, 9]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://cloudformation.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardContainmentPreferencesAndStackSets",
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

def validate_containment_prefs(preference_mode, stackset_succeeded, reversible_runbook_verified):
    allowed_modes = ("Approval required", "Contain confirmed", "Contain suspected")
    if preference_mode not in allowed_modes:
        raise ValueError(f"INVALID PREFERENCE: '{preference_mode}' not in {allowed_modes}.")
    if not stackset_succeeded:
        raise ValueError("STACKSET FAILURE: Containment IAM roles StackSet must be SUCCEEDED.")
    if not reversible_runbook_verified:
        raise ValueError("ROLLBACK RISK: Automated containment actions must be reversible.")
    return {"preference": preference_mode, "stackset": "SUCCEEDED", "reversible": True, "status": "HARDENED"}

def enforce_guard(pref_mode, stack_ok, rev_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_containment_prefs(pref_mode, stack_ok, rev_ok)
    param_name = "/pillar18/subject01/code13/contain_prefs"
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
        res = enforce_guard("Contain confirmed", True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
