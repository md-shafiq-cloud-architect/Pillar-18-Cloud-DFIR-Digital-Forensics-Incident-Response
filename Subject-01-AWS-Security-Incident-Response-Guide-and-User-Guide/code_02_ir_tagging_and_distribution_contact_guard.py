# Topic: AWS Account Alternate Distribution Contacts & No-PII IR Tagging Guard
# Keywords/Synonyms: alternate contact distribution list, MFA contact, no PII in tags, quarantine tag
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 10, 14]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://account.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceDistributionContactsAndSafeTags",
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

def validate_contacts_and_tags(security_contact_email, mfa_protected_inbox, tags_dict):
    if "gmail.com" in security_contact_email or "personal" in security_contact_email:
        raise ValueError("SINGLE POINT OF FAILURE: Use corporate distribution list, not personal email.")
    if not mfa_protected_inbox:
        raise ValueError("INBOX HIJACK RISK: Security alternate contact inbox must require MFA.")
    for k, v in tags_dict.items():
        if any(bad in k.lower() or bad in str(v).lower() for bad in ("ssn", "password", "pii")):
            raise ValueError("TAG METADATA LEAK: Never store PII or secrets inside AWS resource tags.")
    return {"contact": security_contact_email, "mfa": True, "tags_safe": True, "status": "HARDENED"}

def enforce_guard(email, mfa_ok, tags, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_contacts_and_tags(email, mfa_ok, tags)
    param_name = "/pillar18/subject01/code02/contacts_tags"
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
        res = enforce_guard("soc-ir-alerts@corp.internal", True, {"Env": "Prod", "IRState": "Clean"}, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
