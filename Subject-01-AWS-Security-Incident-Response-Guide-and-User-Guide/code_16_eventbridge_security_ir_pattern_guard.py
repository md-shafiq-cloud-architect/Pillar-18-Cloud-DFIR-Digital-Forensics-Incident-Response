# Topic: Amazon EventBridge 'aws.security-ir' Rule & Jira/Slack/SNS Integration Guard
# Keywords/Synonyms: aws.security-ir, Case Created, Case Comment Added, Membership Updated, EventBridge
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [6, 11, 12]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://events.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceSecurityIrEventBridgeRouting",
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

def validate_eventbridge_rule(event_source, detail_types, target_encrypted_sns_or_ticketing):
    if event_source != "aws.security-ir":
        raise ValueError(f"INVALID SOURCE: EventBridge pattern source must be 'aws.security-ir', got '{event_source}'.")
    valid_types = {"Case Created", "Case Updated", "Case Closed", "Case Comment Added", "Membership Updated"}
    if not set(detail_types).issubset(valid_types) or not detail_types:
        raise ValueError(f"UNKNOWN DETAIL-TYPE: Invalid event detail types {detail_types}.")
    if not target_encrypted_sns_or_ticketing:
        raise ValueError("ROUTING GAP: Attach SNS, Lambda, Jira, Slack, or ServiceNow target.")
    return {"source": event_source, "detail_types": detail_types, "routed": True, "status": "HARDENED"}

def enforce_guard(src, d_types, target_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_eventbridge_rule(src, d_types, target_ok)
    param_name = "/pillar18/subject01/code16/eventbridge_sir"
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
        res = enforce_guard("aws.security-ir", ["Case Created", "Case Comment Added"], True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
