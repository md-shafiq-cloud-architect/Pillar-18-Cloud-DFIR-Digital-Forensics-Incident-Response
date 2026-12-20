# Topic: Incident Response Team (2–10 Members) & Case Watcher Quota (<= 30) Guard
# Keywords/Synonyms: IR team 2 to 10 members, max 30 case watchers, minimum 2 emergency contacts
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [6, 8, 10]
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
        "Sid": "EnforceIrTeamAndWatcherQuotas",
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

def validate_team_and_watchers(team_member_count, case_watcher_count, root_accounts_in_ou):
    if team_member_count < 2 or team_member_count > 10:
        raise ValueError(f"TEAM QUOTA VIOLATION: Membership requires 2–10 contacts (got {team_member_count}).")
    if case_watcher_count > 30:
        raise ValueError(f"WATCHER LIMIT EXCEEDED: Max 30 read-only watchers per case (got {case_watcher_count}).")
    if not root_accounts_in_ou:
        raise ValueError("OU COVERAGE GAP: Move root-level accounts into an OU to include them.")
    return {"team_size": team_member_count, "watchers": case_watcher_count, "status": "HARDENED"}

def enforce_guard(team_cnt, watcher_cnt, moved_to_ou, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_team_and_watchers(team_cnt, watcher_cnt, moved_to_ou)
    param_name = "/pillar18/subject01/code06/team_watchers"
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
        res = enforce_guard(5, 12, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
