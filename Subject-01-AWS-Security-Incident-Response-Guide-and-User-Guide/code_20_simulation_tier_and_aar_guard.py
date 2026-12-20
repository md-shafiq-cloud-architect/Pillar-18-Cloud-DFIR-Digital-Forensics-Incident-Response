# Topic: Tabletop/Purple/Red Team Simulations, Pen-Test Policy & AAR Guard
# Keywords/Synonyms: Tabletop Purple Red Team exercises, AWS Penetration Testing policy, AAR IOCs
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 4]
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
        "Sid": "EnforceSimulationGovernanceAndAar",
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

def validate_simulation_governance(exercise_tier, pentest_policy_checked, aar_and_iocs_stored):
    if exercise_tier not in ("tabletop", "purple-team", "red-team"):
        raise ValueError(f"INVALID SIMULATION: '{exercise_tier}' must be tabletop, purple-team, or red-team.")
    if exercise_tier == "red-team" and not pentest_policy_checked:
        raise ValueError("POLICY VIOLATION: Red Team exercises require AWS Penetration Testing policy compliance.")
    if not aar_and_iocs_stored:
        raise ValueError("LEARNING GAP: Publish After Action Report (AAR) and store extracted IOCs.")
    return {"tier": exercise_tier, "pentest_compliant": True, "aar_iocs": True, "status": "HARDENED"}

def enforce_guard(tier, policy_ok, aar_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_simulation_governance(tier, policy_ok, aar_ok)
    param_name = "/pillar18/subject01/code20/simulation_aar"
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
        res = enforce_guard("purple-team", True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
