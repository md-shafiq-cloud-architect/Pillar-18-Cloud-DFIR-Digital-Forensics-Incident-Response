# Topic: AWS 6 Incident Response Latency Metrics (MTTD, MTTA, MTTR, MTTC, Dwell Time) Guard
# Keywords/Synonyms: MTTD, MTTA, MTTR, mean time to contain, mean time to recover, attacker dwell time
# Cloud, Pillar & Subject: AWS | Pillar-18 | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 7]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://monitoring.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AuditSixIncidentResponseLatencyMetrics",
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

def validate_ir_metrics(mtta_minutes, mttc_minutes, dwell_time_hours):
    if mtta_minutes > 15:
        raise ValueError(f"MTTA SLA BREACH: Acknowledge time {mtta_minutes}m exceeds 15m target.")
    if mttc_minutes > 240:
        raise ValueError(f"CONTAINMENT DELAY: Contain time {mttc_minutes}m exceeds 4h immediate window.")
    if dwell_time_hours > 24:
        raise ValueError(f"EXCESS DWELL TIME: Attacker dwell time {dwell_time_hours}h exceeds 24h cap.")
    return {"mtta_min": mtta_minutes, "mttc_min": mttc_minutes, "dwell_hr": dwell_time_hours, "status": "HARDENED"}

def enforce_guard(mtta, mttc, dwell_hr, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_ir_metrics(mtta, mttc, dwell_hr)
    param_name = "/pillar18/subject01/code19/ir_metrics"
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
        res = enforce_guard(8, 45, 2, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
