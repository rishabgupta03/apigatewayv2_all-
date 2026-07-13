#!/usr/bin/env python3
"""
Control     : API Gateway V2 API stage has access logging enabled
Description : For every enabled region, lists all API Gateway V2 APIs
              (HTTP and WebSocket) and checks every stage of each API.
              A stage is compliant only if accessLogSettings.destinationArn
              is present and non-empty - meaning access logs are being
              shipped to a CloudWatch Logs group or Kinesis Data Firehose
              stream. The $default stage counts the same as any named stage.

              Each API is a separate resource scope - a compliant API with
              one non-logging stage is still NON_COMPLIANT at the stage
              level. Every stage is evaluated and written as its own row
              in the CSV so findings are immediately actionable.

              Note: No batch-describe API exists for V2 stages. This script
              calls get_stages once per API - call volume scales with
              total API count across the account.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "API Gateway V2 API Stage Has Access Logging Enabled"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None) -> Session:
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session: Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session: Session) -> list:
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_service_regions(session: Session, service_name: str) -> list:
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


# ==================================================
# HELPERS
# ==================================================
def explain_error(e: Exception, action: str = "") -> str:
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Client/connection error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_apis(apigwv2_client) -> list:
    """Paginate get_apis - returns full API objects."""
    apis, next_token = [], None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        response = apigwv2_client.get_apis(**kwargs)
        apis.extend(response.get("Items", []))
        next_token = response.get("NextToken")
        if not next_token:
            return apis


def list_stages(apigwv2_client, api_id: str) -> list:
    """Paginate get_stages for a single API - returns full stage objects."""
    stages, next_token = [], None
    while True:
        kwargs = {"ApiId": api_id, **({"NextToken": next_token} if next_token else {})}
        response = apigwv2_client.get_stages(**kwargs)
        stages.extend(response.get("Items", []))
        next_token = response.get("NextToken")
        if not next_token:
            return stages


def access_logging_status(stage: dict):
    """
    Returns (is_enabled: bool, detail: str).

    accessLogSettings.destinationArn present and non-empty -> enabled.
    Absent or empty -> disabled.
    """
    destination_arn = (
        stage.get("AccessLogSettings") or {}
    ).get("DestinationArn", "").strip()

    if destination_arn:
        return True, f"Access logging enabled - destination: {destination_arn}"
    return False, "Access logging is not configured (accessLogSettings.destinationArn is absent or empty)"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
    # apigatewayv2 is the boto3 service name for V2
    regions = get_service_regions(session, "apigatewayv2")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            apigwv2 = session.client("apigatewayv2", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            apis = list_apis(apigwv2)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "apigatewayv2:GetApis"),
            })
            continue

        for api in apis:
            api_id = api.get("ApiId", "N/A")
            api_name = api.get("Name", "N/A")
            protocol_type = api.get("ProtocolType", "UNKNOWN")

            try:
                stages = list_stages(apigwv2, api_id)
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "ResourceId": f"{api_name} ({api_id})",
                    "ResourceArn": f"arn:aws:apigateway:{region}::/apis/{api_id}",
                    "Status": "SKIPPED",
                    "Evidence": explain_error(e, "apigatewayv2:GetStages"),
                })
                continue

            for stage in stages:
                stage_name = stage.get("StageName", "N/A")
                resource_id = f"{api_name}/{stage_name}"
                resource_arn = (
                    f"arn:aws:apigateway:{region}::/apis/{api_id}/stages/{stage_name}"
                )

                total_checked += 1
                is_enabled, detail = access_logging_status(stage)

                if is_enabled:
                    compliant += 1
                    status = "COMPLIANT"
                else:
                    non_compliant += 1
                    status = "NON_COMPLIANT"

                results.append({
                    "Region": region,
                    "ResourceId": resource_id,
                    "ResourceArn": resource_arn,
                    "Status": status,
                    "Evidence": f"[{protocol_type}] {detail}",
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"apigwv2_stage_access_logging_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (stages across all V2 APIs)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()