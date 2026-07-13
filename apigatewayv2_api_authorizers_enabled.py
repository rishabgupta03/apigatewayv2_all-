#!/usr/bin/env python3
"""
Control     : API Gateway V2 API has an authorizer enabled
Description : For every enabled region, lists all API Gateway V2 APIs
              (HTTP and WebSocket) and checks whether each API has at
              least one authorizer configured AND that authorizer is
              actually attached to at least one route.

              Two-level check:
              1. get_authorizers - does the API have at least one JWT or
                 Lambda authorizer resource defined?
              2. get_routes      - is that authorizer actually used on at
                 least one route (authorizationType JWT or CUSTOM)?

              An authorizer that is defined but attached to no routes
              protects nothing and is still NON_COMPLIANT - the evidence
              names this case explicitly.

              Authorization type AWS_IAM on routes does not appear as a
              separate authorizer resource, so routes using AWS_IAM are
              noted in evidence but do not make the API COMPLIANT by
              themselves under this control - a formal authorizer resource
              must be present.

              Note: No batch API exists for V2 authorizers or routes.
              Call volume scales with total API count.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "API Gateway V2 API Has An Authorizer Enabled"

# Route authorizationType values that use a defined authorizer resource
AUTHORIZER_BACKED_TYPES = {"JWT", "CUSTOM"}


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


def list_authorizers(apigwv2_client, api_id: str) -> list:
    """Paginate get_authorizers for a single API."""
    authorizers, next_token = [], None
    while True:
        kwargs = {"ApiId": api_id, **({"NextToken": next_token} if next_token else {})}
        response = apigwv2_client.get_authorizers(**kwargs)
        authorizers.extend(response.get("Items", []))
        next_token = response.get("NextToken")
        if not next_token:
            return authorizers


def list_routes(apigwv2_client, api_id: str) -> list:
    """Paginate get_routes for a single API."""
    routes, next_token = [], None
    while True:
        kwargs = {"ApiId": api_id, **({"NextToken": next_token} if next_token else {})}
        response = apigwv2_client.get_routes(**kwargs)
        routes.extend(response.get("Items", []))
        next_token = response.get("NextToken")
        if not next_token:
            return routes


def evaluate_api(authorizers: list, routes: list, protocol_type: str):
    """
    Returns (status: str, evidence: str).

    Compliant only if:
    - At least one authorizer resource is defined, AND
    - At least one route uses an authorizer-backed authorizationType
      (JWT or CUSTOM).

    An authorizer defined but not attached to any route protects nothing.
    """
    if not authorizers:
        # Check if any routes use AWS_IAM - informative but not compliant
        # under this control since no formal authorizer resource exists
        iam_routes = [
            r.get("RouteKey", "unknown")
            for r in routes
            if r.get("AuthorizationType") == "AWS_IAM"
        ]
        if iam_routes:
            return (
                "NON_COMPLIANT",
                f"No authorizer resource defined. {len(iam_routes)} route(s) use "
                f"AWS_IAM authorization ({', '.join(iam_routes[:5])}"
                f"{'...' if len(iam_routes) > 5 else ''}) but this control "
                f"requires a formal JWT or Lambda authorizer resource",
            )
        return (
            "NON_COMPLIANT",
            "No authorizer resource is defined for this API",
        )

    # Authorizer(s) defined - now check they are actually used on routes
    authorizer_names = [a.get("Name", a.get("AuthorizerId", "unnamed")) for a in authorizers]
    authorizer_types = [a.get("AuthorizerType", "unknown") for a in authorizers]
    authorizer_summary = ", ".join(
        f"'{n}' ({t})" for n, t in zip(authorizer_names, authorizer_types)
    )

    routes_using_authorizer = [
        r.get("RouteKey", "unknown")
        for r in routes
        if r.get("AuthorizationType") in AUTHORIZER_BACKED_TYPES
    ]

    if not routes_using_authorizer:
        return (
            "NON_COMPLIANT",
            f"Authorizer(s) defined ({authorizer_summary}) but no routes have "
            f"authorizationType JWT or CUSTOM - authorizer is not enforced on any route",
        )

    return (
        "COMPLIANT",
        f"[{protocol_type}] Authorizer(s) defined: {authorizer_summary}. "
        f"{len(routes_using_authorizer)} route(s) use an authorizer",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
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
            resource_id = f"{api_name} ({api_id})"
            resource_arn = f"arn:aws:apigateway:{region}::/apis/{api_id}"

            try:
                authorizers = list_authorizers(apigwv2, api_id)
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": resource_id,
                    "ResourceArn": resource_arn, "Status": "SKIPPED",
                    "Evidence": explain_error(e, "apigatewayv2:GetAuthorizers"),
                })
                continue

            try:
                routes = list_routes(apigwv2, api_id)
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": resource_id,
                    "ResourceArn": resource_arn, "Status": "SKIPPED",
                    "Evidence": explain_error(e, "apigatewayv2:GetRoutes"),
                })
                continue

            total_checked += 1
            status, evidence = evaluate_api(authorizers, routes, protocol_type)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region, "ResourceId": resource_id,
                "ResourceArn": resource_arn, "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"apigwv2_api_authorizer_enabled_{account_id}.csv"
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
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()