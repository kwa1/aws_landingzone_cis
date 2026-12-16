"""
Lambda: deactivate-iam-key
R-05 auto-remediation — deactivate IAM access keys flagged by Security Hub
findings IAM.3 (unused 90+ days) and IAM.22 (exposed credentials).
"""
import json
import logging
import os
import boto3

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

iam = boto3.client("iam")
sns = boto3.client("sns")
sh  = boto3.client("securityhub")

SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def handler(event, context):
    findings = event.get("detail", {}).get("findings", [])
    for finding in findings:
        for resource in finding.get("Resources", []):
            if resource.get("Type") != "AwsIamAccessKey":
                continue

            # Resource ID format: arn:aws:iam::ACCOUNT:access-key/AKID
            resource_id = resource.get("Id", "")
            access_key_id = resource_id.split("/")[-1]
            if not access_key_id.startswith("AKIA"):
                logger.warning("Unexpected access key ID format: %s", resource_id)
                continue

            logger.info("Deactivating IAM access key: %s", access_key_id)
            _deactivate_key(access_key_id, finding)

    return {"statusCode": 200, "body": "Remediation complete"}


def _deactivate_key(access_key_id: str, finding: dict):
    # Find which user owns this key
    try:
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
                for key in keys:
                    if key["AccessKeyId"] == access_key_id:
                        if key["Status"] == "Active":
                            iam.update_access_key(
                                UserName=username,
                                AccessKeyId=access_key_id,
                                Status="Inactive"
                            )
                            logger.info("Deactivated key %s for user %s", access_key_id, username)
                            _notify(access_key_id, username, finding)
                            _update_finding(finding, "RESOLVED")
                        else:
                            logger.info("Key %s already inactive for user %s", access_key_id, username)
                        return
    except Exception as e:
        logger.error("Failed to deactivate key %s: %s", access_key_id, e)


def _notify(access_key_id: str, username: str, finding: dict):
    msg = (
        f"🔧 Auto-remediation: Deactivated IAM access key {access_key_id} "
        f"for user {username}.\n"
        f"Finding: {finding.get('Title', 'N/A')}\n"
        f"Account: {finding.get('AwsAccountId', 'N/A')}"
    )
    sns.publish(TopicArn=SNS_TOPIC_ARN, Message=msg, Subject="Auto-Remediation: IAM Key Deactivated")


def _update_finding(finding: dict, status: str):
    try:
        sh.update_findings(
            Filters={"Id": [{"Value": finding["Id"], "Comparison": "EQUALS"}]},
            Note={"Text": f"Auto-remediated by {os.environ.get('AWS_LAMBDA_FUNCTION_NAME', 'lambda')}", "UpdatedBy": "auto-remediation"},
            RecordState=status
        )
    except Exception as e:
        logger.warning("Could not update Security Hub finding: %s", e)
