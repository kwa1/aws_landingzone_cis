"""
Lambda: revoke-open-sg
R-05 auto-remediation — revoke 0.0.0.0/0 SSH (22) and RDP (3389) ingress rules
from security groups flagged by Security Hub findings EC2.19 / EC2.21.
"""
import json
import logging
import os
import boto3

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

ec2 = boto3.client("ec2")
sns = boto3.client("sns")
sh  = boto3.client("securityhub")

SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def handler(event, context):
    findings = event.get("detail", {}).get("findings", [])
    for finding in findings:
        for resource in finding.get("Resources", []):
            if resource.get("Type") != "AwsEc2SecurityGroup":
                continue

            sg_id = resource.get("Id", "").split("/")[-1]
            if not sg_id.startswith("sg-"):
                logger.warning("Unexpected resource ID format: %s", resource.get("Id"))
                continue

            logger.info("Remediating open SG: %s", sg_id)
            _revoke_open_ingress(sg_id, finding)

    return {"statusCode": 200, "body": "Remediation complete"}


def _revoke_open_ingress(sg_id: str, finding: dict):
    try:
        response = ec2.describe_security_groups(GroupIds=[sg_id])
    except Exception as e:
        logger.error("Failed to describe SG %s: %s", sg_id, e)
        return

    for sg in response.get("SecurityGroups", []):
        for rule in sg.get("IpPermissions", []):
            port = rule.get("FromPort", -1)
            if port not in (22, 3389):
                continue

            open_ranges = [r for r in rule.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
            open_v6     = [r for r in rule.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]

            if open_ranges or open_v6:
                try:
                    revoke_rule = {k: v for k, v in rule.items()}
                    revoke_rule["IpRanges"]   = open_ranges
                    revoke_rule["Ipv6Ranges"] = open_v6
                    ec2.revoke_security_group_ingress(GroupId=sg_id, IpPermissions=[revoke_rule])
                    logger.info("Revoked port %d 0.0.0.0/0 on %s", port, sg_id)

                    _notify(sg_id, port, finding)
                    _update_finding(finding, "RESOLVED")
                except Exception as e:
                    logger.error("Failed to revoke rule on %s: %s", sg_id, e)


def _notify(sg_id: str, port: int, finding: dict):
    msg = (
        f"🔧 Auto-remediation: Revoked open {'SSH' if port == 22 else 'RDP'} "
        f"(port {port}) 0.0.0.0/0 ingress on security group {sg_id}.\n"
        f"Finding: {finding.get('Title', 'N/A')}\n"
        f"Account: {finding.get('AwsAccountId', 'N/A')}"
    )
    sns.publish(TopicArn=SNS_TOPIC_ARN, Message=msg, Subject="Auto-Remediation: Open SG Revoked")


def _update_finding(finding: dict, status: str):
    try:
        sh.update_findings(
            Filters={"Id": [{"Value": finding["Id"], "Comparison": "EQUALS"}]},
            Note={"Text": f"Auto-remediated by {os.environ.get('AWS_LAMBDA_FUNCTION_NAME', 'lambda')}", "UpdatedBy": "auto-remediation"},
            RecordState=status
        )
    except Exception as e:
        logger.warning("Could not update Security Hub finding: %s", e)
