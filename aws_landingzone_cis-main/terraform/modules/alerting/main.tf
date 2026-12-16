##############################################################################
# modules/alerting/main.tf
#
# Enterprise SNS alerting + CIS Monitoring controls 4.1–4.15
# (CloudWatch metric filters + alarms for every CIS-mandated event).
#
# CIS AWS Foundations Benchmark v1.4.0 — Section 4 (Monitoring):
#   4.1  Unauthorized API calls
#   4.2  Management Console sign-in without MFA
#   4.3  Root account usage
#   4.4  IAM policy changes
#   4.5  CloudTrail configuration changes
#   4.6  Console authentication failures
#   4.7  Disabling/deleting customer CMKs
#   4.8  S3 bucket policy changes
#   4.9  AWS Config configuration changes
#   4.10 Security group changes
#   4.11 Network ACL changes
#   4.12 Network gateway changes
#   4.13 Route table changes
#   4.14 VPC changes
#   4.15 AWS Organizations changes
##############################################################################

locals {
  cw_log_group = var.cloudtrail_log_group_name

  # Each alarm: [alarm_name, metric_name, filter_pattern, description]
  cis_alarms = {
    "4-01-unauthorized-api-calls" = {
      description    = "CIS 4.1 — Unauthorized API calls"
      filter_pattern = "{($.errorCode=\"*UnauthorizedOperation\") || ($.errorCode=\"AccessDenied*\")}"
    }
    "4-02-no-mfa-console-signin" = {
      description    = "CIS 4.2 — Console sign-in without MFA"
      filter_pattern = "{($.eventName=\"ConsoleLogin\") && ($.additionalEventData.MFAUsed !=\"Yes\") && ($.userIdentity.type=\"IAMUser\") && ($.responseElements.ConsoleLogin=\"Success\")}"
    }
    "4-03-root-account-usage" = {
      description    = "CIS 4.3 — Root account usage"
      filter_pattern = "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}"
    }
    "4-04-iam-policy-changes" = {
      description    = "CIS 4.4 — IAM policy changes"
      filter_pattern = "{($.eventName=DeleteGroupPolicy) || ($.eventName=DeleteRolePolicy) || ($.eventName=DeleteUserPolicy) || ($.eventName=PutGroupPolicy) || ($.eventName=PutRolePolicy) || ($.eventName=PutUserPolicy) || ($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=CreatePolicyVersion) || ($.eventName=DeletePolicyVersion) || ($.eventName=SetDefaultPolicyVersion) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy) || ($.eventName=AttachGroupPolicy) || ($.eventName=DetachGroupPolicy)}"
    }
    "4-05-cloudtrail-changes" = {
      description    = "CIS 4.5 — CloudTrail configuration changes"
      filter_pattern = "{($.eventName=CreateTrail) || ($.eventName=UpdateTrail) || ($.eventName=DeleteTrail) || ($.eventName=StartLogging) || ($.eventName=StopLogging)}"
    }
    "4-06-console-auth-failures" = {
      description    = "CIS 4.6 — Console authentication failures"
      filter_pattern = "{($.eventName=ConsoleLogin) && ($.errorMessage=\"Failed authentication\")}"
    }
    "4-07-cmk-disable-delete" = {
      description    = "CIS 4.7 — Disabling or deletion of customer CMKs"
      filter_pattern = "{($.eventSource=kms.amazonaws.com) && (($.eventName=DisableKey) || ($.eventName=ScheduleKeyDeletion))}"
    }
    "4-08-s3-bucket-policy-changes" = {
      description    = "CIS 4.8 — S3 bucket policy changes"
      filter_pattern = "{($.eventSource=s3.amazonaws.com) && (($.eventName=PutBucketAcl) || ($.eventName=PutBucketPolicy) || ($.eventName=PutBucketCors) || ($.eventName=PutBucketLifecycle) || ($.eventName=PutBucketReplication) || ($.eventName=DeleteBucketPolicy) || ($.eventName=DeleteBucketCors) || ($.eventName=DeleteBucketLifecycle) || ($.eventName=DeleteBucketReplication))}"
    }
    "4-09-config-changes" = {
      description    = "CIS 4.9 — AWS Config configuration changes"
      filter_pattern = "{($.eventSource=config.amazonaws.com) && (($.eventName=StopConfigurationRecorder) || ($.eventName=DeleteDeliveryChannel) || ($.eventName=PutDeliveryChannel) || ($.eventName=PutConfigurationRecorder))}"
    }
    "4-10-security-group-changes" = {
      description    = "CIS 4.10 — Security group changes"
      filter_pattern = "{($.eventName=AuthorizeSecurityGroupIngress) || ($.eventName=AuthorizeSecurityGroupEgress) || ($.eventName=RevokeSecurityGroupIngress) || ($.eventName=RevokeSecurityGroupEgress) || ($.eventName=CreateSecurityGroup) || ($.eventName=DeleteSecurityGroup)}"
    }
    "4-11-nacl-changes" = {
      description    = "CIS 4.11 — Network ACL changes"
      filter_pattern = "{($.eventName=CreateNetworkAcl) || ($.eventName=CreateNetworkAclEntry) || ($.eventName=DeleteNetworkAcl) || ($.eventName=DeleteNetworkAclEntry) || ($.eventName=ReplaceNetworkAclEntry) || ($.eventName=ReplaceNetworkAclAssociation)}"
    }
    "4-12-network-gateway-changes" = {
      description    = "CIS 4.12 — Network gateway changes"
      filter_pattern = "{($.eventName=CreateCustomerGateway) || ($.eventName=DeleteCustomerGateway) || ($.eventName=AttachInternetGateway) || ($.eventName=CreateInternetGateway) || ($.eventName=DeleteInternetGateway) || ($.eventName=DetachInternetGateway)}"
    }
    "4-13-route-table-changes" = {
      description    = "CIS 4.13 — Route table changes"
      filter_pattern = "{($.eventName=CreateRoute) || ($.eventName=CreateRouteTable) || ($.eventName=ReplaceRoute) || ($.eventName=ReplaceRouteTableAssociation) || ($.eventName=DeleteRouteTable) || ($.eventName=DeleteRoute) || ($.eventName=DisassociateRouteTable)}"
    }
    "4-14-vpc-changes" = {
      description    = "CIS 4.14 — VPC changes"
      filter_pattern = "{($.eventName=CreateVpc) || ($.eventName=DeleteVpc) || ($.eventName=ModifyVpcAttribute) || ($.eventName=AcceptVpcPeeringConnection) || ($.eventName=CreateVpcPeeringConnection) || ($.eventName=DeleteVpcPeeringConnection) || ($.eventName=RejectVpcPeeringConnection) || ($.eventName=AttachClassicLinkVpc) || ($.eventName=DetachClassicLinkVpc) || ($.eventName=DisableVpcClassicLink) || ($.eventName=EnableVpcClassicLink)}"
    }
    "4-15-organizations-changes" = {
      description    = "CIS 4.15 — AWS Organizations changes"
      filter_pattern = "{($.eventSource=organizations.amazonaws.com) && (($.eventName=AcceptHandshake) || ($.eventName=AttachPolicy) || ($.eventName=CreateAccount) || ($.eventName=CreateOrganizationalUnit) || ($.eventName=CreatePolicy) || ($.eventName=DeclineHandshake) || ($.eventName=DeleteOrganization) || ($.eventName=DeleteOrganizationalUnit) || ($.eventName=DeletePolicy) || ($.eventName=DetachPolicy) || ($.eventName=DisablePolicyType) || ($.eventName=EnablePolicyType) || ($.eventName=InviteAccountToOrganization) || ($.eventName=LeaveOrganization) || ($.eventName=MoveAccount) || ($.eventName=RemoveAccountFromOrganization) || ($.eventName=UpdateOrganizationalUnit) || ($.eventName=UpdatePolicy))}"
    }
  }
}

############################
# SNS Topic
############################
resource "aws_sns_topic" "security_alerts" {
  name              = "${var.name_prefix}-security-alerts"
  kms_master_key_id = var.kms_key_arn

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-security-alerts"
  })
}

# HIGH-2 FIX: Restrict SNS publish to CloudWatch alarms in THIS account only.
# Without aws:SourceAccount anyone's CloudWatch could publish to this topic.
data "aws_caller_identity" "current" {}

resource "aws_sns_topic_policy" "security_alerts" {
  arn = aws_sns_topic.security_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyNonTLS"
        Effect = "Deny"
        Principal = { AWS = "*" }
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.security_alerts.arn
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
      {
        Sid    = "AllowCloudWatchAlarmsThisAccount"
        Effect = "Allow"
        Principal = {
          Service = "cloudwatch.amazonaws.com"
        }
        Action   = "SNS:Publish"
        Resource = aws_sns_topic.security_alerts.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      }
    ]
  })
}

# Optional email subscription (set var.alarm_email to enable)
resource "aws_sns_topic_subscription" "email" {
  count     = var.alarm_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

############################
# CIS Metric Filters + Alarms
############################
resource "aws_cloudwatch_log_metric_filter" "cis" {
  for_each = local.cis_alarms

  name           = "${var.name_prefix}-${each.key}"
  log_group_name = local.cw_log_group
  pattern        = each.value.filter_pattern

  metric_transformation {
    name          = "${var.name_prefix}-${each.key}"
    namespace     = "CISLandingZone/${var.name_prefix}"
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# LOW-1 FIX: ok_actions is now opt-in (default false) to avoid high-noise
# "alarm cleared" notifications for every transient API event.
resource "aws_cloudwatch_metric_alarm" "cis" {
  for_each = local.cis_alarms

  alarm_name          = "${var.name_prefix}-${each.key}"
  alarm_description   = each.value.description
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "${var.name_prefix}-${each.key}"
  namespace           = "CISLandingZone/${var.name_prefix}"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]
  ok_actions    = var.alarm_ok_notifications ? [aws_sns_topic.security_alerts.arn] : []

  tags = merge(var.tags, {
    Name   = "${var.name_prefix}-${each.key}"
    CISRef = each.key
  })

  depends_on = [aws_cloudwatch_log_metric_filter.cis]
}
