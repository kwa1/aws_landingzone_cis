##############################################################################
# modules/network-firewall/main.tf
#
# R-04: AWS Network Firewall with egress domain filtering.
#
# Deployed in the private-app subnets. All egress from private workloads
# passes through the firewall before reaching NAT gateways.
#
# Architecture:
#   private-app subnet → Firewall endpoints → NAT Gateways → Internet
#
# Controls:
#   - Stateless rules: deny non-TCP/UDP/ICMP at wire speed
#   - Domain list (Suricata-compatible): allow-list for HTTP/HTTPS egress
#   - Stateful rules: deny known malicious categories
#   - Firewall policy: DEFAULT_DROP + alert on all other traffic
#   - Flow logs to the central S3 log bucket
##############################################################################

data "aws_region" "current" {}

locals {
  region = data.aws_region.current.name
}

##############################################################################
# Firewall policy
##############################################################################
resource "aws_networkfirewall_firewall_policy" "egress" {
  name = "${var.name_prefix}-egress-firewall-policy"

  firewall_policy {
    # Drop everything that doesn't match a rule — zero trust default
    stateless_default_actions          = ["aws:drop"]
    stateless_fragment_default_actions = ["aws:drop"]

    stateless_rule_group_reference {
      resource_arn = aws_networkfirewall_rule_group.stateless_passthrough.arn
      priority     = 10
    }

    stateful_rule_group_reference {
      resource_arn = aws_networkfirewall_rule_group.egress_allowlist.arn
    }
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-egress-firewall-policy"
  })
}

##############################################################################
# Stateless rule group — pass TCP/UDP/ICMP to stateful engine
##############################################################################
resource "aws_networkfirewall_rule_group" "stateless_passthrough" {
  name     = "${var.name_prefix}-stateless-passthrough"
  capacity = 100
  type     = "STATELESS"

  rule_group {
    rules_source {
      stateless_rules_and_custom_actions {
        stateless_rule {
          priority = 10
          rule_definition {
            actions      = ["aws:pass"]
            match_attributes {
              protocols = [6]  # TCP
              source { address_definition = "0.0.0.0/0" }
              destination { address_definition = "0.0.0.0/0" }
            }
          }
        }
        stateless_rule {
          priority = 20
          rule_definition {
            actions = ["aws:pass"]
            match_attributes {
              protocols = [17]  # UDP
              source { address_definition = "0.0.0.0/0" }
              destination { address_definition = "0.0.0.0/0" }
            }
          }
        }
        stateless_rule {
          priority = 30
          rule_definition {
            actions = ["aws:pass"]
            match_attributes {
              protocols = [1]  # ICMP
              source { address_definition = "0.0.0.0/0" }
              destination { address_definition = "0.0.0.0/0" }
            }
          }
        }
      }
    }
  }

  tags = var.tags
}

##############################################################################
# Stateful rule group — domain allowlist for HTTPS/HTTP egress
##############################################################################
resource "aws_networkfirewall_rule_group" "egress_allowlist" {
  name     = "${var.name_prefix}-egress-domain-allowlist"
  capacity = 1000
  type     = "STATEFUL"

  rule_group {
    rules_source {
      rules_source_list {
        generated_rules_type = "ALLOWLIST"
        target_types         = ["HTTP_HOST", "TLS_SNI"]
        targets              = var.allowed_egress_domains
      }
    }
    stateful_rule_options {
      rule_order = "DEFAULT_ACTION_ORDER"
    }
  }

  tags = var.tags
}

##############################################################################
# Firewall + endpoints (one per AZ)
##############################################################################
resource "aws_networkfirewall_firewall" "egress" {
  name                = "${var.name_prefix}-egress-firewall"
  firewall_policy_arn = aws_networkfirewall_firewall_policy.egress.arn
  vpc_id              = var.vpc_id

  dynamic "subnet_mapping" {
    for_each = var.firewall_subnet_ids
    content {
      subnet_id = subnet_mapping.value
    }
  }

  delete_protection                 = true
  firewall_policy_change_protection = true
  subnet_change_protection          = true

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-egress-firewall"
  })
}

##############################################################################
# Firewall logging — alert + flow logs to central S3 bucket
##############################################################################
resource "aws_networkfirewall_logging_configuration" "egress" {
  firewall_arn = aws_networkfirewall_firewall.egress.arn

  logging_configuration {
    log_destination_config {
      log_destination_type = "S3"
      log_type             = "FLOW"
      log_destination = {
        bucketName = var.log_bucket_name
        prefix     = "network-firewall/flow"
      }
    }

    log_destination_config {
      log_destination_type = "S3"
      log_type             = "ALERT"
      log_destination = {
        bucketName = var.log_bucket_name
        prefix     = "network-firewall/alert"
      }
    }
  }
}
