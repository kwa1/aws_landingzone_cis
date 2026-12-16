variable "name_prefix" { type = string }
variable "vpc_id" { description = "VPC ID to deploy the firewall into."; type = string }
variable "firewall_subnet_ids" {
  description = "One subnet ID per AZ where the firewall endpoints are deployed. Use dedicated /28 firewall subnets."
  type        = list(string)
}
variable "log_bucket_name" { description = "Central log bucket name for firewall flow/alert logs."; type = string }
variable "allowed_egress_domains" {
  description = "Domain allowlist for HTTPS/HTTP egress. All other destinations are blocked by default."
  type        = list(string)
  default = [
    ".amazonaws.com",
    ".amazonwebservices.com",
    ".cloudfront.net",
    ".github.com",
    ".docker.io",
    ".docker.com",
    ".pypi.org",
    ".pypi.python.org",
    ".pythonhosted.org",
    ".npmjs.com",
    ".registry.npmjs.org",
    ".ubuntu.com",
    ".debian.org",
    ".centos.org",
    ".redhat.com"
  ]
}
variable "tags" { type = map(string); default = {} }
