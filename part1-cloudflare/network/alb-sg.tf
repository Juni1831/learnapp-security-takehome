# Target security groups (fictional). AWS provider ~> 5.0. Validate-only, nothing is applied.
# Design and trade-offs: ../NETWORK.md. Order of changes and rollback: ../ROLLOUT.md.
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "vpc_cidr" {
  type        = string
  description = "VPC range that holds the ingress targets"
  default     = "10.0.0.0/16"
}

# Published at https://www.cloudflare.com/ips-v4 and /ips-v6. A scheduled CI job
# should compare this list with the published one and open a pull request on change.
variable "cloudflare_ipv4_cidrs" {
  type = list(string)
  default = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
  ]
}

variable "cloudflare_ipv6_cidrs" {
  type = list(string)
  default = [
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
  ]
}

# Temporary. Internal QA builds call the ALB hostname directly today. Set this to
# the QA egress range while those builds move to a proxied hostname, then empty it.
variable "qa_direct_cidrs" {
  type        = list(string)
  description = "Time-boxed direct access for QA builds. Empty in the target state."
  default     = []
}

resource "aws_ec2_managed_prefix_list" "cloudflare_ipv4" {
  name           = "cloudflare-ipv4"
  address_family = "IPv4"
  max_entries    = 20

  dynamic "entry" {
    for_each = var.cloudflare_ipv4_cidrs
    content {
      cidr        = entry.value
      description = "Cloudflare edge"
    }
  }
}

resource "aws_ec2_managed_prefix_list" "cloudflare_ipv6" {
  name           = "cloudflare-ipv6"
  address_family = "IPv6"
  max_entries    = 10

  dynamic "entry" {
    for_each = var.cloudflare_ipv6_cidrs
    content {
      cidr        = entry.value
      description = "Cloudflare edge"
    }
  }
}

resource "aws_security_group" "alb_public" {
  name        = "alb-public"
  description = "Public ALB for k8s ingress, reachable from Cloudflare only"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS from Cloudflare edge only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    prefix_list_ids = [
      aws_ec2_managed_prefix_list.cloudflare_ipv4.id,
      aws_ec2_managed_prefix_list.cloudflare_ipv6.id,
    ]
  }

  dynamic "ingress" {
    for_each = length(var.qa_direct_cidrs) > 0 ? [1] : []
    content {
      description = "Temporary: QA builds direct to ALB"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = var.qa_direct_cidrs
    }
  }

  egress {
    description = "To ingress targets in the VPC"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

# The blog VM has no inbound rule at all. It is published through an outbound
# Cloudflare Tunnel (cloudflare.tf). SSH is replaced by SSM Session Manager.
resource "aws_security_group" "wp_blog" {
  name        = "wp-blog"
  description = "WordPress marketing blog, no inbound, outbound tunnel only"
  vpc_id      = var.vpc_id

  egress {
    description = "HTTPS: tunnel control plane, SSM, package and plugin updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "cloudflared tunnel (HTTP/2)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "cloudflared tunnel (QUIC)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
