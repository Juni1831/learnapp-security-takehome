# Cloudflare side of the network path. Provider pinned in alb-sg.tf (~> 4.52).
# Two tunnels on purpose: the blog VM is the least trusted host, so its tunnel
# credential must not be able to serve admin traffic.

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

variable "account_id" {
  type        = string
  description = "Cloudflare account id (fictional)"
  default     = "0123456789abcdef0123456789abcdef"
}

variable "blog_tunnel_secret" {
  type        = string
  description = "Base64 tunnel secret, 32 bytes or more. Supplied from the secrets store, never committed."
  sensitive   = true
}

variable "admin_tunnel_secret" {
  type        = string
  description = "Base64 tunnel secret, 32 bytes or more. Supplied from the secrets store, never committed."
  sensitive   = true
}

# Full (strict): Cloudflare validates the origin certificate. "Full" accepts any certificate.
resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id

  settings {
    ssl             = "strict"
    min_tls_version = "1.2"
  }
}

# Cloudflare presents a client certificate to the origin. The ALB listener
# verifies it (mutual TLS, trust store), so a request that reaches the ALB from a
# Cloudflare address but from another Cloudflare customer's zone is refused.
# The zone-level client certificate is uploaded outside Terraform so that its
# private key never enters Terraform state.
resource "cloudflare_authenticated_origin_pulls" "zone" {
  zone_id = var.zone_id
  enabled = true
}

# Blog: connector runs on the blog VM, origin is local.
resource "cloudflare_zero_trust_tunnel_cloudflared" "blog" {
  account_id = var.account_id
  name       = "wp-blog"
  secret     = var.blog_tunnel_secret
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "blog" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.blog.id

  config {
    ingress_rule {
      hostname = "www.learnapp.example"
      service  = "http://localhost:80"
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "www" {
  zone_id = var.zone_id
  name    = "www"
  type    = "CNAME"
  content = cloudflare_zero_trust_tunnel_cloudflared.blog.cname
  proxied = true
}

# Admin: connectors run as two replicas in EKS and reach admin-tool on its
# cluster-internal service. admin-tool leaves the public ALB.
resource "cloudflare_zero_trust_tunnel_cloudflared" "admin" {
  account_id = var.account_id
  name       = "admin-tool"
  secret     = var.admin_tunnel_secret
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "admin" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.admin.id

  config {
    ingress_rule {
      hostname = "admin.learnapp.example"
      service  = "http://admin-tool.admin.svc.cluster.local:8080"
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "admin" {
  zone_id = var.zone_id
  name    = "admin"
  type    = "CNAME"
  content = cloudflare_zero_trust_tunnel_cloudflared.admin.cname
  proxied = true
}

# Staff sign in with Google Workspace (SSO and MFA enforced there) before any
# request reaches admin-tool. Free Zero Trust tier covers 50 users; there are 12.
resource "cloudflare_zero_trust_access_application" "admin" {
  zone_id          = var.zone_id
  name             = "admin-tool"
  domain           = "admin.learnapp.example"
  type             = "self_hosted"
  session_duration = "8h"
}

# Start with the company domain; narrow to the support Google group once group
# sync from Workspace is switched on.
resource "cloudflare_zero_trust_access_policy" "admin_staff" {
  application_id = cloudflare_zero_trust_access_application.admin.id
  zone_id        = var.zone_id
  name           = "Staff with a company Google account"
  precedence     = 1
  decision       = "allow"

  include {
    email_domain = ["learnapp.example"]
  }
}
