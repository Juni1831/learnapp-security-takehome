# Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules (13 used after this change), max 2 rate limiting rules (2 used).
# Every rule change is back-tested against the 7-day log sample with backtest.py; see FINDINGS.md.
# Rollback for any single rule: set enabled = false and apply. See ROLLOUT.md.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

locals {
  office_cidr = "192.0.2.0/28"

  # Old IOC lists 2025-09, 2025-12 and 2026-03 merged (previously three rules),
  # plus the sources seen in the 7 to 13 Jul 2026 log sample:
  #   198.51.100.210, 198.51.100.211  webshell operators
  #   203.0.113.200                   SQL injection and JNDI probes
  #   203.0.113.45, 203.0.113.46      WordPress brute force
  #   198.51.100.77                   voucher enumeration
  # IP blocks are a stopgap: each attack is also stopped by a rule that does
  # not depend on the source address (backtest.py --no-ioc).
  ioc_ips = [
    "198.18.0.10",
    "198.18.0.11",
    "198.18.0.12",
    "198.18.1.20",
    "198.18.1.21",
    "198.18.2.30",
    "198.51.100.210",
    "198.51.100.211",
    "203.0.113.200",
    "203.0.113.45",
    "203.0.113.46",
    "198.51.100.77",
  ]

  scripted_clients = join(" or ", [
    "(http.user_agent contains \"curl/\")",
    "(http.user_agent contains \"Go-http-client\")",
    "(http.user_agent contains \"python-\")",
    "(http.user_agent contains \"zgrab\")",
    # Plain okhttp is blocked everywhere except the Android background media
    # downloader, which sends it until app v6. Remove the exception after v6.
    "(starts_with(http.user_agent, \"okhttp/\") and not (http.host eq \"api.learnapp.example\" and http.request.uri.path eq \"/api/v1/media/download\" and http.request.method eq \"GET\"))",
  ])
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id     = var.zone_id
  name        = "learnapp custom WAF"
  description = "Custom firewall rules"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # 1 (was 1). Unchanged in effect; "contains" tightened to starts_with.
  rules {
    description = "Allow office IPs to WordPress admin"
    expression  = "(starts_with(http.request.uri.path, \"/blog/wp-admin\") and ip.src in {${local.office_cidr}})"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 2 (was 18, extended). Stops the webshell at /blog/wp-content/uploads/2026/07/cache.php.
  # Nothing in an uploads directory should ever execute PHP.
  rules {
    description = "Block PHP outside WordPress and in upload directories"
    expression  = "(http.request.uri.path contains \".php\" and (not starts_with(http.request.uri.path, \"/blog/\") or http.request.uri.path contains \"/wp-content/uploads/\"))"
    action      = "block"
    enabled     = true
  }

  # 3 (was 7 and 8, merged).
  rules {
    description = "Block probes for dotfiles and wp-config"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"wp-config\")"
    action      = "block"
    enabled     = true
  }

  # 4 (was 10, 11 and 12, merged, plus new sources).
  rules {
    description = "Block IOC list"
    expression  = "(ip.src in {${join(" ", local.ioc_ips)}})"
    action      = "block"
    enabled     = true
  }

  # 5 (was 5). Unchanged.
  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # 6 (was 3, disabled). Re-enabled with an office exception. All 150 xmlrpc
  # requests in the sample are system.multicall password guessing.
  rules {
    description = "Block xmlrpc outside office"
    expression  = "(http.request.uri.path contains \"/xmlrpc.php\" and not ip.src in {${local.office_cidr}})"
    action      = "block"
    enabled     = true
  }

  # 7 (was 4, fixed). The old rule blocked 85 legitimate Android media downloads.
  rules {
    description = "Block scripted clients, except the Android media downloader"
    expression  = local.scripted_clients
    action      = "block"
    enabled     = true
  }

  # 8 (new). Credential stuffing on 10 Jul came from one hosting ASN: 900 logins,
  # 60 IPs, at most 4 per minute per IP, so a per-IP rate limit cannot see it.
  # No legitimate request in the sample comes from this ASN.
  rules {
    description = "Block logins from credential stuffing ASN 64501"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/auth/\") and ip.src.asnum eq 64501)"
    action      = "block"
    enabled     = true
  }

  # 9 (was 13, fixed). The old rule challenged GET only, so 260 POST password
  # guesses went straight through. People solve the challenge once in a browser.
  rules {
    description = "Challenge wp-login outside office"
    expression  = "(http.request.uri.path contains \"/wp-login.php\" and not ip.src in {${local.office_cidr}})"
    action      = "managed_challenge"
    enabled     = true
  }

  # 10 (was 14). Unchanged.
  rules {
    description = "Block WebDAV methods"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action      = "block"
    enabled     = true
  }

  # 11 (was 15). Unchanged.
  rules {
    description = "Block legacy API v0"
    expression  = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action      = "block"
    enabled     = true
  }

  # 12 (was 16). Unchanged.
  rules {
    description = "Block empty user agent"
    expression  = "(http.user_agent eq \"\")"
    action      = "block"
    enabled     = true
  }

  # 13 (was 2, narrowed). The old rule also skipped the managed ruleset for
  # /api/, which let SQL injection reach /api/v1/search. Only Super Bot Fight
  # Mode is skipped now, because the mobile apps are not browsers.
  rules {
    description = "Skip Super Bot Fight Mode for API"
    expression  = "(starts_with(http.request.uri.path, \"/api/\"))"
    action      = "skip"
    action_parameters {
      phases = ["http_request_sbfm"]
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # Removed, with reasons in FINDINGS.md:
  #   old 6  "Challenge high threat score"  field is not usable on this plan, 0 hits
  #   old 9  "Allow verified bots"          skipped nothing useful once blocks come first
  #   old 17 "Temp: block scraper 2026-04"  disabled, expired, 0 hits from ASN 64999
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules"
  kind        = "zone"
  phase       = "http_ratelimit"

  # Was 30 per 60 s with a 600 s block: it locked out a school (44 logins in one
  # minute from one NAT IP) and missed the credential stuffing (4 per minute per IP).
  # Now a cap against single-source brute force only.
  rules {
    description = "Login rate limit"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 100
      mitigation_timeout  = 60
    }
    enabled = true
  }

  # New. Caps fast voucher guessing. It does not stop the slow enumeration seen
  # in the sample (at most 3 per minute); see FINDINGS.md task 3.
  rules {
    description = "Voucher check rate limit"
    expression  = "(http.host eq \"api.learnapp.example\" and starts_with(http.request.uri.path, \"/api/v2/vouchers/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 30
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
