# Part 1, task 6: safe rollout

No log-only action exists on this plan. Three substitutes: **back-testing** on the 7-day log before shipping, **managed challenge** as the soft action where clients are browsers, and **narrow scope first** where clients are apps (a challenge is a block for an app).

Each change is one pull request and one apply. **Rollback for any rule is `enabled = false`**, or the dashboard toggle in an emergency followed by a matching commit.

## Day 0

Changes that match only attack traffic in the back-test, or only remove blocks:

- Rules 2, 4 and 8 (PHP in uploads, IOC list, stuffing ASN): 0 legitimate matches. Measure rule hits and login success ratio.
- Rule 7 okhttp exception and login limit 100 per 60 s: measure media 403s falling to 0, and login 429s.

Outside the WAF, in parallel: isolate and rebuild the blog VM, rotate its credentials, reset the 4 accounts.

## Days 1 to 3: blog

- Rule 9 (wp-login, all methods): people pass a challenge. Watch the challenge solve rate. Tell marketing first.
- Rule 6 (xmlrpc): ship as `managed_challenge` for 48 hours, confirm the marketing plugin works, then `block`.

## Weeks 1 to 2: managed ruleset on the API

The riskiest change: a false positive blocks an app outright.

1. Keep the old skip but exclude `/api/v1/search`, which is under attack.
2. After 48 clean hours, also exclude one eighth of clients: `ip.src in {0.0.0.0/3}`.
3. Widen to half, then remove the skip.

Measure managed-rule blocks on `/api/` by rule ID and User-Agent (any `LearnApp/` hit is a false positive to tune), API 403 rate and app error telemetry. Rollback: restore the previous skip expression.

Voucher limit: ship at 30 per 60 s and watch for any 429 from a `LearnApp/` client for two weeks.

## Weeks 1 to 4: network path

| Step | Rollback |
|---|---|
| 1. Enable Authenticated Origin Pulls. The origin ignores the certificate until told to verify it. | Disable |
| 2. Read two weeks of ALB access logs, list every non-Cloudflare client, move QA builds to a proxied hostname. | n/a |
| 3. Full (strict), after checking each origin certificate. | Back to Full |
| 4. Add Cloudflare prefix lists to the ALB group beside `0.0.0.0/0`. Additive. | Remove |
| 5. Remove `0.0.0.0/0` in a quiet hour. | Re-add one rule, seconds |
| 6. Turn on certificate verification at the ALB. | Listener back to off |
| 7. Blog tunnel: test on a temporary hostname, switch the `www` record, close the security group 48 hours later. | Switch the record back |
| 8. Admin: Access first, then the tunnel, then remove it from the public ALB. | Remove the Access application |

No step causes downtime: steps 1 to 4 are additive and proxied DNS changes are instant.

**Switch to blocking** when a step has run 48 hours with zero false positives in its measure. A rise in customer-facing error rate at the edge stops any step.
