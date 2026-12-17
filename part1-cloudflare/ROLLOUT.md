# Part 1, task 6: safe rollout

There is no log-only action on this plan, so I use three substitutes: **back-testing** against the 7-day log before anything ships, **managed challenge** as the soft action where clients are browsers, and **narrow scope first** where clients are apps (a challenge is a block for an app).

Every change is one pull request and one apply. **Rollback for any rule is `enabled = false`**, or the dashboard toggle in an emergency followed by a matching commit.

## Day 0: changes that only match attack traffic, and changes that only loosen

| Change | Why it is safe now | Measure | Rollback |
|---|---|---|---|
| Block PHP in uploads, IOC list (rules 2, 4) | Back-test: 0 legitimate matches. The webshell is live. | Rule hits; blog 4xx rate | Disable rule |
| okhttp exception (rule 7), login limit 100 per 60 s | They remove blocks: 85 downloads and one school | Media download 403s fall to 0; 429s on login | Revert commit |
| Block logins from ASN 64501 (rule 8) | 900 attack requests, 0 legitimate | Login success ratio, support tickets | Disable rule |

In parallel, outside the WAF: isolate and rebuild the blog VM, rotate its credentials, reset the 4 accounts.

## Days 1 to 3: blog rules

- wp-login challenge for all methods (rule 9): already a challenge, so a real person passes. Watch the **challenge solve rate**; solved challenges are people. Tell marketing first.
- xmlrpc block (rule 6): ship as `managed_challenge` for 48 hours, confirm with marketing that the plugin still works, then switch to `block`.

## Week 1 to 2: managed ruleset on the API

This is the riskiest change, because a false positive blocks an app with no challenge to fall back on.

1. Keep the old skip, but exclude `/api/v1/search` from it. That endpoint is under active attack, so it goes first.
2. After 48 clean hours, exclude a slice of clients from the skip: `ip.src in {0.0.0.0/3}`, about one eighth of addresses.
3. Widen to a half, then remove the skip.

Measure at each step: managed-rule blocks on `/api/` by rule ID and User-Agent (any `LearnApp/` hit is a false positive to tune), API 403 rate, app error telemetry. Rollback: restore the previous skip expression.

Voucher rate limit: ship at 30 per 60 s; with no legitimate baseline, watch for any 429 from a `LearnApp/` client for two weeks.

## Weeks 1 to 4: network path

| Step | Customer impact | Rollback |
|---|---|---|
| 1. Enable Authenticated Origin Pulls on Cloudflare | None. The origin ignores the certificate until told to verify it. | Disable |
| 2. Read two weeks of ALB access logs; list every client that is not Cloudflare; move QA builds to a proxied hostname | None | n/a |
| 3. Full (strict) | None if the origin certificate is valid; check each origin first | Back to Full |
| 4. Add the Cloudflare prefix lists to the ALB group beside `0.0.0.0/0` | None, additive | Remove |
| 5. Remove `0.0.0.0/0` in a quiet hour | Direct callers fail, as intended | Re-add one rule, seconds |
| 6. Turn on certificate verification at the ALB | None if step 1 is in place | Listener back to "off" |
| 7. Blog tunnel: test on a temporary hostname, switch the `www` record, close the security group 48 hours later | None; a proxied record changes instantly | Switch the record back |
| 8. Admin: Access in front first, then move to the tunnel, then remove from the public ALB | Staff sign in with Google | Remove the Access application |

**Switch to blocking** only when a step has run for 48 hours with zero false positives in its measure. Customer-facing error rates at the edge are the stop signal for every step.
