# Part 1: findings (tasks 1, 3 and 4)

## Conclusions first

1. **The blog VM is compromised.** A webshell under `wp-content/uploads` ran commands and returned `wp-config.php` and environment variables that include an AWS key. This is an incident, and a WAF rule is only the first hour of the response.
2. **`/api/v1/search` is SQL-injectable and the WAF was switched off for it** by the rule "Skip WAF for API".
3. **Credential stuffing took over 4 accounts.** The login rate limit did not see it, and the same limit locked out a school.
4. The current rules also block **85 legitimate Android media downloads**.
5. The new `zone.tf` stops every High and Medium pattern in the sample and blocks **0** of the 649 legitimate requests (today: 99). It uses 13 of 20 custom rules.

The log is a sample, so every count is a lower bound.

## Task 1: attack and abuse patterns

| # | Pattern | Evidence | Stopped today? | Severity and why | Beyond the WAF |
|---|---|---|---|---|---|
| A1 | **Webshell on the blog** | 16 requests to `/blog/wp-content/uploads/2026/07/cache.php` from `198.51.100.210` and `.211` (ASN 64504), 7 to 13 Jul. `c=id` returns `uid=33(www-data)`; `c=cat ../../../wp-config.php` returns `DB_PASSWORD`; `c=env` returns `AWS_ACCESS_KEY_ID`; 3 POSTs "binary upload accepted". Q1 | No, 0 of 16 | **High.** Remote code execution is confirmed, credentials are stolen. | Isolate and snapshot the VM, rebuild from a clean image, rotate the WordPress DB password and the AWS key, review CloudTrail for that key, find the entry point (the first request is at the start of the sample, so the upload is older than the log). The origin IP is public, so the attacker can skip Cloudflare (task 5). |
| A2 | **SQL injection and Log4Shell probes on the API** | 36 requests to `/api/v1/search` from `203.0.113.200` (ASN 64502) with `' OR '1'='1`, `UNION SELECT email,password_hash FROM users`, `../../../etc/passwd`, and `${jndi:ldap://...}` in query and User-Agent. 18 return HTTP 500 with database errors ("syntax error at or near OR", "column count mismatch"). Q2 | No on the API: all 36 show `skip` by "Skip WAF for API". Yes on `/blog/`: the same client was blocked 10 times by the managed ruleset. | **High.** The database errors show user input reaches the SQL parser. The attacker is counting columns for a UNION that reads password hashes. | Parameterised queries in the search handler, generic error responses, review database logs for a UNION that succeeded, confirm no Java service logs these headers, block outbound LDAP from the cluster. |
| A3 | **Credential stuffing** | 900 `POST /api/v1/auth/login` on 10 Jul 13:00 to 14:06 from 60 IPs in ASN 64501 across 5 countries, one User-Agent (Chrome/109), exactly 15 attempts per IP, at most 4 per minute per IP. 896 fail, **4 succeed**. Q3 | No, 0 of 900. The limit is 30 per minute per IP. | **High.** Four customer accounts are taken over. | Lock and reset the 4 accounts and end their sessions, notify the users. In the app: bot check on the web login (Turnstile), per-account throttling, breached-password check, MFA. |
| A4 | **Voucher enumeration** | 640 `POST /api/v2/vouchers/check` from one IP `198.51.100.77` (ASN 64503), `python-httpx`, 10 to 13 Jul, about one request every 9 minutes on average and at most 3 in a minute. **130 return `{"valid": true}`**. Q4 | No, 0 of 640 | **Medium.** Direct revenue loss and fraud, but no personal data and a bounded value. A 20% hit rate suggests guessable codes. | Invalidate or watch the 130 codes. In the app: require a signed-in user, limit attempts per account, use long random codes. |
| A5 | **WordPress password guessing** | From `203.0.113.45` and `.46` (ASN 64500): 260 `POST /blog/wp-login.php`, all "incorrect password"; 150 `POST /blog/xmlrpc.php` each carrying a `system.multicall` of about 500 logins, about 75,000 guesses, all failed. Q5 | Partly. 12 GETs were challenged; all 410 POSTs passed. Rule 13 matched GET only and rule 3 (xmlrpc) is disabled. | **Medium.** No success in the sample, but the blog runs with old plugins and one guess is enough. | SSO in front of wp-login (task 5), MFA plugin, disable XML-RPC in WordPress if the marketing plugin does not need it. |
| A6 | **Scanner noise** | 30 requests with `zgrab` from 20 IPs in three cloud ASNs for `/.env`, `/.git/config`, `/phpinfo.php`, `wp-config.php.bak`, `/api/v0/users`. Q6 | Yes, 30 of 30 | **Low.** Internet background noise, already blocked. | None. |

Two things that are not attacks but are faults of the current configuration:

| # | Fault | Evidence | Fix |
|---|---|---|---|
| F1 | Rule 4 blocks the Android background downloader | 85 requests, 85 different IPs in DE, FR, PL, IT and ES, `okhttp/4.12.0`, all `GET /api/v1/media/download`, all 403. Q7 | Exception for that path and method until app v6. |
| F2 | Login rate limit blocks a school | `203.0.113.150` (DE, ASN 3320), 9 Jul 07:00:00 to 07:00:55: 44 logins with 18 different LearnApp versions, 30 succeed, 14 get 429, then the IP is blocked for 10 minutes. Class hours and a NAT, as the traffic notes describe. Q8 | Threshold raised, block shortened to 60 s. |

### What changed in `zone.tf` and why

| Old rule | Decision | Reason |
|---|---|---|
| 2 Skip WAF for API | Narrowed | It disabled the managed ruleset for the whole API (A2). It now skips only Super Bot Fight Mode, because the apps are not browsers. |
| 3 Block xmlrpc (disabled) | Re-enabled, office excepted | All 150 xmlrpc requests in the sample are A5. Assumption: the marketing plugin is used from the office. If it is called by a vendor, add that vendor's addresses. |
| 4 Scripted clients | Fixed | F1. Also now covers `python-` and `zgrab`. A User-Agent is trivial to change, so this is hygiene only. |
| 6 Challenge high threat score | **Removed** | `cf.threat_score` is not in the list of fields usable on this plan in `CONTEXT.md`, and to my knowledge Cloudflare no longer populates it. 0 hits in 7 days. |
| 7 and 8 Dotfiles, wp-config | Merged into one | Same intent, saves a slot. |
| 9 Allow verified bots | **Removed** | With blocks ordered first it skipped nothing. Verified bots match no block rule on the paths they crawl, and exempting them from the IOC list has no benefit. |
| 10, 11, 12 Old IOC lists | Merged into one, new IPs added | 0 hits in 7 days. Kept because they cost one slot in total. Should get an expiry review. |
| 13 Challenge wp-login | Fixed | Now any method (A5). |
| 17 Temp scraper 2026-04 | **Removed** | Disabled, "temporary" since April, 0 hits from ASN 64999. |
| 18 PHP outside WordPress | Extended | Also blocks PHP under `wp-content/uploads` (A1). |
| new | Block logins from ASN 64501 | A3. A stopgap: the attacker can move to another network. The durable control is in the app. |

### Back-test

`python3 backtest.py http-requests.jsonl --no-ioc` replays the sample through a model of the new rules. `--no-ioc` removes the IP blocklist to show what holds after the attacker changes address.

| Pattern | Requests | Stopped today | Stopped by new config (without IP list) | By |
|---|---|---|---|---|
| A1 webshell | 16 | 0 | 16 | rule 2 |
| A2 SQLi and JNDI | 46 | 10 | 46 | managed ruleset, no longer skipped (modelled, see note) |
| A3 credential stuffing | 900 | 0 | 900 | rule 8 |
| A4 voucher enumeration | 640 | 0 | 640 | rule 7 |
| A5 WordPress guessing | 422 | 12 | 422 | rules 6 and 9 |
| A6 scanner noise | 30 | 30 | 30 | rules 2, 3, 7 |
| Legitimate | 649 | **99 blocked** | **0 blocked** | |

Limits of this test: the managed ruleset is modelled from the fact that it blocked the same client and User-Agent on `/blog/`; it is not a replay of Cloudflare's rules. A4 is stopped only by User-Agent, which the attacker controls. Both points are why "beyond the WAF" matters.

## Task 3: rate limiting gaps

**The endpoint with no limit is `/api/v2/vouchers/check`** (A4). Anyone can test voucher codes without bound; 130 valid codes were harvested in four days. `wp-login.php` and `xmlrpc.php` have no limit either, and are handled by rules 6 and 9.

**Rate limiting is the wrong main tool here.** On this plan the longest window is 60 seconds and the only key is the source IP. The attacker's peak was 3 requests in a minute, below any threshold a real user would not also hit. Schools put 40 or more students behind one IP, so a low threshold blocks a classroom.

I still use the spare rule, as a ceiling: **30 requests per 60 s per IP, block for 600 s.** Reasoning: there is no legitimate voucher traffic in the sample to set a baseline, so the threshold sits above one classroom-sized burst; the period is the longest the plan allows; and without it nothing stops the same script from running a thousand guesses a minute. Review the number after two weeks of real data.

The fix that works is in the application: require a signed-in user, count attempts per account and per code prefix, return the same response time for valid and invalid codes, and alert when the share of `valid: true` answers for one client rises.

The existing login limit was wrong in both directions (A3 passed, F2 was blocked). It is now 100 per 60 s with a 60 s block, which only stops single-source brute force. Largest legitimate burst in the sample: 44 per minute. Largest stuffing burst: 4 per minute.

## Task 4: secrets in URLs

1. All 207 media downloads carry `access_token=<JWT>` in the query string (Q9). HTTPS protects it in transit only.
2. A URL is written down in many places: Cloudflare logs (this log file contains 207 usable tokens), ALB and ingress logs, application traces, mobile crash reports, and proxies on school networks that terminate TLS.
3. The token is a bearer credential valid for 15 minutes (decoded `exp` minus request time), so anyone who can read a log in that window can download the media as that user.
4. Application fix: send the token in the `Authorization` header, or issue a single-use signed URL bound to one lesson with a lifetime of about 60 seconds.
5. Edge fix until app v6: a Transform Rule that copies the value into a request header and removes it from the query before the origin, so origin logs stay clean; restrict who can read edge logs; never cache these responses.

## Queries

`L=http-requests.jsonl`. Counts quoted above come from these.

```sh
# Q1 webshell
jq -r 'select(.path|test("cache\\.php")) | [.ts,.clientIP,.method,.query,.status,.responseNote]|@tsv' $L
# Q2 SQLi client, by path, action and response
jq -r 'select(.clientIP=="203.0.113.200") | [.path,.securityAction,.status,.responseNote]|@tsv' $L | sort | uniq -c
# Q3 credential stuffing: outcomes, distinct IPs, worst minute for one IP
jq -r 'select(.clientASN==64501) | .status' $L | sort | uniq -c
jq -r 'select(.clientASN==64501) | .clientIP' $L | sort -u | wc -l
jq -r 'select(.clientASN==64501) | .clientIP+" "+.ts[0:16]' $L | sort | uniq -c | sort -rn | head -1
# Q4 vouchers
jq -r 'select(.path=="/api/v2/vouchers/check") | [.clientIP,.userAgent,.responseNote]|@tsv' $L | sort | uniq -c
# Q5 WordPress guessing
jq -r 'select(.clientASN==64500) | [.method,.path,.securityAction,.status]|@tsv' $L | sort | uniq -c
# Q6 scanners
jq -r 'select(.userAgent|test("zgrab")) | .securityAction' $L | sort | uniq -c
# Q7 what the scripted-client rule blocked
jq -r 'select(.securityRule=="Block scripted clients: okhttp, curl, Go") | [.userAgent,.path]|@tsv' $L | sort | uniq -c
# Q8 who was rate limited
jq -r 'select(.securityAction=="rate_limit") | .clientIP' $L | sort | uniq -c
jq -r 'select(.clientIP=="203.0.113.150") | .status' $L | sort | uniq -c
# Q9 tokens in URLs
jq -r 'select(.query|test("access_token=")) | .path' $L | sort | uniq -c
```

## Inconsistencies in the handoff

- `CONTEXT.md` says the API is also used by the web app, but the sample has no browser User-Agent on `api.learnapp.example` and no request for `app.learnapp.example` at all. I assumed the web app exists and did not write rules that block browsers on the API.
- Rule 6 uses a field that `CONTEXT.md` does not list as available. Removed.
- Rule 3 was disabled for a "marketing plugin" with a ticket still pending. I re-enabled it with an office exception and flagged it for marketing in the rollout.
