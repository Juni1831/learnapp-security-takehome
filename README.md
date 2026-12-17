# Security Engineer take-home: learnapp

Everything here is fictional, as in the assignment package.

## Where to look first

1. `part1-cloudflare/FINDINGS.md`: the blog is compromised (live webshell), the API search is SQL-injectable with the WAF skipped, and 4 accounts were taken by credential stuffing.
2. `part3-secrets/terraform/` and `part3-secrets/ROTATION.md`: trust policies, key policy and the zero-downtime rotation.
3. `part5-design/DESIGN.md`: how the findings turn into a six-month plan.

## What I did

| Part | Result |
|---|---|
| 1 Cloudflare | Six patterns found and rated with queries. `zone.tf` goes from 18 to 13 custom rules and from 1 to 2 rate limits. `backtest.py` replays the log through a model of the new rules: every High and Medium pattern is stopped, 0 of 649 legitimate requests are blocked (today: 99). Origins locked to Cloudflare; blog and admin behind tunnels and Access. |
| 2 Incident | 22 hostile events out of 40. Four user exports were downloaded. The attacker created a second access key, so deleting the leaked key alone would not have ended access. Containment starts with a deny policy, because the leaked key can re-enable any key we disable. |
| 3 Secrets | Secrets Manager with External Secrets, one KMS key per service with no decrypt for administrators, a reader role bound to one service account, CI on OIDC with two roles, alternating-user rotation. AppProject, RBAC, corrected workflow, review of the AI draft. |
| 4 Vulnerability scan | Manual review of the code and the full git history, triage table, two fixes in `fixes.diff`, release note, CI gate. |
| 5 Design | One diagram, five risks tied to Parts 1 to 4, three phases with owners and evidence. |

## What I cut or could not finish, and why

- **Part 4 scanner runs are not in this repository yet.** The triage comes from reading the code and history. `SCAN.md` lists the exact commands; no scanner result is claimed until they are run. The image was not built or scanned.
- **Part 1:** the ALB listener's mutual TLS settings and the upload of the zone client certificate are described in `NETWORK.md` but not written as Terraform. The listener is not in the package, and the private key should stay out of Terraform state. WordPress admin behind Access is planned, not built.
- **Part 2:** the Athena SQL was not executed. The same predicate was tested with `jq` against the export; the queries are in `INCIDENT.md`.
- **Part 3:** the rotation Lambda is referenced by ARN, not built. It is the AWS-provided function.
- Actions in `.github/workflows/checks.yml` are pinned by version tag, not by commit SHA. In a production repository I pin by SHA.

## Checks

`scripts/check.sh` runs `terraform fmt`, `terraform validate` on every Terraform directory, YAML and manifest checks, shell and Python syntax checks, and a gitleaks scan of the full history. `.github/workflows/checks.yml` runs the same script on every push.

## Fictional secrets

No secret value from the package is quoted anywhere. Two access key IDs from the provided CloudTrail export appear in `part2-incident/INCIDENT.md`; both end in `EXAMPLE` and are the fictional IDs from the package. No allowlist entry was needed for the secret scan. If the scan reports one, it gets a single fingerprint entry in `.gitleaksignore`, explained here.

## Assumptions

Each part lists its own. The ones that change a decision: the web app calls the API from browsers although the log sample shows none; the marketing plugin that needs XML-RPC is used from the office; each daily user export is a full user list; the orders service can get a readiness check that proves a database login.
