# AI usage

## Tool and how it was used

One tool: **Claude** (Anthropic), used as a coding agent with shell access to the package files.

- Parts 1 and 5 and the repository setup were drafted in the main session.
- Parts 2, 3 and 4 were drafted by three sub-agents working in parallel, each with a written brief: read the context file first, cite a file and line or a query for every claim, never report output from a tool that was not run, and list what could not be verified.
- The main session then reviewed their output, in particular every Terraform file line by line.

The Part 4 scanners (gitleaks, pip-audit, trivy, bandit, checkov) were run by me on my own laptop. The assistant had no scanners in its environment; I gave it the raw output and it reconciled the triage table with it.

The log and CloudTrail analysis was done with `jq` and Python run by the agent. Every count in the write-ups comes from a query that was executed, and the queries are in the documents.

## What was verified, and how

| Claim | How it was checked |
|---|---|
| New WAF rules stop the attacks and block no legitimate request | `part1-cloudflare/backtest.py` replays the 7-day log through a model of the rules |
| Detection rule fires on the attack and not on the job | The same predicate run with `jq` on the export: 22 of 40 events, 0 of 18 job events |
| Import fix rejects code-execution payloads | The two changed functions were run standalone against ten inputs, three of them `!!python` payloads |
| YAML manifests and workflows are well formed | Parsed with PyYAML |
| Terraform is valid and formatted | `terraform fmt -check` and `terraform validate` in the CI workflow, on all three Terraform directories. The agent's environment had no `terraform` binary, so CI was the first real validation |

## Where the AI was wrong, and how it was caught

1. **Containment order in Part 2.** The first plan said "deactivate the attacker's key first". Checking it against the IAM policy in `CONTEXT.md` showed the flaw: the leaked key holds `iam:UpdateAccessKey` on its own user, so the attacker can switch the key back on. The plan now starts with a deny policy that removes `iam:*` and limits the user to the job's IP address.
2. **Port 5432 in Part 4.** Following the hint in `CONTEXT.md`, the first triage rated the open Postgres port as unused future infrastructure. Reading `infra/main.tf` line 73 showed that this security group is the only one attached to the running instance. It is now a true positive.
3. **Manager update in Part 2.** The first draft said that access was "already blocked". Nothing had been blocked at the time the update is written. The line was replaced with a truthful status.
4. **Rate limiting in Part 1.** An early summary described the voucher enumeration as about one request per minute. The query shows 640 requests over four days, about one every nine minutes, with a peak of three in a minute. That number changed the conclusion: a 60-second per-IP limit cannot stop it, so the rule is a ceiling and the fix is in the application.
5. **KMS key policy in Part 3.** The first version had no alias actions. With no account-root statement in the policy, Terraform could not have created the alias. Caught on a second read of the policy against the resources in the same file.
6. **Secret scan.** The assistant assumed gitleaks ignores AWS key IDs ending in `EXAMPLE` and wrote in the README that no allowlist entry was needed. The first CI run failed on exactly those two IDs. Fixed with two fingerprints in `.gitleaksignore`, and the README now says so.
7. **Scanner expectations in Part 4.** Before the scans were run, the assistant predicted that trivy would report the database port open to the internet and that a workflow scanner would report `pull_request_target`. I ran the scanners on my laptop: neither was reported, checkov passed the workflow 20 of 20, and trivy's only Critical was open egress. The triage table now says "no tool" for those rows, and the CI gate uses named rules instead of severity for that reason.
8. **Rollout plan in Part 1.** The first version was about 650 words against a limit of 500 and had to be cut.

## What I would not trust from the AI without checking

- Provider argument names and action commit SHAs written from memory. The two SHAs in `part3-secrets/ci/deploy.yml` were checked against the tags with `git ls-remote` before they were kept.
- Scanner behaviour described from memory. Every tool, version and rule ID in `part4-vulnscan/SCAN.md` comes from the output of a real run.
- Any statement that a configuration "validates". That says nothing about who can assume a role; the trust and key policies were read line by line for that.
