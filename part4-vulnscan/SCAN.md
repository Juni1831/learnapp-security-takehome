# Part 4: quote-service scan, triage and fix

**Summary.** Three things block the release: (1) an AWS access key pair is still in git history (commit `9452476`) and must be revoked, (2) `POST /api/quotes/import` is unauthenticated remote code execution, (3) the CI workflow lets any pull request run code with an AWS role that is `Action: *` on account 111122223333.
(2) and (3) are fixed on branch `fix/release-blockers` (`fixes.diff`). (1) cannot be fixed in code: the key has to be revoked in IAM first.
The SQL injection in search and the `.env` / `.git` copy into the image also block; they are small and listed in the release note.

## 1. Scan

Five scanners, four kinds, run on Windows 11 in PowerShell from the root of the clone, on `main` (`6960966`). The triage in section 2 started as a manual read of every file and of the full git history (6 commits, one branch, no tags) and was then reconciled with the scanner output.

| Tool | Kind | Version | Command |
|---|---|---|---|
| gitleaks | secrets, git history | 8.30.1 | `gitleaks detect --source . --redact -v` |
| pip-audit | dependencies, incl. dev file | 2.10.1 | `pip-audit --no-deps --disable-pip -r requirements.txt -r requirements-dev.txt` |
| trivy | dependencies | 0.77.0 | `trivy fs --scanners vuln .` |
| bandit | SAST | 1.9.4 (Python 3.12.10) | `bandit -r .` |
| checkov | IaC, Dockerfile, workflow | 3.4.15 | `checkov -d . --framework terraform,dockerfile,github_actions --compact --quiet` |
| trivy | IaC, Dockerfile | 0.77.0 | `trivy config .` |

Totals: gitleaks 3 findings in 6 commits. pip-audit 28 rows in 6 packages. trivy fs 9 (2 Critical, 1 High, 4 Medium, 2 Low). bandit 11 (1 High, 3 Medium, 7 Low). checkov 23 failed Terraform checks, 2 failed Dockerfile checks, 0 of 20 failed workflow checks. trivy config 12 on `infra/main.tf` (1 Critical, 7 High) and 2 on the Dockerfile.

Not run: semgrep (no reliable Windows build; bandit covers SAST here). Docker image: not built and not scanned; the Dockerfile was reviewed by reading it.

**Where the scanners disagree or mislead**

- **The one Critical from trivy config is noise, and the real network problem is missed.** `AWS-0104` (Critical) is open egress. Neither trivy nor checkov reports port 5432 open to `0.0.0.0/0` on the same security group.
- **The one High from bandit is a false positive.** `B324` (MD5, High) is a cache key. The code-execution bug is `B506` at Medium, and the SQL injection is `B608` at Medium with Low confidence.
- **checkov passes the workflow 20 of 20.** That workflow lets any pull request run code with an admin role. No tool reports `pull_request_target` with a head checkout, and no tool reports the `repo:learnapp/*` trust.
- **trivy config says nothing about the `*` on `*` IAM policy.** checkov reports it nine times (`CKV_AWS_62`, `63`, `286` to `290`, `355`, `CKV2_AWS_40`), which is one problem, not nine.
- **pip-audit 28 against trivy 9.** `requirements-dev.txt` includes `requirements.txt`, so pip-audit lists the runtime packages twice. trivy fs did not read the dev file at all, so only pip-audit sees `requests` and `pytest`.
- **gitleaks is the only tool that sees the leaked key**, and it also flags the test fixture. Every other tool looks at the working tree, where the key is already gone.

## 2. Triage

Line numbers refer to `main` (`6960966`). Severity is for this service next week, not the scanner's label.

| finding | where | tool(s) that saw it | true or false positive | severity in this context | why |
|---|---|---|---|---|---|
| AWS access key ID and secret key committed, later "removed" | `config.py:2-3` in `9452476`; removal in `e4bba21` | gitleaks: `aws-access-token` (`config.py:2`) and `generic-api-key` (`config.py:3`), commit `9452476`. No other tool. | true | Critical | The removal commit only changes HEAD. Every clone, and the image (see `.git` row), still holds the pair. Treat as live until IAM shows it deleted. A working-tree-only scan misses it; only a history scan sees it. |
| Unsafe YAML load on request body, on a PyYAML version with a known code-execution bug in that loader | `app.py:87`, `requirements.txt:4` | trivy fs: CVE-2020-14343 (Critical). pip-audit: PYSEC-2021-142. bandit: `B506` (Medium). | true | Critical | `FullLoader` on PyYAML 5.3.1 builds arbitrary Python objects (CVE-2020-14343, fixed in 5.4). The body comes straight from an unauthenticated POST, so this is RCE as root in the container. bandit rates the call Medium and the dependency scanners cannot tell that the function is reachable; the two together make it Critical. |
| PR workflow runs untrusted code with an admin AWS role | `ci.yml:3`, `:7`, `:16-21`; `infra/main.tf:107-111`, `:123-129` | checkov, role policy only: `CKV_AWS_62`, `63`, `286` to `290`, `355`, `CKV2_AWS_40`. Workflow and trust policy: no tool (checkov workflow checks 20 of 20 passed; trivy config silent). | true | Critical | `pull_request_target` + checkout of the PR head + `id-token: write` + `pip install && pytest` means PR code runs with the role. The role trusts `repo:learnapp/*` (any repo, any ref) and allows `*` on `*`. Each piece is a Medium on its own line; the chain is account takeover by anyone who can open a PR. |
| SQL injection in author search | `app.py:79-80` | bandit: `B608` (Medium, Low confidence). | true | High | String-formatted query, unauthenticated. Today the damage is bounded: sqlite `execute` runs one statement and the table holds public quotes, so it is read and DoS. It becomes Critical on the Postgres move. One-line fix (`LIKE ?` with a bound parameter). |
| `.env` and the whole build context copied into the image | `Dockerfile:6-7`, no `.dockerignore`, `.env` not in `.gitignore` | No tool. checkov and trivy report only `USER` and `HEALTHCHECK` on the Dockerfile. Manual review. | true | High | `COPY . .` ships `.git` (with the key above) and `.env` to anyone who can pull the image; `COPY .env` bakes runtime secrets into a layer. `.env` is also one `git add .` away from being committed. |
| Export bucket policy allows `s3:GetObject` to `*` | `infra/main.tf:32-44` | checkov: `CKV_AWS_70`, `CKV2_AWS_6`. trivy config reports the missing public access block (`AWS-0086`, `0087`, `0091`, `0093`, `0094`), not the policy. | true | Medium | Contents are quote CSVs, which the API serves publicly anyway, so exposure is low today; High the day anything else lands there. No evidence public read is needed. Note: with S3 Block Public Access at its default this policy is rejected at apply, so either it was never applied or BPA was turned off. |
| Port 5432 open to `0.0.0.0/0` | `infra/main.tf:53-59`, attached at `:73` | No tool. On this security group checkov reports only `CKV_AWS_23` and `CKV_AWS_382`, trivy only `AWS-0104` and `AWS-0124`. Manual review. | true | Medium | Not "unused next-quarter infra": this security group is the only one attached to the app instance today. Nothing listens on 5432 yet, hence Medium, but it is High the moment Postgres exists. It also has no rule for 8080, so the Terraform does not describe how the service is actually reached. |
| Container runs as root; base image `python:3.8` is end-of-life and unpinned | `Dockerfile:1`, no `USER` | checkov: `CKV_DOCKER_3`. trivy config: `DS-0002` (High). End-of-life base image: no tool, image not scanned. | true | Medium | Root makes any code execution worse. 3.8 has had no security fixes since Oct 2024; an image scan will list many OS CVEs, most of them noise until the base changes. |
| paramiko 2.4.0 | `requirements.txt:5` | trivy fs: CVE-2018-7750 (Critical), CVE-2018-1000805 (High), CVE-2026-44405 (Low). pip-audit: PYSEC-2018-19, PYSEC-2018-69, PYSEC-2022-166, PYSEC-2026-2858. | true, not reachable | Low | Old release with several published CVEs, so a scanner will rate it High or Critical. It is not imported anywhere. Fix is to delete the line, not to upgrade. |
| requests 2.19.1 (also pytest 7.4.0, PYSEC-2026-1845) | `requirements-dev.txt:2-3` | pip-audit only: PYSEC-2018-28, PYSEC-2023-74, PYSEC-2026-1872, 1873, 2275. trivy fs did not read the dev file. | true, not reachable | Low | Dev-only, not installed in the image (`Dockerfile:5` uses `requirements.txt`), and not imported by the tests. Remove or bump. |
| Flask 3.0.3 / Werkzeug 3.0.6 advisories | `requirements.txt:1-2` | trivy fs: Flask CVE-2026-27205 (Low); Werkzeug CVE-2025-66221, CVE-2026-21860, CVE-2026-27199, CVE-2026-102598 (Medium). pip-audit: PYSEC-2026-2151, 2044, 2046, 2320, 4312. | true, not reachable | Low | The four Werkzeug issues concern Windows device names and `safe_join`; the image is Linux and the app does not call `safe_join`. The Flask issue concerns cached session data; the app uses no sessions. Upgrade with the next dependency bump. |
| IMDSv1 allowed; root volume not encrypted | `infra/main.tf:75-82` | checkov: `CKV_AWS_79`. trivy config: `AWS-0028` (High), `AWS-0131` (High). | true | Low | No instance profile is attached, so IMDS holds no role credentials today. Set `http_tokens = "required"` and `encrypted = true` anyway. |
| Actions pinned to tags, not commit SHAs | `ci.yml:14`, `:17` | No tool. checkov workflow checks 20 of 20 passed. Manual review. | true | Low | Matters much less once the PR job holds no credentials. |
| Test fixture shaped like AWS credentials | `tests/fixtures/fake_credentials.json:2-3` (`5f7f06f`) | gitleaks: `aws-access-token` on line 2, commit `5f7f06f`. | false | none | Values are synthetic (the secret literally says it is a fixture), the test only checks key names (`tests/test_app.py:31-34`). Suppress by fingerprint, do not disable the rule. |
| MD5 use | `app.py:50` | bandit: `B324` (High, High confidence). | false | none | Cache key only, nothing secret or attacker-relevant. |
| `subprocess` call | `app.py:5`, `:61-63` | bandit: `B404`, `B603`, `B607` (Low). | false | none | Fixed argument list, no shell, no user input. |
| Bind to `0.0.0.0` | `app.py:103`, `Dockerfile:10` | bandit: `B104` (Medium). | false | none | Required inside a container; `app.run` is the dev path and has no debug flag. |
| S3 checks: encryption, versioning, access logging, replication; SG egress open; no `HEALTHCHECK`; pip cache | `infra/main.tf:28-30`, `:61-66`, `Dockerfile` | checkov: `CKV_AWS_18`, `21`, `23`, `126`, `135`, `144`, `145`, `382`, `CKV2_AWS_41`, `61`, `62`, `CKV_DOCKER_2`. trivy config: `AWS-0089`, `0090`, `0104` (Critical), `0124`, `0132`, `DS-0026`. bandit: `B101` x4 in tests. | noise | Low | SSE-S3 is on by default for new buckets; the rest is hygiene for a bucket of regenerable CSVs and does not change the release decision. |
| **Seen by no tool** | | | | | |
| No authentication on bulk import | `app.py:84-98` | No tool. Manual review. | true | High | Anyone can write the text shown on lesson screens, with no size limit. Separate from the RCE: `safe_load` alone would leave this open. |
| CI chain as a whole (workflow + trust policy + role policy) | as above | No tool reports the chain. checkov reports the role policy only. | true | Critical | Listed again because the severity only appears when three files are read together. |
| `.git` in the image by design | `Dockerfile:6`, `app.py:61` | manual review | true | High | `/api/version` shells out to `git`, so the image must contain the repository, and with it the leaked key. Pass the SHA as a build arg instead. |
| Table is never created under gunicorn | `app.py:101-102`, `Dockerfile:10` | manual review | true (reliability) | Low | `init_db()` only runs under `python app.py`. In the image the first query fails unless a database file is supplied. Not a security issue; it shows the production path is untested. |

## 3. Fixes

Branch `fix/release-blockers`, four commits, diff in `fixes.diff`.

1. **Import endpoint** (`b578152`, `6df566c`): `yaml.safe_load`, items validated as `{author, text}` strings (malformed input is a 400, not a 500), PyYAML pinned to 6.0.2, bearer token from `IMPORT_TOKEN` required (constant-time compare, refused if unset), body capped at 1 MiB.
2. **CI to AWS admin** (`1a30b8c`, `9075768`): workflow moved to `pull_request` with `contents: read` only and no AWS role; trust policy pinned to `repo:learnapp/quote-service` on `refs/heads/main` with the `sts.amazonaws.com` audience; role policy cut from `*` to list/get/put on the export bucket.

**Why these two.** They are the two paths from "anonymous on the internet" or "can open a PR" to running code with our credentials, and both are fully fixable in the repo. The leaked key ranks above both but has no code fix left (HEAD is already clean). SQL injection is next: real and a one-line change, but its impact today is reading a table of public quotes. Everything else needs a privileged starting point or is not reachable.

**The key: what must happen, in order.** (1) Deactivate the key in IAM now, then find its owner and permissions (`aws sts get-access-key-info`, `aws iam get-access-key-last-used`); accept that the nightly export may fail. (2) Search CloudTrail for that access key ID from 9 Nov 2026 (first commit) to now, all regions. (3) Give the export job an IAM role instead of a new long-lived key. (4) Delete the key. (5) Optional: rewrite history with `git filter-repo` and force-push. This does not replace steps 1-4, because clones, forks and built images already hold the key. (6) Turn on push protection / a gitleaks pre-commit hook.

**How the fixes were checked.** `python3 -m py_compile app.py` passes. `parse_import` and `import_authorized` were extracted from `app.py` and run standalone against PyYAML 6.0.3: valid list accepted; non-list, non-dict items, wrong types, syntax errors and three `!!python/...` payloads rejected with no side effect; token check passes only for the exact `Bearer <token>` and fails when the variable is unset. The workflow file parses as YAML. Not done here: the repo's pytest suite and the Flask app were not run, and the Terraform change was not run through `terraform validate`; both need to be run before merge. After apply, confirm in IAM that a `pull_request` run can no longer assume the role.

Assumptions in the diff: the repository is `learnapp/quote-service`; the CI role needs nothing beyond the export bucket (add actions when a deploy step requires them); callers of the import can send a header.

## 4. Release note

1. **Blocks release:** revoke the AWS key from commit `9452476` and review CloudTrail (owner: whoever owns the export job, today).
2. **Blocks release:** merge `fix/release-blockers` and apply the IAM change; set `IMPORT_TOKEN` in the deployment and update whatever calls the import.
3. **Blocks release:** parameterise the search query (`app.py:79`); stop copying `.env` and `.git` into the image, add `.dockerignore` and `.env` to `.gitignore`.
4. **Can wait until Fri 8 Jan 2027:** close 5432 to the world and add the real 8080 rule; remove public read from the export bucket or record why it is needed; non-root user and a supported, digest-pinned base image.
5. **Can wait until Fri 29 Jan 2027:** drop unused `paramiko` and `requests`, IMDSv2 and volume encryption, pin actions to SHAs, create the table on gunicorn start.

## 5. CI gate

| Scanner | On every PR | Blocks merge when | On a schedule |
|---|---|---|---|
| gitleaks | commits in the PR only | any finding not in `.gitleaksignore` | nightly, full history of all branches |
| bandit, plus semgrep on the Linux runner for workflow rules | changed files | a named list of rules, not a severity label: `B506`, `B608`, `B602`, `B301` and the semgrep rule for `pull_request_target` with head checkout. Everything else is a PR comment. | weekly full run with the wider ruleset, results to the backlog |
| trivy fs / pip-audit | when a requirements file changes | Critical or High, with a fix available, in `requirements.txt`; dev dependencies and unfixed issues are reported, not blocking | nightly, because new CVEs appear without a code change; opens an issue |
| checkov | changed `infra/`, `Dockerfile`, workflows | a named list of checks on changed resources: public bucket policy (`CKV_AWS_70`), `*` IAM (`CKV_AWS_62`, `63`), root container (`CKV_DOCKER_3`), IMDSv1 (`CKV_AWS_79`), plus a custom check for database ports open to `0.0.0.0/0`, which neither tool has | weekly full run of checkov and trivy config |
| trivy image | not on PRs | n/a | on each release build and nightly on the deployed tag: Critical with a fix blocks the release |

Why named rules and not severity: in this run the only High from bandit was a false positive (`B324`) and the only Critical from trivy config was open egress, while the code-execution bug was a Medium. A gate on "High and above" would block on the noise and pass the real issue.

Start in report-only mode for one week, baseline what exists, then enforce on new findings only, so the first PR is not blocked by the backlog.

**Suppressing a false positive.** Never by switching a scanner or rule off globally. Either an inline annotation with a reason on the line (`# nosemgrep: <rule> - reason`, `# checkov:skip=<id>: reason`), or one entry in a tracked ignore file: `.gitleaksignore` (finding fingerprint), `.trivyignore.yaml` (ID with a statement and an expiry date, 90 days at most). `CODEOWNERS` makes the security owner the required reviewer for those ignore files, for scanner configs and for `.github/workflows/`; inline annotations are searched for in the weekly run and reviewed in the same way. The author of the PR cannot approve their own suppression.

**Not looked at:** image build and image scan; any runtime or dynamic testing (the app and its tests were not executed); the real AWS account state (whether the Terraform is applied, whether the key is live, S3 Block Public Access settings); transitive dependencies, since there is no lock file.
