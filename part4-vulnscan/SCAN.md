# Part 4: quote-service scan, triage and fix

**Summary.** Three things block the release:

1. An AWS key pair is still in git history (commit `9452476`). It must be revoked in IAM; no code change fixes it.
2. `POST /api/quotes/import` lets anyone on the internet run code on the server.
3. Any pull request can run code with an AWS role that allows everything.

Items 2 and 3 are fixed in `fixes.diff`. The scanners found item 1 and half of item 2, and missed item 3.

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

Line numbers refer to `main` (`6960966`). Severity is for this service next week, not the scanner's label. TP = true positive, FP = false positive.

| Finding | Where | Tool(s) that saw it | TP / FP | Severity here | Why |
|---|---|---|---|---|---|
| AWS key pair committed, later "removed" | `config.py:2-3` in `9452476` | gitleaks `aws-access-token`, `generic-api-key` | TP | Critical | The removal commit changed only the latest version. Every clone still has the key. |
| Unsafe YAML load of the request body | `app.py:87`, `requirements.txt:4` | trivy CVE-2020-14343 (Critical); pip-audit PYSEC-2021-142; bandit `B506` (Medium) | TP | Critical | Unauthenticated remote code execution, as root in the container. |
| Pull requests run untrusted code with an admin AWS role | `ci.yml:3,7,16-21`; `infra/main.tf:107-111,123-129` | checkov on the role policy only (`CKV_AWS_62`, `63`, `286`-`290`, `355`, `CKV2_AWS_40`). Workflow and trust policy: no tool | TP | Critical | `pull_request_target`, checkout of the PR head, a role that trusts `repo:learnapp/*` and allows `*` on `*`. Together: account takeover by anyone who can open a PR. |
| SQL injection in author search | `app.py:79-80` | bandit `B608` (Medium, low confidence) | TP | High | Unauthenticated. Limited today to reading public quotes in sqlite; Critical after the move to Postgres. |
| No authentication on bulk import | `app.py:84-98` | No tool | TP | High | Anyone can replace the text shown on lesson screens. Separate from the code execution bug. |
| `.env` and `.git` copied into the image | `Dockerfile:6-7` | No tool | TP | High | The image carries runtime secrets and the leaked key to anyone who can pull it. `/api/version` needs `.git` in the image by design. |
| Bucket policy allows public read | `infra/main.tf:32-44` | checkov `CKV_AWS_70`, `CKV2_AWS_6`; trivy reports only the missing public access block | TP | Medium | Holds quote CSVs that the API serves anyway. High the day anything else lands there. |
| Port 5432 open to the internet | `infra/main.tf:53-59`, attached at `:73` | No tool | TP | Medium | Not future infrastructure: it is the only security group on the running instance. Nothing listens on 5432 yet. |
| Container runs as root; base image `python:3.8` is end-of-life | `Dockerfile:1` | checkov `CKV_DOCKER_3`; trivy `DS-0002` (High). Base image: no tool | TP | Medium | Root makes any code execution worse. |
| paramiko 2.4.0 | `requirements.txt:5` | trivy CVE-2018-7750 (Critical), CVE-2018-1000805 (High); pip-audit 4 IDs | TP, not reachable | Low | Never imported. Delete the line. |
| requests 2.19.1, pytest 7.4.0 | `requirements-dev.txt:2-3` | pip-audit only | TP, not reachable | Low | Development only, not in the image. |
| Flask 3.0.3, Werkzeug 3.0.6 | `requirements.txt:1-2` | trivy 1 Low and 4 Medium; pip-audit 5 IDs | TP, not reachable | Low | Windows path handling and session caching. The image is Linux and the app uses neither. |
| IMDSv1 allowed; root volume not encrypted | `infra/main.tf:75-82` | checkov `CKV_AWS_79`; trivy `AWS-0028`, `AWS-0131` (High) | TP | Low | No role is attached to the instance, so there is nothing to steal from the metadata service today. |
| Actions pinned to tags | `ci.yml:14,17` | No tool | TP | Low | Matters little once the PR job holds no credentials. |
| Table never created under gunicorn | `app.py:101-102` | No tool | TP (reliability) | Low | Shows the production start path is untested. |
| Test fixture shaped like AWS credentials | `tests/fixtures/fake_credentials.json:2` | gitleaks `aws-access-token` | FP | None | Synthetic values; the test checks key names only. Suppress by fingerprint. |
| MD5 | `app.py:50` | bandit `B324` (High) | FP | None | Cache key, nothing secret. |
| `subprocess` call | `app.py:5,61-63` | bandit `B404`, `B603`, `B607` | FP | None | Fixed arguments, no user input. |
| Bind to `0.0.0.0` | `app.py:103` | bandit `B104` | FP | None | Required inside a container. |
| S3 logging, versioning, replication, KMS; open egress; no `HEALTHCHECK`; asserts in tests | `infra/main.tf`, `Dockerfile`, `tests/` | checkov 12 checks; trivy `AWS-0089`, `0090`, `0104` (Critical), `0124`, `0132`, `DS-0026`; bandit `B101` x4 | Noise | Low | Hygiene for a bucket of regenerable CSVs. Does not change the release decision. |

## 3. Fixes

Branch `fix/release-blockers`, four commits, diff in `fixes.diff`.

1. **Import endpoint.** `yaml.safe_load`; each item must be `{author, text}` strings; PyYAML pinned to 6.0.2; a bearer token from `IMPORT_TOKEN` is required and refused if unset; body capped at 1 MiB.
2. **CI role.** The workflow runs on `pull_request` with read-only permissions and no AWS role. The trust policy is pinned to `repo:learnapp/quote-service` on `main` with the `sts.amazonaws.com` audience. The role policy is cut from `*` to list, get and put on the export bucket.

**Why these two.** They are the two ways from "anonymous" or "can open a PR" to running code with our credentials, and both can be fixed fully in the repository. The leaked key ranks higher but has no code fix left. SQL injection is next: a one-line fix, but today it reads only public quotes.

**The leaked key, in order.**

1. Deactivate the key in IAM now. Accept that the nightly export may fail.
2. Search CloudTrail for the key ID from 9 Nov 2026, all regions.
3. Give the export job an IAM role instead of a new key.
4. Delete the key.
5. Turn on push protection.

Rewriting git history is optional and does not replace steps 1 to 4: clones and built images already hold the key.

**How the fixes were checked.**

- `python3 -m py_compile app.py` passes.
- The two new functions were run on their own against PyYAML 6.0.3: a valid list is accepted; wrong types, syntax errors and three `!!python/...` payloads are rejected with no side effect; the token check passes only for the exact token and fails when the variable is unset.
- The workflow parses as YAML.
- Not done: the repository's pytest suite, the running app, and `terraform validate` on the changed Terraform. All three should run before merge.

Assumptions: the repository is `learnapp/quote-service`; the CI role needs only the export bucket; callers of the import can send a header.

## 4. Release note

1. **Blocks release:** revoke the AWS key from commit `9452476` and review CloudTrail. Today.
2. **Blocks release:** merge `fix/release-blockers`, apply the IAM change, set `IMPORT_TOKEN`, update whatever calls the import.
3. **Blocks release:** parameterise the search query (`app.py:79`); stop copying `.env` and `.git` into the image.
4. **Can wait until Fri 8 Jan 2027:** close 5432 and add the real 8080 rule; remove public read from the export bucket; non-root user and a supported base image.
5. **Can wait until Fri 29 Jan 2027:** drop unused `paramiko` and `requests`, require IMDSv2, encrypt the volume, pin actions to SHAs.

## 5. CI gate

**Gate on named rules, not on severity.** In this run the only High from bandit was a false positive and the only Critical from trivy config was open egress, while the code execution bug was a Medium. A gate on "High and above" would block on noise and pass the real issue.

| Scanner | On every PR | Blocks merge when | On a schedule |
|---|---|---|---|
| gitleaks | commits in the PR | any finding not in `.gitleaksignore` | nightly, full history |
| bandit, plus semgrep for workflow rules | changed files | `B506`, `B608`, `B602`, `B301`, or `pull_request_target` with a head checkout | weekly, wider ruleset, to the backlog |
| trivy fs or pip-audit | when a requirements file changes | Critical or High with a fix, in `requirements.txt` only | nightly, because new CVEs appear without a code change |
| checkov | changed `infra/`, `Dockerfile`, workflows | `CKV_AWS_70`, `CKV_AWS_62`, `63`, `CKV_DOCKER_3`, `CKV_AWS_79`, plus a custom check for database ports open to `0.0.0.0/0` | weekly, full run with trivy config |
| trivy image | no | n/a | each release build: Critical with a fix blocks the release |

Start in report-only mode for one week, baseline what exists, then enforce on new findings only.

**Suppressing a false positive.** Never by turning a scanner or rule off. Use an inline annotation with a reason (`# nosec B324 - cache key`, `# checkov:skip=<id>: reason`) or one entry in a tracked ignore file (`.gitleaksignore` fingerprint; `.trivyignore.yaml` with an expiry of 90 days at most). `CODEOWNERS` makes the security owner the required reviewer for those files and for `.github/workflows/`. Authors cannot approve their own suppression.

**Not looked at:** image build and image scan; semgrep; runtime testing; the real AWS account; transitive dependencies (there is no lock file).
