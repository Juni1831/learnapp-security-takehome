# Part 4: quote-service scan, triage and fix

**Summary.** Three things block the release: (1) an AWS access key pair is still in git history (commit `9452476`) and must be revoked, (2) `POST /api/quotes/import` is unauthenticated remote code execution, (3) the CI workflow lets any pull request run code with an AWS role that is `Action: *` on account 111122223333.
(2) and (3) are fixed on branch `fix/release-blockers` (`fixes.diff`). (1) cannot be fixed in code: the key has to be revoked in IAM first.
The SQL injection in search and the `.env` / `.git` copy into the image also block; they are small and listed in the release note.

## 1. Scan

The triage in section 2 comes from a manual read of every file and of the full git history (6 commits, one branch, no tags). Scanner runs with the commands below are still to be added: until then the Version column and the scanner part of the tool column are open, and no scanner result is claimed.

| Tool | Kind | Version | Command (run from the clone root) |
|---|---|---|---|
| gitleaks | secrets, git history | run locally (`gitleaks version`) | `gitleaks git --redact -v --report-format json --report-path ../out/gitleaks.json .` |
| trivy | dependencies | run locally (`trivy --version`) | `trivy fs --scanners vuln --format json -o ../out/trivy-fs.json .` |
| pip-audit | dependencies, incl. dev file | run locally (`pip-audit --version`) | `pip-audit --no-deps --disable-pip -r requirements.txt -r requirements-dev.txt` |
| semgrep | SAST, workflow | run locally (`semgrep --version`) | `semgrep scan --metrics off --config p/python --config p/flask --config p/github-actions --json -o ../out/semgrep.json .` |
| bandit | SAST | run locally (`bandit --version`) | `bandit -r . -f json -o ../out/bandit.json` |
| checkov | IaC, Dockerfile, workflow | run locally (`checkov --version`) | `checkov -d . --framework terraform,dockerfile,github_actions --compact --quiet` |
| trivy | IaC, Dockerfile | same binary as above | `trivy config --format json -o ../out/trivy-config.json .` |

Docker image: not built and not scanned; the Dockerfile was reviewed by reading it.

## 2. Triage

Line numbers refer to `main` (`6960966`). Severity is for this service next week, not the scanner's label.

| finding | where | tool(s) that saw it | true or false positive | severity in this context | why |
|---|---|---|---|---|---|
| AWS access key ID and secret key committed, later "removed" | `config.py:2-3` in `9452476`; removal in `e4bba21` | manual review; scanner: to confirm | true | Critical | The removal commit only changes HEAD. Every clone, and the image (see `.git` row), still holds the pair. Treat as live until IAM shows it deleted. A working-tree-only scan misses it; only a history scan sees it. |
| Unsafe YAML load on request body, on a PyYAML version with a known code-execution bug in that loader | `app.py:87`, `requirements.txt:4` | manual review; scanner: to confirm | true | Critical | `FullLoader` on PyYAML 5.3.1 builds arbitrary Python objects (CVE-2020-14343, fixed in 5.4). The body comes straight from an unauthenticated POST, so this is RCE as root in the container. SAST alone may rate `FullLoader` as acceptable and the dependency scanner alone cannot tell the function is reachable; the two together make it Critical. |
| PR workflow runs untrusted code with an admin AWS role | `ci.yml:3`, `:7`, `:16-21`; `infra/main.tf:107-111`, `:123-129` | manual review; scanner: to confirm | true | Critical | `pull_request_target` + checkout of the PR head + `id-token: write` + `pip install && pytest` means PR code runs with the role. The role trusts `repo:learnapp/*` (any repo, any ref) and allows `*` on `*`. Each piece is a Medium on its own line; the chain is account takeover by anyone who can open a PR. |
| SQL injection in author search | `app.py:79-80` | manual review; scanner: to confirm | true | High | String-formatted query, unauthenticated. Today the damage is bounded: sqlite `execute` runs one statement and the table holds public quotes, so it is read and DoS. It becomes Critical on the Postgres move. One-line fix (`LIKE ?` with a bound parameter). |
| `.env` and the whole build context copied into the image | `Dockerfile:6-7`, no `.dockerignore`, `.env` not in `.gitignore` | manual review; scanner: to confirm | true | High | `COPY . .` ships `.git` (with the key above) and `.env` to anyone who can pull the image; `COPY .env` bakes runtime secrets into a layer. `.env` is also one `git add .` away from being committed. |
| Export bucket policy allows `s3:GetObject` to `*` | `infra/main.tf:32-44` | manual review; scanner: to confirm | true | Medium | Contents are quote CSVs, which the API serves publicly anyway, so exposure is low today; High the day anything else lands there. No evidence public read is needed. Note: with S3 Block Public Access at its default this policy is rejected at apply, so either it was never applied or BPA was turned off. |
| Port 5432 open to `0.0.0.0/0` | `infra/main.tf:53-59`, attached at `:73` | manual review; scanner: to confirm | true | Medium | Not "unused next-quarter infra": this security group is the only one attached to the app instance today. Nothing listens on 5432 yet, hence Medium, but it is High the moment Postgres exists. It also has no rule for 8080, so the Terraform does not describe how the service is actually reached. |
| Container runs as root; base image `python:3.8` is end-of-life and unpinned | `Dockerfile:1`, no `USER` | manual review; scanner: to confirm | true | Medium | Root makes any code execution worse. 3.8 has had no security fixes since Oct 2024; an image scan will list many OS CVEs, most of them noise until the base changes. |
| paramiko 2.4.0 | `requirements.txt:5` | manual review; scanner: to confirm | true, not reachable | Low | Old release with several published CVEs, so a scanner will rate it High or Critical. It is not imported anywhere. Fix is to delete the line, not to upgrade. |
| requests 2.19.1 | `requirements-dev.txt:3` | manual review; scanner: to confirm | true, not reachable | Low | Dev-only, not installed in the image (`Dockerfile:5` uses `requirements.txt`), and not imported by the tests. Remove or bump. |
| Flask 3.0.3 / Werkzeug 3.0.6 advisories, if reported | `requirements.txt:1-2` | manual review; scanner: to confirm | to confirm | Low | Versions predate the current fix line; confirm IDs with the scanner. The Werkzeug `safe_join` advisories I know of are Windows-only and the app does not call it. |
| IMDSv1 allowed; root volume not encrypted | `infra/main.tf:75-82` | manual review; scanner: to confirm | true | Low | No instance profile is attached, so IMDS holds no role credentials today. Set `http_tokens = "required"` and `encrypted = true` anyway. |
| Actions pinned to tags, not commit SHAs | `ci.yml:14`, `:17` | manual review; scanner: to confirm | true | Low | Matters much less once the PR job holds no credentials. |
| Test fixture shaped like AWS credentials | `tests/fixtures/fake_credentials.json:2-3` (`5f7f06f`) | manual review; scanner: to confirm | false | none | Values are synthetic (the secret literally says it is a fixture), the test only checks key names (`tests/test_app.py:31-34`). Suppress by fingerprint, do not disable the rule. |
| MD5 use | `app.py:50` | manual review; scanner: to confirm | false | none | Cache key only, nothing secret or attacker-relevant. |
| `subprocess` call | `app.py:5`, `:61-63` | manual review; scanner: to confirm | false | none | Fixed argument list, no shell, no user input. |
| Bind to `0.0.0.0` | `app.py:103`, `Dockerfile:10` | manual review; scanner: to confirm | false | none | Required inside a container; `app.run` is the dev path and has no debug flag. |
| S3 checks: encryption, versioning, access logging, replication; SG egress open; no `HEALTHCHECK`; pip cache | `infra/main.tf:28-30`, `:61-66`, `Dockerfile` | manual review; scanner: to confirm | noise | Low | SSE-S3 is on by default for new buckets; the rest is hygiene for a bucket of regenerable CSVs and does not change the release decision. |
| **Seen by no tool** | | | | | |
| No authentication on bulk import | `app.py:84-98` | manual review (no scanner rule covers missing auth; confirm after local run) | true | High | Anyone can write the text shown on lesson screens, with no size limit. Separate from the RCE: `safe_load` alone would leave this open. |
| CI chain as a whole (workflow + trust policy + role policy) | as above | manual review (tools report the parts, not the chain) | true | Critical | Listed again because the severity only appears when three files are read together. |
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
| semgrep (SAST + workflow rules) | changed files | High severity and high confidence rules only (injection, unsafe deserialisation, `pull_request_target` with head checkout); everything else is a PR comment | weekly full run with the wider ruleset, results to the backlog |
| trivy fs / pip-audit | when a requirements file changes | Critical or High, with a fix available, in `requirements.txt`; dev dependencies and unfixed issues are reported, not blocking | nightly, because new CVEs appear without a code change; opens an issue |
| checkov or trivy config | changed `infra/`, `Dockerfile`, workflows | High and above on changed resources (public ingress, public bucket policy, `*` IAM, root container) | weekly full run |
| trivy image | not on PRs | n/a | on each release build and nightly on the deployed tag: Critical with a fix blocks the release |

Start in report-only mode for one week, baseline what exists, then enforce on new findings only, so the first PR is not blocked by the backlog.

**Suppressing a false positive.** Never by switching a scanner or rule off globally. Either an inline annotation with a reason on the line (`# nosemgrep: <rule> - reason`, `# checkov:skip=<id>: reason`), or one entry in a tracked ignore file: `.gitleaksignore` (finding fingerprint), `.trivyignore.yaml` (ID with a statement and an expiry date, 90 days at most). `CODEOWNERS` makes the security owner the required reviewer for those ignore files, for scanner configs and for `.github/workflows/`; inline annotations are searched for in the weekly run and reviewed in the same way. The author of the PR cannot approve their own suppression.

**Not looked at:** image build and image scan; any runtime or dynamic testing (the app and its tests were not executed); the real AWS account state (whether the Terraform is applied, whether the key is live, S3 Block Public Access settings); transitive dependencies, since there is no lock file.
