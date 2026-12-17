# Part 5: security design for learnapp

## 1. Target

```mermaid
flowchart TB
  subgraph ID[Identity: Google Workspace]
    SSO[SSO and phishing-resistant MFA for all staff]
    BG[Two break-glass accounts, hardware keys, sealed, alert on use]
  end

  subgraph DEL[Delivery path]
    GH[GitHub: SSO, branch protection, CODEOWNERS, push protection]
    CI[GitHub Actions: OIDC to AWS, no stored keys, scans gate merge]
    REG[ECR: images scanned, deployed by digest]
    ARGO[Argo CD: one AppProject per team, SSO groups]
  end

  subgraph RUN[Runtime: AWS production account]
    EDGE[Cloudflare: WAF, rate limits, Access for staff tools]
    ALB[ALB: Cloudflare ranges and mTLS only]
    EKS[EKS: private nodes, network policies, admission policy]
    SM[Secrets Manager and KMS, synced by External Secrets, rotated]
    DATA[RDS and S3: KMS encryption, no public access, backups tested]
  end

  subgraph LOG[Logging account, write-only for production]
    TRAIL[CloudTrail org trail, GuardDuty, Cloudflare and EKS audit logs]
    ALERT[Detections to on-call: key use from new IP, root or break-glass use, public bucket]
  end

  EVID[Compliance platform: pulls evidence from Google, GitHub, AWS by API]

  SSO --> GH
  SSO --> ARGO
  SSO -->|IAM Identity Center, short sessions| RUN
  SSO -->|Cloudflare Access| EDGE
  GH --> CI --> REG --> ARGO -->|pull, not push| EKS
  EDGE --> ALB --> EKS
  EKS --> SM
  EKS --> DATA
  RUN --> TRAIL --> ALERT
  ID --> EVID
  DEL --> EVID
  RUN --> EVID
  LOG --> EVID
```

Trust boundaries: internet to Cloudflare; Cloudflare to the AWS origin; CI to AWS (OIDC, per-repository roles); cluster to the secret store (one role per service); production account to the logging account (production cannot delete its own logs).

## 2. Top 5 risks today

| # | Risk | Evidence | Control |
|---|---|---|---|
| 1 | **Long-lived credentials leak and get used.** | Part 2: key public for two days, user data downloaded in 8 minutes. Part 4: key in git history. Part 3: `gha-deploy` static key. Part 1: AWS key read from the blog VM. | No IAM user keys: OIDC for CI, roles for workloads, Secrets Manager with rotation. Push protection. Alert on any key used from a new network. |
| 2 | **Internet-facing systems that bypass or are missed by the edge.** | Part 1: webshell on the blog, origin open to the world, admin tool public with no MFA. | Origins accept Cloudflare only. Admin behind Access. Blog rebuilt, behind a tunnel, patched monthly. |
| 3 | **A pull request can reach production credentials.** | Part 4: `pull_request_target` plus an admin role. Part 3: one key for every pull request, every app in the Argo CD `default` project. | Per-repository OIDC roles pinned to branch and environment, AppProjects, required review, scans as merge gates. |
| 4 | **Application flaws reach customer data.** | Part 1: SQL injection on search, 4 accounts taken by credential stuffing, vouchers enumerated. Part 4: unauthenticated code execution. | Managed WAF on the API, SAST and dependency gates, security review before a new service ships, MFA and login bot checks. |
| 5 | **We learn about incidents late.** | Part 2: the alert went to an unread mailbox. Part 1: nobody saw seven days of webshell traffic. | Central logs, ten high-signal detections routed to on-call with a named owner, a tested incident runbook. |

## 3. Plan

Owner: **me** (I build it), **with platform** (I build it, they review), **hand-off** (someone else builds it).

| Phase | Ships | Evidence for the auditor | Owner |
|---|---|---|---|
| **0 to 2 months: stop the bleeding** | Incident clean-up from Parts 1 and 2; remove every IAM user key; CI on OIDC | IAM credential report with zero user keys; incident records | me |
| | Origin lock-down, WAF fixes, Access for admin tools | Terraform history, Cloudflare audit log | with platform |
| | SSO and MFA enforced for Google, GitHub, AWS, Argo CD; break-glass tested | Platform's MFA and access tests | me |
| | Org CloudTrail and GuardDuty to a logging account; first five detections; alert routing | Trail configuration, alert tickets | me |
| | Push protection and secret scanning on all repositories | GitHub settings export | me |
| **2 to 4 months: make it repeatable** | Secrets standard rolled out to all 25 services with rotation | Rotation logs per secret | with platform |
| | AppProjects and RBAC per team; branch protection and CODEOWNERS everywhere | Argo CD and GitHub configuration | with platform |
| | CI gates (secrets, SAST, dependencies, IaC) enforcing on new findings | Pipeline runs; vulnerability SLA report | me |
| | Policies written to match what is built: access, change, incident, vendor, risk register | Approved policies, risk register | me |
| | Quarterly access review; onboarding and offboarding driven from Google | Review records | hand-off to People and IT: they own joiners and leavers; I supply the checklist |
| **4 to 6 months: prove it** | Internal audit against SOC 2 criteria; fix gaps | Audit report, closed findings | me |
| | Backup restore test, incident tabletop, external penetration test | Test reports | me; penetration test is a hand-off to an outside firm for independence |
| | Admission policies in the cluster (signed images, no privileged pods) | Policy reports | with platform |

**Deliberately later, and why**

- A SIEM product: managed AWS detections plus ten rules are enough for four people; a SIEM nobody tunes produces noise.
- Runtime threat detection in the cluster, and a service mesh with mTLS: high effort, and they do not address the top five risks.
- ISO 27001 management-system paperwork (statement of applicability, management review): months 6 to 12, reusing SOC 2 controls. Starting it now would take time from controls.
- A bug bounty: only after the penetration test findings are closed.

Budget, about $40k: penetration test about $15k, hardware keys about $2k, logging and GuardDuty about $10k, the rest kept for a secrets or code scanning tool if the free tiers fall short. These are my estimates, to be confirmed with quotes.

**My first 30 days, with my own hands:** rotate and remove the leaked keys; rebuild the blog and close its origin; ship the corrected WAF rules; move `orders-api` and the deploy workflow to roles and OIDC; turn on org CloudTrail, GuardDuty and push protection; write five detections and route them to on-call; enforce MFA everywhere and test break-glass.

## 4. Developer friction

1. **Merge gates from scanners.** Made cheap by blocking only on new, high-confidence findings; results in under five minutes on the pull request; one-line suppression with a reason, reviewed by me within a working day. A gate that blocks on old noise gets switched off.
2. **No direct production access and no hand-made secrets.** Made cheap by a three-step self-service path to add a secret the same day, read access to production logs and dashboards through SSO, and time-limited elevated access by request with automatic approval for on-call. If the approved path takes two days, people will keep a key.
