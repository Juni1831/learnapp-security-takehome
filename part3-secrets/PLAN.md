# Rollout plan

**Principle.** Two separate moves per secret: first move it to the new store with its value unchanged, later rotate it. A move without a value change cannot break a login, so each step stays small and reversible. No big bang.

## Phase 0: this week (containment and inventory)

| Do | Measure | Rollback |
|----|---------|----------|
| Revoke the payment key at the provider and issue a new one (FINDINGS C1). Until payments is migrated, the new key goes into a hand-made Secret, not into git. | Old key refused by the provider. | None wanted. |
| Remove `pull_request` from the job that uses the static key. Replace the `gha-deploy` policy by the ECR actions the script needs. Rotate the access key. | CloudTrail: no `gha-deploy` call from a pull request run; no `secretsmanager:*` call at all. | Re-attach the old policy for one day if the deploy script fails. |
| Turn on GitHub secret scanning with push protection for the organisation. | Number of blocked pushes. | Switch off. |
| Build the inventory, read-only: Kubernetes Secrets and which workload references them, GitHub repository and organisation secrets, IAM users with access keys (credential report), a gitleaks scan of the full history of every repository. | One table: service, secret, owner, where stored, age, who can read it, rotation method. Count of rows without an owner. | Not applicable. |

## Phase 1: orders-api moves, no value changes (weeks 1 to 2)

Install External Secrets and Reloader, apply the Terraform, create the `orders` AppProject, switch CI to OIDC. Staging first, production two days later. Steps M1 to M4 of ROTATION.md.

- **Measure:** ExternalSecret `Ready`, 5xx rate and p95 latency during the restart, database connection count.
- **Rollback:** revert one commit; the Deployment reads the old Secret again.

## Phase 2: orders-api rotates (week 3)

Two rotations in staging under load, then steps M5 to M7 in production.

- **Measure:** login failures in the PostgreSQL log (target 0), rollout duration, time from rotation to "all pods on the new user".
- **Rollback:** move `AWSCURRENT` back; `enable_rotation = false`.
- **Exit:** the hand-made password no longer works; `gha-deploy` user deleted after 14 days without use.

## Phase 3: the other services (weeks 4 to 12)

Turn the Terraform into a module and the manifests into a template. Then three to four services a week, ordered by risk from the inventory: secrets known to be exposed first (payments), then internet-facing services, then the rest.

For each service: move (value unchanged), run a week, then rotate. How the rotation is done depends on the kind of secret:

| Kind | Rotation without downtime |
|------|---------------------------|
| Database login | Alternating users, as for orders-api. |
| Third-party API key | Create the second key at the provider, switch, revoke the first after the pods rolled. Where a provider allows one key only: planned window, agreed with the team. |
| Internal token or signing key | The consumer accepts old and new for one interval. |

- **Measure per wave:** services moved, services rotated, incidents caused (target 0), median time for a developer to add a secret (target under one day).
- **Rollback:** per service, as in phases 1 and 2. A failed service does not stop the wave.

## Phase 4: close the old path (after the last wave)

- The `default` Argo CD project gets no destinations. All projects refuse the `Secret` kind.
- The runbook and the shared note are retired. Cluster-admin is break-glass only.
- Alerts: secret older than its interval plus 7 days; ExternalSecret not ready; pod older than its secret by more than 24 hours; any IAM user access key.
- **Measure:** share of inventory rows in Secrets Manager with rotation (target 100 %), static AWS keys (target 0).

## What I cut, and why

| Cut | Why |
|-----|-----|
| Terraform for the rotation Lambda, its network access and the superuser secret | The function is AWS code; I reference it by ARN instead of inventing its deployment. |
| IAM policy and SSO mapping of the write-only role | Depends on the identity provider, which is not described. |
| Staging instance of the Terraform, Kustomize overlays | Same code with other variables; no new decision in it. |
| Admission policy (for example Kyverno) for digests and Secret kinds | The AppProject and the CI checks cover it for now; a second enforcement point is phase 4 work. |
| Signature verification of images | Needs a signing step in the build pipelines, which are not in this repository. |
