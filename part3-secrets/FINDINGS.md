# Findings: platform-gitops today

**Conclusion.** Three things need action this week, before any design work: a live payment key is in git, one static AWS key that never expired is handed to every pull request, and that key is allowed to do everything in ECR and Secrets Manager. The rest explains why they happened: adding a secret takes two days, so people work around the process.

Paths are relative to `platform-gitops/`. "CONTEXT" is `CONTEXT.md`. No secret value is quoted.

## Critical

| # | Finding | Evidence | Why it matters |
|---|---------|----------|----------------|
| C1 | Live payment provider key in plaintext in git | `apps/payments/values.yaml:9` (value redacted), TODO at `:8` | Everyone with read access, every clone and every CI run has it. Deleting the line does not help, it stays in history: the key must be revoked at the provider. |
| C2 | Long-lived AWS key is given to every pull request | `.github/workflows/deploy.yml:5` (`pull_request`), `:15-16` (key from repository secrets), `:14` ("created 2023-02, never rotated") | A pull request from a branch of this repository runs the workflow as edited in that pull request. One changed line prints the key, before any review. |
| C3 | That key may do everything in ECR and Secrets Manager, account-wide | `iam/gha-deploy-policy.json:4` (`ecr:*` on `*`), `:5` (`secretsmanager:*` on `*`) | With C2: replace or delete any image, including the tag production runs (`apps/orders-api/deployment.yaml:17`). It would also read every secret the moment we move secrets to Secrets Manager, so it must be gone before the migration. |

## High

| # | Finding | Evidence | Why it matters |
|---|---------|----------|----------------|
| H1 | The deploy step runs for unreviewed pull requests | `deploy.yml:5`, `:20-21` | "Bump image tags and push" runs with production credentials for code nobody approved. |
| H2 | Actions pinned by tag, no `permissions:` block | `deploy.yml:11`, `:12`, `:19`; no `permissions` anywhere in the file | A moved tag runs foreign code next to the AWS key. Without the block the `GITHUB_TOKEN` scope depends on org defaults (see note on 2023 below). |
| H3 | App runs in the Argo CD `default` project | `argocd/application-orders-api.yaml:7` | `default` allows any source repository, any namespace and cluster-scoped kinds. A manifest in `apps/orders-api` can create a ClusterRoleBinding or write into `kube-system`. |
| H4 | Every push to `main` goes straight to production, with prune | `application-orders-api.yaml:10`, `:16` | No staging, no approval. A wrong commit, or the CI push from H1, is live within minutes and `prune` deletes what it removed. |
| H5 | Secret values travel by chat and end in a shared note | `docs/secrets-runbook.md:6`, `:13` | The value stays in chat history, and every engineer can read every production secret. No record of who read what. |
| H6 | Routine work needs the cluster-admin kubeconfig on a laptop | `secrets-runbook.md:7`, `:9-10` | One stolen laptop is the whole cluster. `--from-literal` also leaves the value in shell history. |
| H7 | No rotation, no inventory | `secrets-runbook.md:16`; CONTEXT line 8 | The database password is as old as the service. Everyone who ever saw it, including people who left, still has it. |
| H8 | The app cannot survive a password change | `deployment.yaml:23-27`; CONTEXT lines 10-11 | Password read once, no retry, no restart on change: any rotation done the simple way is an outage. This is why nobody asked for one. |

## Medium

| # | Finding | Evidence | Why it matters |
|---|---------|----------|----------------|
| M1 | The runbook command can delete other keys of the Secret | `secrets-runbook.md:9-10` | `create --dry-run \| apply` with one `--from-literal` applies a Secret with one key. Keys that an earlier apply added are removed. Step 4 (`:12`) then restarts the pods into the broken Secret. |
| M2 | The Secret exists only in the cluster and in a note | CONTEXT line 7; `secrets-runbook.md:13` | Not reproducible. A cluster rebuild depends on a hand-kept note being current. |
| M3 | Pods run as the `default` service account | `deployment.yaml:14` | No identity of its own, so nothing can be granted to this workload alone. |
| M4 | Image referenced by mutable tag | `deployment.yaml:17` | With C3 the tag can be pointed at other content. The next pod start pulls it. |
| M5 | No readiness probe, no rollout strategy, no PodDisruptionBudget | `deployment.yaml:15-31` (none present) | A restart, which the runbook does by hand (`:12`), sends traffic to pods that cannot reach the database yet. |
| M6 | Database user name fixed in the manifest | `deployment.yaml:21-22` | Blocks rotation with two alternating users, the only strategy that fits H8. |
| M7 | Two days and a ticket to add a secret | `secrets-runbook.md:5`, `:15` | Root cause of C1: the comment at `values.yaml:8` says "temporary, for the hotfix". A slow process produces plaintext secrets. |

## Low

| # | Finding | Evidence | Why it matters |
|---|---------|----------|----------------|
| L1 | CI key can list and describe every EKS cluster | `gha-deploy-policy.json:6` | Not needed when Argo CD deploys. Useful for an attacker's reconnaissance. |
| L2 | No concurrency control and no environment on the deploy job | `deploy.yml:8-9` | Two runs can push at the same time, and there is no place for an approval. |
| L3 | Runbook is stale | `secrets-runbook.md:3` (March 2024) | It no longer describes what teams do (see C1). |

## Inconsistencies in the provided files, and what I decided

| Observation | Decision |
|-------------|----------|
| `deploy.yml:21` calls `scripts/bump-and-push.sh`, which is not in the package. | Not reviewable. I assume it resolves image tags in ECR and pushes a commit. The corrected workflow does not call it. |
| The policy grants `secretsmanager:*` (`gha-deploy-policy.json:5`), but per the runbook no secret is in Secrets Manager. | Unused permission today, critical tomorrow. Removed, not narrowed. |
| CONTEXT calls the database "Postgres on RDS (`orders-db`)" and the starter has `rds_instance_identifier`; `deployment.yaml:20` uses a `cluster-` endpoint, which is the form of an Aurora or Multi-AZ cluster endpoint. | CONTEXT wins: RDS for PostgreSQL. The rotation approach is the same for both. |
| Task 7 asks about staging; the files show one Application and one namespace. | I assume a namespace `orders-staging` in the same cluster. |

## Note on "the repository was created in 2023"

My reading, stated as an assumption: it matters in two places. First, everything committed since 2023 is still in history, so C1 and any other secret ever committed needs rotation, not deletion; the inventory in PLAN.md starts with a history scan. Second, GitHub made the default `GITHUB_TOKEN` read-only only for organisations and repositories created from February 2023 on, so for this repository the default cannot be assumed; the corrected workflow sets `permissions` explicitly.
