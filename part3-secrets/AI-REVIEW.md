# Review of ai-draft/

**Verdict: do not merge.** The Terraform is valid and tidy, which is exactly the problem: nothing in it fails, and it is still open in four places. The rotation plan would cause the outage it promises to avoid. Paths are relative to `ai-draft/`.

## Blocking

### B1. Any pod in the cluster can assume the orders-api role
`terraform/main.tf:45-49`. The trust policy checks only `aud`. Every service account in every namespace of this cluster gets a token with that audience.
**Impact:** a compromised or malicious pod anywhere annotates its service account with this role ARN and reads the database login.

```diff
           StringEquals = {
             "${local.eks_issuer}:aud" = "sts.amazonaws.com"
+            "${local.eks_issuer}:sub" = "system:serviceaccount:orders:orders-api-secrets"
           }
```

### B2. The role reads every production secret, not one
`terraform/main.tf:65`. `secret:prod/*` covers all 25 services.
**Impact:** with B1, one pod reads every `prod/` secret that is encrypted with the default key. The comment on line 2 says "least privilege"; line 65 says otherwise.

```diff
-        Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/*"
+        Resource = aws_secretsmanager_secret.orders_db.arn
```

### B3. Every branch and every pull request gets the deploy role
`terraform/main.tf:97-99`. `StringLike` with `repo:learnapp/platform-gitops:*` matches any ref, any pull request and any environment.
**Impact:** anyone who can push a branch runs a workflow that assumes `gha-deploy` and pushes an image (`:120-124`). The Deployment pulls by tag (`platform-gitops/apps/orders-api/deployment.yaml:17`), so the attacker overwrites the tag production uses and waits for the next pod start. This is today's static-key problem again, with OIDC in front.

```diff
           StringEquals = {
             "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
+            "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:environment:production"
           }
-          StringLike = {
-            "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:*"
-          }
```

### B4. One cluster-wide store, backed by the controller's identity
`k8s/external-secrets.yaml:3`, `:13-15`. A `ClusterSecretStore` using the controller's service account can be referenced from every namespace.
**Impact:** any team that may create an `ExternalSecret` asks for `prod/orders-api/db` (or, with B2, any other secret) and gets it copied into its own namespace.

```diff
-kind: ClusterSecretStore
+kind: SecretStore
 metadata:
   name: aws-secrets-manager
+  namespace: orders
 ...
           serviceAccountRef:
-            name: external-secrets
-            namespace: external-secrets
+            name: orders-api-secrets
```
(And `kind: SecretStore` at `:25`.)

### B5. The two halves do not fit together
`terraform/main.tf:35-36` creates a role for "orders-api pods"; `k8s/external-secrets.yaml:13-15` authenticates as `external-secrets/external-secrets`, for which no role exists in the draft. It only works because of B1. Fix B1 as written above and B4 with it, or the store stops working.

### B6. Single-user rotation breaks this app
`ROTATION.md:3`. The rotation changes the password of the user the pods are logged in with. The app reads the password once and does not retry (CONTEXT line 11).
**Impact:** from the moment of rotation every new connection of every pod fails. The Kubernetes Secret is refreshed up to an hour later (`ROTATION.md:4`, `external-secrets.yaml:23`), and only then does a restart begin. That is up to an hour of failing connections, every 30 days. A pod that restarts in that hour reads a dead password. Open pool connections keep working, so a short test passes.
**Fix:** alternating users. Sync `username` as well as `password`:

```diff
-1. ... with the AWS-provided **single-user** rotation Lambda ...
+1. ... with the AWS-provided **alternating-users** (multi-user) rotation Lambda ...
```
```diff
   data:
+    - secretKey: DB_USER
+      remoteRef:
+        key: prod/orders-api/db
+        property: username
     - secretKey: DB_PASSWORD
```

### B7. "Zero downtime" rests on things the draft does not contain
`ROTATION.md:5-6`. There is no Deployment in the draft: no Reloader annotation, no `maxUnavailable: 0`, no readiness probe (the current Deployment has none either). The ExternalSecret writes a Secret named `orders-db` (`external-secrets.yaml:28`), but the pods read `orders-api-secrets`. Nothing consumes the new Secret, so Reloader has nothing to react to.
**Impact:** after the merge the first rotation changes the database password while the pods keep the hand-made one. Full outage for new connections until someone intervenes. And `maxUnavailable: 0` would not help even if it were there: the pods that break are the old ones, not the new ones.
**Fix:** ship the Deployment change (`k8s/deployment.yaml` in this submission) in the same pull request.

### B8. The rollback does not roll back
`ROTATION.md:7`. Moving `AWSPREVIOUS` back restores the old value in Secrets Manager. With single-user rotation the database no longer accepts that password.
**Impact:** in an incident the documented rollback gives every restarting pod a password that is certainly wrong.
**Fix:** follows from B6. With alternating users the previous user is unchanged, so moving the label back is a real rollback.

### B9. Rotation is described but not configured
`ROTATION.md:3` against `terraform/main.tf`: there is no `aws_secretsmanager_secret_rotation`, no reference to a rotation function. The request was for rotation; the code delivers none.

```diff
+resource "aws_secretsmanager_secret_rotation" "orders_db" {
+  secret_id           = aws_secretsmanager_secret.orders_db.id
+  rotation_lambda_arn = var.rotation_lambda_arn
+  rotation_rules {
+    automatically_after_days = 30
+  }
+}
```
Note for whoever applies it: creating this resource starts a rotation immediately.

## Not blocking, fix in a follow-up

| Where | What |
|-------|------|
| `terraform/main.tf:19-23` | Account root with `kms:*`. This is the AWS default key policy and it works, but it hands all control to IAM: any principal with a broad KMS policy can decrypt. Tighten to named admins without decrypt, and decrypt only via Secrets Manager (`kms:ViaService`). |
| `terraform/main.tf:5-7`, `versions.tf:12` | Account, issuer and region hard-coded. Not reusable for 25 services; use variables. |
| `terraform/main.tf:77-81` | Creates the GitHub OIDC provider. Only one can exist per account; check whether it is already there and import it. |
| `terraform/main.tf:84` | Role `gha-deploy` has the same name as the IAM user it replaces. Legal, but confusing in CloudTrail during the migration. |

## Looks suspicious, is fine

| Where | Why it is fine |
|-------|----------------|
| `main.tf:115-116`, `Resource = "*"` | `ecr:GetAuthorizationToken` does not support resource-level permissions. The push actions at `:120-124` are scoped to one repository. |
| `main.tf:23`, `Resource = "*"` in the key policy | In a key policy `*` means "this key". |
| `main.tf:80`, hard-coded thumbprint | A known GitHub thumbprint. AWS no longer relies on it for GitHub, and older 5.x providers require the argument. |
| `main.tf:94-96`, GitHub `aud` | Correct, and `StringEquals`. The problem is only the `sub` (B3). |
| `main.tf:29-32`, no secret version resource | Correct: the value stays out of the Terraform state. |
| `main.tf:29-32`, no `recovery_window_in_days` | The default is 30 days, the safe value. No forced deletion anywhere. |
| `main.tf:13` | Key rotation is on. |
| `main.tf:47`, interpolated map key | Valid HCL. All resource types and arguments in the file exist; I found nothing invented. |
| `external-secrets.yaml:29`, `creationPolicy: Owner` | Standard. |
| `external-secrets.yaml:2`, `v1beta1` | Fine for the operator versions that serve it; check the installed version. |

## How to use AI for this kind of work

Give the assistant the constraints of the real system (here: the app reads the password once and never retries) and have a person review the trust policies, the key policy and the failure path line by line against those constraints before a pull request is opened: "it validates" says nothing about who can assume a role.
