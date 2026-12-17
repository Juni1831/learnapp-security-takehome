# Target design

**Decision.** AWS Secrets Manager is the only store. External Secrets Operator (ESO) copies a secret into the service's namespace, using a role that belongs to that namespace. Pods and CI hold no long-lived AWS credential. I keep the pairing the task proposes.

```mermaid
flowchart LR
  subgraph NOW["Current"]
    dev1[Developer] -->|value by chat + ticket, 2 days| eng[Platform engineer]
    eng -->|kubectl with cluster-admin| ks1[(Secret orders-api-secrets)]
    eng -->|copy| note[Shared note, all engineers]
    ks1 -->|env, read once| pod1[orders-api pods]
    gha1[GitHub Actions, every PR] -->|static key gha-deploy: ecr and secretsmanager, all| aws1[AWS account]
  end

  subgraph TARGET["Target"]
    dev2[Developer] -->|PR: secret name + ExternalSecret| git[platform-gitops]
    dev2 -->|write-only role: put value, cannot read| sm[(Secrets Manager prod/orders-api/db)]
    rot[Rotation Lambda, alternating users] -->|new password every 30 days| sm
    rot -->|ALTER ROLE| rds[(RDS orders-db)]
    kms[KMS key per service] -.->|encrypts| sm
    eso[ESO with SecretStore in namespace orders] -->|IRSA role, sub + aud pinned, this service only| sm
    eso -->|writes| ks2[(Secret orders-api-env)]
    ks2 -->|env at start, Reloader rolls pods on change| pod2[orders-api pods, no AWS role]
    pod2 --> rds
    git -->|pull| argo[Argo CD, AppProject orders]
    argo --> pod2
    gha2[GitHub Actions] -->|OIDC, short-lived, read ECR scan result only| ecr[ECR]
  end

  NOW ==> TARGET
```

## Who can read what (production)

| Actor | Secret value | How |
|-------|--------------|-----|
| `orders-api` pods | Own database login only | Environment variable from the Kubernetes Secret. No AWS access. |
| ESO for namespace `orders` | `prod/orders-api/*` only | Role `prod-orders-api-secrets-reader`, trusted for one service account. |
| Rotation Lambda | The secrets it rotates | Named in the key policy. |
| Developers | Nothing in production. Write-only for their team's secrets. | Role with `PutSecretValue`, without `GetSecretValue`. |
| GitHub Actions | Nothing | Roles have no Secrets Manager or KMS action; the key policy does not name them. |
| Platform engineers | Not by default | Key admins cannot decrypt. Reading means changing the key policy, which CloudTrail records. |

One gap remains by design: the value also sits in a Kubernetes Secret. That needs KMS envelope encryption for EKS secrets and no `get secrets` for developers in production namespaces. I could not see either setting in the package.

## Why Secrets Manager with ESO fits three platform engineers

- **Nothing to operate.** The store, its availability, encryption and audit trail (CloudTrail) are AWS services. The team runs one small controller.
- **Rotation exists already.** AWS maintains the rotation function for RDS PostgreSQL, including the alternating-users variant that this app needs.
- **Apps do not change.** They still read environment variables, which matters with 25 services.
- **Access is IAM**, which the team already reviews in Terraform.

| Alternative | Why not here |
|-------------|--------------|
| SOPS with KMS | Good for static configuration. No rotation, every value stays in git history, and developers need decrypt rights to edit a file, so they see production values. |
| HashiCorp Vault | Technically the best answer (a short-lived database user per pod). But it is a stateful, security-critical system to run, upgrade and recover: too much for three people. And this app could not renew a lease anyway, it reads its login once. |
| Sealed Secrets | No rotation, no read audit, and one controller key decrypts everything. It solves "secrets in git", which is not our main problem. |
| RDS IAM authentication | Removes the password, but a token is valid for 15 minutes and the app reads its password once at start. New connections would fail after 15 minutes. |

Cost: about 0.40 USD per secret and 1 USD per key each month. Negligible for 25 services.
