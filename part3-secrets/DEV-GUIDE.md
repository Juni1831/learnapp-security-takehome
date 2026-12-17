# Add a new secret in 3 steps

For developers. No ticket. Expect about an hour, most of it waiting for review. You never need to see a production value that you did not create yourself.

Example: `orders-api` needs an API key for a mail provider.

## 1. Declare it (one pull request in `platform-gitops`)

Add the name to your service's Terraform:

```hcl
extra_secret_names = ["mail-api-key"]
```

Add it to your service's `ExternalSecret` (`orders-api-env`):

```yaml
- secretKey: MAIL_API_KEY
  remoteRef:
    key: prod/orders-api/mail-api-key
```

Reference it in your Deployment:

```yaml
- name: MAIL_API_KEY
  valueFrom:
    secretKeyRef: {name: orders-api-env, key: MAIL_API_KEY}
```

Do the same for `staging/...`. Your team lead approves. The pull request contains names only. CI rejects it if it finds a value or a `Secret` manifest.

## 2. Set the value

After the merge the pipeline applies Terraform: the secret exists and is empty. Whoever owns the value sets it, with your team's write-only role:

```sh
aws secretsmanager put-secret-value \
  --secret-id prod/orders-api/mail-api-key \
  --secret-string file:///dev/stdin
# paste the value, press Enter, then Ctrl-D
```

- The role can write and cannot read. A colleague can set the production value without you ever seeing it.
- Use a different value for staging. You may read staging values, not production ones.
- Never put a value in chat, a ticket, a pull request or a commit.
- Database passwords are different: nobody sets them. The rotation generates them.

## 3. Check

Within 15 minutes the value is in your namespace and your pods restart one at a time:

```sh
kubectl -n orders get externalsecret        # Ready=True
kubectl -n orders rollout status deploy/orders-api
```

`Ready=False` right after the merge usually means step 2 is missing.

## Rules of the standard

- Name: `<environment>/<service>/<name>`. Your service reads only its own path.
- Changing a value later: repeat step 2. Pods restart on their own.
- Your app reads the value at start. If the provider lets you hold two valid keys, create the new one before you revoke the old one.
- Committed a secret by accident? It is compromised. Revoke it at the source, then tell the platform team. Deleting the commit is not enough.
