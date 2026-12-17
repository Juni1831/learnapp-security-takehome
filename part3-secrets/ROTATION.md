# Zero-downtime rotation of the orders-api database password

**Approach.** Two database users that alternate (`orders_app`, `orders_app_clone`). A rotation changes the password of the user that is *not* in use and then makes it the current one. The login the pods hold stays valid until the *next* rotation, 30 days later. Pods pick up the new login through a rolling restart. The old credential therefore stops working at a moment we know in advance, and we check before that moment that nobody uses it.

**Why not the simpler single-user rotation.** It changes the password of the user the pods are using. Open pool connections survive, which makes a test look fine. But every *new* connection uses the password read at pod start, fails, and is not retried (CONTEXT line 11). With 3 pods x 20 pooled connections that is a partial outage that grows as connections are recycled, and it lasts until every pod has been restarted.

## How and when pods get the new value

1. Day 0, rotation: the Lambda sets a new password on the inactive user and moves `AWSCURRENT` to it.
2. Within 15 minutes: External Secrets writes user name and password into the Secret `orders-api-env` (`k8s/secrets.yaml`).
3. Immediately after: Reloader starts a rolling update (`k8s/deployment.yaml`). One new pod starts, logs in with the new user, must pass readiness and stay ready 30 s; only then one old pod is stopped. Three times. `maxUnavailable: 0`, so capacity never drops below 3.
4. If the new login does not work, the new pod never becomes ready, the rollout stops, and the old pods keep serving with a login that is still valid.

A pod that starts for any other reason (crash, node drain) in the 15-minute window gets the previous login from the Kubernetes Secret, which still works.

## Prerequisites (once)

| # | Item | Check |
|---|------|-------|
| P1 | Both users exist and are members of a `NOLOGIN` role that owns the schema objects. Do not rely on the user that the Lambda would clone: objects created by one login would not be usable by the other. | `\du` shows both; app smoke test passes as each user in staging. |
| P2 | Connection headroom. Rollout peak is 4 pods x 20 = 80 connections, plus rotation Lambda and monitoring. | `SHOW max_connections;` is at least 100, and no per-role `CONNECTION LIMIT` below 80. |
| P3 | Rotation function `SecretsManagerRDSPostgreSQLRotationMultiUser` deployed in the database VPC, with a superuser secret for `masterarn`. Preferred: the RDS-managed master password. | Function reaches the database and Secrets Manager; test rotation in staging. |
| P4 | The app has a readiness endpoint that proves a database login (assumption in `k8s/deployment.yaml`). Without it step 4 above does not protect us. | Wrong password in staging: pod stays not ready. |
| P5 | External Secrets and Reloader installed. Reloader with `reloadStrategy: annotations`. | A change of a test Secret rolls a test Deployment and Argo CD stays in sync. |

## First migration from the hand-made Secret

Each step is safe on its own and has its own rollback. No password changes before step M5.

| Step | Action | Check before the next step | Rollback |
|------|--------|----------------------------|----------|
| M1 | `terraform apply` with `enable_rotation = false`: key, empty secret, roles. | Plan shows no rotation resource. | `terraform destroy` of the new resources. |
| M2 | Seed `prod/orders-api/db` with the **current** login as JSON (`engine`, `host`, `port`, `dbname`, `username`, `password`, `masterarn`). Pipe the value from the existing Secret into `aws secretsmanager put-secret-value`, using the write-only role; it must not appear on a screen, in shell history or in a file. | `describe-secret` shows one version with `AWSCURRENT`. | Nothing uses it yet. |
| M3 | Apply `k8s/secrets.yaml`. | `kubectl -n orders get externalsecret orders-api-env` is `SecretSynced`, `Ready=True`. Secret `orders-api-env` has the keys `DB_USER` and `DB_PASSWORD`. | Delete the three objects. |
| M4 | Merge `k8s/deployment.yaml`. Pods restart one by one with the **same** login, now read from `orders-api-env`. | 3/3 ready, error rate and p95 latency unchanged, about 60 connections as `orders_app`. | Revert the commit: the Deployment reads `orders-api-secrets` again, which was never touched. |
| M5 | Set `enable_rotation = true` and apply. Secrets Manager rotates once immediately: `orders_app_clone` gets a new password and becomes current. Do this in working hours. | The checks in the next section. | See "Rollback of a rotation". |
| M6 | Start a second rotation by hand (`aws secretsmanager rotate-secret`). This replaces the password of `orders_app`, the hand-made one that was in chat and in the shared note. Until this step that old password still works. | Same checks. Then: login with the hand-made password is refused. | Same. |
| M7 | Delete the Secret `orders-api-secrets` and the entry in the shared note. Record the secret in the inventory. | No workload references `orders-api-secrets`. | Not needed. |

## Order of a scheduled rotation

1. **Day -1, pre-check (automated alert, see below).** The user about to be changed has no sessions and no pod still holds its login.
2. **Day 0.** Secrets Manager invokes the Lambda: new password for the inactive user, connection test, `AWSCURRENT` moves, the old version becomes `AWSPREVIOUS`.
3. **Within 15 minutes.** External Secrets syncs, Reloader rolls the pods, as described above.
4. **Day 0, post-check.** Rollout complete; all sessions belong to the new user.
5. **Days 1 to 29.** Nothing. The previous user stays valid as the rollback path.

## What I check before the old credential stops working

The old credential stops working at the *next* rotation. These must hold before it, and an alert fires if one does not hold 24 hours after a rotation:

| Check | How | Expected |
|-------|-----|----------|
| No session of the previous user | `SELECT usename, count(*) FROM pg_stat_activity WHERE usename LIKE 'orders_app%' GROUP BY 1;` | Only the current user, about 60 rows. Zero for the other. |
| Every pod started after the rotation | Compare pod start times (`kubectl -n orders get pods -l app=orders-api`) with `LastChangedDate` of the secret. | All pods are newer. |
| Sync is healthy | `kubectl -n orders get externalsecret orders-api-env` | `Ready=True`, refresh time later than the rotation. |
| Rollout finished | `kubectl -n orders rollout status deploy/orders-api` | 3/3 updated and available. |
| No login failures | PostgreSQL log (`password authentication failed`); application 5xx rate. | None; unchanged. |
| Rotation itself succeeded | `describe-secret`: no version left in `AWSPENDING`; Lambda errors metric. | Clean. |

If any check fails, **cancel the next rotation** (`aws secretsmanager cancel-rotate-secret`) and fix the cause first. With both logins still valid, this is never urgent.

## Rollback of a rotation

- **New pods do not become ready.** Nothing to do for availability: old pods serve. Move `AWSCURRENT` back to the previous version with `aws secretsmanager update-secret-version-stage`. This works here because the previous user's password was not changed. External Secrets syncs and the Deployment returns to the previous login.
- **Rotation Lambda fails halfway.** `AWSCURRENT` did not move, pods are unaffected. Fix the cause and rotate again.
- **External Secrets is down.** The Kubernetes Secret is kept (`deletionPolicy: Retain`), and the login in it is valid until the next rotation. Alert on `Ready=False`.

## Limits

- The window is one rotation interval. Do not start two manual rotations before the pods have rolled; step M6 has that check for this reason.
- The real fix is in the app: re-read the login and retry once on an authentication failure. Then no restart is needed. That is a request to the orders team, not a precondition.
