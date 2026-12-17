# Part 2: leaked access key for `svc-report-export`

Evidence: `cloudtrail.jsonl` (40 events). Records have no `eventID`, so I cite file line (L) and `eventTime`. Times are UTC. `Qn` = query in the Queries block.

**K1** = leaked key `AKIAIOSFODNN7EXAMPLE`. **K2** = attacker-created key `AKIAI44QH8DHBEXAMPLE`.

## 1. Scope

- **Personal data was taken.** Four full user exports (6-9 Jul, 193,362,450 bytes, Q5) were downloaded from `learnapp-user-exports`.
- **The attacker created a second key, K2** (L26, 7 Jul 09:25:24) and uses it to fetch each new export about an hour after the job writes it. Deleting only K1 does not stop this.
- First hostile call came 7 min 41 s after the push (L13). Nothing from outside the NAT before the push (Q7).
- The attacker wrote, overwrote and deleted nothing: the only successful non-read call from outside the NAT is `CreateAccessKey` (Q4), and all 12 `PutObject` events are the job's (Q6).
- All 8 escalation and abuse attempts failed (Q3).

| Time (UTC) | Lines | Source IP, client | Key | Action | Result |
|---|---|---|---|---|---|
| 4-9 Jul, 02:00-02:07 daily | L1-12, 31-33, 37-39 | 192.0.2.200, `aws-sdk-go-v2 ... app/report-exporter#2.3.1` | K1 | `ListObjects` reports, `PutObject` report, `PutObject` user export | OK, 18 events, **legitimate** |
| 7 Jul 09:12:03 | diff | | | Key pushed to public repo | |
| 7 Jul 09:19:44-09:21:22 | L13, 15, 17, 18 | 198.51.100.23, `aws-cli ... kali.2024` | K1 | `GetCallerIdentity`, `GetUser`, `ListAccessKeys`, `ListBuckets` | OK |
| 7 Jul 09:20:24, 09:20:45 | L14, 16 | same | K1 | `ListUsers`, `ListAttachedUserPolicies` | AccessDenied |
| 7 Jul 09:21:54-09:22:22 | L19-21 | same | K1 | `DescribeRegions`; `RunInstances` 4 x p3.2xlarge, us-east-1 and eu-west-1 | UnauthorizedOperation |
| 7 Jul 09:23:34-09:24:44 | L22-25 | same | K1 | List `exports/`; `GetObject` exports of 6 and 7 Jul; list `reports/` | OK |
| 7 Jul 09:25:24 | L26 | same | K1 | `CreateAccessKey`, response contains K2 | OK |
| 7 Jul 09:25:56-09:26:25 | L27-29 | same | K1 | `AttachUserPolicy` AdministratorAccess; `CreateUser` support-backup; `PutBucketPolicy` on user-exports | AccessDenied |
| 7 Jul 09:35:02 | L30 | 203.0.113.99, Boto3 | K1 | `GetCallerIdentity` | OK |
| 8 Jul 03:10:05-03:10:34 | L34-36 | 203.0.113.201, Boto3 | K2 | `GetCallerIdentity`, list `exports/`, `GetObject` export of 8 Jul | OK |
| 9 Jul 03:12:41 | L40 | 203.0.113.201, Boto3 | K2 | `GetObject` export of 9 Jul, no listing first | OK |

**Legitimate vs attacker.** The job is one fixed pattern: source 192.0.2.200, the `report-exporter` user agent, 02:00-02:07 only, three S3 calls, no errors, never `GetObject`, never IAM, STS or EC2 (Q1, Q2). The other 22 events differ on every point. The 8 and 9 Jul job runs match the pre-leak runs exactly, so I found no disguised attacker activity inside the job's pattern.

**Odd findings and decisions**

- L30 is one identity check from a third IP with a differently formatted Boto3 user agent. Possibly a second party, possibly the intern. Decision: treat as hostile, ask the intern.
- The commit message says "run report locally" but the log has no local run. How the file left the VM is open.
- The attacker listed `reports/` (L25) but never read a report object (Q5).

**Remaining risk**

- K1 and K2 are both active as far as the export shows. Next expected fetch: 10 Jul about 03:10.
- The attacker holds `UpdateAccessKey` and `DeleteAccessKey` on this user: they can re-enable a key we disable, or delete K1 and break the job.
- The downloaded data cannot be recalled. 72-hour GDPR and UK GDPR clock ends 12 Jul 06:00.
- No STS token calls except `GetCallerIdentity` (Q8), so no temporary credentials outlive the keys.
- Not visible in this export: other principals, forks of the repo, user counts per export.

## 2. Containment and rotation plan

Now: 9 Jul 06:00. Next job run: 10 Jul 02:00. Steps 1-4 within the hour, 5-7 by 18:00.

1. **Preserve evidence.** Copy CloudTrail for this user and the three IPs (all regions) to a restricted bucket. Save `list-access-keys`, last-used data for K1 and K2, the user's policies and `list-object-versions` for both buckets.
2. **Cut attacker access. Access is cut here for everyone except the job.** An admin attaches an inline deny policy to the user: deny `iam:*`; deny `*` when `aws:SourceIp` is not `192.0.2.200/32` and `aws:ViaAWSService` is false.
   Check before: all 18 job calls come from that IP (Q2). Check after: K1 from another network is denied, a list call from the VM works.
   Why first: the attacker can undo a deactivation of K2 by using K1. This also blocks presigned URLs.
3. **Deactivate K2** (`UpdateAccessKey` Inactive, no delete yet). Check before: K2 is never used from the NAT (Q11).
4. **Check for other footholds and tampering.** Only K1 and K2 exist (IAM limit is two per user); no user `support-backup`; no p3 instances; bucket policies unchanged; account-wide search for the three IPs and both keys; object versions for 7-9 Jul match the job's writes.
5. **Build the replacement.** IAM role and instance profile for the VM, IMDSv2 required. Policy: `s3:ListBucket` on `learnapp-reports-prod` limited to `reports/`; `s3:PutObject` on `reports/*` and `exports/*`. No `s3:GetObject` (the job never calls it, Q2), no `s3:ListAllMyBuckets`, no `iam:*`.
6. **Move the job.** Attach the profile, remove the key from the job's config (a static key in config wins over the role), run the job once by hand. Check: CloudTrail shows the three job calls with `userIdentity.type` = `AssumedRole`, no errors.
7. **Deactivate K1. The leaked key is dead here.** Check before: step 6 passed and K1 has not been used since the switch. If step 6 slips past 02:00, leave K1 active one more night; step 2 already blocks the attacker.
8. **Watch the 10 Jul 02:00 run** and confirm to Finance and CS. Expect denied calls from 203.0.113.201 near 03:10.
9. **Delete credentials.** After one clean nightly run: delete K1, K2, then the IAM user and its policy. Check before: step 1 evidence is stored and neither key was used from the NAT since step 6. End state: no long-lived key for this job.
10. **Harden.** Bucket policies allow only the job role and named readers, deny non-TLS; versioning on; expiry for old user exports. The statement is called `SelfManageKeysCompanyBaseline`: find and remove it on every other service user.
11. **Repository and alerting.** Delete `local.env`, add it to `.gitignore`, scan history for other secrets, enable push protection. History rewrite is not the fix, because the commit is in clones and forks; deleting the key is. Route secret-scanning alerts to on-call with a named owner and send a test alert.

## 3. Detection

Rule in `detection.sql`: any call by `svc-report-export` from a source IP other than 192.0.2.200.

Tested with the jq equivalent (Q9, Q10): fires on 22 of 40 events, first at 2026-07-07T09:19:44Z (L13), before the first download (L23, 09:24:06) and before K2 existed. Fires on 0 of the 18 job events. It matches on user name, so K2 is covered. The Athena SQL itself was not run.

False positives: the job's egress IP changes or it moves to a VPC endpoint (update the rule in the same change). An engineer using the key from a laptop also fires, and should.

## 4. Update to manager

1. On 7 Jul a developer published the password of our nightly report job in a public code repository; the warning email went to an unread mailbox, so we found out on 9 Jul at 06:00 UTC.
2. Within eight minutes a stranger used it to download our daily user list (name, email, country, subscription status) and has taken four daily copies; they changed nothing and their attempts to get more access failed.
3. Done: we know from the logs what was taken and how; blocking the stranger without stopping the job is the first step and takes under an hour.
4. Pending today: move the job to a safer login method before tonight's 02:00 run, then delete the old password; I will confirm tomorrow morning that reports arrived.
5. To inform: the DPO and Legal now (EU and UK rules give 72 hours, until 12 Jul 06:00 UTC, to decide on reporting to regulators); the two enterprise customers if their users are in the list; Finance and Customer Success if tonight's reports are at risk.

## Queries

Run from the package folder; `F=cloudtrail.jsonl`.

```sh
# Q1 who used which key from where -> 18 / 17 / 4 / 1 events
jq -r '[.sourceIPAddress,.userIdentity.accessKeyId,(.userAgent|split(" ")[0])]|@tsv' $F | sort | uniq -c
# Q2 shape of NAT traffic -> 6 ListObjects reports, 6 PutObject reports, 6 PutObject exports, all hour 02, all ok
jq -r 'select(.sourceIPAddress=="192.0.2.200")|[.eventName,.requestParameters.bucketName,.eventTime[11:13],(.userAgent|split(" ")[-1]),(.errorCode//"ok")]|@tsv' $F | sort | uniq -c
# Q3 outcomes outside the NAT -> 14 ok, 5 AccessDenied, 3 Client.UnauthorizedOperation
jq -r 'select(.sourceIPAddress!="192.0.2.200")|(.errorCode//"ok")' $F | sort | uniq -c
# Q4 successful non-read calls outside the NAT -> 1 row: 2026-07-07T09:25:24Z CreateAccessKey
jq -r 'select(.sourceIPAddress!="192.0.2.200" and .readOnly==false and .errorCode==null)|[.eventTime,.eventName]|@tsv' $F
# Q5 objects read -> 4 rows, all learnapp-user-exports; bytes sum 193362450
jq -r 'select(.eventName=="GetObject")|[.eventTime,.sourceIPAddress,.requestParameters.bucketName,.requestParameters.key,.additionalEventData.bytesTransferredOut]|@tsv' $F
# Q6 writes and deletes -> 12 PutObject from 192.0.2.200 ok; 1 PutBucketPolicy from 198.51.100.23 AccessDenied
jq -r 'select(.eventName|test("Put|Delete"))|[.eventName,.sourceIPAddress,(.errorCode//"ok")]|@tsv' $F | sort | uniq -c
# Q7 non-NAT events before the push -> 0
jq -r 'select(.eventTime<"2026-07-07T09:12:03Z" and .sourceIPAddress!="192.0.2.200")|.eventTime' $F | wc -l
# Q8 IAM and STS calls -> 3 GetCallerIdentity ok, GetUser ok, ListAccessKeys ok, CreateAccessKey ok, 4 denied
jq -r 'select(.eventSource|test("sts|iam"))|[.eventName,(.errorCode//"ok")]|@tsv' $F | sort | uniq -c
# Q9 detection rule -> 22 rows, first 2026-07-07T09:19:44Z
jq -r 'select(.userIdentity.type=="IAMUser" and .userIdentity.userName=="svc-report-export" and .sourceIPAddress!="192.0.2.200")|.eventTime' $F | sort | sed -n '1p;$='
# Q10 detection rule on job events -> 0
jq -r 'select(.userIdentity.userName=="svc-report-export" and .sourceIPAddress!="192.0.2.200" and (.userAgent|contains("app/report-exporter")))|.eventTime' $F | wc -l
# Q11 K2 used from the NAT -> 0
jq -r 'select(.userIdentity.accessKeyId=="AKIAI44QH8DHBEXAMPLE" and .sourceIPAddress=="192.0.2.200")|.eventTime' $F | wc -l
```
