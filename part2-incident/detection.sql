-- Detection: service user svc-report-export used from anywhere except the job's NAT IP.
--
-- Why this rule: the key has exactly one legitimate caller (report-exporter on the VM,
-- public egress 192.0.2.200). Any other source IP is a stolen credential by definition.
-- It matches on the user name, not the key ID, so it also catches keys the attacker
-- creates for the same user (this happened at 2026-07-07T09:25:24Z).
--
-- Target: Athena, standard CloudTrail table (lower-case columns, useridentity is a struct).
-- Run as a scheduled query every 5 minutes; any returned row pages on-call.
-- Table name `cloudtrail_logs` is a placeholder for the real table.
--
-- Field mapping to the export in cloudtrail.jsonl:
--   useridentity.type      = .userIdentity.type
--   useridentity.username  = .userIdentity.userName
--   sourceipaddress        = .sourceIPAddress
--
-- Tested against cloudtrail.jsonl with the equivalent jq filter (see INCIDENT.md, Q9/Q10):
--   fires on 22 of 40 events, first at 2026-07-07T09:19:44Z (7 min 41 s after the push),
--   fires on 0 of the 18 report-exporter events.
-- This SQL itself was not executed: no Athena in the exercise environment.

SELECT
    eventtime,
    eventsource,
    eventname,
    awsregion,
    sourceipaddress,
    useragent,
    useridentity.accesskeyid AS access_key_id,
    errorcode
FROM cloudtrail_logs
WHERE useridentity.type = 'IAMUser'
  AND useridentity.username = 'svc-report-export'
  AND sourceipaddress <> '192.0.2.200'
  AND from_iso8601_timestamp(eventtime) >= current_timestamp - interval '10' minute
ORDER BY eventtime;

-- False positives:
--   1. The job's egress changes (new NAT IP, move to an S3 VPC endpoint, where
--      sourceipaddress becomes a private IP). Update the IP in the same change.
--   2. An engineer runs the job's key from a laptop. That is a policy breach, so the alert is wanted.
--
-- After the job moves to an instance role (INCIDENT.md, step 5) this user no longer exists.
-- Keep the same idea for the role: useridentity.type = 'AssumedRole',
-- useridentity.sessioncontext.sessionissuer.username = '<role name>', same IP condition.
