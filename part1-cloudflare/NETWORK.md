# Part 1, task 5: network path

## Ways to reach the origins without Cloudflare today

1. **The ALB's AWS hostname.** Security group `alb-public` allows 443 from `0.0.0.0/0` (`alb-sg.tf`). This reaches the API and `admin-tool` with no WAF and no rate limit.
2. **The blog VM's public IP `198.51.100.40`** on 80 and 443 from anywhere. The webshell found in the logs can be used this way and the block rule will never see it.
3. **SSH on the blog VM** from anywhere.
4. **QA builds of the mobile app** call the ALB directly by design.
5. **Discovery is easy.** The ALB serves the `*.learnapp.example` certificate to any client, so certificate scanners map its addresses to the domain. The blog IP is in DNS history.
6. **Through Cloudflare but past the WAF.** "Skip WAF for API" disabled the managed rules for all API traffic. That is a bypass even though the request used the front door.

## Other things I would not accept

- SSL mode **Full**, not Full (strict): Cloudflare accepts any certificate from the origin, so the link can be intercepted.
- `admin-tool` is on the public internet with local accounts and no MFA, on the same ALB as customer traffic.
- The blog is one VM with plugins patched "now and then", plain HTTP open, and unrestricted outbound traffic. That outbound path is how the webshell delivers what it steals.
- WAF rule 1 trusts the office IP range for `wp-admin`. An IP address is not an identity.
- Both security groups allow all outbound traffic.

## Target design

```mermaid
flowchart LR
  subgraph Internet
    C[Customers: apps and web]
    S[Staff: office or home]
    V[Blog visitors]
    X[Anyone else, direct to origin]
  end

  subgraph CF[Cloudflare: trust boundary 1]
    WAF[WAF, rate limits, Full strict TLS]
    ACC[Access: Google Workspace SSO and MFA]
    T1[Tunnel: wp-blog]
    T2[Tunnel: admin-tool]
  end

  subgraph AWS[AWS VPC: trust boundary 2]
    ALB[Public ALB<br/>SG: 443 from Cloudflare ranges only<br/>mTLS: Cloudflare client certificate]
    ING[ingress-nginx, API pods]
    CD2[cloudflared x2 in EKS]
    ADM[admin-tool, cluster-internal service]
    BLOG[Blog VM, no inbound rules<br/>cloudflared runs on the VM]
  end

  C --> WAF --> ALB --> ING
  V --> WAF --> T1
  T1 -->|tunnel opened outbound by the VM| BLOG
  S --> ACC --> T2
  T2 -->|tunnel opened outbound by the cluster| CD2 --> ADM
  X -.->|refused by security group and mTLS| ALB
  X -.->|refused, no inbound rule| BLOG
```

| Path | Today | Target |
|---|---|---|
| Public (API) | Cloudflare, then an ALB open to the world | Same ALB. Security group allows only Cloudflare's published ranges. The ALB listener verifies Cloudflare's client certificate (Authenticated Origin Pulls with a certificate uploaded for this zone). SSL mode Full (strict). The listener's default action returns 404 for unknown hostnames. |
| Staff and admin | Public ALB, local login form | Cloudflare Access with Google Workspace sign-in and MFA, then a tunnel to a cluster-internal service. `admin-tool` is removed from the public ALB. Its own login stays as a second check. |
| Blog | Public IP, 80, 443 and 22 open | Cloudflare Tunnel from the VM. No inbound rule, no SSH; shell access through SSM Session Manager, logged. `wp-login.php` stays behind a managed challenge now and moves behind Access once the agency has identities. |
| QA builds | Direct to the ALB | A proxied hostname like every other client. A time-boxed `qa_direct_cidrs` rule covers the transition. |

## How origins accept only Cloudflare, and why

**Chosen for the API: IP allowlist plus mutual TLS on the existing ALB.**

- The allowlist alone is not enough. Cloudflare's ranges are shared by every Cloudflare customer, so anyone can point their own zone at our ALB and arrive from an allowed address with their own (empty) WAF. The client certificate uploaded for our zone closes that: only our zone can present it.
- It changes nothing in the request path. No new component carries customer traffic, and the rollback is one security group rule.
- Cost: the IP list must be kept current (a scheduled check against the published list), and the ALB needs a trust store.

**Rejected for the API: Cloudflare Tunnel for everything.**

- Stronger in one respect: the ALB would have no public address at all, and there is no IP list to maintain.
- But it puts `cloudflared` in the path of every customer request. Three engineers would then own a new availability dependency, its capacity and its upgrades, for the highest-volume path. A tunnel outage would be a full outage.
- I use tunnels where volume is low and the gain is highest: the blog (it removes every inbound rule from the least trusted host) and admin (it removes admin from the public ALB).

**Also rejected: a shared secret header checked by the ALB.** It is a static secret that appears in logs and has to be rotated by hand.

**Two tunnels, not one.** The blog VM holds its tunnel credential. If the blog is compromised again, that credential must not be able to register a connector that receives admin traffic.

## Terraform

- `network/alb-sg.tf`: prefix lists for Cloudflare IPv4 and IPv6, ALB ingress limited to them, optional temporary QA rule, blog VM with no ingress and narrow egress, ALB egress limited to the VPC.
- `network/cloudflare.tf`: Full (strict), Authenticated Origin Pulls, two tunnels with their DNS records, the Access application and policy for admin.

Not in Terraform here, with reasons: the ALB listener's mutual TLS settings (the listener is created by the load balancer controller from the Ingress, which is not in the package), and the upload of the zone client certificate (kept out of Terraform so that its private key is not written to state).

Assumptions: the VPC range is `10.0.0.0/16`; `admin-tool` listens on a cluster service at port 8080; the ACM certificate on the ALB is valid for the hostnames, so Full (strict) works without an origin change.
