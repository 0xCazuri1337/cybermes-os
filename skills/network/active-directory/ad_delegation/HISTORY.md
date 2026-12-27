# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 26 (supported 26), FP rules 9, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 105 diff lines
- items: 26 (supported 26), FP rules 9, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -2,7 +2,7 @@
 id: "ad_delegation-hunting"
 name: "Kerberos Delegation Abuse"
 class_id: "ad_delegation"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Kerberos Delegation Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -168,3 +168,93 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/ad_delegation/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
+
+
+## Purpose & Scope
+
+Hunting skill for **Kerberos Delegation Abuse** (class `ad_delegation`, surface `ad`, CWE CWE-863, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 26 curated items (26 supported), 9 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- Anomalous delegation shows up as a service requesting tickets for many distinct users to the same back-end service in a short window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the ticket volume matches the service's documented user traffic and every forwarded identity corresponds to a real session; then the pattern is ordinary delegation, not abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+
+
+## Prerequisites & Inputs
+
+- A Kerberos ticket in a log proves delegation only after the issuing account is shown to be configured for delegation, because ordinary service tickets carry no forwarding rights.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the account has no delegation configured; then the tickets are ordinary service tickets and the delegation claim must be withdrawn.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The constrained-delegation finding fails when the intended service's SPN is absent from msDS-AllowedToDelegateTo, or when the ticket request succeeds only for a different SPN than the one recorded as the target.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
+- Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- Constrained delegation restricts the services a server may act for, so a compromised front-end service inherits access to every resource service it is allowed to delegate to.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service has no constrained delegation configured or the allowed-services list is empty; then the service forwards no credentials and no delegation path exists.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- In modern Windows Server the back-end service administrator controls which front-end services may delegate to their service, so a compromised service-admin account can widen the delegation list.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service-admin right is held only by a trusted administrator or the allowed list cannot be modified by the test account; then the control point is not reachable and no widening occurs.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
+
+
+## Validation & False-Positive Rejection
+
+- A delegation validation requires the back-end service to actually accept a delegated request, because a ticket the back end refuses forwards nothing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the back end refuses the delegated request with the same status as a direct request; then no credentials were forwarded to the resource.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A service with a SPN proves delegation abuse** — killed by: the service had no delegation configured and forwarded no credentials, so its SPN alone enabled no delegation
+- **Kerberos tickets in a log prove unconstrained delegation** — killed by: the tickets were ordinary service tickets and no account was configured for unconstrained delegation, so no delegation occurred
+- **A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.** — killed by: Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
+- **Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.** — killed by: Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
+- **A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.** — killed by: Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-863
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```

## 2026-12-27 12:28 — 20 diff lines
- items: 26 (supported 26), FP rules 9, chains 3, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 26 items, 26 supported, 9 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 9 FP rules, 3 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -172,7 +172,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **Kerberos Delegation Abuse** (class `ad_delegation`, surface `ad`, CWE CWE-863, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 26 curated items (26 supported), 9 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **Kerberos Delegation Abuse** (class `ad_delegation`, surface `ad`, CWE CWE-863, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 26 curated items (26 supported), 9 false-positive rules, 3 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
```
