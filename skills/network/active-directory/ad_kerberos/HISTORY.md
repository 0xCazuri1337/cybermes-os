# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 107 diff lines
- items: 29 (supported 29), FP rules 8, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -2,7 +2,7 @@
 id: "ad_kerberos-hunting"
 name: "Kerberos Authentication Weaknesses"
 class_id: "ad_kerberos"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Kerberos Authentication Weaknesses in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -167,3 +167,95 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/ad_kerberos/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
+
+
+## Purpose & Scope
+
+Hunting skill for **Kerberos Authentication Weaknesses** (class `ad_kerberos`, surface `ad`, CWE CWE-287, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 29 curated items (29 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- A single host receiving TGS-REP responses for numerous unique SPNs inside a short window is an early observable for Kerberoasting but is identical to legitimate service-ticket traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the unique SPNs in the window resolve to a single known management or monitoring principal that is documented to service that SPN set on a schedule, then the fan-out is the agent's normal behaviour and the Kerberoasting hypothesis for that host is invalidated.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+
+## Prerequisites & Inputs
+
+Target access, scope confirmation and credentials as required by the engagement. Record every input in the evidence bundle before testing.
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A Kerberos service ticket whose SPN is issued to an account with no interactive login (a service principal) is an offline password-cracking oracle when the KDC still protects it with RC4, because the ticket's encrypted part is keyed on the account password hash.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the KDC refuses to issue service tickets to requesting users' RC4 (etype 23 is globally disabled), or every crackable ticket offline fails to recover the account password, then this class is not exploitable in this environment and the finding is a false positive.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
+- A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If enumeration returns no accounts with preauthentication disabled, or an AS-REQ without an encrypted timestamp is rejected with KDC_ERR_PREAUTH_REQUIRED for every account tested, then no AS-REP material exists and the attack has no precondition.
+  - Sources: <https://attack.mitre.org/techniques/T1558/004/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- An AD account with a service principal name set is requestable by any authenticated domain principal, and the returned ticket is encrypted with the account's own long-term key, so the SPN inventory is the precondition that makes offline key recovery a single request away.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain enforces AES-only service tickets and the SPNs are all AES with long keys, or if no low-privilege principal holds a TGT at all, the request fails or the returned ticket is not crackable with the assumed key material, and the technique has no entry point.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
+- In June 2022 I found an interesting issue number 2310 with the handling of RC4 encryption that allowed you to authenticate as another user if you could either interpose on the Kerberos network traffic to and from the KDC or directly if the user was configured to disable typical pre-authentication requirements.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the KDC negotiates AES instead of RC4 and rejects the downgraded encryption type, or when network capture shows the AS-REQ/REP exchange completes with AES keys only. Settle it by capturing Kerberos traffic and checking the encryption types on the TKT; if no RC4 downgrade occurs and authentication as another user fails despite interposition, the RC4 issue is not present.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
+- Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
+- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when Kerberos messages are shown not to authenticate users or provide service access, for example when the KDC does not issue TGT/TGS tickets and services do not accept Kerberos credentials. Settle it by observing a Kerberos AS-REQ/TGS-REQ exchange and the service ticket presentation; if no ticket is issued or accepted, the described behaviour does not occur.
+  - Sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/> · <https://hackertarget.com/ssh-examples-tunnels/>
+- Pass-the-Ticket (PtT) - Kerberos Ticket Reuse: Injecting stolen Kerberos TGT/TGS tickets into current session for authentication as another user.  _(merged 1 duplicate row(s))_
+  - Sources: <https://adsecurity.org/?p=1640> · <https://github.com/GhostPack/Rubeus> · <local://tool_output>
+- Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
+  - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack...  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+
+
+## Validation & False-Positive Rejection
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **Host is Kerberoasting: one client requested TGS tickets for many SPNs in a short window** — killed by: the excess was entirely system SPNs, which exist in nearly every corporate environment regardless of adversary activity; the corrected unique non-system SPN count sat below threshold across a full business cycle
+- **Kerberos tickets on the network prove Kerberos relay is possible** — killed by: the target rejected relayed tickets and required fresh authentication, so the presence of tickets did not make relay possible
+- **A service with a SPN proves Kerberoasting will succeed** — killed by: the service ticket was rejected for offline cracking policy and the account used a long random password, so no usable ticket was obtained
+- **A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.** — killed by: Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
+- **The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.** — killed by: Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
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
+- CWE: CWE-287
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```

## 2026-12-27 12:28 — 20 diff lines
- items: 29 (supported 29), FP rules 8, chains 3, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 29 items, 29 supported, 8 FP rules, 1 chains
+> evidence: 29 items, 29 supported, 8 FP rules, 3 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -171,7 +171,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **Kerberos Authentication Weaknesses** (class `ad_kerberos`, surface `ad`, CWE CWE-287, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 29 curated items (29 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **Kerberos Authentication Weaknesses** (class `ad_kerberos`, surface `ad`, CWE CWE-287, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 29 curated items (29 supported), 8 false-positive rules, 3 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
```
