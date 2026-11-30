# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 12 (supported 12), FP rules 3, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 12 (supported 12), FP rules 3, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -67,4 +67,4 @@
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
 
 ---
-Full class document: `domains/network/active-directory/ad_delegation/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
+Full class document: `domains/network/active-directory/ad_delegation/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
```

## 2026-10-02 19:37 — 37 diff lines
- items: 12 (supported 8), FP rules 3, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 12 items, 12 supported, 3 FP rules, 1 chains
+> evidence: 12 items, 8 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -26,13 +26,13 @@
 
 ## Techniques (what to change)
 
-- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.
+- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://horizon3.ai/ad-tripwires/>
-- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.
+- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://horizon3.ai/ad-tripwires/>
-- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.
+- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://horizon3.ai/ad-tripwires/>
 - Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.
@@ -59,7 +59,7 @@
 - A user or computer account trusted for Kerberos constrained delegation lets its holder impersonate any domain user, including an administrator, and authenticate to the specific service that account is trusted to delegate to.
   - **Disproof:** Refuted if no compromised principal holds msDS-AllowedToDelegateTo, or if the KDC enforces the bronze-bit mitigation so that S4U delegation cannot produce a service ticket for a transition that did not authenticate interactively.
   - Sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation.md>
-- When a write-capable principal can set msDS-AllowedToDelegateTo on a host or service account, the attacker can request a service ticket for any principal to the listed SPN and present it to that resource, so the delegated hop ends in code execution as SYSTEM on the resource server rather than as the original low-privilege identity.
+- When a write-capable principal can set msDS-AllowedToDelegateTo on a host or service account, the attacker can request a service ticket for any principal to the listed SPN and present it to that resource, so the delegated hop ends in code execution as SYSTEM on the resource server rather than as the original low-privilege identity. _(unverified)_
   - **Disproof:** A KDC that refuses the s4u TGS-REQ for a target outside the delegating account's own SPN list, or a resource service that rejects a ticket without EPA/channel binding, breaks this segment; so does a directory where no principal other than domain admins can write msDS-AllowedToDelegateTo.
   - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
 - When an account is trusted for unconstrained delegation, every subsequent interactive logon to it causes the domain controller to hand a decryptable copy of that user's credentials to the host, so compromising the host hands the next link the credential of whoever logs on next, not just the current session.
```

## 2026-10-03 01:46 — 51 diff lines
- items: 13 (supported 8), FP rules 3, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 12 items, 8 supported, 3 FP rules, 1 chains
+> evidence: 13 items, 8 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -20,21 +20,21 @@
 
 ## Prerequisites (do not start without these)
 
-- Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.
+- Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it. _(unverified)_
   - **Disproof:** If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
 ## Techniques (what to change)
 
 - We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://horizon3.ai/ad-tripwires/>
+  - Sources: <https://horizon3.ai/ad-tripwires/>
 - As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://horizon3.ai/ad-tripwires/>
+  - Sources: <https://horizon3.ai/ad-tripwires/>
 - The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://horizon3.ai/ad-tripwires/>
+  - Sources: <https://horizon3.ai/ad-tripwires/>
 - Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.
   - **Disproof:** If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
@@ -50,6 +50,12 @@
 - A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.
   - **Disproof:** Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
   - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
+  - Sources: <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
 
 ## Chaining opportunities
 
```

## 2026-10-04 00:43 — 100 diff lines
- items: 13 (supported 8), FP rules 3, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -20,57 +20,72 @@
 
 ## Prerequisites (do not start without these)
 
-- Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it. _(unverified)_
+- Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
 ## Techniques (what to change)
 
-- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary. _(unverified)_
+- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
+  - Sources: <https://horizon3.ai/ad-tripwires/>
+- Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
+  - Sources: <https://horizon3.ai/ad-tripwires/>
+- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
   - Sources: <https://horizon3.ai/ad-tripwires/>
-- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
-  - Sources: <https://horizon3.ai/ad-tripwires/>
-- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
-  - Sources: <https://horizon3.ai/ad-tripwires/>
-- Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.
-  - **Disproof:** If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
-  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## False-positive rules (when to reject it)
 
-- TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.
+- A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/>
+- Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
+  - Sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.  _(merged 1 duplicate row(s))_
   - **Disproof:** TrustedForDelegation is true on a workstation, a jump host, or any host with no back-end service, so a user's TGT is cached on a machine an operator logs into interactively, or the configured delegation is unconstrained rather than limited to a named target SPN.
   - Sources: <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
-- Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.
-  - **Disproof:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
-  - Sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.
-  - **Disproof:** Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
-  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.
+- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
   - Sources: <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
 
 ## Chaining opportunities
 
-- An unconstrained-delegation host that a domain controller authenticates to exposes the controller's own TGT, which converts a single host foothold into a DCSync-capable impersonation of a tier-0 principal and therefore full domain compromise.
+- A user or computer account trusted for Kerberos constrained delegation lets its holder impersonate any domain user, including an administrator, and authenticate to the specific service that account is trusted to delegate to.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if no compromised principal holds msDS-AllowedToDelegateTo, or if the KDC enforces the bronze-bit mitigation so that S4U delegation cannot produce a service ticket for a transition that did not authenticate interactively.
+  - Sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation.md>
+- An unconstrained-delegation host that a domain controller authenticates to exposes the controller's own TGT, which converts a single host foothold into a DCSync-capable impersonation of a tier-0 principal and therefore full domain compromise.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the domain has removed unconstrained delegation from all computer and user objects, or if the coercion target runs no print server and cannot be made to issue an outbound authentication to an attacker-chosen host; the lab result depends on both.
   - Sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
-- A user or computer account trusted for Kerberos constrained delegation lets its holder impersonate any domain user, including an administrator, and authenticate to the specific service that account is trusted to delegate to.
-  - **Disproof:** Refuted if no compromised principal holds msDS-AllowedToDelegateTo, or if the KDC enforces the bronze-bit mitigation so that S4U delegation cannot produce a service ticket for a transition that did not authenticate interactively.
-  - Sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation.md>
-- When a write-capable principal can set msDS-AllowedToDelegateTo on a host or service account, the attacker can request a service ticket for any principal to the listed SPN and present it to that resource, so the delegated hop ends in code execution as SYSTEM on the resource server rather than as the original low-privilege identity. _(unverified)_
+- When a write-capable principal can set msDS-AllowedToDelegateTo on a host or service account, the attacker can request a service ticket for any principal to the listed SPN and present it to that resource, so the delegated hop ends in code execution as SYSTEM on the resource server rather than as the original low-privilege identity.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** A KDC that refuses the s4u TGS-REQ for a target outside the delegating account's own SPN list, or a resource service that rejects a ticket without EPA/channel binding, breaks this segment; so does a directory where no principal other than domain admins can write msDS-AllowedToDelegateTo.
   - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
-- When an account is trusted for unconstrained delegation, every subsequent interactive logon to it causes the domain controller to hand a decryptable copy of that user's credentials to the host, so compromising the host hands the next link the credential of whoever logs on next, not just the current session.
+- When an account is trusted for unconstrained delegation, every subsequent interactive logon to it causes the domain controller to hand a decryptable copy of that user's credentials to the host, so compromising the host hands the next link the credential of whoever logs on next, not just the current session.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain controller only sends forwardable TGTs (modern protocol transition, gMSA, or 'do not trust for delegation' state) rather than decryptable credentials, or if no interactive logon by a privileged user is ever observed against that host, the handoff never occurs and the chain stops.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/ad_delegation/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 13 (supported 8), FP rules 3, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -89,6 +89,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/ad_delegation/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-28 14:39 — 45 diff lines
- items: 12 (supported 10), FP rules 3, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 13 items, 8 supported, 3 FP rules, 1 chains
+> evidence: 12 items, 10 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -20,24 +20,24 @@
 
 ## Prerequisites (do not start without these)
 
+- Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The constrained-delegation finding fails when the intended service's SPN is absent from msDS-AllowedToDelegateTo, or when the ticket request succeeds only for a different SPN than the one recorded as the target.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks>
 
 ## Techniques (what to change)
 
-- As penetration testers, understanding the nuances of these trust relationships enables us to identify and exploit weaknesses that adversaries may leverage to compromise network integrity.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As penetration testers, understanding the nuances of these trust relationships enables us ".
-  - Sources: <https://horizon3.ai/ad-tripwires/>
 - Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
-  - Sources: <https://horizon3.ai/ad-tripwires/>
-- We will cover enumerating and mapping trust relationships, exploitation of intra-forest trusts and various attacks that can be performed between forests, dispelling the notion that the forest is the security boundary.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover enumerating and mapping trust relationships, exploitation of intra-forest tr".
-  - Sources: <https://horizon3.ai/ad-tripwires/>
+
+## Tests
+
+- Unconstrained delegation is not proven by the TrustedForDelegation flag; it is proven by coercing a domain controller to authenticate to the host and observing a TGT for the controller in the host's credential cache.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The delegation finding fails when the host has the TrustedForDelegation flag but no domain controller authenticated to it, or when the cache contains only the host's own TGT and no controller TGT.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-31 06:41 — 36 diff lines
- items: 12 (supported 7), FP rules 2, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 12 items, 10 supported, 3 FP rules, 1 chains
+> evidence: 12 items, 7 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -20,7 +20,7 @@
 
 ## Prerequisites (do not start without these)
 
-- Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.  _(merged 1 duplicate row(s))_
+- Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The constrained-delegation finding fails when the intended service's SPN is absent from msDS-AllowedToDelegateTo, or when the ticket request succeeds only for a different SPN than the one recorded as the target.
   - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.  _(merged 1 duplicate row(s))_ _(unverified)_
@@ -47,13 +47,13 @@
 - Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
   - Sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.  _(merged 1 duplicate row(s))_
+- TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** TrustedForDelegation is true on a workstation, a jump host, or any host with no back-end service, so a user's TGT is cached on a machine an operator logs into interactively, or the configured delegation is unconstrained rather than limited to a named target SPN.
   - Sources: <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
   - Sources: <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 7), FP rules 2, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -88,7 +88,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/ad_delegation/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
+Full class document: `skills/network/active-directory/ad_delegation/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_delegation`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 7), FP rules 2, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -5,7 +5,8 @@
 
 # Kerberos Delegation Abuse — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 27 diff lines
- items: 12 (supported 7), FP rules 4, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 12 items, 7 supported, 2 FP rules, 1 chains
+> evidence: 12 items, 7 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -52,6 +52,15 @@
   - **Disproof:** If the domain controller only sends forwardable TGTs (modern protocol transition, gMSA, or 'do not trust for delegation' state) rather than decryptable credentials, or if no interactive logon by a privileged user is ever observed against that host, the handoff never occurs and the chain stops.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
 
+## Rejected before you report
+
+- **A service with a SPN proves delegation abuse**
+  - Killed by: the service had no delegation configured and forwarded no credentials, so its SPN alone enabled no delegation
+  - Rule: a service principal name is not delegation; require delegation to actually be configured on the account before reporting
+- **Kerberos tickets in a log prove unconstrained delegation**
+  - Killed by: the tickets were ordinary service tickets and no account was configured for unconstrained delegation, so no delegation occurred
+  - Rule: tickets in a log are not delegation; require an account configured for unconstrained delegation before claiming delegation abuse
+
 
 ## Hunt procedure
 
```

## 2026-11-04 01:55 — 74 diff lines
- items: 20 (supported 15), FP rules 5, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 12 items, 7 supported, 4 FP rules, 1 chains
+> evidence: 20 items, 15 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -19,26 +19,62 @@
 **Also called:** delegation abuse, unconstrained delegation, constrained delegation, resource based constrained delegation, rbcd, s4u2self, s4u2proxy, ms-was
 
 
+## Prerequisites (do not start without these)
+
+- A Kerberos ticket in a log proves delegation only after the issuing account is shown to be configured for delegation, because ordinary service tickets carry no forwarding rights.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the account has no delegation configured; then the tickets are ordinary service tickets and the delegation claim must be withdrawn.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+
+## Recon signals (where to look)
+
+- Anomalous delegation shows up as a service requesting tickets for many distinct users to the same back-end service in a short window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the ticket volume matches the service's documented user traffic and every forwarded identity corresponds to a real session; then the pattern is ordinary delegation, not abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+
 ## Techniques (what to change)
 
+- Constrained delegation restricts the services a server may act for, so a compromised front-end service inherits access to every resource service it is allowed to delegate to.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service has no constrained delegation configured or the allowed-services list is empty; then the service forwards no credentials and no delegation path exists.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- In modern Windows Server the back-end service administrator controls which front-end services may delegate to their service, so a compromised service-admin account can widen the delegation list.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the service-admin right is held only by a trusted administrator or the allowed list cannot be modified by the test account; then the control point is not reachable and no widening occurs.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 
 ## Tests
 
+- A delegation test compares the allowed-services list of the suspect service against a baseline service with no delegation, because only the suspect service can obtain tickets for other services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline service obtains the same ticket or the suspect service is refused; then delegation configuration does not distinguish the two and no delegation abuse is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Unconstrained delegation is not proven by the TrustedForDelegation flag; it is proven by coercing a domain controller to authenticate to the host and observing a TGT for the controller in the host's credential cache.  _(merged 1 duplicate row(s))_
   - **Disproof:** The delegation finding fails when the host has the TrustedForDelegation flag but no domain controller authenticated to it, or when the cache contains only the host's own TGT and no controller TGT.
   - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md>
+
+## Validation bar (how to prove it)
+
+- A delegation validation requires the back-end service to actually accept a delegated request, because a ticket the back end refuses forwards nothing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the back end refuses the delegated request with the same status as a direct request; then no credentials were forwarded to the resource.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 
 ## False-positive rules (when to reject it)
 
 - A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
   - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/>
+- A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
   - Sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+
+## Variants
+
+- The front-end compromise variant abuses delegation indirectly, because an attacker who compromises any front-end service automatically inherits its delegation to back-end resource services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no front-end service delegates to the resource service in question, or the delegated request is refused by the back end; then the compromise does not chain into the resource service.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 
 ## Chaining opportunities
 
```

## 2026-11-04 03:29 — 56 diff lines
- items: 24 (supported 19), FP rules 8, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 20 items, 15 supported, 5 FP rules, 1 chains
+> evidence: 24 items, 19 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -48,6 +48,9 @@
 - A delegation test compares the allowed-services list of the suspect service against a baseline service with no delegation, because only the suspect service can obtain tickets for other services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline service obtains the same ticket or the suspect service is refused; then delegation configuration does not distinguish the two and no delegation abuse is proven.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Kerberos delegation configuration is proved by querying the delegation flags and allowed-to-delegate lists for a service account in AD.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the queried account has no delegation flags and an empty allowed-to-delegate list, so no delegation is configured.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
 - Unconstrained delegation is not proven by the TrustedForDelegation flag; it is proven by coercing a domain controller to authenticate to the host and observing a TGT for the controller in the host's credential cache.  _(merged 1 duplicate row(s))_
   - **Disproof:** The delegation finding fails when the host has the TrustedForDelegation flag but no domain controller authenticated to it, or when the cache contains only the host's own TGT and no controller TGT.
   - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md>
@@ -72,9 +75,18 @@
 
 ## Variants
 
+- Constrained Kerberos delegation is a delegation variant where a service is limited to specific target services but can still impersonate the user to those services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service has no constrained delegation configuration and cannot obtain a service ticket on behalf of a user.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
+- Resource-based constrained delegation is a delegation variant where the target resource ACL allows another service to delegate to it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the target resource has no resource-based delegation ACL entry for the service and a delegated ticket request is denied.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
 - The front-end compromise variant abuses delegation indirectly, because an attacker who compromises any front-end service automatically inherits its delegation to back-end resource services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if no front-end service delegates to the resource service in question, or the delegated request is refused by the back end; then the compromise does not chain into the resource service.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Unconstrained Kerberos delegation is a delegation variant where a service with unconstrained delegation receives a user ticket-granting ticket and can impersonate that user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service account has no unconstrained delegation flag and the forwarded ticket is a service ticket only, not a ticket-granting ticket.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
 
 ## Chaining opportunities
 
@@ -96,6 +108,15 @@
 - **Kerberos tickets in a log prove unconstrained delegation**
   - Killed by: the tickets were ordinary service tickets and no account was configured for unconstrained delegation, so no delegation occurred
   - Rule: tickets in a log are not delegation; require an account configured for unconstrained delegation before claiming delegation abuse
+- **A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.**
+  - Killed by: Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
+  - Rule: A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.
+- **Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.**
+  - Killed by: Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
+  - Rule: Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.
+- **A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.**
+  - Killed by: Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
+  - Rule: A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.
 
 
 ## Hunt procedure
```

## 2026-11-04 04:44 — 31 diff lines
- items: 26 (supported 21), FP rules 8, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 24 items, 19 supported, 8 FP rules, 1 chains
+> evidence: 26 items, 21 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -48,6 +48,9 @@
 - A delegation test compares the allowed-services list of the suspect service against a baseline service with no delegation, because only the suspect service can obtain tickets for other services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline service obtains the same ticket or the suspect service is refused; then delegation configuration does not distinguish the two and no delegation abuse is proven.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Constrained delegation that lets service admins limit where services act on a user behalf proves delegation abuse when a front-end service can impersonate users on a resource service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a listed front-end service cannot impersonate users on the resource service and the result matches the baseline without delegation, so delegation was not effective. The distinguishing check is the impersonated result for the listed service versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Kerberos delegation configuration is proved by querying the delegation flags and allowed-to-delegate lists for a service account in AD.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the queried account has no delegation flags and an empty allowed-to-delegate list, so no delegation is configured.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
@@ -78,6 +81,9 @@
 - Constrained Kerberos delegation is a delegation variant where a service is limited to specific target services but can still impersonate the user to those services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the service has no constrained delegation configuration and cannot obtain a service ticket on behalf of a user.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
+- Resource-based constrained delegation across domains creates a delegation variant where a front-end service in one domain acts on users for a resource in another, because Kerberos constrained delegation spans the domains.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a cross-domain front-end service cannot impersonate users on the resource service even after configuration and the result matches the baseline, so the variant was not effective. The distinguishing check is the cross-domain result with the configuration versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Resource-based constrained delegation is a delegation variant where the target resource ACL allows another service to delegate to it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the target resource has no resource-based delegation ACL entry for the service and a delegated ticket request is denied.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
```

## 2026-11-04 05:04 — 21 diff lines
- items: 27 (supported 22), FP rules 8, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 26 items, 21 supported, 8 FP rules, 1 chains
+> evidence: 27 items, 22 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -48,6 +48,9 @@
 - A delegation test compares the allowed-services list of the suspect service against a baseline service with no delegation, because only the suspect service can obtain tickets for other services.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline service obtains the same ticket or the suspect service is refused; then delegation configuration does not distinguish the two and no delegation abuse is proven.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- A service using constrained delegation to authenticate to servers in other domains is proven when it obtains a service ticket for the back-end service in the other domain, because constrained delegation lets the front-end service authenticate cross-domain instead of unconstrained delegation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the cross-domain ticket request fails while the same-domain baseline succeeds, so constrained delegation did not authenticate cross-domain. The distinguishing check is the cross-domain ticket result versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
 - Constrained delegation that lets service admins limit where services act on a user behalf proves delegation abuse when a front-end service can impersonate users on a resource service.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a listed front-end service cannot impersonate users on the resource service and the result matches the baseline without delegation, so delegation was not effective. The distinguishing check is the impersonated result for the listed service versus the baseline.
   - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
```

## 2026-11-05 14:14 — 40 diff lines
- items: 27 (supported 26), FP rules 9, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 27 items, 22 supported, 8 FP rules, 1 chains
+> evidence: 27 items, 26 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
@@ -24,6 +24,12 @@
 - A Kerberos ticket in a log proves delegation only after the issuing account is shown to be configured for delegation, because ordinary service tickets carry no forwarding rights.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the account has no delegation configured; then the tickets are ordinary service tickets and the delegation claim must be withdrawn.
   - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The constrained-delegation finding fails when the intended service's SPN is absent from msDS-AllowedToDelegateTo, or when the ticket request succeeds only for a different SPN than the one recorded as the target.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
+- Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/>
 
 ## Recon signals (where to look)
 
@@ -78,6 +84,15 @@
 - Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
   - Sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.  _(merged 1 duplicate row(s))_
+  - **Disproof:** TrustedForDelegation is true on a workstation, a jump host, or any host with no back-end service, so a user's TGT is cached on a machine an operator logs into interactively, or the configured delegation is unconstrained rather than limited to a named target SPN.
+  - Sources: <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
 
 ## Variants
 
```

## 2026-11-05 15:22 — 11 diff lines
- items: 26 (supported 26), FP rules 9, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 27 items, 26 supported, 9 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
```

## 2026-11-29 04:15 — 11 diff lines
- items: 26 (supported 26), FP rules 9, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -1,6 +1,8 @@
 ---
 name: ad_delegation-hunting
 description: Use when hunting Kerberos Delegation Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
