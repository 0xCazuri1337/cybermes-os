# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 26 (supported 0), FP rules 5, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 123 diff lines
- items: 26 (supported 26), FP rules 9, chains 1, state mature

```diff
--- ad_delegation@current
+++ ad_delegation@new
@@ -15,13 +15,118 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-863 · OWASP —
-> evidence: 26 items, 0 supported, 5 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 26 items, 26 supported, 9 FP rules, 1 chains
+> maturity: **mature**
 
 Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.
 
 **Also called:** delegation abuse, unconstrained delegation, constrained delegation, resource based constrained delegation, rbcd, s4u2self, s4u2proxy, ms-was
 
+
+## Prerequisites (do not start without these)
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
+## Recon signals (where to look)
+
+- Anomalous delegation shows up as a service requesting tickets for many distinct users to the same back-end service in a short window.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the ticket volume matches the service's documented user traffic and every forwarded identity corresponds to a real session; then the pattern is ordinary delegation, not abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+
+## Techniques (what to change)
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
+## Tests
+
+- A delegation test compares the allowed-services list of the suspect service against a baseline service with no delegation, because only the suspect service can obtain tickets for other services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline service obtains the same ticket or the suspect service is refused; then delegation configuration does not distinguish the two and no delegation abuse is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- A service using constrained delegation to authenticate to servers in other domains is proven when it obtains a service ticket for the back-end service in the other domain, because constrained delegation lets the front-end service authenticate cross-domain instead of unconstrained delegation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the cross-domain ticket request fails while the same-domain baseline succeeds, so constrained delegation did not authenticate cross-domain. The distinguishing check is the cross-domain ticket result versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Constrained delegation that lets service admins limit where services act on a user behalf proves delegation abuse when a front-end service can impersonate users on a resource service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a listed front-end service cannot impersonate users on the resource service and the result matches the baseline without delegation, so delegation was not effective. The distinguishing check is the impersonated result for the listed service versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Kerberos delegation configuration is proved by querying the delegation flags and allowed-to-delegate lists for a service account in AD.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the queried account has no delegation flags and an empty allowed-to-delegate list, so no delegation is configured.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
+- Unconstrained delegation is not proven by the TrustedForDelegation flag; it is proven by coercing a domain controller to authenticate to the host and observing a TGT for the controller in the host's credential cache.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The delegation finding fails when the host has the TrustedForDelegation flag but no domain controller authenticated to it, or when the cache contains only the host's own TGT and no controller TGT.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md>
+
+## Validation bar (how to prove it)
+
+- A delegation validation requires the back-end service to actually accept a delegated request, because a ticket the back end refuses forwards nothing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the back end refuses the delegated request with the same status as a direct request; then no credentials were forwarded to the resource.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+
+## False-positive rules (when to reject it)
+
+- A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/>
+- A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
+  - Sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.  _(merged 1 duplicate row(s))_
+  - **Disproof:** TrustedForDelegation is true on a workstation, a jump host, or any host with no back-end service, so a user's TGT is cached on a machine an operator logs into interactively, or the configured delegation is unconstrained rather than limited to a named target SPN.
+  - Sources: <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
+  - Sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
+
+## Variants
+
+- Constrained Kerberos delegation is a delegation variant where a service is limited to specific target services but can still impersonate the user to those services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service has no constrained delegation configuration and cannot obtain a service ticket on behalf of a user.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
+- Resource-based constrained delegation across domains creates a delegation variant where a front-end service in one domain acts on users for a resource in another, because Kerberos constrained delegation spans the domains.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a cross-domain front-end service cannot impersonate users on the resource service even after configuration and the result matches the baseline, so the variant was not effective. The distinguishing check is the cross-domain result with the configuration versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Resource-based constrained delegation is a delegation variant where the target resource ACL allows another service to delegate to it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the target resource has no resource-based delegation ACL entry for the service and a delegated ticket request is denied.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
+- The front-end compromise variant abuses delegation indirectly, because an attacker who compromises any front-end service automatically inherits its delegation to back-end resource services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no front-end service delegates to the resource service in question, or the delegated request is refused by the back end; then the compromise does not chain into the resource service.
+  - Sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
+- Unconstrained Kerberos delegation is a delegation variant where a service with unconstrained delegation receives a user ticket-granting ticket and can impersonate that user.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the service account has no unconstrained delegation flag and the forwarded ticket is a service ticket only, not a ticket-granting ticket.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
+
+## Chaining opportunities
+
+- A user or computer account trusted for Kerberos constrained delegation lets its holder impersonate any domain user, including an administrator, and authenticate to the specific service that account is trusted to delegate to.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if no compromised principal holds msDS-AllowedToDelegateTo, or if the KDC enforces the bronze-bit mitigation so that S4U delegation cannot produce a service ticket for a transition that did not authenticate interactively.
+  - Sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation.md>
+- An unconstrained-delegation host that a domain controller authenticates to exposes the controller's own TGT, which converts a single host foothold into a DCSync-capable impersonation of a tier-0 principal and therefore full domain compromise.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the domain has removed unconstrained delegation from all computer and user objects, or if the coercion target runs no print server and cannot be made to issue an outbound authentication to an attacker-chosen host; the lab result depends on both.
+  - Sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
+- When an account is trusted for unconstrained delegation, every subsequent interactive logon to it causes the domain controller to hand a decryptable copy of that user's credentials to the host, so compromising the host hands the next link the credential of whoever logs on next, not just the current session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain controller only sends forwardable TGTs (modern protocol transition, gMSA, or 'do not trust for delegation' state) rather than decryptable credentials, or if no interactive logon by a privileged user is ever observed against that host, the handoff never occurs and the chain stops.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
... (truncated)
```
