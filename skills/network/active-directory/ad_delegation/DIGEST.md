<!-- GENERATED from db/wks.db — do not edit -->
# Kerberos Delegation Abuse

> surface: `ad` · CWE: CWE-863 · OWASP: —
> maturity: **mature** — 26 items, 26 supported, 9 FP rules, 3 chains

Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.

**Aliases:** delegation abuse, unconstrained delegation, constrained delegation, resource based constrained delegation, rbcd, s4u2self, s4u2proxy, ms-was

## Prerequisite

- **A Kerberos ticket in a log proves delegation only after the issuing account is shown to be configured for delegation, because ordinary service tickets carry no forwarding rights.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the account has no delegation configured; then the tickets are ordinary service tickets and the delegation claim must be withdrawn.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.**  
  `high_confidence` · score 0.909 · disproved by: The constrained-delegation finding fails when the intended service's SPN is absent from msDS-AllowedToDelegateTo, or when the ticket request succeeds only for a different SPN than the one recorded as the target.
  sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
- **Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.**  
  `high_confidence` · score 0.784 · disproved by: If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/>

## Signal

- **Anomalous delegation shows up as a service requesting tickets for many distinct users to the same back-end service in a short window.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the ticket volume matches the service's documented user traffic and every forwarded identity corresponds to a real session; then the pattern is ordinary delegation, not abuse.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>

## Technique

- **Constrained delegation restricts the services a server may act for, so a compromised front-end service inherits access to every resource service it is allowed to delegate to.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the service has no constrained delegation configured or the allowed-services list is empty; then the service forwards no credentials and no delegation path exists.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **In modern Windows Server the back-end service administrator controls which front-end services may delegate to their service, so a compromised service-admin account can widen the delegation list.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the service-admin right is held only by a trusted administrator or the allowed list cannot be modified by the test account; then the control point is not reachable and no widening occurs.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.**  
  `high_confidence` · score 0.798 · disproved by: If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://www.rfc-editor.org/rfc/rfc4120.html>

## Test

- **A delegation test compares the allowed-services list of the suspect service against a baseline service with no delegation, because only the suspect service can obtain tickets for other services.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline service obtains the same ticket or the suspect service is refused; then delegation configuration does not distinguish the two and no delegation abuse is proven.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Constrained delegation that lets service admins limit where services act on a user behalf proves delegation abuse when a front-end service can impersonate users on a resource service.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a listed front-end service cannot impersonate users on the resource service and the result matches the baseline without delegation, so delegation was not effective. The distinguishing check is the impersonated result for the listed service versus the baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **A service using constrained delegation to authenticate to servers in other domains is proven when it obtains a service ticket for the back-end service in the other domain, because constrained delegation lets the front-end service authenticate cross-domain instead of unconstrained delegation.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the cross-domain ticket request fails while the same-domain baseline succeeds, so constrained delegation did not authenticate cross-domain. The distinguishing check is the cross-domain ticket result versus the baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Kerberos delegation configuration is proved by querying the delegation flags and allowed-to-delegate lists for a service account in AD.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the queried account has no delegation flags and an empty allowed-to-delegate list, so no delegation is configured.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
- **Unconstrained delegation is not proven by the TrustedForDelegation flag; it is proven by coercing a domain controller to authenticate to the host and observing a TGT for the controller in the host's credential cache.**  
  `high_confidence` · score 0.844 · disproved by: The delegation finding fails when the host has the TrustedForDelegation flag but no domain controller authenticated to it, or when the cache contains only the host's own TGT and no controller TGT.
  sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md>

## Validation

- **A delegation validation requires the back-end service to actually accept a delegated request, because a ticket the back end refuses forwards nothing.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the back end refuses the delegated request with the same status as a direct request; then no credentials were forwarded to the resource.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>

## Fp Rule

- **A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.**  
  `high_confidence` · score 0.8715 · disproved by: Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
  sources: <https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
- **TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.**  
  `high_confidence` · score 0.86 · disproved by: TrustedForDelegation is true on a workstation, a jump host, or any host with no back-end service, so a user's TGT is cached on a machine an operator logs into interactively, or the configured delegation is unconstrained rather than limited to a named target SPN.
  sources: <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
- **A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.**  
  `high_confidence` · score 0.82 · disproved by: Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
  sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/>

## Evidence

- **A convincing observation for this class is: The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse.**  
  `high_confidence` · score 0.824 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_delegation.fp_rule.delegation_flag_on_service_host_is_intended_configuration) states the full boundary.
  sources: <https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/> · <https://horizon3.ai/ad-tripwires/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>

## Variant

- **The front-end compromise variant abuses delegation indirectly, because an attacker who compromises any front-end service automatically inherits its delegation to back-end resource services.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no front-end service delegates to the resource service in question, or the delegated request is refused by the back end; then the compromise does not chain into the resource service.
  sources: <https://attack.mitre.org/techniques/T1134/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Constrained Kerberos delegation is a delegation variant where a service is limited to specific target services but can still impersonate the user to those services.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the service has no constrained delegation configuration and cannot obtain a service ticket on behalf of a user.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
- **Unconstrained Kerberos delegation is a delegation variant where a service with unconstrained delegation receives a user ticket-granting ticket and can impersonate that user.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the service account has no unconstrained delegation flag and the forwarded ticket is a service ticket only, not a ticket-granting ticket.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>
- **Resource-based constrained delegation across domains creates a delegation variant where a front-end service in one domain acts on users for a resource in another, because Kerberos constrained delegation spans the domains.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a cross-domain front-end service cannot impersonate users on the resource service even after configuration and the result matches the baseline, so the variant was not effective. The distinguishing check is the cross-domain result with the configuration versus the baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview>
- **Resource-based constrained delegation is a delegation variant where the target resource ACL allows another service to delegate to it.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the target resource has no resource-based delegation ACL entry for the service and a delegated ticket request is denied.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/unconstrained-delegation.md>

## Chain Link

- **A user or computer account trusted for Kerberos constrained delegation lets its holder impersonate any domain user, including an administrator, and authenticate to the specific service that account is trusted to delegate to.**  
  `high_confidence` · score 0.8715 · disproved by: Refuted if no compromised principal holds msDS-AllowedToDelegateTo, or if the KDC enforces the bronze-bit mitigation so that S4U delegation cannot produce a service ticket for a transition that did not authenticate interactively.
  sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation.md>
- **An unconstrained-delegation host that a domain controller authenticates to exposes the controller's own TGT, which converts a single host foothold into a DCSync-capable impersonation of a tier-0 principal and therefore full domain compromise.**  
  `high_confidence` · score 0.86 · disproved by: Refuted if the domain has removed unconstrained delegation from all computer and user objects, or if the coercion target runs no print server and cannot be made to issue an outbound authentication to an attacker-chosen host; the lab result depends on both.
  sources: <https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-dc-print-server-and-kerberos-delegation.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md>
- **When an account is trusted for unconstrained delegation, every subsequent interactive logon to it causes the domain controller to hand a decryptable copy of that user's credentials to the host, so compromising the host hands the next link the credential of whoever logs on next, not just the current session.**  
  `high_confidence` · score 0.844 · disproved by: If the domain controller only sends forwardable TGTs (modern protocol transition, gMSA, or 'do not trust for delegation' state) rather than decryptable credentials, or if no interactive logon by a privileged user is ever observed against that host, the handoff never occurs and the chain stops.
  sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>

## False-positive rules

- **Hypothesis:** A service with a SPN proves delegation abuse
  - **Invalidated by:** the service had no delegation configured and forwarded no credentials, so its SPN alone enabled no delegation
  - **Rule:** a service principal name is not delegation; require delegation to actually be configured on the account before reporting

- **Hypothesis:** Kerberos tickets in a log prove unconstrained delegation
  - **Invalidated by:** the tickets were ordinary service tickets and no account was configured for unconstrained delegation, so no delegation occurred
  - **Rule:** tickets in a log are not delegation; require an account configured for unconstrained delegation before claiming delegation abuse

- **Hypothesis:** A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.
  - **Invalidated by:** Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
  - **Rule:** A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.

- **Hypothesis:** Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.
  - **Invalidated by:** Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
  - **Rule:** Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.

- **Hypothesis:** A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.
  - **Invalidated by:** Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
  - **Rule:** A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.
