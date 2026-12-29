# Methodology — Kerberos Delegation Abuse

> Derived from 26 verified items. Regenerate with `python -m wks.methodgen --class ad_delegation --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Delegation lets one identity authenticate as another to a third service, so the ticket a server holds can be replayed as the client it was issued for.

**References.** CWE-863

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**A Kerberos ticket in a log proves delegation only after the issuing account is shown to be configured for delegation, because ordinary service tickets carry no forwarding rights.**

Mechanism: tickets are issued for every service access, delegated or not. The prerequisite reads the account's delegation attributes and only then interprets ticket traffic as delegation. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the account has no delegation configured; then the tickets are ordinary service tickets and the delegation claim must be withdrawn.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)

**Constrained delegation is configured as a list of target SPNs on the delegating account; the delegate can request tickets only to those SPNs, so a service absent from msDS-AllowedToDelegateTo is not reachable through that delegation.**

Constrained delegation is an allow-list, not a general impersonation right. Microsoft describes the feature as restricting the services to which the specified server can act on behalf of a user, and the listed targets are stored on the delegating account. The test should read msDS-AllowedToDelegateTo, compare it with the SPN of the intended service, and then request a service ticket for that SPN. A target outside the list is a negative result even when the account has the delegation flag and can obtain an S4U2Self ticket; the S4U2Proxy step has no matching target entry.

- *Disproof:* The constrained-delegation finding fails when the intended service's SPN is absent from msDS-AllowedToDelegateTo, or when the ticket request succeeds only for a different SPN than the one recorded as the target.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4120.html)

**Delegation abuse is only testable after intra-forest delegation and trust configuration is enumerated, because cross-forest trust presence is not a precondition for it.**

Delegation abuse (unconstrained delegation, protocol transition, delegation flags) lives inside the forest: it needs a service or host account with delegation configured and a way to present a captured ticket to that service. The classic mistake is to gate the hunt on 'are there forest trusts', which is the wrong prerequisite. The forest is not the security boundary, and delegation primitives are exercised within a single forest where the attacker already holds a foothold. Enumerate delegation configuration first: msDS-AllowedToDelegateTo, msDS-AllowedToActOnBehalfOfOtherIdentity, TrustedForDelegation, and the SPN-to-account map. Until that map exists you cannot say which principal is even a candidate, and an inference that a route was available from the mere presence of privileged accounts is an inference the evidence does not carry.

- *Disproof:* If the enumeration returns no accounts with delegation attributes set (no TrustedForDelegation, no msDS-AllowedToDelegateTo, no msDS-AllowedToActOnBehalfOfOtherIdentity) anywhere in the forest, then no delegation abuse is testable regardless of what trust objects exist.
- *Evidence:* high_confidence — [academy.hackthebox.com](https://academy.hackthebox.com/course/preview/active-directory-trust-attacks); [specterops.io](https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Anomalous delegation shows up as a service requesting tickets for many distinct users to the same back-end service in a short window.**

Mechanism: legitimate delegation forwards the authenticating user's ticket, so volume tracks real user traffic. A spike of distinct users through one service indicates the service is being driven to forward arbitrary identities. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the ticket volume matches the service's documented user traffic and every forwarded identity corresponds to a real session; then the pattern is ordinary delegation, not abuse.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Constrained delegation restricts the services a server may act for, so a compromised front-end service inherits access to every resource service it is allowed to delegate to.**

Mechanism: the delegation configuration lists the allowed target services, and the front-end service requests tickets for users to those services. The hunter reads the allowed-services attribute, then replays a request from the service to each listed target and compares the responses. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the service has no constrained delegation configured or the allowed-services list is empty; then the service forwards no credentials and no delegation path exists.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)

**In modern Windows Server the back-end service administrator controls which front-end services may delegate to their service, so a compromised service-admin account can widen the delegation list.**

Mechanism: delegation approval moved from domain admin to the resource service administrator, who can allow or deny front-end services. An attacker holding that service-admin right adds a controlled front-end service to the allowed list and then delegates through it. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the service-admin right is held only by a trusted administrator or the allowed list cannot be modified by the test account; then the control point is not reachable and no widening occurs.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)

**Kerberos delegation lets a service present a client's ticket to a downstream service as that client, so a service holding delegated credentials can act as the user against a third system the user could reach.**

Delegation is the protocol feature that lets a middle tier hold forwardable credentials on a user's behalf. RFC 4120 makes the client's decision explicit: the OK-AS-DELEGATE flag in the ticket flags is set when the realm considers the named server a suitable recipient, and the flag exists so the client can decide whether to forward. The security weight is entirely in which servers are marked delegable: where delegation is configured unconstrained, or where resource-based constrained delegation lets a service obtain forwardable tickets to arbitrary SPNs, the service can authenticate as the user to systems the user never intended. The test is to enumerate which SPNs are configured for delegation, then confirm whether the constraint is to a single target or open. A service that is delegable to anything is a credential-forwarding open door, not a hardening question.

- *Disproof:* If no SPN in the domain is configured for unconstrained delegation and all resource-based constrained delegation is bound to a specific target service, then no delegable ticket can be redirected and the primitive is closed.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc4120.html)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A delegation validation requires the back-end service to actually accept a delegated request, because a ticket the back end refuses forwards nothing.**

Mechanism: the validator replays a delegated request from the front-end service and compares the back end's response against a direct request from the same user. Acceptance of the delegated form while the direct form is refused proves forwarding occurred. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the back end refuses the delegated request with the same status as a direct request; then no credentials were forwarded to the resource.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A service account with a service principal name but no delegation configured is not delegation abuse, because the SPN alone forwards no credentials.**

Mechanism: the rejection rule reads the account's delegation attributes and compares them against a baseline account known to delegate. An SPN with empty delegation attributes fails the rule regardless of ticket volume. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the account's delegation attributes list target services or the account forwards a ticket on request; then delegation is configured and the rule does not apply.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1134/003/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)

**Constrained delegation configured as Kerberos-only does not yield a forwardable ticket, so the delegation claim does not survive without RBCD.**

Discard when the report lists msDS-AllowedToDelegateTo but never obtained an S4U2proxy ticket: without protocol transition the S4U2self request returns a non-forwardable service ticket and the chain fails. It survives when a forwardable ticket was actually obtained, which requires protocol transition or an RBCD write to msDS-AllowedToActOnBehalfOfOtherIdentity.

- *Disproof:* Would be wrong on a host where RBCD is also configured, because then a forwardable ticket is reachable even without protocol transition.
- *Evidence:* high_confidence — [specterops.io](https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/); [thehacker.recipes](https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained)

**TrustedForDelegation set to true on a domain computer running a service that fronts a back-end datastore is the intended single-sign-on configuration, not a misconfiguration; do not file it as unconstrained delegation abuse unless the privileged host is a workstation or a host that does not front a back-end service, because the flag is normally assigned to machines for exactly this purpose.**

The observable that triggers this false positive is TrustedForDelegation set to true on a domain computer, filed as unconstrained delegation abuse. The flag is normally assigned to machines running IIS, MSSQL, or similar services that must reach a back-end datastore on the authenticated user's behalf, so its presence on those hosts is the intended single-sign-on configuration rather than a deviation from it. The genuinely dangerous case is narrow and different in kind: delegation enabled on a workstation or jump host, where an interactive operator's TGT is cached in memory and can be dumped, or delegation that is unconstrained rather than limited to a named target SPN. This rule rejects the flag on a service host and keeps the sweep pointed at the hosts where an interactive logon lands.

- *Disproof:* TrustedForDelegation is true on a workstation, a jump host, or any host with no back-end service, so a user's TGT is cached on a machine an operator logs into interactively, or the configured delegation is unconstrained rather than limited to a named target SPN.
- *Evidence:* high_confidence — [horizon3.ai](https://horizon3.ai/ad-tripwires/); [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md); [rapid7.com](https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/)

**A TrustedForDelegation host is only a delegation-abuse finding when a working authentication-coercion primitive and a reachable forwarding target both exist.**

Discard when the engagement only recorded that a computer account has unconstrained delegation enabled: exploitation needs the DC coerced into authenticating to that host so its TGT can be captured, and the Rapid7 work notes the primitive worked only on unconstrained-delegation systems. It survives when the delegation host received a foreign TGT during the test.

- *Disproof:* Would be wrong if the environment already runs an exposed credential-capture service that receives authentications without any coercion step.
- *Evidence:* high_confidence — [rapid7.com](https://www.rapid7.com/blog/post/2022/02/14/dropping-files-on-a-domain-controller-using-cve-2021-43893/); [specterops.io](https://specterops.io/blog/2018/11/28/hunting-in-active-directory-unconstrained-delegation-forests-trusts/)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 6. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**A user or computer account trusted for Kerberos constrained delegation lets its holder impersonate any domain user, including an administrator, and authenticate to the specific service that account is trusted to delegate to.**

Constrained delegation narrows the SPN the attacker may request but does not narrow the identity they may borrow. The lab is explicit: if you have compromised a user account or a computer account that has Kerberos constrained delegation enabled, it is possible to impersonate any domain user including administrator and authenticate to a service that the user account is trusted to delegate to. The mechanism is the S4U exchanges, where the service fills out the pa_for_user structure naming the user on whose behalf the ticket is requested and the service ticket is sent back to the service, carrying a PAC for the borrowed identity. So the dangerous property is asymmetric with its name: constrained controls the destination service, not the subject. A single delegating service account in a highly privileged tier converts any foothold on that host into an administrator ticket for that one backend.

- *Disproof:* Refuted if no compromised principal holds msDS-AllowedToDelegateTo, or if the KDC enforces the bronze-bit mitigation so that S4U delegation cannot produce a service ticket for a transition that did not authenticate interactively.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-kerberos-constrained-delegation.md); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/)

**An unconstrained-delegation host that a domain controller authenticates to exposes the controller's own TGT, which converts a single host foothold into a DCSync-capable impersonation of a tier-0 principal and therefore full domain compromise.**

The chain is entirely made of published lab steps. Unrestricted Kerberos delegation is a privilege assignable to a domain computer or user, so a single compromised delegation-trusted host is the entire prerequisite. The controller is coerced into authenticating to the attacker host by calling a print-server notification API, and that authentication reveals its TGT to the attacker-controlled system. The attacker then extracts the controllers TGT and impersonates the domain controller to carry out a DCSync attack, dumping domain member hashes. Impact is therefore not bounded by the original hosts privileges: one delegation foothold plus one coercible print-capable victim reaches domain admin.

- *Disproof:* Refuted if the domain has removed unconstrained delegation from all computer and user objects, or if the coercion target runs no print server and cannot be made to issue an outbound authentication to an attacker-chosen host; the lab result depends on both.
- *Evidence:* high_confidence — [ired.team](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/domain-compromise-via-unrestricted-kerberos-delegation.md); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/)

**When an account is trusted for unconstrained delegation, every subsequent interactive logon to it causes the domain controller to hand a decryptable copy of that user's credentials to the host, so compromising the host hands the next link the credential of whoever logs on next, not just the current session.**

Previous primitive hands over: an account or host marked TrustedForDelegation. The domain controller sends a copy of that user's credentials to the server, which lets the server authenticate on the user's behalf, and Microsoft notes that if such a server is compromised the resource services behind it can be compromised too. Precondition the NEXT link needs: an interactive (interactive logon, not a service logon) authentication to the delegated host by a higher-privileged account, so a decryptable credential lands in that host's memory. Observation that proves this segment: a logon by an administrator-tier account to a host whose delegation attribute is unconstrained, followed by retrievable LSASS-resident secrets for that account on the delegated host. The handoff is a credential, so the next link consumes hashes/tickets and moves laterally with them.

- *Disproof:* If the domain controller only sends forwardable TGTs (modern protocol transition, gMSA, or 'do not trust for delegation' state) rather than decryptable credentials, or if no interactive logon by a privileged user is ever observed against that host, the handoff never occurs and the chain stops.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview); [tenable.com](https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
