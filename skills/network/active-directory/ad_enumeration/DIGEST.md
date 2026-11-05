<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory Enumeration

> surface: `ad` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 37 items, 37 supported, 8 FP rules, 1 chains

Domain membership is queryable without authentication on common paths, so the directory's own structure discloses the map needed to attack it.

**Aliases:** ad enumeration, domain enumeration, ldap enumeration of ad, cldap, trust enumeration, domain trust enumeration

## Prerequisite

- **A directory listing claim requires an authenticated principal first, because anonymous access to many directories is refused and the listing then proves nothing about enumeration.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the bind is refused or the account is disabled; then no authenticated enumeration occurred and the claim must be withdrawn.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **Directory enumeration output is only a finding once compared against a baseline of what an unprivileged authenticated account can already read, because modern AD tooling returns surprising privilege paths for ordinary non-admin users.**  
  `high_confidence` · score 0.929 · disproved by: The same enumeration run against a genuinely unprivileged account reproduces the identical object set and edges, showing the tool's output reflects default read access rather than any escalation.
  sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2022-1625> · <https://www.helpnetsecurity.com/2024/01/15/adalanche-open-source-active-directory-acl-visualizer-explorer/>
- **In an Active Directory environment a non-privileged domain user can enumerate the domain forest, domain controllers, group membership and domain trust relationships, and that enumeration is the prerequisite for kerberoasting and ACL abuse rather than an end in itself.**  
  `high_confidence` · score 0.89 · disproved by: If the same enumeration queries fail for a standard domain user and only succeed with an explicit administrative credential or a host-specific privilege, then low-privilege enumeration is not available in that domain and this prerequisite does not hold.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-powerview.md>

## Signal

- **LDAP search volume from a non-administrative endpoint is the signal of directory enumeration, because ordinary logon traffic does not issue broad directory searches.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if every broad search originates from a documented management or monitoring host; then the volume is administration, not enumeration.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **An anonymous SMB session that returns a full user listing and the domain password policy is an early observable for enumeration, but it is a read-only baseline capability rather than a credential compromise.**  
  `high_confidence` · score 0.863 · disproved by: If the anonymous session yields only public directory metadata and no secret, hash, or policy-derived credential, then the enumeration finding reduces to a hardening gap about anonymous access, and any claim of credential compromise from it is invalid.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>

## Technique

- **Domain account enumeration lists domain users and groups with ordinary utilities, because the directory answers listing commands to any authenticated principal.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the listing commands return no accounts or are refused for the low-privilege principal; then the directory does not enumerate to that identity.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **The dscl query variant enumerates domain accounts on macOS through Directory Services, because dscl resolves directory objects without the Net utility.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if dscl returns only local accounts or the directory connection fails; then no domain enumeration occurred through this channel.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at.**  
  `high_confidence` · score 0.8615 · disproved by: If the domain controller refuses LDAP binds without a valid credential AND denies all enumeration to a standard user account, then this technique has no foothold; an empty result set from a genuinely authenticated query disproves it.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **A principal holding both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain object can perform DCSync to dump all domain hashes including krbtgt.**  
  `high_confidence` · score 0.836 · disproved by: Either replication right is missing, or the principal is not in a position to invoke DRS replication against a DC.
  sources: <https://docs.tenable.com/identity-exposure/on-premises/Content/User/AttackPath/DCSync.htm> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
- **The KRBTGT object being the root of trust for the domain, its compromise requires a coordinated reset of every user and computer object password, and may lead to rebuilding the domain.**  
  `high_confidence` · score 0.8155 · disproved by: Refuted when a single KRBTGT reset without resetting every user and computer password still invalidates forged tickets, or when the domain continues to trust tickets across the reset without rebuild. Settle it by rotating only the KRBTGT hash and replaying a previously forged TGT; if it is rejected after that single reset, the coordinated full reset is not required.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
- **Second point: MFA is largely ineffective against this technique once initial access has been obtained, because authentication can be made directly to a Domain Controller over NTLM (14), which does not support it.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when direct NTLM authentication to the domain controller is disabled or blocked so that an MFA challenge is required for the attempted login. Settle it by attempting an NTLM login to the DC from a test host and checking whether it succeeds without MFA; if authentication is denied or MFA is enforced, the bypass does not apply.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
- **Identify AD CS infrastructure: the attacker identifies if AD CS is present in the environment by enumerating domain controllers and checking for certificate-related services.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when enumerating domain controllers and checking certificate services shows no AD CS infrastructure, or when no certificate-related service responds. Settle it by enumerating DCs and querying for the certificate services and CA objects; if the enumeration finds no CA and no certificate services, AD CS is not present.
  sources: <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
- **Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.**  
  `high_confidence` · score 0.762 · disproved by: Refuted when coercion of a domain controller does not yield relayable authentication, or when LDAP signing and channel binding reject the relayed authentication to the second DC. Settle it by attempting the coercion and relay and observing whether a computer object with delegation rights is created on the target DC; if coercion fails or the relay is rejected, the takeover chain does not complete.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>

## Test

- **BloodHound AD enumeration is proved by collecting AD objects with BloodHound and receiving a graph of users, groups and sessions.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when BloodHound collection returns no AD objects and the collector is denied directory access.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/README.md>
- **Domain user enumeration is proved by querying AD and receiving a listing of domain user accounts including administrators.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the AD query returns no user objects and LDAP search for users is rejected without authentication.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/README.md>
- **An enumeration test compares entries returned to an anonymous bind against an authenticated bind, because identical responses prove the directory enumerates without credentials.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the anonymous bind returns no entries while the authenticated bind returns the directory; then enumeration requires credentials and the test fails.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **To decide this case, observe: Both framings are wrong: the same module an administrator uses for routine domain queries is the one an attacker reuses, so its presence is not evidence either way, and an attacker who proxies requests through a beacon rather than a local shell produces no command line to alert on in the first place.**  
  `high_confidence` · score 0.909 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_enumeration.fp_rule.living_off_the_land_ad_enumeration_is_dual_use) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
- **An Active Directory domain enumeration test verifies enumeration by comparing LDAP and net user /domain responses against a baseline that returns no domain accounts.**  
  `high_confidence` · score 0.908 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a reachable LDAP server from one that actually discloses domain enumeration data.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **Kerberoasting requires an authenticated domain account to request a service ticket and a target service account with a registered SPN; the returned ticket is encrypted with the service account's key and can be cracked offline.**  
  `high_confidence` · score 0.8715 · disproved by: If the target account has no SPN, or the ticket uses an encryption type that is not crackable within the engagement's budget, the request is not evidence of a recoverable credential. A service ticket is not a cracked password until the key is recovered.
  sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
- **To decide this case, observe: This is a detection-validation instrument rather than an alert: seeding unprivileged decoy accounts lets a team measure, before an incident, whether its log pipeline actually carries the events that distinguish reconnaissance from normal administration.**  
  `high_confidence` · score 0.8655 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_enumeration.validation.tripwire_accounts_as_deterministic_probe) states the full boundary.
  sources: <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>

## Validation

- **A group enumeration validation queries the directory for group membership and compares it against a baseline group known to be empty, because only a non-empty differential proves the query enumerates.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if both queries return identical empty results; then the search enumerates nothing and the validation fails.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **Purpose-built AD tripwire accounts that are never referenced by production services generate deterministic alerts on Windows Security events 4625, 4768, 4769 and 4771 the moment an attacker enumerates or attempts to use them, validating whether an environment would actually detect reconnaissance.**  
  `high_confidence` · score 0.8815 · disproved by: If the decoy accounts receive no alerts during a controlled adversary-emulation run while events 4625/4768/4769/4771 are confirmed present in the log pipeline, the validation premise fails.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
- **Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.**  
  `high_confidence` · score 0.8715 · disproved by: The requesting host is a domain controller and the requesting principal is an account legitimately entrusted with replication rights for that domain, with a matching service or backup schedule behind the traffic, in which case the requests are ordinary replication and the abuse hypothesis fails.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## Fp Rule

- **An authenticated domain enumeration does not prove public ldap enumeration, because the anonymous bind returned no entries while the authenticated bind returned the directory.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if the anonymous bind returns the same entries as the authenticated bind; then the directory enumerates publicly and the rule does not apply.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **AD enumeration performed with native Windows binaries or the ActiveDirectory PowerShell module rather than a purpose-built tool is living-off-the-land tradecraft, not a distinct vulnerability; do not file the absence of a command-line alert as a control failure, because the same module an administrator uses for routine domain queries is the one an attacker reuses.**  
  `high_confidence` · score 0.9015 · disproved by: The enumeration module is loaded and its cmdlets invoked from a host with no legitimate administrative role, or the querying account is a service account that has no reason to enumerate the domain, which places the activity outside any administration workflow.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
- **Reject a ad_enumeration finding until it is distinguished from the adjacent behaviour this class also covers. "Purpose-built AD tripwire accounts that are never referenced by production services generate deterministic alerts on Windows Security events 4625, 4768, 4769 and 4771 the moment an attacker enumerates or attempts to use them, validating..." and "Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.893 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Domain account names, group memberships and privilege are discoverable" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/>
- **A single instance of a native enumeration command (net user, whoami /all, dsacls, nltest /domain_trusts) from a workstation is a dual-use tool and not a finding on its own; the signal is a CLUSTER of these commands inside a short window from one process tree, because each individual command is a documented day-one administration action.**  
  `high_confidence` · score 0.85 · disproved by: The same commands appear multiple times in a tight window from one parent process, or the requesting host is a server or a jump box with no legitimate administrative role, or the commands target a domain admin group rather than the operator's own account - a pattern no administration workflow produces.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.**  
  `high_confidence` · score 0.8575 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_trust_abuse.fp_rule.auto.derived) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
- **A convincing observation for this class is: The observable that triggers this false positive is one native enumeration command - net user, whoami /all, dsacls, or nltest /domain_trusts - appearing in process command-line telemetry and filed as reconnaissance.**  
  `high_confidence` · score 0.854 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.admin_enumeration_command_is_dual_use) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>
- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at.**  
  `high_confidence` · score 0.814 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.auto.derived) states the full boundary.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
- **A convincing observation for this class is: The observable that triggers this false positive is AD enumeration performed with native Windows binaries or the ActiveDirectory PowerShell module rather than a purpose-built tool, filed either as malicious module use or as a detection gap because no command-line alert fired.**  
  `high_confidence` · score 0.808 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.living_off_the_land_ad_enumeration_is_dual_use) states the full boundary.
  sources: <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>

## Variant

- **Domain admin enumeration is a variant where a query for members of Domain Admins returns the domain administrator accounts.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the Domain Admins membership query returns no accounts or is denied for a non-admin caller.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/README.md>
- **AD trust enumeration is a variant where querying domain trusts returns the trusted and trusting domains in the forest.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the trust query returns no trusts and the domain list contains only the local domain.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/README.md>
- **The winbind lookup variant enumerates domain accounts through Samba's winbindd, because a local lookup service resolves directory names without a direct LDAP query.**  
  `high_confidence` · score 0.944 · disproved by: Wrong if winbindd is not running or wbinfo returns no accounts; then the variant channel is closed and enumeration must use another path.
  sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
- **A PowerShell Active Directory module variant enumerates Active Directory without RSAT or admin privileges, because the module can run on a domain-joined machine and query directory objects.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the module returns no directory objects without RSAT and matches the non-domain control, so enumeration did not occur. The distinguishing check is the no-RSAT result versus the baseline.
  sources: <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
- **An enum4linux variant of Active Directory enumeration uses the tool for LDAP reconnaissance, because the tool queries LDAP for domain users, groups and shares in one pass.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when enum4linux returns no LDAP objects and matches the non-LDAP control, so the tool did not enumerate the domain. The distinguishing check is the tool output versus the manual baseline.
  sources: <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax> · <https://www.thehacker.recipes/ad/recon/ldap>

## Bypass

- **A domain controller left at the default channel binding policy accepts a bind that carries no channel binding token at all, so relay protection is off unless the policy has been explicitly raised - and only the Always setting actually blocks the bind.**  
  `high_confidence` · score 0.844 · disproved by: Show the domain controllers have channel binding token requirements set to Always with logging enabled, and that a bind carrying no channel binding token is rejected by the DC rather than merely logged. Then relay protection is active and the bypass does not exist on that target.
  sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>

## False-positive rules

- **Hypothesis:** LDAP entries returned to an authenticated user prove enumeration is possible for anyone
  - **Invalidated by:** the anonymous bind returned no entries while the authenticated bind returned the directory, so enumeration required credentials
  - **Rule:** authenticated directory access is not public enumeration; require an unauthenticated or low-privilege bind to return the entries claimed

- **Hypothesis:** A list of user names in a page proves the directory can be enumerated
  - **Invalidated by:** the names were a static list in the page and the directory returned no entries to the same query, so the page did not enumerate the directory
  - **Rule:** a name list on a page is not directory enumeration; require the directory itself to return the entries to the claimed identity

- **Hypothesis:** An authenticated domain enumeration does not prove public ldap enumeration, because the anonymous bind returned no entries while the authenticated bind returned the directory.
  - **Invalidated by:** Wrong if the anonymous bind returns the same entries as the authenticated bind; then the directory enumerates publicly and the rule does not apply.
  - **Rule:** An authenticated domain enumeration does not prove public ldap enumeration, because the anonymous bind returned no entries while the authenticated bind returned the directory.

- **Hypothesis:** Returning the root DSE to an LDAP query proves domain enumeration
  - **Invalidated by:** the follow-on query returned no user or group objects to the low-privilege bind, so only the root DSE was disclosed
  - **Rule:** a root DSE is a discovery pointer, not domain enumeration; require user or group entries to be returned before reporting enumeration

## Related classes (via chains)

- `lateral_movement` Lateral Movement (1 chains)
- `internal_recon` Internal Network Reconnaissance (1 chains)
- `info_disclosure` Information Disclosure (1 chains)
