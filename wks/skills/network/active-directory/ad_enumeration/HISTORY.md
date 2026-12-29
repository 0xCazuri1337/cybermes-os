# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 42 (supported 36), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 21:58 — 183 diff lines
- items: 5 (supported 3), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- ad_enumeration@current
+++ ad_enumeration@new
@@ -15,169 +15,25 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-200 · OWASP —
-> evidence: 42 items, 36 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 3 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 Domain membership is queryable without authentication on common paths, so the directory's own structure discloses the map needed to attack it.
 
 **Also called:** ad enumeration, domain enumeration, ldap enumeration of ad, cldap, trust enumeration, domain trust enumeration
 
 
-## Prerequisites (do not start without these)
-
-- A directory listing claim requires an authenticated principal first, because anonymous access to many directories is refused and the listing then proves nothing about enumeration.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the bind is refused or the account is disabled; then no authenticated enumeration occurred and the claim must be withdrawn.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- In an Active Directory environment a non-privileged domain user can enumerate the domain forest, domain controllers, group membership and domain trust relationships, and that enumeration is the prerequisite for kerberoasting and ACL abuse rather than an end in itself.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the same enumeration queries fail for a standard domain user and only succeed with an explicit administrative credential or a host-specific privilege, then low-privilege enumeration is not available in that domain and this prerequisite does not hold.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-powerview.md>
-
-## Recon signals (where to look)
-
-- An anonymous SMB session that returns a full user listing and the domain password policy is an early observable for enumeration, but it is a read-only baseline capability rather than a credential compromise.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the anonymous session yields only public directory metadata and no secret, hash, or policy-derived credential, then the enumeration finding reduces to a hardening gap about anonymous access, and any claim of credential compromise from it is invalid.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-- LDAP search volume from a non-administrative endpoint is the signal of directory enumeration, because ordinary logon traffic does not issue broad directory searches.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if every broad search originates from a documented management or monitoring host; then the volume is administration, not enumeration.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-
 ## Techniques (what to change)
 
-- A principal holding both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain object can perform DCSync to dump all domain hashes including krbtgt.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Either replication right is missing, or the principal is not in a position to invoke DRS replication against a DC.
-  - Sources: <https://docs.tenable.com/identity-exposure/on-premises/Content/User/AttackPath/DCSync.htm> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
-- Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when coercion of a domain controller does not yield relayable authentication, or when LDAP signing and channel binding reject the relayed authentication to the second DC. Settle it by attempting the coercion and relay and observing whether a computer object with delegation rights is created on the target DC; if coercion fails or the relay is rejected, the takeover chain does not complete.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Domain account enumeration lists domain users and groups with ordinary utilities, because the directory answers listing commands to any authenticated principal.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the listing commands return no accounts or are refused for the low-privilege principal; then the directory does not enumerate to that identity.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the domain controller refuses LDAP binds without a valid credential AND denies all enumeration to a standard user account, then this technique has no foothold; an empty result set from a genuinely authenticated query disproves it.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- Identify AD CS infrastructure: the attacker identifies if AD CS is present in the environment by enumerating domain controllers and checking for certificate-related services.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when enumerating domain controllers and checking certificate services shows no AD CS infrastructure, or when no certificate-related service responds. Settle it by enumerating DCs and querying for the certificate services and CA objects; if the enumeration finds no CA and no certificate services, AD CS is not present.
-  - Sources: <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
-- Second point: MFA is largely ineffective against this technique once initial access has been obtained, because authentication can be made directly to a Domain Controller over NTLM (14), which does not support it.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when direct NTLM authentication to the domain controller is disabled or blocked so that an MFA challenge is required for the attempted login. Settle it by attempting an NTLM login to the DC from a test host and checking whether it succeeds without MFA; if authentication is denied or MFA is enforced, the bypass does not apply.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
-- The KRBTGT object being the root of trust for the domain, its compromise requires a coordinated reset of every user and computer object password, and may lead to rebuilding the domain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a single KRBTGT reset without resetting every user and computer password still invalidates forged tickets, or when the domain continues to trust tickets across the reset without rebuild. Settle it by rotating only the KRBTGT hash and replaying a previously forged TGT; if it is rejected after that single reset, the coordinated full reset is not required.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
-- The dscl query variant enumerates domain accounts on macOS through Directory Services, because dscl resolves directory objects without the Net utility.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if dscl returns only local accounts or the directory connection fails; then no domain enumeration occurred through this channel.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-
-## Tests
-
-- An Active Directory domain enumeration test verifies enumeration by comparing LDAP and net user /domain responses against a baseline that returns no domain accounts.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a reachable LDAP server from one that actually discloses domain enumeration data.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- An enumeration test compares entries returned to an anonymous bind against an authenticated bind, because identical responses prove the directory enumerates without credentials.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the anonymous bind returns no entries while the authenticated bind returns the directory; then enumeration requires credentials and the test fails.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- BloodHound AD enumeration is proved by collecting AD objects with BloodHound and receiving a graph of users, groups and sessions.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when BloodHound collection returns no AD objects and the collector is denied directory access.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/README.md>
-- Domain user enumeration is proved by querying AD and receiving a listing of domain user accounts including administrators.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the AD query returns no user objects and LDAP search for users is rejected without authentication.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/README.md>
-- Kerberoasting requires an authenticated domain account to request a service ticket and a target service account with a registered SPN; the returned ticket is encrypted with the service account's key and can be cracked offline.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the target account has no SPN, or the ticket uses an encryption type that is not crackable within the engagement's budget, the request is not evidence of a recoverable credential. A service ticket is not a cracked password until the key is recovered.
-  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
-- To decide this case, observe: Both framings are wrong: the same module an administrator uses for routine domain queries is the one an attacker reuses, so its presence is not evidence either way, and an attacker who proxies requests through a beacon rather than a local shell produces no command line to alert on in the first place.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_enumeration.fp_rule.living_off_the_land_ad_enumeration_is_dual_use) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
-- To decide this case, observe: This is a detection-validation instrument rather than an alert: seeding unprivileged decoy accounts lets a team measure, before an incident, whether its log pipeline actually carries the events that distinguish reconnaissance from normal administration.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ad_enumeration.validation.tripwire_accounts_as_deterministic_probe) states the full boundary.
-  - Sources: <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
-
-## Validation bar (how to prove it)
-
-- A group enumeration validation queries the directory for group membership and compares it against a baseline group known to be empty, because only a non-empty differential proves the query enumerates.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if both queries return identical empty results; then the search enumerates nothing and the validation fails.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- Purpose-built AD tripwire accounts that are never referenced by production services generate deterministic alerts on Windows Security events 4625, 4768, 4769 and 4771 the moment an attacker enumerates or attempts to use them, validating whether an environment would actually detect reconnaissance.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the decoy accounts receive no alerts during a controlled adversary-emulation run while events 4625/4768/4769/4771 are confirmed present in the log pipeline, the validation premise fails.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
-- Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The requesting host is a domain controller and the requesting principal is an account legitimately entrusted with replication rights for that domain, with a matching service or backup schedule behind the traffic, in which case the requests are ordinary replication and the abuse hypothesis fails.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
-
-## False-positive rules (when to reject it)
-
-- A single instance of a native enumeration command (net user, whoami /all, dsacls, nltest /domain_trusts) from a workstation is a dual-use tool and not a finding on its own; the signal is a CLUSTER of these commands inside a short window from one process tree, because each individual command is a documented day-one administration action.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The same commands appear multiple times in a tight window from one parent process, or the requesting host is a server or a jump box with no legitimate administrative role, or the commands target a domain admin group rather than the operator's own account - a pattern no administration workflow produces.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>
-- AD enumeration performed with native Windows binaries or the ActiveDirectory PowerShell module rather than a purpose-built tool is living-off-the-land tradecraft, not a distinct vulnerability; do not file the absence of a command-line alert as a control failure, because the same module an administrator uses for routine domain queries is the one an attacker reuses.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The enumeration module is loaded and its cmdlets invoked from a host with no legitimate administrative role, or the querying account is a service account that has no reason to enumerate the domain, which places the activity outside any administration workflow.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
-- An authenticated domain enumeration does not prove public ldap enumeration, because the anonymous bind returned no entries while the authenticated bind returned the directory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the anonymous bind returns the same entries as the authenticated bind; then the directory enumerates publicly and the rule does not apply.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
-- Reject a ad_enumeration finding until it is distinguished from the adjacent behaviour this class also covers. "Purpose-built AD tripwire accounts that are never referenced by production services generate deterministic alerts on Windows Security events 4625, 4768, 4769 and 4771 the moment an attacker enumerates or attempts to use them, validating..." and "Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Domain account names, group memberships and privilege are discoverable" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_trust_abuse.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
... (truncated)
```

## 2026-12-05 22:00 — 29 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- ad_enumeration@current
+++ ad_enumeration@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-200 · OWASP —
-> evidence: 5 items, 3 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
 Domain membership is queryable without authentication on common paths, so the directory's own structure discloses the map needed to attack it.
 
@@ -28,9 +28,15 @@
 - Advanced BloodHound/Cypher queries for AD enumeration: SharpEdges, custom queries for privilege escalation paths  _(merged 1 duplicate row(s))_
   - **Disproof:** Tiered admin, monitoring BloodHound collection (Event 4662, 5136), restrict LDAP
   - Sources: <https://github.com/BloodHoundAD/SharpEdges> · <https://github.com/SpecterOps/BloodHound> · <https://github.com/fox-it/BloodHound.py>
+- Certipy for AD CS enumeration: certificate template abuse, ESC1-ESC11, NTLM relay to AD CS  _(merged 1 duplicate row(s))_
+  - **Disproof:** Remove dangerous template perms, enable approval, EPA, restrict NTLM, monitor Event 4886, 4887
+  - Sources: <https://github.com/dirkjanm/PKINITtools> · <https://github.com/ly4k/Certipy> · <https://github.com/ly4k/Certipy/wiki/ESC1>
 - Group Policy Preferences (GPP) password enumeration: SYSVOL cpassword, Groups.xml, Services.xml, ScheduledTasks.xml  _(merged 1 duplicate row(s))_
   - **Disproof:** Remove GPP passwords, use LAPS, restrict SYSVOL read, delete old policies
   - Sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Get-GPPPassword.ps1> · <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/t0thkr1s/gpp-decrypt>
+- Kerberos delegation enumeration: unconstrained, constrained, resource-based constrained, RBCD abuse paths  _(merged 1 duplicate row(s))_
+  - **Disproof:** Avoid unconstrained, constrain delegation, monitor msDS-AllowedToActOnBehalfOfOtherIdentity writes, Protected Users group
+  - Sources: <https://github.com/BloodHoundAD/SharpEdges> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection/protected-users-security-group>
 - LDAP anonymous enumeration: RootDSE, naming contexts, schema, domain controllers, trusts without credentials  _(merged 1 duplicate row(s))_
   - **Disproof:** Restrict anonymous LDAP (dsHeuristics), LDAP signing, LDAPS only, network segmentation
   - Sources: <https://github.com/cddmp/enum4linux-ng> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8d1f7c5f-9c7d-4e7a-9c7d-4e7a9c7d4e7a>
```
