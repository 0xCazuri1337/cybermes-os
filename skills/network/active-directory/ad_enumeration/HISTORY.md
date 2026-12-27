# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 37 (supported 37), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 138 diff lines
- items: 37 (supported 37), FP rules 8, chains 1, state mature

```diff
--- ad_enumeration@current
+++ ad_enumeration@new
@@ -2,7 +2,7 @@
 id: "ad_enumeration-hunting"
 name: "Active Directory Enumeration"
 class_id: "ad_enumeration"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Active Directory Enumeration in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -204,3 +204,126 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/ad_enumeration/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_enumeration`
+
+
+## Purpose & Scope
+
+Hunting skill for **Active Directory Enumeration** (class `ad_enumeration`, surface `ad`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 37 curated items (37 supported), 8 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- An anonymous SMB session that returns a full user listing and the domain password policy is an early observable for enumeration, but it is a read-only baseline capability rather than a credential compromise.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the anonymous session yields only public directory metadata and no secret, hash, or policy-derived credential, then the enumeration finding reduces to a hardening gap about anonymous access, and any claim of credential compromise from it is invalid.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+- LDAP search volume from a non-administrative endpoint is the signal of directory enumeration, because ordinary logon traffic does not issue broad directory searches.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every broad search originates from a documented management or monitoring host; then the volume is administration, not enumeration.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+
+
+## Prerequisites & Inputs
+
+- A directory listing claim requires an authenticated principal first, because anonymous access to many directories is refused and the listing then proves nothing about enumeration.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the bind is refused or the account is disabled; then no authenticated enumeration occurred and the claim must be withdrawn.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- Directory enumeration output is only a finding once compared against a baseline of what an unprivileged authenticated account can already read, because modern AD tooling returns surprising privilege paths for ordinary non-admin users.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The same enumeration run against a genuinely unprivileged account reproduces the identical object set and edges, showing the tool's output reflects default read access rather than any escalation.
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2022-1625> · <https://www.helpnetsecurity.com/2024/01/15/adalanche-open-source-active-directory-acl-visualizer-explorer/>
+- In an Active Directory environment a non-privileged domain user can enumerate the domain forest, domain controllers, group membership and domain trust relationships, and that enumeration is the prerequisite for kerberoasting and ACL abuse rather than an end in itself.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the same enumeration queries fail for a standard domain user and only succeed with an explicit administrative credential or a host-specific privilege, then low-privilege enumeration is not available in that domain and this prerequisite does not hold.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-powerview.md>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A principal holding both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain object can perform DCSync to dump all domain hashes including krbtgt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Either replication right is missing, or the principal is not in a position to invoke DRS replication against a DC.
+  - Sources: <https://docs.tenable.com/identity-exposure/on-premises/Content/User/AttackPath/DCSync.htm> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when coercion of a domain controller does not yield relayable authentication, or when LDAP signing and channel binding reject the relayed authentication to the second DC. Settle it by attempting the coercion and relay and observing whether a computer object with delegation rights is created on the target DC; if coercion fails or the relay is rejected, the takeover chain does not complete.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- Domain account enumeration lists domain users and groups with ordinary utilities, because the directory answers listing commands to any authenticated principal.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the listing commands return no accounts or are refused for the low-privilege principal; then the directory does not enumerate to that identity.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain controller refuses LDAP binds without a valid credential AND denies all enumeration to a standard user account, then this technique has no foothold; an empty result set from a genuinely authenticated query disproves it.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- Identify AD CS infrastructure: the attacker identifies if AD CS is present in the environment by enumerating domain controllers and checking for certificate-related services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when enumerating domain controllers and checking certificate services shows no AD CS infrastructure, or when no certificate-related service responds. Settle it by enumerating DCs and querying for the certificate services and CA objects; if the enumeration finds no CA and no certificate services, AD CS is not present.
+  - Sources: <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
+- Second point: MFA is largely ineffective against this technique once initial access has been obtained, because authentication can be made directly to a Domain Controller over NTLM (14), which does not support it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when direct NTLM authentication to the domain controller is disabled or blocked so that an MFA challenge is required for the attempted login. Settle it by attempting an NTLM login to the DC from a test host and checking whether it succeeds without MFA; if authentication is denied or MFA is enforced, the bypass does not apply.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/> · <https://pentestlab.blog/2019/09/05/microsoft-exchange-password-spraying/>
+- The KRBTGT object being the root of trust for the domain, its compromise requires a coordinated reset of every user and computer object password, and may lead to rebuilding the domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a single KRBTGT reset without resetting every user and computer password still invalidates forged tickets, or when the domain continues to trust tickets across the reset without rebuild. Settle it by rotating only the KRBTGT hash and replaying a previously forged TGT; if it is rejected after that single reset, the coordinated full reset is not required.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+- The dscl query variant enumerates domain accounts on macOS through Directory Services, because dscl resolves directory objects without the Net utility.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if dscl returns only local accounts or the directory connection fails; then no domain enumeration occurred through this channel.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Domain account names, group memberships and privilege are discoverable through LDAP with an ordinary domain credential, so a single low-privilege login yields the target list that every later password attack or lateral move is aimed at.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks>
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_trust_abuse.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1484/> · <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
+- A convincing observation for this class is: The observable that triggers this false positive is AD enumeration performed with native Windows binaries or the ActiveDirectory PowerShell module rather than a purpose-built tool, filed either as malicious module use or as a detection gap because no command-line alert fired.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.living_off_the_land_ad_enumeration_is_dual_use) states the full boundary.
+  - Sources: <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
+- A convincing observation for this class is: The observable that triggers this false positive is one native enumeration command - net user, whoami /all, dsacls, or nltest /domain_trusts - appearing in process command-line telemetry and filed as reconnaissance.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_enumeration.fp_rule.admin_enumeration_command_is_dual_use) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>
+
+
+## Validation & False-Positive Rejection
+
+- A group enumeration validation queries the directory for group membership and compares it against a baseline group known to be empty, because only a non-empty differential proves the query enumerates.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both queries return identical empty results; then the search enumerates nothing and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://www.rfc-editor.org/rfc/rfc4511.html>
+- Purpose-built AD tripwire accounts that are never referenced by production services generate deterministic alerts on Windows Security events 4625, 4768, 4769 and 4771 the moment an attacker enumerates or attempts to use them, validating whether an environment would actually detect reconnaissance.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the decoy accounts receive no alerts during a controlled adversary-emulation run while events 4625/4768/4769/4771 are confirmed present in the log pipeline, the validation premise fails.
+  - Sources: <https://attack.mitre.org/techniques/T1087/002/> · <https://horizon3.ai/attack-research/defending-with-ad-tripwires-goad-walkthrough/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md>
+- Testing whether the requesting principal actually holds domain replication rights, and whether the requesting host is a domain controller, separates a replication-credential abuse attempt from ordinary replication traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The requesting host is a domain controller and the requesting principal is an account legitimately entrusted with replication rights for that domain, with a matching service or backup schedule behind the traffic, in which case the requests are ordinary replication and the abuse hypothesis fails.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **LDAP entries returned to an authenticated user prove enumeration is possible for anyone** — killed by: the anonymous bind returned no entries while the authenticated bind returned the directory, so enumeration required credentials
+- **A list of user names in a page proves the directory can be enumerated** — killed by: the names were a static list in the page and the directory returned no entries to the same query, so the page did not enumerate the directory
+- **An authenticated domain enumeration does not prove public ldap enumeration, because the anonymous bind returned no entries while the authenticated bind returned the directory.** — killed by: Wrong if the anonymous bind returns the same entries as the authenticated bind; then the directory enumerates publicly and the rule does not apply.
+- **Returning the root DSE to an LDAP query proves domain enumeration** — killed by: the follow-on query returned no user or group objects to the low-privilege bind, so only the root DSE was disclosed
+
+
+## Output Format
+
... (truncated)
```
