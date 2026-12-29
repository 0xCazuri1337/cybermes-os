# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 32 (supported 0), FP rules 5, chains 2, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 141 diff lines
- items: 32 (supported 32), FP rules 8, chains 2, state mature

```diff
--- ad_group_policy@current
+++ ad_group_policy@new
@@ -15,13 +15,136 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 32 items, 0 supported, 5 FP rules, 2 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 32 items, 32 supported, 8 FP rules, 2 chains
+> maturity: **mature**
 
 Group Policy is applied as files in a share that authenticated administrators may write, so editing the policy changes what every affected machine does.
 
 **Also called:** gpo, group policy, group policy preference, sysvol, netlogon, gpt.ini, scheduled tasks via gpo
 
+
+## Prerequisites (do not start without these)
+
+- A GPO abuse claim requires the policy's scope of management first, because a GPO linked to a break-glass OU affects none of the ordinary accounts it is said to compromise.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the GPO applies only to a dedicated group the test accounts do not belong to; then the policy cannot affect the claimed accounts and the abuse claim fails.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- A GPO's blast radius is set entirely by where its container is linked in the directory tree, so a link at the domain root reaches every user and computer object beneath it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The gPLink value does not place the policy at the domain root or a broad OU - it points at a narrow container holding few or no reachable computer objects - or the object named in the report is not a Group Policy Container at all, in which case link scope is not the enabling condition and a different mechanism must be named.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+
+## Recon signals (where to look)
+
+- A 5136 modification to gPLink on the domain root or on a sensitive OU by an account outside the authorised GPO administration set is the earliest observable of domain-wide GPO abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The gPLink modification is attributable to an account inside the authorised GPO administration set and matches a recorded change window, or the modified object is not a policy-bearing link but a routine OU rename or delegation change that happens to share the attribute name.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- GPO abuse detonates late, because computer configuration applies only on reboot or policy refresh, so a GPO written today can sit dormant in the endpoint cache for a day before any visible effect.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The Group Policy History and Shadow registry keys on the endpoints show the policy was applied in the same interval it was authored, or no endpoint in scope has a cached copy of the GPO at all, which means there was no dormant window and the dormancy signal does not apply to this incident.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- GPO modification traffic is the signal of group policy abuse, because policy edits replicate through SYSVOL to every domain controller.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every version change corresponds to a documented change ticket and an authorized administrator; then the traffic is administration, not abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- Image, text, script, ScheduledTasks.xml or modified registry.pol/GptTmpl.inf files appearing under SYSVOL Policies from a source other than legitimate replication is the earliest file-side observable of a GPO write.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Every file creation under SYSVOL Policies in the window is attributable to the domain controller replication path or to a documented software deployment agent with a maintenance window, and no file in any GPO's template differs from its recorded baseline.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+
+## Techniques (what to change)
+
+- Editing a GPO's SYSVOL template files directly, bypassing the Group Policy Management Console, changes what every linked machine applies while leaving no directory-object audit trail.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Every SYSVOL template change in the window is accompanied by a matching 5136 on the corresponding groupPolicyContainer object and the change is attributable to an authorised GPO administrator account, which means the GPMC path was used and no hijack occurred.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- GPO abuse does not require domain admin, because GPO access control permissions can be delegated to ordinary domain users, so the control to audit is write delegation on the policy object rather than membership of a privileged group.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No non-domain-admin principal holds write, apply or edit permission on any GPO, its files in SYSVOL, or the OU/site link that scopes it, and the delegated rights found are documented and approved for the administrative function that requires them.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- GPO access control permissions can be delegated to an ordinary user, so a non-administrator can hold the exact write right that GPO abuse needs without domain administrator membership.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no non-administrative principal holds write-eligible permissions on the test GPO container and the permission set matches the no-delegation control, so the access control cannot be delegated to ordinary users The distinguishing check is the write-eligible principals on the delegated GPO container versus the principals on the no-delegation control GPO If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
+- GPO settings that only change appearance and access state - wallpaper, lock screen image, logon banner text, local administrator account status - deliver domain-wide impact with no malware on disk.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The GPO in question configures no wallpaper, lock screen, logon banner or administrator account state, and its settings resolve to an approved baseline with no SYSVOL-referenced file paths, in which case this impact channel is not what the actor used and a different mechanism must be named.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- GPOs live as files in a predictable SYSVOL Policies path, so write access to that path modifies the policy every linked computer applies.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the SYSVOL Policies path is read-only for the test account or writes to the policy files are denied; then the predictable path is not a modification path.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- Group Policy Objects are file sets in the SYSVOL network path, so write access to SYSVOL lets one write change the behaviour of every machine and user the policy applies to.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If SYSVOL and the Policies tree are writable only by Domain Admins and machine accounts, and no lower-privilege principal can create or modify a GPO file, then no GPO-based code execution path exists from that account.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
+- Group Policy abuse reaches every computer in scope because the service determines applicable GPOs from site, domain and OU membership at each logon.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no computer in the claimed scope is a member of the linked OU or site; then the modified policy applies to nothing and the abuse does not spread.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- Group Policy settings are stored as files under the predictable SYSVOL Policies network path, so write access to that path allows a non-administrator to change policy content that every computer in the domain consumes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the SYSVOL Policies folders show no writable entries for the low-privilege user and the test file cannot be created, so file-side write access is not available to that principal The distinguishing check is the directory listing and file creation result for the writable policy folder versus the read-only policy folder baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
+- Writing a ScheduledTasks.xml entry into a linked GPO's SYSVOL template creates a SYSTEM-context scheduled task on every machine in scope, without placing a binary on the endpoint.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The ScheduledTasks.xml in question is byte-identical to the last approved baseline for that GPO and its versionNumber matches, or the task definition points at a local signed binary with no SYSVOL UNC source and no GPO-scoped trigger, in which case no GPO-delivered execution path exists.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+
+## Tests
+
+- A GPO hijack test attempts to write the policy files and compares the result against a read-only control, because only a successful write to the policy folder proves modification.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the write to the policy folder is denied with the same status as the control; then the test account cannot modify GPOs and no hijack is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- A group policy write test compares the SYSVOL Policies template and the AD GPO container against the approved baseline to verify delegated GPO write access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates delegated write from a read-only GPO view, which shows the container without any SYSVOL template change.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
+- A malicious Group Policy Object linked at the domain root proves group policy abuse when domain-joined computers execute the policy payload, because the GPO applies to the whole domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a test GPO linked at the domain root does not apply to joined computers and their policy state matches the baseline, so the GPO did not control them. The distinguishing check is the applied policy on joined computers with the linked test GPO versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- Because all domain accounts can read GPOs by default, a low-privilege test can inventory policy settings to locate the delegation and linking that GPO abuse needs.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the low-privilege account cannot list or read GPO contents beyond public defaults and the readable list matches the no-membership baseline, so policy contents are not discoverable to ordinary users The distinguishing check is the readable GPO list for the ordinary domain account versus the GPO list for the no-membership baseline account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
+
+## Validation bar (how to prove it)
+
+- A GPO validation compares a member login against a non-member login, because only a differential in applied policy proves the GPO reaches the claimed accounts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both logins show identical applied settings; then the GPO applies to neither and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+- Comparing SYSVOL template hashes against each GPO's versionNumber, and checking for a matching 5136, separates a GPMC-administrated change from a direct SYSVOL hijack.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Every GPO whose SYSVOL template hash moved also shows an incremented versionNumber and a matching 5136 from an authorised GPO administrator, which proves the supported path was used and the versionNumber/hash disagreement test returns clean for the whole estate.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- Delegated GPO write access is proven when the Active Directory GPO container permissions and the SYSVOL Policies files both change for the same GPO, not when only one side changes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when only the container permissions change while the SYSVOL template hash stays identical to the baseline, so no policy content was actually written The distinguishing check is the SYSVOL template hash for the delegated GPO versus the SYSVOL template hash for the non-delegated control GPO after the same probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
+
+## False-positive rules (when to reject it)
+
+- A SYSVOL Policies write that matches the approved baseline content and the versionNumber bump of the accountable GPO administrator is normal policy deployment, not GPO abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The SYSVOL write came from an account outside the authorised GPO administrator set, or the template content differs from the approved baseline while versionNumber was left unchanged, which rules out the supported deployment path and makes this administration.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- A groupPolicyContainer created, linked or modified by an account inside the authorised GPO administration set during a recorded change window is normal administration, not GPO abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The account that created or linked the GPO is outside the authorised GPO administration set, or the SYSVOL change came from a source other than DC replication, in which case the administrative explanation does not hold and the change must be escalated regardless of how routine it looks.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- A visible SYSVOL share is not GPO hijacking, because hijacking requires write access to the policy files themselves, not merely read access to the share.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the write attempt to the policy files succeeds for the test account; then the share is writable and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Operationally: hunt the SYSVOL Policies tree for ScheduledTasks.xml content that differs from the GPO's versionNumber baseline, and treat a scheduled task appearing on many hosts at once with a definition sourced from a UNC SYSVOL path as a GPO-delivery artefact rather than a host compromise.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_group_policy.technique.gpo_scheduled_task_xml_executes_code_domain_wide) states the full boundary.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+
+## Variants
+
+- A group policy variant detects modification to Group Policy Object attributes that adds privileges to user accounts, because the GPO change grants the new privileges across the domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the GPO change does not add privileges and the level matches the baseline, so no privilege was added. The distinguishing check is the privilege level versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1482/> · <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-24-group-policy-abuse-for-privilege-addition.html>
... (truncated)
```
