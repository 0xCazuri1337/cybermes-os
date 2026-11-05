<!-- GENERATED from db/wks.db — do not edit -->
# Group Policy Abuse

> surface: `ad` · CWE: CWE-269 · OWASP: —
> maturity: **mature** — 32 items, 32 supported, 8 FP rules, 2 chains

Group Policy is applied as files in a share that authenticated administrators may write, so editing the policy changes what every affected machine does.

**Aliases:** gpo, group policy, group policy preference, sysvol, netlogon, gpt.ini, scheduled tasks via gpo

## Prerequisite

- **A GPO abuse claim requires the policy's scope of management first, because a GPO linked to a break-glass OU affects none of the ordinary accounts it is said to compromise.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the GPO applies only to a dedicated group the test accounts do not belong to; then the policy cannot affect the claimed accounts and the abuse claim fails.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **A GPO's blast radius is set entirely by where its container is linked in the directory tree, so a link at the domain root reaches every user and computer object beneath it.**  
  `high_confidence` · score 0.89 · disproved by: The gPLink value does not place the policy at the domain root or a broad OU - it points at a narrow container holding few or no reachable computer objects - or the object named in the report is not a Group Policy Container at all, in which case link scope is not the enabling condition and a different mechanism must be named.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Signal

- **GPO modification traffic is the signal of group policy abuse, because policy edits replicate through SYSVOL to every domain controller.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every version change corresponds to a documented change ticket and an authorized administrator; then the traffic is administration, not abuse.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **Image, text, script, ScheduledTasks.xml or modified registry.pol/GptTmpl.inf files appearing under SYSVOL Policies from a source other than legitimate replication is the earliest file-side observable of a GPO write.**  
  `high_confidence` · score 0.9265 · disproved by: Every file creation under SYSVOL Policies in the window is attributable to the domain controller replication path or to a documented software deployment agent with a maintenance window, and no file in any GPO's template differs from its recorded baseline.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **A 5136 modification to gPLink on the domain root or on a sensitive OU by an account outside the authorised GPO administration set is the earliest observable of domain-wide GPO abuse.**  
  `high_confidence` · score 0.899 · disproved by: The gPLink modification is attributable to an account inside the authorised GPO administration set and matches a recorded change window, or the modified object is not a policy-bearing link but a routine OU rename or delegation change that happens to share the attribute name.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **GPO abuse detonates late, because computer configuration applies only on reboot or policy refresh, so a GPO written today can sit dormant in the endpoint cache for a day before any visible effect.**  
  `high_confidence` · score 0.8655 · disproved by: The Group Policy History and Shadow registry keys on the endpoints show the policy was applied in the same interval it was authored, or no endpoint in scope has a cached copy of the GPO at all, which means there was no dormant window and the dormancy signal does not apply to this incident.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Technique

- **Group Policy abuse reaches every computer in scope because the service determines applicable GPOs from site, domain and OU membership at each logon.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no computer in the claimed scope is a member of the linked OU or site; then the modified policy applies to nothing and the abuse does not spread.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **GPOs live as files in a predictable SYSVOL Policies path, so write access to that path modifies the policy every linked computer applies.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the SYSVOL Policies path is read-only for the test account or writes to the policy files are denied; then the predictable path is not a modification path.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **Writing a ScheduledTasks.xml entry into a linked GPO's SYSVOL template creates a SYSTEM-context scheduled task on every machine in scope, without placing a binary on the endpoint.**  
  `high_confidence` · score 0.9265 · disproved by: The ScheduledTasks.xml in question is byte-identical to the last approved baseline for that GPO and its versionNumber matches, or the task definition points at a local signed binary with no SYSVOL UNC source and no GPO-scoped trigger, in which case no GPO-delivered execution path exists.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **GPO access control permissions can be delegated to an ordinary user, so a non-administrator can hold the exact write right that GPO abuse needs without domain administrator membership.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when no non-administrative principal holds write-eligible permissions on the test GPO container and the permission set matches the no-delegation control, so the access control cannot be delegated to ordinary users The distinguishing check is the write-eligible principals on the delegated GPO container versus the principals on the no-delegation control GPO If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
- **Group Policy settings are stored as files under the predictable SYSVOL Policies network path, so write access to that path allows a non-administrator to change policy content that every computer in the domain consumes.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the SYSVOL Policies folders show no writable entries for the low-privilege user and the test file cannot be created, so file-side write access is not available to that principal The distinguishing check is the directory listing and file creation result for the writable policy folder versus the read-only policy folder baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
- **GPO settings that only change appearance and access state - wallpaper, lock screen image, logon banner text, local administrator account status - deliver domain-wide impact with no malware on disk.**  
  `high_confidence` · score 0.863 · disproved by: The GPO in question configures no wallpaper, lock screen, logon banner or administrator account state, and its settings resolve to an approved baseline with no SYSVOL-referenced file paths, in which case this impact channel is not what the actor used and a different mechanism must be named.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-ldap> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **GPO abuse does not require domain admin, because GPO access control permissions can be delegated to ordinary domain users, so the control to audit is write delegation on the policy object rather than membership of a privileged group.**  
  `high_confidence` · score 0.85 · disproved by: No non-domain-admin principal holds write, apply or edit permission on any GPO, its files in SYSVOL, or the OU/site link that scopes it, and the delegated rights found are documented and approved for the administrative function that requires them.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **Group Policy Objects are file sets in the SYSVOL network path, so write access to SYSVOL lets one write change the behaviour of every machine and user the policy applies to.**  
  `high_confidence` · score 0.85 · disproved by: If SYSVOL and the Policies tree are writable only by Domain Admins and machine accounts, and no lower-privilege principal can create or modify a GPO file, then no GPO-based code execution path exists from that account.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
- **Editing a GPO's SYSVOL template files directly, bypassing the Group Policy Management Console, changes what every linked machine applies while leaving no directory-object audit trail.**  
  `high_confidence` · score 0.844 · disproved by: Every SYSVOL template change in the window is accompanied by a matching 5136 on the corresponding groupPolicyContainer object and the change is attributable to an authorised GPO administrator account, which means the GPMC path was used and no hijack occurred.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Test

- **A GPO hijack test attempts to write the policy files and compares the result against a read-only control, because only a successful write to the policy folder proves modification.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the write to the policy folder is denied with the same status as the control; then the test account cannot modify GPOs and no hijack is proven.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **A malicious Group Policy Object linked at the domain root proves group policy abuse when domain-joined computers execute the policy payload, because the GPO applies to the whole domain.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when a test GPO linked at the domain root does not apply to joined computers and their policy state matches the baseline, so the GPO did not control them. The distinguishing check is the applied policy on joined computers with the linked test GPO versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **A group policy write test compares the SYSVOL Policies template and the AD GPO container against the approved baseline to verify delegated GPO write access.**  
  `high_confidence` · score 0.94 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates delegated write from a read-only GPO view, which shows the container without any SYSVOL template change.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
- **Because all domain accounts can read GPOs by default, a low-privilege test can inventory policy settings to locate the delegation and linking that GPO abuse needs.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the low-privilege account cannot list or read GPO contents beyond public defaults and the readable list matches the no-membership baseline, so policy contents are not discoverable to ordinary users The distinguishing check is the readable GPO list for the ordinary domain account versus the GPO list for the no-membership baseline account If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>

## Validation

- **A GPO validation compares a member login against a non-member login, because only a differential in applied policy proves the GPO reaches the claimed accounts.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if both logins show identical applied settings; then the GPO applies to neither and the validation fails.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **Delegated GPO write access is proven when the Active Directory GPO container permissions and the SYSVOL Policies files both change for the same GPO, not when only one side changes.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when only the container permissions change while the SYSVOL template hash stays identical to the baseline, so no policy content was actually written The distinguishing check is the SYSVOL template hash for the delegated GPO versus the SYSVOL template hash for the non-delegated control GPO after the same probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
- **Comparing SYSVOL template hashes against each GPO's versionNumber, and checking for a matching 5136, separates a GPMC-administrated change from a direct SYSVOL hijack.**  
  `high_confidence` · score 0.899 · disproved by: Every GPO whose SYSVOL template hash moved also shows an incremented versionNumber and a matching 5136 from an authorised GPO administrator, which proves the supported path was used and the versionNumber/hash disagreement test returns clean for the whole estate.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Fp Rule

- **A visible SYSVOL share is not GPO hijacking, because hijacking requires write access to the policy files themselves, not merely read access to the share.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the write attempt to the policy files succeeds for the test account; then the share is writable and the rule does not apply.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **A groupPolicyContainer created, linked or modified by an account inside the authorised GPO administration set during a recorded change window is normal administration, not GPO abuse.**  
  `high_confidence` · score 0.8715 · disproved by: The account that created or linked the GPO is outside the authorised GPO administration set, or the SYSVOL change came from a source other than DC replication, in which case the administrative explanation does not hold and the change must be escalated regardless of how routine it looks.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **A SYSVOL Policies write that matches the approved baseline content and the versionNumber bump of the accountable GPO administrator is normal policy deployment, not GPO abuse.**  
  `high_confidence` · score 0.863 · disproved by: The SYSVOL write came from an account outside the authorised GPO administrator set, or the template content differs from the approved baseline while versionNumber was left unchanged, which rules out the supported deployment path and makes this administration.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Evidence

- **A convincing observation for this class is: Operationally: hunt the SYSVOL Policies tree for ScheduledTasks.xml content that differs from the GPO's versionNumber baseline, and treat a scheduled task appearing on many hosts at once with a definition sourced from a UNC SYSVOL path as a GPO-delivery artefact rather than a host compromise.**  
  `high_confidence` · score 0.8355 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ad_group_policy.technique.gpo_scheduled_task_xml_executes_code_domain_wide) states the full boundary.
  sources: <https://academy.hackthebox.com/course/preview/active-directory-trust-attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>

## Variant

- **The delegated write variant abuses GPOs through delegated access control, because write access to a GPO can be granted to a specific user or group without domain admin rights.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no user or group holds delegated write access to the GPO, or the edit attempt is denied; then delegation does not reach the policy and the variant fails.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- **A scheduled task created by modifying group policy settings creates a group policy variant where the task runs on every computer in scope, because the GPO distributes the task definition through SYSVOL.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when a test task added through group policy does not appear on computers in scope and their task list matches the baseline, so the GPO did not distribute the task. The distinguishing check is the task list in scope versus the baseline out-of-scope host.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **A group policy variant detects modification to Group Policy Object attributes that adds privileges to user accounts, because the GPO change grants the new privileges across the domain.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the GPO change does not add privileges and the level matches the baseline, so no privilege was added. The distinguishing check is the privilege level versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1482/> · <https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-24-group-policy-abuse-for-privilege-addition.html>
- **When the same setting exists in Group Policy and in MDM, Group Policy takes precedence, so a GPO write overrides the management channel normally used to harden the machines.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the effective value follows the MDM configuration after the Group Policy change and both channels produce identical results, so Group Policy does not override the management channel The distinguishing check is the effective setting value after the Group Policy change versus the effective value after the MDM-only change on the same machine If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>
- **A malicious GPO modification can deliver code domain-wide through a Scheduled Task, because the group policy computer configuration runs a task on every affected machine.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when no new task appears on the test machine after the policy refresh and the in-scope and out-of-scope machines show identical task lists, so policy-driven task delivery does not reach the machine The distinguishing check is the scheduled task list on the in-scope machine versus the scheduled task list on the out-of-scope control machine after the same refresh If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy>

## Chain Link

- **Write access delegated on a single widely-linked GPO converts one non-admin account into code execution on every machine the policy applies to, which is why the delegation is a domain-compromise primitive rather than a local misconfiguration.**  
  `high_confidence` · score 0.8775 · disproved by: The delegated principal cannot write the GPO or its SYSVOL files, or the GPO's link scope, security filtering and WMI filters resolve to a set of hosts the actor cannot already administer, so the policy edit never reaches a target.
  sources: <https://attack.mitre.org/techniques/T1484/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>

## False-positive rules

- **Hypothesis:** A GPO that applies to all users proves group policy abuse
  - **Invalidated by:** the GPO applied only to a dedicated break-glass group and the ordinary users it was said to affect never received it
  - **Rule:** a GPO's existence is not abuse; require the policy to actually apply to the accounts claimed before reporting group policy abuse

- **Hypothesis:** A writable SYSVOL share proves GPO hijacking
  - **Invalidated by:** the share was read-only for ordinary users and writes to the policy folder were denied, so no policy could be modified
  - **Rule:** a visible SYSVOL share is not hijacking; require write access to the policy files, not merely read access to the share

- **Hypothesis:** A groupPolicyContainer created, linked or modified by an account inside the authorised GPO administration set during a recorded change window is normal administration, not GPO abuse.
  - **Invalidated by:** The account that created or linked the GPO is outside the authorised GPO administration set, or the SYSVOL change came from a source other than DC replication, in which case the administrative explanation does not hold and the change must be escalated regardless of how routine it looks.
  - **Rule:** A groupPolicyContainer created, linked or modified by an account inside the authorised GPO administration set during a recorded change window is normal administration, not GPO abuse.

- **Hypothesis:** A visible SYSVOL share is not GPO hijacking, because hijacking requires write access to the policy files themselves, not merely read access to the share.
  - **Invalidated by:** Wrong if the write attempt to the policy files succeeds for the test account; then the share is writable and the rule does not apply.
  - **Rule:** A visible SYSVOL share is not GPO hijacking, because hijacking requires write access to the policy files themselves, not merely read access to the share.

- **Hypothesis:** A SYSVOL Policies write that matches the approved baseline content and the versionNumber bump of the accountable GPO administrator is normal policy deployment, not GPO abuse.
  - **Invalidated by:** The SYSVOL write came from an account outside the authorised GPO administrator set, or the template content differs from the approved baseline while versionNumber was left unchanged, which rules out the supported deployment path and makes this administration.
  - **Rule:** A SYSVOL Policies write that matches the approved baseline content and the versionNumber bump of the accountable GPO administrator is normal policy deployment, not GPO abuse.
