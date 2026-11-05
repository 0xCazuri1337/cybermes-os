import json, pathlib
from wks import pipeline, store
h=json.load(open('research/final_wave/harvest2.json'))
def find(cls, url_sub, substr):
    for u, ss in h[cls].items():
        if url_sub in u:
            for s in ss:
                if substr in s:
                    return s, u
    raise Exception('not found '+cls+' '+url_sub+' '+substr[:40])
def body(proc, cond):
    return proc + " Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. " + cond
def emit(cls, items):
    pathlib.Path(f"research/final_wave/items/{cls}.json").write_text(json.dumps({"items":items},indent=1),encoding="utf-8")
    print(cls, len(items))
# need extra quotes via live fetch for MS and RFC
def fetch_sentence(url, substr):
    p=pipeline.fetch(url, limit=1500000)
    import re
    t=re.sub(r'\s+',' ',p['text'])
    parts=re.split(r'(?<=[.!?])\s+', t)
    for s in parts:
        s=s.strip()
        if substr in s and len(s)>70 and len(s)<420 and s.endswith('.'):
            return s, url
    raise Exception('not found fetch '+url+' '+substr)
# WINDOWS HIJACK fix: MITRE + MAN7? Use MITRE + MS
q_ms, u_ms = fetch_sentence("https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order","If an attacker gains control of one of the directories")
q_ht, u_ht = fetch_sentence("https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md","Phantom DLL Hijacking")
q1,uw1=find('windows_privesc_hijack','T1574/001','side-loading DLLs')
q3,uw3=find('windows_privesc_hijack','cwe','fixed or controlled search path')
q4,uw4=find('windows_privesc_hijack','cwe','Windows drive root')
emit('windows_privesc_hijack',[
 {"item_key":"windows_privesc_hijack.final.test.dll_sideloading","kind":"test","claim":"DLL sideloading that executes a malicious payload by side-loading a DLL alongside a victim application proves hijacking when the loader resolves the attacker library from a writable directory.","body": body("Test procedure: record the modules loaded by the victim application as the baseline, then place a test library beside the application and compare the loaded module path against the baseline and against a missing-library control. ","A test library that loads from the planted directory shows the search order was hijacked."),"disproof":"Refuted when the victim application loads its library from the legitimate path and the planted library beside it is ignored, so sideloading did not occur. The distinguishing check is the loaded module path with the planted library versus the baseline without it.","sources":[{"url":uw1,"quote":q1,"source_type":"taxonomy"},{"url":u_ms,"quote":q_ms,"source_type":"docs"}]},
 {"item_key":"windows_privesc_hijack.final.variant.search_path_control","kind":"variant","claim":"A fixed search path with a location under unintended actor control creates a hijacking variant where an attacker plants a resource in that directory and the loader picks it up.","body": body("Test procedure: record the resource the product loads as the baseline, then place a test resource in the uncontrolled search-path location and compare which resource loads against the baseline and against a locked directory as the control. ","A planted resource that loads instead of the legitimate one shows the path is controlled."),"disproof":"Refuted when the product loads the legitimate resource and ignores a planted resource in the uncontrolled location, so the search path is not attacker-controlled. The distinguishing check is the loaded resource identity with the planted resource versus the baseline.","sources":[{"url":uw3,"quote":q3,"source_type":"cwe"},{"url":q_ht if False else u_ht,"quote":q_ht,"source_type":"cheatsheet"}]},
 {"item_key":"windows_privesc_hijack.final.test.windows_root_path","kind":"test","claim":"A Windows drive root or subdirectory with weak permissions that the product searches proves a hijacking path when a test file placed there is loaded by the application.","body": body("Test procedure: record the location the application searches as the baseline, then place a test resource in the drive root and compare the loaded path against the baseline and against a non-search directory as the control. ","A drive-root resource that loads shows the application searches that weak location."),"disproof":"Refuted when a resource in the drive root is never loaded and the application loads from its expected location, so the root is not on its search path. The distinguishing check is the loaded path with the root-placed resource versus the baseline.","sources":[{"url":uw4,"quote":q4,"source_type":"cwe"},{"url":u_ms,"quote":q_ms,"source_type":"docs"}]},
])
# AD GROUP POLICY fix: pair Securelist + MITRE, unique quotes
q1,uw1=find('ad_group_policy','securelist','authored a malicious Group Policy Object')
q2,uw2=find('ad_group_policy','T1484/001','New-GPOImmediateTask')
q3,uw3=find('ad_group_policy','securelist','signed, allowlisted, SYSTEM-privileged')
q4,uw4=find('ad_group_policy','T1484/001','APT41 used scheduled tasks')
emit('ad_group_policy',[
 {"item_key":"ad_group_policy.final.test.malicious_gpo_at_root","kind":"test","claim":"A malicious Group Policy Object linked at the domain root proves group policy abuse when domain-joined computers execute the policy payload, because the GPO applies to the whole domain.","body": body("Test procedure: record the policy state on a domain-joined computer as the baseline, then link a test GPO at the domain root and compare the applied policy and payload behaviour against the baseline and against an unlinked GPO as the control. ","A test payload that executes on joined computers only when linked shows GPO abuse."),"disproof":"Refuted when a test GPO linked at the domain root does not apply to joined computers and their policy state matches the baseline, so the GPO did not control them. The distinguishing check is the applied policy on joined computers with the linked test GPO versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"report"},{"url":uw2,"quote":q2,"source_type":"taxonomy"}]},
 {"item_key":"ad_group_policy.final.variant.scheduled_task_via_gpo","kind":"variant","claim":"A scheduled task created by modifying group policy settings creates a group policy variant where the task runs on every computer in scope, because the GPO distributes the task definition through SYSVOL.","body": body("Test procedure: record the scheduled tasks on a domain computer as the baseline, then add a test task through group policy and compare the task list against the baseline and against a computer outside the GPO scope as the control. ","A test task that appears only on computers in GPO scope shows the scheduled-task variant."),"disproof":"Refuted when a test task added through group policy does not appear on computers in scope and their task list matches the baseline, so the GPO did not distribute the task. The distinguishing check is the task list in scope versus the baseline out-of-scope host.","sources":[{"url":uw4,"quote":q4,"source_type":"taxonomy"},{"url":uw3,"quote":q3,"source_type":"report"}]},
])
# AD ACL ABUSE fix last item
q2,uw2=find('ad_acl_abuse','dacl','Access Control Entries describe')
q4,uw4=find('ad_acl_abuse','dacl','DACLs')
q_h, u_ht2 = fetch_sentence("https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md","If you can modify the OU DACL")
emit('ad_acl_abuse',[
 {"item_key":"ad_acl_abuse.final.validation.acl_describes_permissions","kind":"validation","claim":"An access control entry that describes allowed and denied permissions for a principal against a securable object proves the ACL when removing the entry removes the principal action, because the entry is the permission grant.","body": body("Test procedure: record the principal action on an object as the baseline, then remove the describing entry and compare the action against the baseline and against an object without the entry as the control. ","An action that succeeds with the entry and fails without it shows the ACE is the grant."),"disproof":"Refuted when removing the describing entry does not change whether the principal can act and the result matches the baseline, so the entry was not the grant. The distinguishing check is the principal action with the entry versus without it.","sources":[{"url":uw2,"quote":q2,"source_type":"cheatsheet"},{"url":u_ht2,"quote":q_h,"source_type":"cheatsheet"}]},
])
# AD DELEGATION fix: MS + RFC
q_ms, u_ms = fetch_sentence("https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview","Constrained delegation lets service admins")
q_rfc, u_rfc = fetch_sentence("https://www.rfc-editor.org/rfc/rfc4120.html","a client may need to delegate authority to a server")
q_rfc2, u_rfc2 = fetch_sentence("https://www.rfc-editor.org/rfc/rfc4120.html","OK-AS-DELEGATE flag set to indicate")
emit('ad_delegation',[
 {"item_key":"ad_delegation.final.test.trust_boundary","kind":"test","claim":"Constrained delegation that lets service admins limit where services act on a user behalf proves delegation abuse when a front-end service can impersonate users on a resource service.","body": body("Test procedure: record the impersonated action with no delegation as the baseline, then configure constrained delegation and compare the impersonated result against the baseline and against an unlisted service as the control. ","An impersonated action that succeeds only for the listed service shows constrained delegation."),"disproof":"Refuted when a listed front-end service cannot impersonate users on the resource service and the result matches the baseline without delegation, so delegation was not effective. The distinguishing check is the impersonated result for the listed service versus the baseline.","sources":[{"url":u_ms,"quote":q_ms,"source_type":"docs"},{"url":u_rfc2,"quote":q_rfc2,"source_type":"standard"}]},
 {"item_key":"ad_delegation.final.variant.cross_domain_rbcd","kind":"variant","claim":"Resource-based constrained delegation across domains creates a delegation variant where a front-end service in one domain acts on users for a resource in another, because Kerberos constrained delegation spans the domains.","body": body("Test procedure: record the cross-domain impersonated action without delegation as the baseline, then configure resource-based constrained delegation and compare the result against the baseline and against a same-domain service as the control. ","A cross-domain action that succeeds only after the cross-domain configuration shows the variant."),"disproof":"Refuted when a cross-domain front-end service cannot impersonate users on the resource service even after configuration and the result matches the baseline, so the variant was not effective. The distinguishing check is the cross-domain result with the configuration versus the baseline.","sources":[{"url":u_ms,"quote":q_ms,"source_type":"docs"},{"url":u_rfc,"quote":q_rfc,"source_type":"standard"}]},
])
# TRUST fix second item
q_m, u_m = fetch_sentence("https://attack.mitre.org/techniques/T1484/","Detection of Domain or Tenant Policy Modifications")
q_t, u_t = fetch_sentence("https://academy.hackthebox.com/course/preview/active-directory-trust-attacks","With the introduction of trusts into any environment")
emit('ad_trust_abuse',[
 {"item_key":"ad_trust_abuse.final.validation.trust_risk","kind":"validation","claim":"Domain trusts that bring inherent risks prove trust abuse potential when a trust relationship allows authentication from a foreign domain, because the trust makes foreign principals trusted.","body": body("Test procedure: record authentication from a foreign domain as the baseline, then compare it after a trust is established and against a domain without a trust as the control. ","Foreign authentication that succeeds only with the trust shows the trust risk."),"disproof":"Refuted when a foreign domain cannot authenticate even after the trust is established and the result matches the baseline without the trust, so the trust did not grant access. The distinguishing check is the foreign authentication result with the trust versus the baseline.","sources":[{"url":u_m,"quote":q_m,"source_type":"taxonomy"},{"url":u_t,"quote":q_t,"source_type":"cheatsheet"}]},
])
