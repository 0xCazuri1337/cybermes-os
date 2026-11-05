import json, pathlib
def body(proc, cond):
    return proc + " Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. " + cond
def find(cid, url_sub, substr):
    d=json.load(open(f'research/finalpush/candidates/{cid}.json'))
    for e in d:
        if url_sub in e['url']:
            for s in e['candidates']:
                if substr in s: return s, e['url']
    raise Exception('not found '+cid+' '+substr[:60])
def write(cid, items):
    pathlib.Path(f"research/finalpush/items/{cid}.json").write_text(json.dumps({"items":items},indent=1),encoding="utf-8")
    print(cid, len(items))
# linux org
q1,u1=find('linux_privesc','manpages.ubuntu.com','divides the privileges traditionally associated with superuser into distinct units')
q2,u2=find('linux_privesc','T1068','move from unprivileged or user level permissions to SYSTEM or root')
write('linux_privesc',[
 {"item_key":"linux_privesc.finalpush.variant.capabilities_privilege_division","kind":"variant","claim":"A Linux capabilities variant divides superuser privileges into distinct capabilities that can be independently enabled and disabled, because each capability permits a specific operation.","body": body("Test procedure: record the operation result for a process without the capability as the baseline, then grant the capability and compare the result against the baseline and against a different capability as the control. ","An operation that succeeds only with the specific capability proves the division variant."),"disproof":"Refuted when the operation fails with the capability granted and matches the baseline, so the capability did not permit it. The distinguishing check is the operation result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"docs"},{"url":u2,"quote":q2,"source_type":"taxonomy"}]},
])
# ad_group_policy var+org
q1,u1=find('ad_group_policy','elastic.co','Detects the first occurrence of a modification to Group Policy Object Attributes')
q2,u2=find('ad_group_policy','T1482','Domain trusts allow the users of the trusted domain to access resources')
write('ad_group_policy',[
 {"item_key":"ad_group_policy.finalpush.variant.gpo_privilege_addition","kind":"variant","claim":"A group policy variant detects modification to Group Policy Object attributes that adds privileges to user accounts, because the GPO change grants the new privileges across the domain.","body": body("Test procedure: record the privilege level for a user before the GPO change as the baseline, then apply a GPO that adds a privilege and compare the level against the baseline and against a GPO without the privilege as the control. ","Privileges added by the GPO change that exceed the baseline prove the abuse variant."),"disproof":"Refuted when the GPO change does not add privileges and the level matches the baseline, so no privilege was added. The distinguishing check is the privilege level versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"docs"},{"url":u2,"quote":q2,"source_type":"taxonomy"}]},
])
# windows_privesc_service org
q1,u1=find('windows_privesc_service','elastic.co','Adversaries may leverage unquoted service path vulnerabilities to escalate privileges')
q2,u2=find('windows_privesc_service','T1574/010','Services File Permissions Weakness')
write('windows_privesc_service',[
 {"item_key":"windows_privesc_service.finalpush.variant.unquoted_service_path_elevation","kind":"variant","claim":"An unquoted service path variant escalates privileges when Windows launches an executable placed in a higher-level directory, because the unquoted path makes Windows search parent folders first.","body": body("Test procedure: record the service startup result with a quoted path as the baseline, then start an unquoted service with a planted executable in a parent folder and compare the result against the baseline and against a quoted service as the control. ","A planted executable launched with service privileges that exceeds the baseline proves the unquoted path variant."),"disproof":"Refuted when the planted executable is not launched and the result matches the quoted baseline, so the path was not exploited. The distinguishing check is the planted launch result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"docs"},{"url":u2,"quote":q2,"source_type":"taxonomy"}]},
])
# winrm org
q1,u1=find('winrm','elastic.co','adversaries can exploit WinRM for lateral movement by executing commands remotely')
q2,u2=find('winrm','pentestlab','WinRM stands for Windows Remote Management and is a service that allows administrators')
write('winrm',[
 {"item_key":"winrm.finalpush.variant.winrm_remote_command_lateral","kind":"variant","claim":"A WinRM variant lets adversaries exploit Windows Remote Management for lateral movement by executing commands remotely, because WinRM accepts remote command execution over the management service.","body": body("Test procedure: record the remote command output for an authorized administrator as the baseline, then execute the same command from another host and compare the output against the baseline and against an unauthorized account as the control. ","Remote command output from the second host with administrator credentials that matches the baseline proves WinRM lateral movement."),"disproof":"Refuted when remote execution fails and the result matches the unauthorized control, so WinRM did not execute remotely. The distinguishing check is the remote output versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"docs"},{"url":u2,"quote":q2,"source_type":"writeup"}]},
])
