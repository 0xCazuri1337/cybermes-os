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
# otp org+1 via rfc-editor
q1,u1=find('otp','rfc6238','A time-based variant of the OTP algorithm provides short-lived OTP values')
q2,u2=find('otp','Multifactor_Authentication','At a minimum, OTP implementations SHOULD')
write('otp',[
 {"item_key":"otp.finalpush.test.totp_short_lived_values","kind":"test","claim":"A TOTP test is proven when the time-based OTP variant provides short-lived values, because each code expires after its time window.","body": body("Test procedure: record the OTP result inside its time window as the baseline, then replay the same code after the window and compare the result against the baseline and against a wrong code as the control. ","A code accepted inside the window but rejected after it proves short-lived TOTP values."),"disproof":"Refuted when an expired code is still accepted and matches the baseline, so the values were not short-lived. The distinguishing check is the expired-code result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"standard"},{"url":u2,"quote":q2,"source_type":"cheatsheet"}]},
])
# host_header var+1
q1,u1=find('host_header','Host_Header_Injection','include the Host header value when creating password reset links')
q2,u2=find('host_header','definitions/290','incorrectly implemented authentication schemes that are subject to spoofing attacks')
write('host_header',[
 {"item_key":"host_header.finalpush.variant.password_reset_host_poisoning","kind":"variant","claim":"A host header variant poisons password reset when reset links include the Host header value, because a tampered Host header changes where the reset link points.","body": body("Test procedure: record the reset link for a normal Host header as the baseline, then request a reset with a tampered Host header and compare the link domain against the baseline and against a blocked host as the control. ","A reset link pointing to the tampered domain that differs from the baseline proves poisoning."),"disproof":"Refuted when the tampered Host header does not change the reset link and the link matches the baseline, so the header was not included. The distinguishing check is the reset link domain versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cheatsheet"},{"url":u2,"quote":q2,"source_type":"cwe"}]},
])
# linux_privesc var+1 (mitre + man7? use mitre + nist? candidates: mitre T1068 + ?)
q1,u1=find('linux_privesc','T1068','Adversaries may exploit software vulnerabilities in an attempt to elevate privileges')
# second source: use mitre + ? check candidates for man7
q2,u2=find('linux_privesc','man7.org','security policy determines what privileges')
write('linux_privesc',[
 {"item_key":"linux_privesc.finalpush.variant.software_vulnerability_elevation","kind":"variant","claim":"A Linux privilege escalation variant exploits software vulnerabilities to elevate privileges, because the exploit takes advantage of a programming error in the OS or kernel.","body": body("Test procedure: record the privilege level for a normal user process as the baseline, then run the exploit against the vulnerable component and compare the resulting privilege against the baseline and against a patched component as the control. ","Elevated privileges after exploitation that exceed the baseline prove the vulnerability variant."),"disproof":"Refuted when exploitation does not elevate privileges and the result matches the patched control, so the vulnerability was not exploitable. The distinguishing check is the privilege level versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"taxonomy"},{"url":u2,"quote":q2,"source_type":"docs"}]},
])
