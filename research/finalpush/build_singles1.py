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
# token org items
q1,u1=find('windows_privesc_token','elastic.co','LSA will create a new logon session and produce an access token')
q2,u2=find('windows_privesc_token','access-tokens','An access token is an object that describes the security context')
q3,u3=find('windows_privesc_token','tenable.com','threat actor with the Impersonate a client after authentication')
q4,u4=find('windows_privesc_token','access-tokens','Moreover, a thread can impersonate a client account')
write('windows_privesc_token',[
 {"item_key":"windows_privesc_token.finalpush.test.lsa_logon_session_token_creation","kind":"test","claim":"A Windows token test is proven when successful authentication causes the LSA to create a logon session and produce an access token, because the token is created only after authentication completes.","body": body("Test procedure: record the token result for an authenticated logon as the baseline, then attempt the same logon with failed authentication and compare the token result against the baseline and against an unauthenticated process as the control. ","An access token produced only after successful authentication that matches the baseline proves LSA token creation."),"disproof":"Refuted when failed authentication still produces a token matching the baseline, so token creation did not depend on authentication. The distinguishing check is the failed-auth token result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"writeup"},{"url":u2,"quote":q2,"source_type":"docs"}]},
 {"item_key":"windows_privesc_token.finalpush.validation.impersonate_client_elevation","kind":"validation","claim":"An impersonation validation is proven when a threat actor with the impersonate user right tricks a client into connecting and then impersonates that client to elevate access, because the impersonated token carries the client's level.","body": body("Test procedure: record the access level for a service without the impersonate right as the baseline, then grant the right and repeat the client connection and compare the resulting access level against the baseline and against an impersonation at a lower level as the control. ","Access elevated to the client's level after impersonation that exceeds the baseline proves the elevation."),"disproof":"Refuted when impersonation does not elevate access beyond the baseline and matches the lower-level control, so the client level was not assumed. The distinguishing check is the impersonated access level versus the baseline.","sources":[{"url":u3,"quote":q3,"source_type":"writeup"},{"url":u4,"quote":q4,"source_type":"docs"}]},
])
# service_enumeration proof
q1,u1=find('service_enumeration','T1046','Cobalt Strike can perform port scans from an infected host')
q2,u2=find('service_enumeration','pentesting-network','TCP Port Discovery It')
write('service_enumeration',[
 {"item_key":"service_enumeration.finalpush.test.open_ports_identification","kind":"test","claim":"A service enumeration test is proven when scanning identifies open ports on the victim, because each open port response proves a listening service.","body": body("Test procedure: record the port response for a known open port as the baseline, then scan the target host and compare the identified open ports against the baseline and against a closed host as the control. ","Open ports identified on the target that match the baseline open port prove enumeration identified them."),"disproof":"Refuted when the scan identifies no open ports and matches the closed-host control, so enumeration did not identify ports. The distinguishing check is the identified ports versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"taxonomy"},{"url":u2,"quote":q2,"source_type":"standard"}]},
])
# pass_the_hash var
q1,u1=find('pass_the_hash','T1550/002','using stolen password hashes to move laterally')
q2,u2=find('pass_the_hash','pass-the-hash','stay safe from NTLM relay')
write('pass_the_hash',[
 {"item_key":"pass_the_hash.finalpush.variant.stolen_hash_lateral_authentication","kind":"variant","claim":"A pass-the-hash variant uses stolen password hashes to authenticate and move laterally, bypassing normal access controls, because the hash is accepted as authentication material.","body": body("Test procedure: record the authentication result for a password login as the baseline, then authenticate with a stolen hash and compare the result against the baseline and against a wrong hash as the control. ","Successful authentication with the stolen hash that matches the password baseline proves hash reuse for lateral movement."),"disproof":"Refuted when the stolen hash is rejected and the result matches the wrong-hash control, so the hash was not accepted. The distinguishing check is the hash login result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"taxonomy"},{"url":u2,"quote":q2,"source_type":"cheatsheet"}]},
])
