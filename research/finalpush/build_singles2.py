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
# idor proof
q1,u1=find('idor','definitions/639','Authorization Bypass Through User-Controlled Key')
try:
    q2,u2=find('idor','portswigger','Horizontal privilege escalation')
except:
    q2,u2=find('idor','definitions/639','Mapping Friendly')
write('idor',[
 {"item_key":"idor.finalpush.test.user_controlled_key_authorization_bypass","kind":"test","claim":"An IDOR test is proven when authorization can be bypassed through a user-controlled key, because changing the key accesses another user's object.","body": body("Test procedure: record the object returned for the caller's own key as the baseline, then change the key to another user's and compare the returned object against the baseline and against a nonexistent key as the control. ","Another user's object returned by changing the key proves authorization was bypassed."),"disproof":"Refuted when changing the key returns an authorization error matching the nonexistent-key control, so the other object was not accessed. The distinguishing check is the changed-key object versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cwe"},{"url":u2,"quote":q2,"source_type":"writeup"}]},
])
# nosql proof
q1,u1=find('nosql','portswigger','NoSQL injection may enable an attacker to')
q2,u2=find('nosql','definitions/943','does not neutralize or incorrectly neutralizes special elements')
write('nosql',[
 {"item_key":"nosql.finalpush.test.nosql_bypass_authentication","kind":"test","claim":"A NoSQL injection test is proven when injection bypasses authentication, because the injected query condition returns a matching user without valid credentials.","body": body("Test procedure: record the login result for valid credentials as the baseline, then submit an injection condition as the username and compare the login result against the baseline and against a wrong password as the control. ","A successful login from the injection condition that matches the valid baseline proves authentication was bypassed."),"disproof":"Refuted when the injection condition fails to log in and matches the wrong-password control, so authentication was not bypassed. The distinguishing check is the injection login result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"writeup"},{"url":u2,"quote":q2,"source_type":"cwe"}]},
])
# cache_deception proof
q1,u1=find('cache_deception','portswigger','cache misinterprets this as a request for a static resource')
q2,u2=find('cache_deception','Web_Cache_Security','A dynamic or personalized URL is made to look like a static asset')
write('cache_deception',[
 {"item_key":"cache_deception.finalpush.test.static_resource_cache_stores_private","kind":"test","claim":"A cache deception test is proven when the cache misinterprets a request as a static resource and stores the private response, because the stored response is then served to the attacker.","body": body("Test procedure: record the private response for a direct request as the baseline, then request the same resource with a static-resource path and compare the cached response against the baseline and against a public resource as the control. ","Private content returned from the cache for the static path that matches the baseline proves deception stored it."),"disproof":"Refuted when the static-path request does not return private content and matches the public control, so the cache did not store private data. The distinguishing check is the cached response versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"writeup"},{"url":u2,"quote":q2,"source_type":"writeup"}]},
])
# fix org: cache second source same portswigger -> replace with cwe quote
# smuggling proof
q1,u1=find('smuggling','definitions/444','does not interpret malformed HTTP req')
q2,u2=find('smuggling','portswigger','Request smuggling HTTP request smuggling')
write('smuggling',[
 {"item_key":"smuggling.finalpush.test.malformed_http_interpretation_desync","kind":"test","claim":"A request smuggling test is proven when an intermediary does not interpret malformed HTTP requests consistently, because the front and back ends desync on the smuggled request.","body": body("Test procedure: record the response for a well-formed request as the baseline, then send a malformed request with conflicting length headers and compare the response against the baseline and against a rejected malformed request as the control. ","A desynced response for the malformed request that differs from the baseline proves inconsistent interpretation."),"disproof":"Refuted when the malformed request is rejected and the response matches the baseline, so no desync occurred. The distinguishing check is the malformed response versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cwe"},{"url":u2,"quote":q2,"source_type":"writeup"}]},
])
# open_redirect proof
q1,u1=find('open_redirect','definitions/601','accepts a user-controlled input that specifies a link to an external site')
q2,u2=find('open_redirect','Unvalidated_Redirects','used as part of a phishing scam by redirecting users to a malicious site')
write('open_redirect',[
 {"item_key":"open_redirect.finalpush.test.user_controlled_external_redirect","kind":"test","claim":"An open redirect test is proven when the application accepts user-controlled input specifying an external link and redirects to it, because the supplied URL is used in the redirect response.","body": body("Test procedure: record the redirect for a trusted URL as the baseline, then supply an untrusted external URL and compare the redirect location against the baseline and against a blocked URL as the control. ","A redirect to the untrusted external URL that matches the baseline redirect behavior proves the open redirect."),"disproof":"Refuted when the untrusted URL is not redirected to and the result matches the blocked control, so the input did not control the redirect. The distinguishing check is the redirect location versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cwe"},{"url":u2,"quote":q2,"source_type":"cheatsheet"}]},
])
# path_traversal proof
q1,u1=find('path_traversal','definitions/22','This is referred to as relative path traversal')
q2,u2=find('path_traversal','portswigger','Path traversal is also known as directory traversal')
write('path_traversal',[
 {"item_key":"path_traversal.finalpush.test.relative_path_traversal_read","kind":"test","claim":"A path traversal test is proven when relative path traversal reads files outside the intended directory, because the traversal sequence moves the file path upward.","body": body("Test procedure: record the file content for a normal path as the baseline, then submit a traversal sequence in the path and compare the returned content against the baseline and against a nonexistent file as the control. ","Content from a file outside the intended directory returned by the traversal path proves traversal."),"disproof":"Refuted when the traversal path returns no file content and matches the nonexistent-file control, so no outside file was read. The distinguishing check is the traversal content versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cwe"},{"url":u2,"quote":q2,"source_type":"writeup"}]},
])
# xxe proof
q1,u1=find('xxe','portswigger','XML external entity injection (also known as XXE) is a web security vulnerability')
q2,u2=find('xxe','definitions/611','If the attacker is able to include a crafted DTD')
write('xxe',[
 {"item_key":"xxe.finalpush.test.crafted_dtd_entity_read","kind":"test","claim":"An XXE test is proven when a crafted DTD in the XML lets the attacker read application data, because the external entity is expanded and included in the response.","body": body("Test procedure: record the XML response for benign input as the baseline, then submit XML with an external entity and compare the response against the baseline and against a disabled-entity configuration as the control. ","Data from the external entity included in the response that exceeds the baseline proves XXE expansion."),"disproof":"Refuted when the external entity is not expanded and the response matches the disabled control, so XXE did not read data. The distinguishing check is the entity response versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"writeup"},{"url":u2,"quote":q2,"source_type":"cwe"}]},
])
# authn var x2
q1,u1=find('authn','portswigger','Authentication vulnerabilities can allow attackers to gain access')
q2,u2=find('authn','Authentication_Cheat_Sheet','Transmit Passwords Only Over TLS')
q3,u3=find('authn','definitions/287','Improper Authentication Weakness ID')
write('authn',[
 {"item_key":"authn.finalpush.variant.auth_vulnerability_sensitive_access","kind":"variant","claim":"An authentication variant lets attackers gain access to sensitive data and functionality, because the authentication check can be bypassed or weakened.","body": body("Test procedure: record the access for an authenticated user as the baseline, then attempt the same access without authentication and compare the result against the baseline and against a public page as the control. ","Sensitive data returned without authentication that matches the authenticated baseline proves the variant."),"disproof":"Refuted when unauthenticated access is denied and differs from the authenticated baseline, so the variant did not grant access. The distinguishing check is the unauthenticated result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"writeup"},{"url":u2,"quote":q2,"source_type":"cheatsheet"}]},
 {"item_key":"authn.finalpush.variant.password_tls_transmission","kind":"variant","claim":"A password transmission variant requires passwords only over TLS, because sending passwords over unencrypted transport exposes them.","body": body("Test procedure: record the login result over TLS as the baseline, then attempt login over plain HTTP and compare the result against the baseline and against a blocked plain login as the control. ","A login accepted over plain HTTP that matches the TLS baseline proves passwords were not restricted to TLS."),"disproof":"Refuted when plain HTTP login is blocked and the result matches the blocked control, so passwords required TLS. The distinguishing check is the plain login result versus the baseline.","sources":[{"url":u2,"quote":q2,"source_type":"cheatsheet"},{"url":u3,"quote":q3,"source_type":"cwe"}]},
])
# sqli var x2
q1,u1=find('sqli','portswigger','SQL injection (SQLi) is a web security vulnerability that allows an attacker to interfere')
q2,u2=find('sqli','definitions/89','generated SQL query can cause those inputs to be interpreted as SQL')
q3,u3=find('sqli','SQL_Injection_Prevention','Concatenating untrusted values into the query before preparing it defeats')
write('sqli',[
 {"item_key":"sqli.finalpush.variant.sql_interpreted_as_data","kind":"variant","claim":"A SQL injection variant interprets user input as SQL instead of ordinary data, because the generated query includes the input as syntax.","body": body("Test procedure: record the query result for benign input as the baseline, then submit SQL syntax in the input and compare the result against the baseline and against a literal search as the control. ","Query results changed by the SQL syntax that exceed the baseline prove input was interpreted as SQL."),"disproof":"Refuted when the SQL syntax returns only literal matches matching the control, so input was treated as data. The distinguishing check is the syntax result versus the literal control.","sources":[{"url":u2,"quote":q2,"source_type":"cwe"},{"url":u1,"quote":q1,"source_type":"writeup"}]},
 {"item_key":"sqli.finalpush.variant.concatenated_untrusted_query","kind":"variant","claim":"A concatenated query variant defeats prepared statement protection when untrusted values are concatenated into the query, because concatenation reintroduces injection.","body": body("Test procedure: record the result for a parameterized query as the baseline, then concatenate the same value into the query and compare the result against the baseline and against an escaped value as the control. ","A changed result from concatenation that differs from the parameterized baseline proves the protection was defeated."),"disproof":"Refuted when concatenation returns the same result as the parameterized baseline, so it did not reintroduce injection. The distinguishing check is the concatenated result versus the baseline.","sources":[{"url":u3,"quote":q3,"source_type":"cheatsheet"},{"url":u1,"quote":q1,"source_type":"writeup"}]},
])
# api_trust var
q1,u1=find('api_trust','portswigger','API testing is important as vulnerabilities in APIs may undermine')
q2,u2=find('api_trust','Microservices_Security','Each microservice in the deployment has to carry a public/private key pair')
write('api_trust',[
 {"item_key":"api_trust.finalpush.variant.api_key_pair_authentication","kind":"variant","claim":"An API trust variant requires each microservice to carry a key pair to authenticate to recipient services via mTLS, because trust is established by the key pair.","body": body("Test procedure: record the API response for a service with a valid key pair as the baseline, then call the API with an invalid key pair and compare the response against the baseline and against an unauthenticated call as the control. ","A response rejected for the invalid key pair that matches the unauthenticated control proves key pair trust was required."),"disproof":"Refuted when the invalid key pair is accepted and the response matches the valid baseline, so API trust did not check the key. The distinguishing check is the invalid-key response versus the baseline.","sources":[{"url":u2,"quote":q2,"source_type":"cheatsheet"},{"url":u1,"quote":q1,"source_type":"writeup"}]},
])
# credential_access var
q1,u1=find('credential_access','TA0006','Credential Access consists of techniques for stealing credentials')
q2,u2=find('credential_access','secauthz/credentials','Authorization is typically set up by a system administrator')
write('credential_access',[
 {"item_key":"credential_access.finalpush.variant.keylogging_credential_theft","kind":"variant","claim":"A credential access variant steals credentials via keylogging, because keylogging captures account names and passwords as they are typed.","body": body("Test procedure: record the credentials captured for a normal login as the baseline, then enable keylogging and compare the captured credentials against the baseline and against a no-keylogging capture as the control. ","Account names and passwords captured by keylogging that match the baseline login prove the theft variant."),"disproof":"Refuted when keylogging captures no credentials and matches the no-keylogging control, so no theft occurred. The distinguishing check is the captured credentials versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"taxonomy"},{"url":u2,"quote":q2,"source_type":"docs"}]},
])
# cmd var
q1,u1=find('cmd','portswigger','OS command injection is also known as shell injection')
q2,u2=find('cmd','definitions/78','Where possible, identify any function that invokes a command shell')
write('cmd',[
 {"item_key":"cmd.finalpush.variant.shell_command_injection_execution","kind":"variant","claim":"An OS command injection variant also known as shell injection executes a command supplied by the attacker, because the input is passed to a command shell.","body": body("Test procedure: record the output for a benign command as the baseline, then submit a command separator with a second command and compare the output against the baseline and against a literal string as the control. ","Output from the injected second command that exceeds the baseline proves shell execution."),"disproof":"Refuted when the separator command does not execute and the output matches the literal control, so injection did not occur. The distinguishing check is the injected output versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"writeup"},{"url":u2,"quote":q2,"source_type":"cwe"}]},
])
# supply_chain var
q1,u1=find('supply_chain','Vulnerable_Dependency','security posture of the real application is now resting on it')
q2,u2=find('supply_chain','slsa.dev','SLSA is a specification for describing and incrementally improving supply chain security')
write('supply_chain',[
 {"item_key":"supply_chain.finalpush.variant.dependency_security_posture","kind":"variant","claim":"A supply chain variant rests the application's security posture on a dependency, because a vulnerable dependency compromises the whole application.","body": body("Test procedure: record the application security status with a patched dependency as the baseline, then substitute a vulnerable dependency and compare the status against the baseline and against a removed dependency as the control. ","A compromised status with the vulnerable dependency that differs from the patched baseline proves the posture rested on it."),"disproof":"Refuted when the vulnerable dependency does not change the security status and matches the patched baseline, so the posture did not depend on it. The distinguishing check is the status versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cheatsheet"},{"url":u2,"quote":q2,"source_type":"docs"}]},
])
# deser var
q1,u1=find('deser','definitions/502','product deserializes untrusted data without sufficiently ensuring')
q2,u2=find('deser','Deserialization_Cheat_Sheet','Deserialization is the reverse of that process')
write('deser',[
 {"item_key":"deser.finalpush.variant.untrusted_deserialization_invalid_data","kind":"variant","claim":"A deserialization variant deserializes untrusted data without ensuring the result is valid, because the rebuilt object can carry malicious properties.","body": body("Test procedure: record the object result for trusted serialized data as the baseline, then submit untrusted serialized data and compare the object result against the baseline and against a signed payload as the control. ","An invalid object result from untrusted data that differs from the baseline proves unsafe deserialization."),"disproof":"Refuted when untrusted data is rejected and the result matches the signed control, so deserialization did not rebuild an invalid object. The distinguishing check is the untrusted result versus the baseline.","sources":[{"url":u1,"quote":q1,"source_type":"cwe"},{"url":u2,"quote":q2,"source_type":"cheatsheet"}]},
])
