import json, re, sys
sys.path.insert(0, 'C:/Users/Administrator/.hermes/cyber')
from wks import pipeline, store
con=store.connect()
used={r[0] for r in con.execute("SELECT quote FROM item_source WHERE quote IS NOT NULL")}
JOBS={
 'cors': (['https://portswigger.net/web-security/cors','https://cheatsheetseries.owasp.org/cheatsheets/CORS_Bypass_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/942.html'], ['cors','cross-origin','access-control-allow-origin','origin','credentials']),
 'ssrf': (['https://portswigger.net/web-security/ssrf','https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/918.html'], ['ssrf','server-side request forgery','url','internal','metadata']),
 'eol_software': (['https://cwe.mitre.org/data/definitions/1104.html','https://access.redhat.com/security/updates/backporting','https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html'], ['end-of-life','unsupported','maintenance','up-to-date','dependency','vulnerable']),
 'websocket': (['https://portswigger.net/web-security/websockets','https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/1385.html'], ['websocket','handshake','origin','cross-site','upgrade']),
 'race': (['https://portswigger.net/web-security/race-conditions','https://cwe.mitre.org/data/definitions/366.html','https://cheatsheetseries.owasp.org/cheatsheets/Concurrency_Cheat_Sheet.html'], ['race condition','concurrent','time','synchronization','parallel']),
 'graphql': (['https://portswigger.net/web-security/graphql','https://graphql.org/learn/serving-over-http/','https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'], ['graphql','introspection','query','mutation','schema']),
 'ssti': (['https://portswigger.net/web-security/server-side-template-injection','https://cwe.mitre.org/data/definitions/1336.html'], ['template','ssti','injection','jinja','twig','render']),
 'oauth': (['https://portswigger.net/web-security/oauth','https://datatracker.ietf.org/doc/html/rfc6749','https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html'], ['oauth','redirect','authorization code','token','client']),
 'ldap': (['https://portswigger.net/web-security/ldap-injection','https://cwe.mitre.org/data/definitions/90.html','https://www.rfc-editor.org/rfc/rfc4511.html'], ['ldap','filter','injection','bind','search']),
 'file_upload': (['https://portswigger.net/web-security/file-upload','https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/434.html'], ['file upload','extension','content-type','unrestricted','malicious']),
 'prototype_pollution': (['https://portswigger.net/web-security/prototype-pollution','https://cwe.mitre.org/data/definitions/1321.html'], ['prototype pollution','__proto__','constructor','object','pollut']),
 'mass_assign': (['https://portswigger.net/web-security/mass-assignment','https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/915.html'], ['mass assignment','parameter','binding','property','object']),
 'clickjacking': (['https://portswigger.net/web-security/clickjacking','https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/1021.html'], ['clickjacking','frame','x-frame-options','content-security-policy','iframe']),
 'service_enumeration': (['https://attack.mitre.org/techniques/T1046/','https://www.rfc-editor.org/rfc/rfc6335.html','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md'], ['service','port','scan','enumeration','banner']),
 'pass_the_hash': (['https://attack.mitre.org/techniques/T1550/002/','https://learn.microsoft.com/en-us/windows/win32/secauthz/credentials','https://www.thehacker.recipes/ad/movement/pass-the-hash'], ['pass the hash','hash','credentials','authentication','ntlm']),
 'ad_group_policy': (['https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-group-policy','https://attack.mitre.org/techniques/T1482/','https://www.thehacker.recipes/ad/priv-esc/group-policy'], ['group policy','gpo','domain','allow','policy']),
 'linux_privesc': (['https://attack.mitre.org/techniques/T1068/','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/privilege-escalation/README.md','https://learn.microsoft.com/en-us/windows/win32/fileio/file-encryption'], ['linux','privilege','sudo','kernel','exploit','capability']),
 'windows_privesc_service': (['https://learn.microsoft.com/en-us/windows/win32/services/service-security','https://attack.mitre.org/techniques/T1574/010/','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/privilege-escalation/privilege-escalation-services.md'], ['service','privilege','binary','permissions','unquoted']),
 'winrm': (['https://learn.microsoft.com/en-us/windows/win32/winrm/portal','https://attack.mitre.org/techniques/T1021/006/','https://ired.team/offensive-security/remote-access/remote-access-with-winrm.md'], ['winrm','remote','windows remote management','powershell']),
 'otp': (['https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html','https://pages.nist.gov/800-63-3/sp800-63b.html','https://www.rfc-editor.org/rfc/rfc6238.html'], ['one-time','otp','totp','authenticator','code']),
 'idor': (['https://portswigger.net/web-security/access-control/idor','https://cwe.mitre.org/data/definitions/639.html'], ['idor','insecure direct object reference','object','access control','id']),
 'nosql': (['https://portswigger.net/web-security/nosql-injection','https://cwe.mitre.org/data/definitions/943.html'], ['nosql','mongodb','operator','injection','query']),
 'cache_deception': (['https://portswigger.net/web-security/web-cache-deception','https://cwe.mitre.org/data/definitions/444.html'], ['cache','deception','cache key','path','poison']),
 'smuggling': (['https://portswigger.net/web-security/request-smuggling','https://cwe.mitre.org/data/definitions/444.html'], ['smuggling','content-length','transfer-encoding','desync','request']),
 'authn': (['https://portswigger.net/web-security/authentication','https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/287.html'], ['authentication','login','credentials','password','bypass']),
 'sqli': (['https://portswigger.net/web-security/sql-injection','https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/89.html'], ['sql injection','query','union','blind','database']),
 'api_trust': (['https://portswigger.net/web-security/api-testing','https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html'], ['api','token','client','service','scope']),
 'credential_access': (['https://attack.mitre.org/tactics/TA0006/','https://learn.microsoft.com/en-us/windows/win32/secauthz/credentials'], ['credential','password','lsass','dump','access']),
 'cmd': (['https://portswigger.net/web-security/os-command-injection','https://cwe.mitre.org/data/definitions/78.html'], ['command injection','shell','os command','separator']),
 'host_header': (['https://portswigger.net/web-security/host-header-attacks','https://cwe.mitre.org/data/definitions/1385.html'], ['host header','password reset','cache','poison','virtual host']),
 'supply_chain': (['https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/1104.html','https://slsa.dev/spec/v1.0/'], ['supply chain','dependency','provenance','build','package']),
 'deser': (['https://portswigger.net/web-security/deserialization','https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/502.html'], ['deserialization','deserialize','serialized','untrusted']),
 'open_redirect': (['https://portswigger.net/web-security/open-redirect','https://cwe.mitre.org/data/definitions/601.html'], ['open redirect','redirect','url','parameter','phishing']),
 'path_traversal': (['https://portswigger.net/web-security/file-path-traversal','https://cwe.mitre.org/data/definitions/22.html'], ['path traversal','directory traversal','file path','../']),
 'xxe': (['https://portswigger.net/web-security/xxe','https://cwe.mitre.org/data/definitions/611.html'], ['xxe','xml external','entity','dtd','parser']),
}
def sentences(text):
    text=re.sub(r'\s+',' ',text or '')
    return [p.strip() for p in re.findall(r'[^.!?]{40,700}[.!?]', text)]
only=sys.argv[1:] if len(sys.argv)>1 else list(JOBS)
for cid in only:
    urls,kws=JOBS[cid]; data=[]
    for url in urls:
        try:
            got=pipeline.fetch(url); txt=got.get('text','')
        except Exception as e:
            print(cid,url,'ERR',e); continue
        print(f'{cid} {url} status={got.get("status")} len={len(txt)}',flush=True)
        cands=[]
        for s in sentences(txt):
            low=s.lower()
            if any(k in low for k in kws) and s not in used and s.count(',')<=8 and 'Table of Contents' not in s:
                cands.append(s)
        seen=set(); uniq=[]
        for s in cands:
            if s not in seen: seen.add(s); uniq.append(s)
        data.append({'url':url,'status':got.get('status'),'candidates':uniq[:60]})
    json.dump(data,open(f'research/finalpush/candidates/{cid}.json','w',encoding='utf-8'),indent=1,ensure_ascii=False)
    print(cid,[len(d['candidates']) for d in data])
