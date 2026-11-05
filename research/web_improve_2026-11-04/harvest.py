import json, re, sys, os
sys.path.insert(0, 'C:/Users/Administrator/.hermes/cyber')
from wks import pipeline
from wks.verify_quotes import find_quote

JOBS = {
 'otp': (['https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html','https://pages.nist.gov/800-63-3/sp800-63b.html'], ['otp','one-time','one time','verification code','authenticator','second factor','mfa']),
 'cmd': (['https://portswigger.net/web-security/os-command-injection','https://cwe.mitre.org/data/definitions/78.html'], ['command injection','shell command','os command','command separator','metacharacter','blind']),
 'misconfig': (['https://portswigger.net/web-security/misconfiguration','https://cwe.mitre.org/data/definitions/16.html','https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html'], ['misconfig','configuration','default credentials','error message','verbose','directory listing']),
 'authz': (['https://portswigger.net/web-security/access-control','https://cwe.mitre.org/data/definitions/862.html','https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/'], ['access control','authorization','privilege escalation','admin','role']),
 'jwt': (['https://portswigger.net/web-security/jwt','https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/347.html'], ['jwt','json web token','token','signature','algorithm']),
 'bizlogic': (['https://portswigger.net/web-security/logic-flaws','https://cwe.mitre.org/data/definitions/840.html'], ['business logic','logic flaw','workflow','price','step']),
 'api_trust': (['https://portswigger.net/web-security/api-testing','https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html'], ['api','token','client','service','scope','audience']),
 'cache_deception': (['https://portswigger.net/web-security/web-cache-deception','https://cwe.mitre.org/data/definitions/444.html'], ['cache','deception','cache key','path']),
 'mass_assign': (['https://portswigger.net/web-security/mass-assignment','https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/915.html'], ['mass assignment','property','parameter','binding','object']),
 'ssti': (['https://portswigger.net/web-security/server-side-template-injection','https://cwe.mitre.org/data/definitions/1336.html'], ['template','ssti','server-side template','injection']),
 'path_traversal': (['https://portswigger.net/web-security/file-path-traversal','https://owasp.org/www-community/attacks/Path_Traversal','https://cwe.mitre.org/data/definitions/22.html'], ['path traversal','directory traversal','file path','../','traversal']),
 'deser': (['https://portswigger.net/web-security/deserialization','https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html','https://cwe.mitre.org/data/definitions/502.html'], ['deserialization','deserialize','serialized','untrusted data','object']),
 'csrf': (['https://portswigger.net/web-security/csrf','https://owasp.org/www-community/attacks/csrf','https://cwe.mitre.org/data/definitions/352.html'], ['csrf','cross-site request forgery','token','samesite','referer']),
}

def sentences(text):
    text = re.sub(r'\s+', ' ', text or '')
    # split on sentence boundaries, keep end punct
    parts = re.findall(r'[^.!?]{40,600}[.!?]', text)
    return [p.strip() for p in parts]

outdir = 'C:/Users/Administrator/.hermes/cyber/research/web_improve_2026-11-04/candidates'
os.makedirs(outdir, exist_ok=True)
only = sys.argv[1:] if len(sys.argv)>1 else list(JOBS.keys())
for cid in only:
    urls, kws = JOBS[cid]
    data = []
    for url in urls:
        got = pipeline.fetch(url)
        txt = got.get('text','')
        print(f'{cid} {url} status={got.get("status")} len={len(txt)}', flush=True)
        cands = []
        for s in sentences(txt):
            low = s.lower()
            if any(k in low for k in kws):
                # skip nav/list fragments
                if s.count(',')>6: continue
                cands.append(s)
        # dedupe preserve order
        seen=set(); uniq=[]
        for s in cands:
            if s not in seen:
                seen.add(s); uniq.append(s)
        data.append({'url':url,'status':got.get('status'),'candidates':uniq[:80]})
    with open(f'{outdir}/{cid}.json','w',encoding='utf-8') as f:
        json.dump(data,f,indent=1,ensure_ascii=False)
    print(f' wrote {cid}: {[len(d["candidates"]) for d in data]}')
