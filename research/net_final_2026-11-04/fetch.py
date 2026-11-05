import sys, os, hashlib
sys.path.insert(0, '.')
from wks import pipeline
URLS = [
 # windows_privesc_token
 "https://attack.mitre.org/techniques/T1134/001/",
 "https://attack.mitre.org/techniques/T1134/002/",
 "https://attack.mitre.org/techniques/T1134/003/",
 "https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-openprocesstoken",
 "https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateloggedonuser",
 "https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens",
 "https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation",
 "https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken",
 "https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/access-tokens.md",
 # credential_access
 "https://attack.mitre.org/techniques/T1003/001/",
 "https://attack.mitre.org/techniques/T1003/002/",
 "https://attack.mitre.org/techniques/T1003/003/",
 "https://attack.mitre.org/techniques/T1003/004/",
 "https://attack.mitre.org/techniques/T1003/005/",
 "https://attack.mitre.org/techniques/T1555/",
 "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection",
 "https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication",
 "https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/",
 "https://cwe.mitre.org/data/definitions/522.html",
 # container_escape
 "https://attack.mitre.org/techniques/T1611/",
 "https://docs.docker.com/engine/security/",
 "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
 "https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/",
 "https://docs.docker.com/engine/api/",
 "https://cwe.mitre.org/data/definitions/269.html",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/README.md",
]
for u in URLS:
    try:
        got = pipeline.fetch(u)
        fn = hashlib.md5(u.encode()).hexdigest()[:10] + '.txt'
        open(f'research/net_final_2026-11-04/pages/{fn}','w',encoding='utf-8').write(f"URL: {u}\nSTATUS: {got.get('status')} ACCESS: {got.get('access_state')}\n\n{got.get('text','')}")
        print(got.get('status'), got.get('access_state'), len(got.get('text','')), u, fn)
    except Exception as e:
        print("ERR", u, type(e).__name__, e)
