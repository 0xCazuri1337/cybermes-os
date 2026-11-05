import sys, hashlib, os
sys.path.insert(0, '.')
from wks import pipeline
URLS = [
 "https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview",
 "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense",
 "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing",
 "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/",
 "https://learn.microsoft.com/en-us/windows-server/security/kerberos/auditing-and-restricting-ntlm-usage",
 "https://learn.microsoft.com/en-us/windows-server/security/kerberos/introducing-the-restriction-of-ntlm-authentication",
 "https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/",
 "https://raw.githubusercontent.com/fortra/impacket/master/examples/ntlmrelayx.py",
 "https://raw.githubusercontent.com/fortra/impacket/master/README.md",
 "https://helpnetsecurity.com/2025/07/04/ntlm-relay-attacks/",
 "https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic",
 "https://attack.mitre.org/techniques/T1557/001/",
 "https://attack.mitre.org/techniques/T1133/",
 "https://attack.mitre.org/techniques/T1556/",
]
for u in URLS:
    try:
        got=pipeline.fetch(u)
        fn=hashlib.md5(u.encode()).hexdigest()[:10]+'.txt'
        txt=got.get('text','') or ''
        open(f'research/net_topup_2026-11-04/pages/{fn}','w',encoding='utf-8').write(f"URL: {u}\nSTATUS: {got.get('status')} ACCESS: {got.get('access_state')}\n\n{txt}")
        print(got.get('status'), got.get('access_state'), len(txt), u, fn)
    except Exception as e:
        print("ERR",u,type(e).__name__,e)
