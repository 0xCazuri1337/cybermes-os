import sys, hashlib, os
sys.path.insert(0, '.')
from wks import pipeline
URLS = [
 "https://attack.mitre.org/techniques/T1557/",
 "https://attack.mitre.org/techniques/T1557/001/",
 "https://attack.mitre.org/techniques/T1557/002/",
 "https://attack.mitre.org/techniques/T1557/003/",
 "https://attack.mitre.org/techniques/T1557/004/",
 "https://attack.mitre.org/techniques/T1557/005/",
 "https://attack.mitre.org/techniques/T1556/002/",
 "https://attack.mitre.org/techniques/T1003/008/",
 "https://learn.microsoft.com/en-us/windows-server/security/identity-protection/ntlm/ntlm-overview",
 "https://learn.microsoft.com/en-us/windows-server/security/identity-protection/ntlm/ntlm-vulnerabilities-and-remediation",
 "https://learn.microsoft.com/en-us/windows-server/security/identity-protection/ntlm/ntlm-authentication",
 "https://learn.microsoft.com/en-us/windows-server/security/identity-protection/ntlm/ntlm-network-security",
 "https://learn.microsoft.com/en-us/windows-server/security/identity-protection/ntlm/ntlm-auditing",
 "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ntlm/",
 "https://learn.microsoft.com/en-us/windows-server/security/identity-protection/ntlm/ntlm-mitigations",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/ntlm/ntlm-relay.md",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/ntlm/ntlm-relay/ntlm-relay-with-impacket-ntlmrelayx.md",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/ntlm/ntlm-relay/printer-bug.md",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/ntlm/ntlm-relay/relay-list/ms-rpc-relay.md",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/ntlm/ntlm-relay/relay-list/relay-to-adcs.md",
 "https://raw.githubusercontent.com/payloadsallthethings/PayloadsAllTheThings/master/NTLM%20Relay/README.md",
 "https://www.wireshark.org/docs/wsg_html_chunked/ar01s09.html",
 "https://www.wireshark.org/docs/wsg_html_chunked/chapter_ntlm.html",
 "https://nmap.org/docs.html",
 "https://specterops.io/blog/2024/10/04/relay-anything-to-your-adcs/",
 "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-005a",
 "https://www.sans.org/white-papers/ntlm-relay-attacks/",
]
os.makedirs('research/net_topup_2026-11-04/pages', exist_ok=True)
for u in URLS:
    try:
        got=pipeline.fetch(u)
        fn=hashlib.md5(u.encode()).hexdigest()[:10]+'.txt'
        txt=got.get('text','') or ''
        open(f'research/net_topup_2026-11-04/pages/{fn}','w',encoding='utf-8').write(f"URL: {u}\nSTATUS: {got.get('status')} ACCESS: {got.get('access_state')}\n\n{txt}")
        print(got.get('status'), got.get('access_state'), len(txt), u, fn)
    except Exception as e:
        print("ERR",u,type(e).__name__,e)
