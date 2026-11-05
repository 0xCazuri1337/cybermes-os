import sys, hashlib, os
sys.path.insert(0, '.')
from wks import pipeline
URLS = [
 "https://attack.mitre.org/techniques/T1572/",
 "https://attack.mitre.org/techniques/T1572/001/",
 "https://attack.mitre.org/techniques/T1090/",
 "https://attack.mitre.org/techniques/T1090/001/",
 "https://attack.mitre.org/techniques/T1090/002/",
 "https://attack.mitre.org/techniques/T1090/003/",
 "https://attack.mitre.org/techniques/T1090/004/",
 "https://attack.mitre.org/techniques/T1133/",
 "https://attack.mitre.org/techniques/T1578/",
 "https://attack.mitre.org/techniques/T1078/",
 "https://www.rfc-editor.org/rfc/rfc1928.html",
 "https://www.rfc-editor.org/rfc/rfc1929.html",
 "https://www.rfc-editor.org/rfc/rfc1960.html",
 "https://www.rfc-editor.org/rfc/rfc3532.html",
 "https://www.rfc-editor.org/rfc/rfc768.html",
 "https://openssh.com/manual.html",
 "https://www.ssh.com/ssh/tunneling-example",
 "https://nmap.org/docs.html",
 "https://www.wireshark.org/docs/wsg_html_chunked/chapter_proxy.html",
 "https://www.wireshark.org/docs/wsg_html_chunked/ar01s09.html",
 "https://www.thehacker.recipes/infra/pivoting/port-forwarding",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-network/pivoting-tunneling-port-forwarding.md",
 "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-plan-accessibility",
 "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/overview-rd-connection-broker",
 "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
 "https://www.sans.org/white-papers/ssh-tunneling/",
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
