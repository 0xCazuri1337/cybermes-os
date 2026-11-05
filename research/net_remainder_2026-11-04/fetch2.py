import sys, hashlib
sys.path.insert(0,'.')
from wks import pipeline
URLS=[
 "https://ubuntu.com/security/CVE-2019-14287",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methods/ad-group-policy-abuse.md",
 "https://man7.org/linux/man-pages/man1/getcap.1.html",
 "https://man7.org/linux/man-pages/man8/setcap.8.html",
 "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
]
for u in URLS:
    got=pipeline.fetch(u)
    fn=hashlib.md5(u.encode()).hexdigest()[:10]+'.txt'
    open(f'research/net_remainder_2026-11-04/pages/{fn}','w',encoding='utf-8').write(f"URL: {u}\nSTATUS: {got.get('status')} ACCESS: {got.get('access_state')}\n\n{got.get('text','')}")
    print(got.get('status'), len(got.get('text','')), u, fn)
