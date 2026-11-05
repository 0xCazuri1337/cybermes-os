import sys, hashlib
sys.path.insert(0,'.')
from wks import pipeline
for u in ["https://attack.mitre.org/techniques/T1484/002/","https://www.rfc-editor.org/rfc/rfc1122.html","https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-how-active-directory-forest-trusts-work"]:
    got=pipeline.fetch(u)
    fn=hashlib.md5(u.encode()).hexdigest()[:10]+'.txt'
    open(f'research/net_remainder_2026-11-04/pages/{fn}','w',encoding='utf-8').write(f"URL: {u}\nSTATUS: {got.get('status')} ACCESS: {got.get('access_state')}\n\n{got.get('text','')}")
    print(got.get('status'), len(got.get('text','')), u, fn)
