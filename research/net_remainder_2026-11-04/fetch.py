import sys, os, hashlib
sys.path.insert(0, '.')
from wks import pipeline
URLS = [
 "https://man7.org/linux/man-pages/man8/sudo.8.html",
 "https://man7.org/linux/man-pages/man5/sudoers.5.html",
 "https://man7.org/linux/man-pages/man5/passwd.5.html",
 "https://man7.org/linux/man-pages/man8/cron.8.html",
 "https://man7.org/linux/man-pages/man5/systemd.service.5.html",
 "https://man7.org/linux/man-pages/man8/ldconfig.8.html",
 "https://man7.org/linux/man-pages/man7/capabilities.7.html",
 "https://gtfobins.github.io/gtfobins/sudo/",
 "https://gtfobins.github.io/gtfobins/find/",
 "https://gtfobins.github.io/gtfobins/cp/",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md",
 "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/interesting-files-permissions/interesting-groups-linux-pe.md",
 "https://attack.mitre.org/techniques/T1548/001/",
 "https://cwe.mitre.org/data/definitions/276.html",
 "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-how-active-directory-forest-trusts-work",
 "https://attack.mitre.org/techniques/T1484/",
 "https://www.rfc-editor.org/rfc/rfc4120.html",
 "https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview",
 "https://attack.mitre.org/techniques/T1134/003/",
 "https://www.rfc-editor.org/rfc/rfc1918.html",
 "https://attack.mitre.org/techniques/T1018/",
 "https://attack.mitre.org/techniques/T1087/002/",
 "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/active-directory-domain-services-overview",
 "https://www.rfc-editor.org/rfc/rfc4511.html",
 "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview",
 "https://attack.mitre.org/techniques/T1484/001/",
 "https://attack.mitre.org/techniques/T1046/",
 "https://www.rfc-editor.org/rfc/rfc6335.html",
 "https://nmap.org/docs.html",
 "https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control",
 "https://attack.mitre.org/techniques/T1222/001/",
 "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups",
 "https://attack.mitre.org/techniques/T1133/",
 "https://attack.mitre.org/techniques/T1574/001/",
 "https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa",
]
for u in URLS:
    got = pipeline.fetch(u)
    fn = hashlib.md5(u.encode()).hexdigest()[:10] + '.txt'
    open(f'research/net_remainder_2026-11-04/pages/{fn}','w',encoding='utf-8').write(f"URL: {u}\nSTATUS: {got.get('status')} ACCESS: {got.get('access_state')}\n\n{got.get('text','')}")
    print(got.get('status'), got.get('access_state'), len(got.get('text','')), u, fn)
