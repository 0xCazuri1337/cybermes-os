import json, re, sys, os
sys.path.insert(0, 'C:/Users/Administrator/.hermes/cyber')
from wks import pipeline, store
con=store.connect()
used={r[0] for r in con.execute("SELECT quote FROM item_source WHERE quote IS NOT NULL")}
JOBS={
 'ad_ldap': (['https://cwe.mitre.org/data/definitions/90.html','https://www.rfc-editor.org/rfc/rfc4511.html','https://www.rfc-editor.org/rfc/rfc4513.html','https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing','https://www.thehacker.recipes/ad/recon/ldap','https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview','https://attack.mitre.org/techniques/T1087/002/'], ['ldap','bind','signing','channel binding','filter','search','directory']),
 'internal_recon': (['https://attack.mitre.org/tactics/TA0043/','https://attack.mitre.org/techniques/T1018/','https://attack.mitre.org/techniques/T1046/','https://attack.mitre.org/techniques/T1016/','https://nmap.org/book/man-briefoptions.html','https://www.thehacker.recipes/infra/pivoting/port-forwarding','https://hackersmanifest.com/internal-pentest/02-reconnaissance'], ['reconnaissance','discovery','scan','network','remote system','enumeration','ping','arp']),
 'service_enumeration_detail': (['https://attack.mitre.org/techniques/T1046/','https://www.rfc-editor.org/rfc/rfc6335.html','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md','https://nmap.org/docs.html','https://cwe.mitre.org/data/definitions/16.html'], ['service','port','scan','network service','banner','enumeration','tcp','udp']),
 'segmentation_analysis': (['https://www.rfc-editor.org/rfc/rfc1918.html','https://a7.de/en/services/penetration-testing/network/','https://cwe.mitre.org/data/definitions/1188.html','https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml','https://attack.mitre.org/techniques/T1046/'], ['segmentation','internal network','firewall','private','subnet','external','gateway','network']),
 'ad_acl_abuse': (['https://attack.mitre.org/techniques/T1222/001/','https://www.thehacker.recipes/ad/movement/dacl/','https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/privilege-escalation/acl-persistence-abuse.md'], ['acl','dacl','access control','genericall','genericwrite','ace','permissions']),
 'ad_delegation': (['https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview','https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-unconstrained-delegation-overview','https://www.rfc-editor.org/rfc/rfc4120.html','https://attack.mitre.org/techniques/T1134/003/'], ['delegation','kerberos','constrained','unconstrained','service','ticket','delegate']),
 'lateral_movement': (['https://attack.mitre.org/tactics/TA0008/','https://ired.team/offensive-security/lateral-movement/lateral-movement-with-winrm.md','https://learn.microsoft.com/en-us/windows/win32/winrm/portal','https://www.thehacker.recipes/ad/movement/lateral-movement'], ['lateral movement','remote service','winrm','move','credentials','remote system']),
 'dns_enum': (['https://www.rfc-editor.org/rfc/rfc1035.html','https://attack.mitre.org/techniques/T1016/001/','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md','https://www.thehacker.recipes/infra/recon/dns'], ['dns','domain','zone','record','query','subdomain','resolver']),
 'ldap_enum': (['https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax','https://attack.mitre.org/techniques/T1087/002/','https://www.rfc-editor.org/rfc/rfc4511.html','https://www.thehacker.recipes/ad/recon/ldap'], ['ldap','search filter','directory','enumeration','objects','query']),
 'exposed_services': (['https://attack.mitre.org/tactics/TA0001/','https://cwe.mitre.org/data/definitions/200.html','https://nmap.org/docs.html','https://attack.mitre.org/techniques/T1133/'], ['external','exposed','remote service','public','initial access','network']),
 'ad_enumeration': (['https://attack.mitre.org/techniques/T1087/002/','https://www.thehacker.recipes/ad/recon/ldap','https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md','https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax'], ['enumeration','active directory','domain','objects','ldap','discovery']),
 'ad_trust_abuse': (['https://attack.mitre.org/techniques/T1484/','https://www.rfc-editor.org/rfc/rfc4120.html','https://academy.hackthebox.com/course/preview/active-directory-trust-attacks','https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-how-active-directory-domain-services-trusts-work'], ['trust','forest','domain trust','kerberos','transitive','cross-forest']),
 'windows_privesc_hijack': (['https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order','https://attack.mitre.org/techniques/T1574/001/','https://cwe.mitre.org/data/definitions/427.html','https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/privilege-escalation/privilege-escalation-services.md'], ['dll','search order','hijack','side-loading','uncontrolled search','privilege']),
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
            if any(k in low for k in kws) and s not in used and s.count(',')<=8 and 'Table of Contents' not in s and 'MemberOf' not in s:
                cands.append(s)
        seen=set(); uniq=[]
        for s in cands:
            if s not in seen: seen.add(s); uniq.append(s)
        data.append({'url':url,'status':got.get('status'),'candidates':uniq[:60]})
    json.dump(data,open(f'research/finalpush/candidates/{cid}.json','w',encoding='utf-8'),indent=1,ensure_ascii=False)
    print(cid,[len(d['candidates']) for d in data])
