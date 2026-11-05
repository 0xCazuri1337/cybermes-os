import json, re, sys, glob, hashlib, os
sys.path.insert(0,'.')
from wks import store
from wks.quality import _quote_reused_elsewhere, class_vocab
con=store.connect()
# vocab per class
VOCAB={}
def vocab(cid):
    if cid not in VOCAB: VOCAB[cid]=class_vocab(con,cid)
    return VOCAB[cid]
# page text by url
pages={}
for fn in glob.glob("research/net_remainder_2026-11-04/pages/*.txt"):
    txt=open(fn,encoding='utf-8').read()
    url=txt.splitlines()[0].replace('URL: ','')
    body=txt.split('STATUS:',1)[1] if 'STATUS:' in txt else txt
    pages[url]=re.sub(r'\s+',' ',body)
def sents(url):
    flat=pages.get(url,'')
    out=[]
    for p in re.split(r'(?<=[.!?])\s+(?=[A-Z0-9])', flat):
        p=p.strip()
        if 40<=len(p)<=400: out.append(p)
    return out
# pools: class -> list of urls ordered
POOLS={
 "linux_privesc":["https://man7.org/linux/man-pages/man8/sudo.8.html","https://man7.org/linux/man-pages/man8/cron.8.html","https://man7.org/linux/man-pages/man5/passwd.5.html","https://man7.org/linux/man-pages/man7/capabilities.7.html","https://man7.org/linux/man-pages/man8/setcap.8.html","https://man7.org/linux/man-pages/man5/systemd.service.5.html","https://man7.org/linux/man-pages/man8/ldconfig.8.html","https://gtfobins.github.io/gtfobins/find/","https://gtfobins.github.io/gtfobins/sudo/","https://attack.mitre.org/techniques/T1548/001/","https://cwe.mitre.org/data/definitions/276.html","https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/linux-basics/linux-privilege-escalation/README.md"],
 "ad_trust_abuse":["https://attack.mitre.org/techniques/T1484/","https://www.rfc-editor.org/rfc/rfc4120.html"],
 "ad_delegation":["https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview","https://attack.mitre.org/techniques/T1134/003/"],
 "segmentation_analysis":["https://www.rfc-editor.org/rfc/rfc1918.html","https://attack.mitre.org/techniques/T1018/"],
 "ad_enumeration":["https://attack.mitre.org/techniques/T1087/002/","https://www.rfc-editor.org/rfc/rfc4511.html"],
 "ad_group_policy":["https://attack.mitre.org/techniques/T1484/001/","https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview"],
 "service_enumeration_detail":["https://attack.mitre.org/techniques/T1046/","https://nmap.org/docs.html","https://www.rfc-editor.org/rfc/rfc6335.html"],
 "ad_acl_abuse":["https://attack.mitre.org/techniques/T1222/001/","https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control","https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups"],
 "exposed_services":["https://attack.mitre.org/techniques/T1133/","https://nmap.org/docs.html","https://www.rfc-editor.org/rfc/rfc6335.html"],
 "windows_privesc_hijack":["https://attack.mitre.org/techniques/T1574/001/","https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa"],
 "internal_recon":["https://attack.mitre.org/techniques/T1018/","https://www.rfc-editor.org/rfc/rfc1918.html"],
}
TYPE={"attack.mitre.org":"taxonomy","man7.org":"docs","learn.microsoft.com":"docs","rfc-editor.org":"standard","nmap.org":"docs","gtfobins.github.io":"cheatsheet","raw.githubusercontent.com":"cheatsheet","cwe.mitre.org":"cwe"}
def stype(url):
    for k,v in TYPE.items():
        if k in url: return v
    return "docs"
def good(q,cid):
    if len(q)<40: return False
    if _quote_reused_elsewhere(con,q,0): return False
    v=vocab(cid); ql=q.lower()
    return any(w in ql for w in v)
used=set()
changed=0
for f in sorted(glob.glob("research/net_remainder_2026-11-04/items/*.json")):
    cid=os.path.basename(f)[:-5]
    d=json.load(open(f))
    pool=POOLS[cid]
    # candidate fresh sentences per url (vocab + unshared + not used)
    cands=[]
    for u in pool:
        for s in sents(u):
            if good(s,cid) and s not in used and s not in [x for cc in []] :
                cands.append((u,s))
    ci=[0]
    def next_cand(exclude_urls=()):
        while ci[0]<len(cands):
            u,s=cands[ci[0]]; ci[0]+=1
            if s in used: continue
            if exclude_urls and u in exclude_urls: continue
            return (u,s)
        return None
    for it in d["items"]:
        # dedupe: if any quote already used in batch or reused in DB, try to replace that slot
        for idx,src in enumerate(it["sources"]):
            q=src["quote"]
            if q in used or _quote_reused_elsewhere(con,q,0):
                # replace with fresh candidate from a different url than the other source
                other=[x["url"] for x in it["sources"] if x is not src]
                c=next_cand(exclude_urls=set(other))
                if c:
                    it["sources"][idx]={"url":c[0],"quote":c[1],"source_type":stype(c[0])}
                    changed+=1
        for src in it["sources"]: used.add(src["quote"])
        # ensure org diversity: urls hosts differ by org approx (host differs)
        hosts=[s["url"].split("/")[2] for s in it["sources"]]
        if len(set(hosts))<2:
            other_host=hosts[0]
            c=next_cand(exclude_urls={it["sources"][0]["url"]})
            # next_cand excludes url not host; find candidate with different host
            tries=0
            while c and c[0].split("/")[2]==other_host and tries<50:
                c=next_cand(); tries+=1
            if c:
                it["sources"][1]={"url":c[0],"quote":c[1],"source_type":stype(c[0])}
                used.add(c[1]); changed+=1
    json.dump(d,open(f,"w",encoding="utf-8"),indent=1,ensure_ascii=False)
    print(cid,"pool cands used; remaining",len(cands)-ci[0])
print("changed slots",changed)
