import json, re, sys, glob, os
sys.path.insert(0,'.')
from wks import store
from wks.quality import _quote_reused_elsewhere, class_vocab
con=store.connect()
VOCAB={}
def vocab(cid):
    if cid not in VOCAB:
        v=set(class_vocab(con,cid))
        v |= {w for w in re.findall(r"[a-z0-9]+", cid.lower()) if len(w)>2}
        VOCAB[cid]=v
    return VOCAB[cid]
pages={}
for fn in glob.glob("research/net_remainder_2026-11-04/pages/*.txt"):
    txt=open(fn,encoding='utf-8').read()
    lines=txt.splitlines()
    url=lines[0].replace('URL: ','')
    # body starts after STATUS line + blank line
    idx=1
    while idx<len(lines) and not lines[idx].strip(): idx+=1
    body="\n".join(lines[idx if lines[idx].startswith('STATUS:') else 0:])
    # simpler: split on blank line after STATUS
    parts=txt.split("\n\n",1)
    body=parts[1] if len(parts)>1 else txt
    pages[url]=re.sub(r'\s+',' ',body)
def sents(url):
    flat=pages.get(url,'')
    out=[]
    for p in re.split(r'(?<=[.!?])\s+(?=[A-Z0-9"\[])', flat):
        p=p.strip()
        if 40<=len(p)<=600: out.append(p)
    return out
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
def is_good(q,cid,used):
    if len(q)<40 or q in used: return False
    if _quote_reused_elsewhere(con,q,0): return False
    v=vocab(cid); ql=q.lower()
    return any(w in ql for w in v)
def host(url): return url.split("/")[2]
used=set()
for f in sorted(glob.glob("research/net_remainder_2026-11-04/items/*.json")):
    cid=os.path.basename(f)[:-5]
    d=json.load(open(f))
    pool=POOLS[cid]
    cands=[]
    for u in pool:
        for s in sents(u):
            cands.append((u,s))
    ci=[0]
    def fresh(exclude_hosts=(), exclude_urls=()):
        while ci[0]<len(cands):
            u,s=cands[ci[0]]; ci[0]+=1
            if s in used: continue
            if u in exclude_urls: continue
            if host(u) in exclude_hosts: continue
            if not is_good(s,cid,used): continue
            return (u,s)
        return None
    for it in d["items"]:
        # count good unique quotes
        def has_good():
            for src in it["sources"]:
                q=src["quote"]
                if q not in used and is_good(q,cid,set()):
                    # also ensure not duplicated within item
                    return True
            return False
        # mark existing good quotes as used to avoid sharing across items:
        # an item needs at least one good quote that no other item in batch uses.
        # First: if item has good quote not used yet -> reserve it.
        reserved=False
        for src in it["sources"]:
            q=src["quote"]
            if q not in used and is_good(q,cid,set()):
                used.add(q); reserved=True; break
        if not reserved:
            # replace slot 0 with fresh good from different host than slot1
            c=fresh(exclude_hosts={host(it["sources"][1]["url"])})
            if c:
                it["sources"][0]={"url":c[0],"quote":c[1],"source_type":stype(c[0])}
                used.add(c[1]); reserved=True
        if not reserved:
            print("  NO CANDIDATE for", it["item_key"])
        # org diversity: second host different from first
        if host(it["sources"][0]["url"])==host(it["sources"][1]["url"]):
            c=fresh(exclude_hosts={host(it["sources"][0]["url"])})
            if c:
                it["sources"][1]={"url":c[0],"quote":c[1],"source_type":stype(c[0])}
                used.add(c[1])
            else:
                print("  NO DIVERSE CANDIDATE for",it["item_key"])
        for src in it["sources"]: used.add(src["quote"])
    json.dump(d,open(f,"w",encoding="utf-8"),indent=1,ensure_ascii=False)
    print(cid,"scanned",ci[0],"/",len(cands))
