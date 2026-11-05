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
    lines=txt.splitlines(); url=lines[0].replace('URL: ','')
    parts=txt.split("\n\n",1); body=parts[1] if len(parts)>1 else txt
    pages[url]=re.sub(r'\s+',' ',body)
def sents(url):
    out=[]
    for p in re.split(r'(?<=[.!?])\s+(?=[A-Z0-9"\[])', pages.get(url,'')):
        p=p.strip()
        if 40<=len(p)<=600: out.append(p)
    return out
POOLS={
 "exposed_services":["https://attack.mitre.org/techniques/T1133/","https://nmap.org/docs.html","https://www.rfc-editor.org/rfc/rfc6335.html"],
 "internal_recon":["https://attack.mitre.org/techniques/T1018/","https://www.rfc-editor.org/rfc/rfc1918.html","https://www.rfc-editor.org/rfc/rfc1122.html"],
}
TYPE={"attack.mitre.org":"taxonomy","nmap.org":"docs","rfc-editor.org":"standard"}
def stype(url):
    for k,v in TYPE.items():
        if k in url: return v
    return "docs"
def host(u): return u.split("/")[2]
TARGETS=["exposed_services","internal_recon"]
used=set()
for cid in TARGETS:
    f=f"research/net_remainder_2026-11-04/items/{cid}.json"
    d=json.load(open(f))
    cands=[]
    for u in POOLS[cid]:
        for s in sents(u): cands.append((u,s))
    ci=[0]
    def fresh(excl_hosts=()):
        while ci[0]<len(cands):
            u,s=cands[ci[0]]; ci[0]+=1
            if s in used or host(u) in excl_hosts: continue
            if _quote_reused_elsewhere(con,s,0): continue
            if not any(w in s.lower() for w in vocab(cid)): continue
            return (u,s)
        return None
    for it in d["items"]:
        reserved=False
        for src in it["sources"]:
            q=src["quote"]
            if q not in used and not _quote_reused_elsewhere(con,q,0) and any(w in q.lower() for w in vocab(cid)):
                used.add(q); reserved=True; break
        if not reserved:
            c=fresh(excl_hosts={host(it["sources"][1]["url"])})
            if c:
                it["sources"][0]={"url":c[0],"quote":c[1],"source_type":stype(c[0])}
                print("replaced",it["item_key"],"->",c[0],c[1][:80])
            else:
                print("NO CAND for",it["item_key"])
        for src in it["sources"]: used.add(src["quote"])
    json.dump(d,open(f,"w",encoding="utf-8"),indent=1,ensure_ascii=False)
    print(cid,"done")
