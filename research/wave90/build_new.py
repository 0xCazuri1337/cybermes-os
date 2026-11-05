import json, re, sys, os, sqlite3
sys.path.insert(0,'.')
from wks import store, config, relevance
from wks.quality import class_vocab
STOP={"the","and","for","with","from","that","this","when","then","into","than","have","has","been","were","will","would","could","should","your","their","there","these","those","about","which","while","also","only","over","such","each","more","most","some","used","using","does","not","but","you","are","can","all","any","its"}
def words(t): return {w for w in re.findall(r"[a-z]{4,}",(t or "").lower()) if w not in STOP}
con=store.connect(); con.row_factory=sqlite3.Row
db_quotes={r[0] for r in con.execute("SELECT DISTINCT quote FROM item_source WHERE quote IS NOT NULL")}
used=set(db_quotes)
# add repair quotes used
for root,_,files in os.walk('research/wave90/repair'):
    for fn in files:
        try:
            d=json.load(open(os.path.join(root,fn)))
            for it in d.get('items',[]):
                for s in it.get('sources',[]): used.add(s.get('quote'))
        except: pass
# also add previously built new payloads
for root,_,files in os.walk('research/wave90/new'):
    for fn in files:
        try:
            d=json.load(open(os.path.join(root,fn)))
            for it in d.get('items',[]):
                for s in it.get('sources',[]): used.add(s.get('quote'))
        except: pass

def pick(cid, data, theme, mine_urls=set()):
    phrases=[x.lower() for x in relevance.CLASS_VOCAB.get(cid,[])]
    picks=[]
    for src in data:
        if src.get('status')!=200: continue
        if src['url'] in mine_urls: continue
        best=None; best_theme=None
        for ci,q in enumerate(src['candidates']):
            if ci<0: continue
            if q in used: continue
            if any(b in q for b in ('CVE-','Detection Strategy','Analytic ID','Try for free','Burp Suite','View all','Taxonomy Mappings','Phase(s)','Previous Entry','Applicable Platforms','Table of contents')): continue
            if phrases and not any(ph in q.lower() for ph in phrases): continue
            wb=chr(92)+'b'
            score=sum(1 for t in theme if __import__('re').search(wb+__import__('re').escape(t), q.lower()))
            if best is None or score>best[0]: best=(score,q,src['url'])
        if best and best[0]>0: picks.append((best[2],best[1],best[0]))
    # need at least 2 distinct orgs
    orgs={config.publisher_org(p[0].split('/')[2]) for p in picks}
    if len(orgs)>=2 and any(p[2]>0 for p in picks):
        # mark used only when caller confirms; return first 2 picks from distinct orgs
        out=[]; seen=set()
        for url,q,_sc in picks:
            org=config.publisher_org(url.split('/')[2])
            if org in seen: continue
            seen.add(org); out.append((url,q))
            if len(out)>=2: break
        return out
    return None

def build(cid, specs):
    data=json.load(open(f'research/wave90/candidates/{cid}.json'))
    items=[]
    existing_keys=set()
    _ep=f'research/wave90/new/{cid}.json'
    import os as _os
    if _os.path.exists(_ep):
        try: existing_keys={e['item_key'] for e in json.load(open(_ep)).get('items',[])}
        except: pass
    for slug,kind,claim,body,disproof,theme in specs:
        if f"{cid}.{kind}.{slug}" in existing_keys:
            print(f"EXISTS {cid}.{slug}"); continue
        picks=pick(cid,data,theme)
        if not picks:
            print(f"SKIP {cid}.{slug} no 2-org picks theme={theme}"); continue
        for url,q in picks: used.add(q)
        sources=[{"url":url,"quote":q,"source_type":"writeup","host":url.split('/')[2]} for url,q in picks]
        items.append({"item_key":f"{cid}.{kind}.{slug}","kind":kind,"claim":claim,"body":body,"disproof":disproof,"sources":sources})
        print(f"{cid} {slug} <- {picks[0][0][:50]} :: {picks[0][1][:80]}")
    if items:
        os.makedirs('research/wave90/new',exist_ok=True)
        p=f'research/wave90/new/{cid}.json'
        existing=[]
        if os.path.exists(p):
            existing=json.load(open(p)).get('items',[])
        keys={e['item_key'] for e in existing}
        items=[e for e in items if e['item_key'] not in keys]
        if items:
            with open(p,'w',encoding='utf-8') as f: json.dump({"items":existing+items},f,indent=1,ensure_ascii=False)
            print("wrote",p,len(items))
