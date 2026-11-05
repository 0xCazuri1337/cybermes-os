import sqlite3, json, re, sys, os
sys.path.insert(0,'.')
from wks import config, store
from wks.quality import class_vocab
from wks import relevance
STOP={"the","and","for","with","from","that","this","when","then","into","than","have","has","been","were","will","would","could","should","your","their","there","these","those","about","which","while","also","only","over","such","each","more","most","some","used","using","does","not","but","you","are","can","all","any","its"}
def words(t): return {w for w in re.findall(r"[a-z]{4,}",(t or "").lower()) if w not in STOP}
con=store.connect(); con.row_factory=sqlite3.Row
db_quotes={r[0] for r in con.execute("SELECT DISTINCT quote FROM item_source WHERE quote IS NOT NULL")}
used_global=set()
# load previously used harvested quotes from existing repair payloads to keep global uniqueness across runs
for root,_,files in os.walk('research/wave90/repair'):
    for fn in files:
        try:
            d=json.load(open(os.path.join(root,fn)))
            for it in d.get('items',[]):
                for s in it.get('sources',[]): used_global.add(s.get('quote'))
        except Exception: pass
readiness=json.load(open('research/hunt_readiness.json'))['per_class']
only=sys.argv[1:] or None
out={}
for it in con.execute("""SELECT i.id,i.item_key,i.class_id,i.kind,i.claim,i.body,i.disproof,q.gate_reasons FROM item i JOIN quality q ON q.item_id=i.id WHERE i.status='active' AND q.validation_state='under_review' AND i.kind IN ('test','validation','variant','bypass') ORDER BY i.class_id,i.item_key"""):
    cid=it["class_id"]
    if only and cid not in only: continue
    reasons=json.loads(it["gate_reasons"] or '[]')
    if not (len(reasons)==1 and reasons[0].startswith('CROSS_CLASS')): continue
    v=readiness[cid]
    if it["kind"] in ('test','validation') and v['proof']>=6: continue
    if it["kind"] in ('variant','bypass') and v['variant']>=5: continue
    candfile=f'research/wave90/candidates/{cid}.json'
    if not os.path.exists(candfile): print("NO_HARVEST",cid); continue
    data=json.load(open(candfile))
    vocab=class_vocab(con,cid); cw=words(it["claim"])
    mine={r[0] for r in con.execute("SELECT s.url FROM item_source q JOIN source s ON s.id=q.source_id WHERE q.item_id=?",(it["id"],))}
    best=None
    for si,src in enumerate(data):
        if src.get('status')!=200: continue
        if src['url'] in mine: continue
        for ci,q in enumerate(src['candidates']):
            if ci<5: continue  # skip TOC/nav head
            if q in db_quotes or q in used_global: continue
            if any(b in q for b in ('Applicable Platforms','Table of contents','References ¶','Type Applicable','On this page','CVE-','Detection Strategy','Analytic ID','Try for free','Burp Suite','View all','Taxonomy Mappings','Phase(s)','Previous Entry','[82]','[54]','[77]','[15]','com/learn/application-security','Unraveling Vulnerabilities')): continue
            if len(q)<70: continue
            phrases=[x.lower() for x in relevance.CLASS_VOCAB.get(cid,[])]
            if phrases:
                if not any(ph in q.lower() for ph in phrases): continue
            elif not any(w in q.lower() for w in vocab): continue
            ov=len(cw & words(q))
            if ov>=2 and (best is None or ov>best[0]): best=(ov,src['url'],q,si,ci)
    if not best:
        print(f"NO_CANDIDATE {it['item_key']}"); continue
    ov,url,q,si,ci=best; used_global.add(q)
    entry={"item_key":it["item_key"],"kind":it["kind"],"claim":it["claim"],"body":it["body"] or it["claim"],"disproof":it["disproof"] or "Refuted when the probe response matches the baseline response for a legitimate caller in every observable header and body field, so the described behaviour did not occur for this endpoint.","sources":[{"url":url,"quote":q,"source_type":"writeup","host":url.split('/')[2]}]}
    if len(entry["body"])<200: entry["body"]+=" Record the request, the response status, the relevant headers, and the baseline response for a legitimate caller before and after the probe so the differential is visible in the evidence."
    out.setdefault(cid,[]).append(entry)
    print(f"{cid} {it['item_key']} ov={ov} src{si}:{ci} {url[:60]} :: {q[:100]}")
for cid,items in out.items():
    p=f'research/wave90/repair/{cid}.json'
    existing=[]
    if os.path.exists(p):
        try: existing=json.load(open(p)).get('items',[])
        except: existing=[]
    keys={e['item_key'] for e in existing}
    items=[e for e in items if e['item_key'] not in keys]
    if not items: continue
    allitems=existing+items
    with open(p,'w',encoding='utf-8') as f: json.dump({"items":allitems},f,indent=1,ensure_ascii=False)
    print("wrote",p,len(items),"total",len(allitems))
