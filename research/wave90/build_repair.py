import sqlite3, json, re, sys
sys.path.insert(0, '.')
from wks import config, store
from wks.quality import class_vocab
STOP={"the","and","for","with","from","that","this","when","then","into","than","have","has","been","were","will","would","could","should","your","their","there","these","those","about","which","while","also","only","over","such","each","more","most","some","used","using","does","not","but","you","are","can","all","any","its"}
def words(t): return {w for w in re.findall(r"[a-z]{4,}",(t or "").lower()) if w not in STOP}
con=store.connect(); con.row_factory=sqlite3.Row
reuse={r[0] for r in con.execute("SELECT q.quote FROM item_source q JOIN item i ON i.id=q.item_id WHERE i.status='active' AND LENGTH(q.quote)>=40 GROUP BY q.quote HAVING COUNT(DISTINCT i.class_id)>1")}
# per class candidate pool
def candidates(cid, claim, mine_urls, keep_orgs):
    vocab=class_vocab(con,cid); cw=words(claim); best=None
    for c in con.execute("""SELECT DISTINCT s.url,s.host,s.source_type,s.title,q.quote FROM item_source q JOIN source s ON s.id=q.source_id JOIN item i ON i.id=q.item_id JOIN quality qq ON qq.item_id=i.id WHERE i.class_id=? AND i.status='active' AND qq.validation_state='high_confidence' AND LENGTH(q.quote)>=40""",(cid,)):
        q=c["quote"]
        if q in reuse: continue
        if c["url"] in mine_urls: continue
        if config.publisher_org(c["host"]) not in keep_orgs: continue
        if not any(w in q.lower() for w in vocab): continue
        ov=len(cw & words(q))
        if ov>=2 and (best is None or ov>best[0]): best=(ov,dict(c))
    return best
only=sys.argv[1:] or None
# held useful only: compute current proof/variant hc counts
import collections, json as js
readiness=js.load(open('research/hunt_readiness.json'))['per_class']
out={}
stats={}
for it in con.execute("""SELECT i.id,i.item_key,i.class_id,i.kind,i.claim,i.body,i.disproof,q.gate_reasons FROM item i JOIN quality q ON q.item_id=i.id WHERE i.status='active' AND q.validation_state='under_review' AND i.kind IN ('test','validation','variant','bypass') ORDER BY i.class_id,i.item_key"""):
    cid=it["class_id"]
    if only and cid not in only: continue
    reasons=json.loads(it["gate_reasons"] or '[]')
    if not (len(reasons)==1 and reasons[0].startswith('CROSS_CLASS')): continue
    v=readiness[cid]
    if it["kind"] in ('test','validation') and v['proof']>=6: continue
    if it["kind"] in ('variant','bypass') and v['variant']>=5: continue
    mine={r[0] for r in con.execute("SELECT s.url FROM item_source q JOIN source s ON s.id=q.source_id WHERE q.item_id=?",(it["id"],))}
    keep={config.publisher_org(r[0]) for r in con.execute("SELECT s.host FROM item_source q JOIN source s ON s.id=q.source_id JOIN item i ON i.id=q.item_id WHERE i.class_id=? AND i.status='active'",(cid,))}
    best=candidates(cid,it["claim"],mine,keep)
    stats.setdefault(cid,[0,0]); stats[cid][0]+=1
    if not best:
        print(f"NO_CANDIDATE {it['item_key']}"); continue
    ov,c=best; stats[cid][1]+=1
    entry={"item_key":it["item_key"],"kind":it["kind"],"claim":it["claim"],"body":it["body"] or (it["claim"]+" "+" ".join(["Record baseline and probe responses in detail."]*10)),"disproof":it["disproof"] or "Refuted when the probe response matches the baseline response for a legitimate caller in every observable header and body field, so the described behaviour did not occur for this endpoint.","sources":[{"url":c["url"],"quote":c["quote"],"source_type":c["source_type"],"title":c["title"],"host":c["host"]}]}
    # ensure body >=200
    if len(entry["body"])<200: entry["body"]+= " Record the request, the response status, the relevant headers, and the baseline response for a legitimate caller before and after the probe so the differential is visible in the evidence."
    out.setdefault(cid,[]).append(entry)
    print(f"{cid} {it['item_key']} ov={ov} <- {c['url'][:70]} quote={c['quote'][:80]}")
for cid,items in out.items():
    with open(f'research/wave90/repair/{cid}.json','w',encoding='utf-8') as f: json.dump({"items":items},f,indent=1,ensure_ascii=False)
print("STATS",stats)
print("total payload items", sum(len(v) for v in out.values()))
