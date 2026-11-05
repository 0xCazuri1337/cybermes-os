import json, sys, glob
sys.path.insert(0,'.')
from wks import store
from wks.quality import _quote_reused_elsewhere, class_vocab
con=store.connect()
for f in sorted(glob.glob("research/net_remainder_2026-11-04/items/*.json")):
    d=json.load(open(f))
    cid=f.split("/")[-1][:-5]
    vocab=class_vocab(con,cid)
    for it in d["items"]:
        infos=[]
        for s in it["sources"]:
            q=s["quote"]; reused=_quote_reused_elsewhere(con,q,0)
            hits=[w for w in vocab if w in q.lower()]
            infos.append(f"reused={reused} vocab={hits} url={s['url'][:60]}")
        print(it["item_key"])
        for i in infos: print("   ",i)
