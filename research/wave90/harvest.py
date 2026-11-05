import json, re, sys, os
sys.path.insert(0,'.')
from wks import pipeline, store, sourcebook
from wks.quality import class_vocab
OUT='research/wave90/candidates'; os.makedirs(OUT, exist_ok=True)
PAGE='research/wave90/pages'; os.makedirs(PAGE, exist_ok=True)
def sentences(text):
    text=re.sub(r'\s+',' ',text or '')
    parts=re.findall(r'[^.!?]{50,500}[.!?]', text)
    return [p.strip() for p in parts]
con=store.connect()
db_quotes={r[0] for r in con.execute("SELECT DISTINCT quote FROM item_source WHERE quote IS NOT NULL")}
def harvest(cid):
    vocab=class_vocab(con,cid)
    sb=sourcebook.worklist(cid)
    urls=[s['url'] for s in sb.get('normative',[])]
    # also add leads that are vendor/docs? keep normative only for gate; page text pool larger if include leads with distinct orgs not in class? That could help margin.
    data=[]
    for idx,url in enumerate(urls):
        cache=f"{PAGE}/{cid}_{idx}.txt"
        if os.path.exists(cache):
            txt=open(cache,encoding='utf-8').read()
            status=200
            print(cid,url,'cached',len(txt))
        else:
            got=pipeline.fetch(url)
            status=got.get('status')
            txt=got.get('text','') or ''
            if status is not None and not (200<=status<300):
                print(' skip non-2xx',status); txt=''
            open(cache,'w',encoding='utf-8').write(txt)
            print(cid,url,got.get('status'),len(txt),flush=True)
        if got_status:=None: pass
        cands=[]
        for s in sentences(txt):
            if any(x in s for x in ('{','}','__md','visibility:','font-size:','Skip to content','var palette','On this page','function ')): continue
            if s.startswith('#') or s.startswith(':root'): continue
            words=re.findall(r'[A-Za-z]+',s)
            if words and sum(len(w)>2 for w in words)/len(words)<0.75: continue
            if s in db_quotes: continue
            if s.count(',')>6: continue
            low=s.lower()
            if not any(w in low for w in vocab): continue
            # need at least 8 distinct words
            if len(set(re.findall(r'[a-z]{3,}',low)))<8: continue
            cands.append(s)
        # dedupe, also exclude quotes starting with nav-ish
        seen=set(); uniq=[]
        for s in cands:
            if s not in seen:
                seen.add(s); uniq.append(s)
        data.append({'url':url,'status':status if 'status' in locals() else None,'candidates':uniq[:120]})
    with open(f'{OUT}/{cid}.json','w',encoding='utf-8') as f: json.dump(data,f,indent=1,ensure_ascii=False)
    print(cid, [len(d['candidates']) for d in data])
for cid in sys.argv[1:]:
    harvest(cid)
