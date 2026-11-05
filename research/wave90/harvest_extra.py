import json, re, sys, os
sys.path.insert(0,'.')
from wks import pipeline, store
from wks.quality import class_vocab
def sentences(text):
    text=re.sub(r'\s+',' ',text or '')
    return [p.strip() for p in re.findall(r'[^.!?]{50,500}[.!?]', text)]
con=store.connect()
db_quotes={r[0] for r in con.execute("SELECT DISTINCT quote FROM item_source WHERE quote IS NOT NULL")}
# args: class url [url...]
cid=sys.argv[1]; urls=sys.argv[2:]
vocab=class_vocab(con,cid)
path=f'research/wave90/candidates/{cid}.json'
data=json.load(open(path)) if os.path.exists(path) else []
existing_urls={d['url'] for d in data}
for url in urls:
    if url in existing_urls: print("exists",url); continue
    got=pipeline.fetch(url); txt=got.get('text','') or ''; status=got.get('status')
    print(cid,url,status,len(txt),flush=True)
    if status is not None and not (200<=status<300): continue
    open(f"research/wave90/pages/{cid}_extra_{len(data)}.txt",'w',encoding='utf-8').write(txt)
    cands=[]
    for s in sentences(txt):
        if any(x in s for x in ('{','}','__md','visibility:','font-size:')): continue
        if s.startswith('#'): continue
        words=re.findall(r'[A-Za-z]+',s)
        if words and sum(len(w)>2 for w in words)/len(words)<0.7: continue
        if s in db_quotes: continue
        if s.count(',')>7: continue
        low=s.lower()
        if not any(w in low for w in vocab): continue
        if len(set(re.findall(r'[a-z]{3,}',low)))<8: continue
        cands.append(s)
    seen=set(); uniq=[]
    for s in cands:
        if s not in seen: seen.add(s); uniq.append(s)
    data.append({'url':url,'status':status,'candidates':uniq[:150]})
    print(" candidates",len(uniq))
json.dump(data,open(path,'w',encoding='utf-8'),indent=1,ensure_ascii=False)
