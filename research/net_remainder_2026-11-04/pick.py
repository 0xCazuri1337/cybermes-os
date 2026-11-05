import sys, re, glob
sys.path.insert(0,'.')
from wks.verify_quotes import norm
def sents(fn, kws, n=8):
    txt = open(fn, encoding='utf-8').read()
    url = txt.splitlines()[0].replace('URL: ','')
    # split into sentences on period
    flat = re.sub(r'\s+',' ', txt)
    parts = re.split(r'(?<=[.!?])\s+(?=[A-Z0-9])', flat)
    out=[]
    for p in parts:
        p=p.strip()
        if len(p)<70 or len(p)>420: continue
        low=p.lower()
        if any(k in low for k in kws):
            out.append(p)
    print(f"\n=== {url} ({len(out)} matches)")
    for p in out[:n]: print(" -", p)
import sys
fn=sys.argv[1]; kws=sys.argv[2].split(',')
sents(fn,kws,int(sys.argv[3]) if len(sys.argv)>3 else 8)
