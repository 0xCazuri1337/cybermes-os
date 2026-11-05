import urllib.request, re, json, sys
from html import unescape

def fetch(url):
    req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0"})
    with urllib.request.urlopen(req,timeout=25) as r:
        return r.read().decode('utf-8','ignore')

def text(html):
    html=re.sub(r'<script.*?</script>',' ',html,flags=re.S|re.I)
    html=re.sub(r'<style.*?</style>',' ',html,flags=re.S|re.I)
    html=re.sub(r'<[^>]+>',' ',html)
    html=unescape(html)
    html=re.sub(r'\s+',' ',html).strip()
    return html

def sentences(t):
    # split on period followed by space+capital, keep simple
    parts=re.split(r'(?<=[.!?])\s+(?=[A-Z])', t)
    return [p.strip() for p in parts if 70 < len(p.strip()) < 420]

if __name__=="__main__":
    urls=json.load(open(sys.argv[1])) if len(sys.argv)>1 else []
    # input: list of [class, url]
    out={}
    for cid,url in urls:
        try:
            t=text(fetch(url))
            s=sentences(t)
            out.setdefault(cid,[]).append({"url":url,"sentences":s})
            print(cid,url,len(s))
        except Exception as e:
            print(cid,url,"ERR",repr(e)[:160])
    json.dump(out, open(r"C:\Users\Administrator\.hermes\cyber\knowledge\incoming\pending\wave2-candidates.json","w"), indent=1)
