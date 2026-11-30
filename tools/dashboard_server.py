#!/usr/bin/env python3
"""Localhost-only portal for the read-only Hermes Cyber dashboard.

Routes (all read-only):
    /                 redirect to /cyber
    /cyber            branded portal with sidebar navigation
    /cyber/<section>  redirect to /cyber#<section>
    /api/metrics.json raw metrics from the same generator
    /healthz          liveness and cache state

No POST/PUT/DELETE endpoints, no credentials, no target traffic, no writes to
the canonical database. Binds to 127.0.0.1 only by default.

Usage:
    python3 tools/dashboard_server.py --port 2003
    python3 tools/dashboard_server.py --port 2003 --skip-gates --ttl 120
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

import dashboard as dash

PORTAL_URL = "/cyber"
SECTIONS = [
    ("health-at-a-glance", "Overview"),
    ("knowledge-amp-quality", "Knowledge"),
    ("hunting-pipeline", "Hunting"),
    ("coverage-map", "Coverage"),
    ("activity-history", "Activity"),
    ("security-amp-authorization", "Security"),
    ("skills", "Skills"),
    ("metric-provenance", "Provenance"),
]

_CACHE: dict = {"data": None, "html": None, "at": 0.0}
_LOCK = threading.Lock()
_SKIP_GATES = False
_TTL = 60.0
_HITS = 0
_AUDIT_REPORT = dash.ROOT / "reports" / "score100_gate_20261127.md"


def recorded_audit():
    """Last recorded gate verdict; orch.cli audit is never run by this server."""
    try:
        text = _AUDIT_REPORT.read_text(encoding="utf-8")
    except OSError:
        return "unavailable", None
    if re.search(r"orch\.cli audit[^\n]*exit 0", text):
        return "PASS (recorded)", True
    return "recorded non-zero", False


def safe_gates(skip_scorer: bool) -> dict:
    """Only read-only commands are used here."""
    score, total = ("not run", None)
    if not skip_scorer:
        env = dict(os.environ, WKS_ROOT=str(dash.ROOT), PYTHONDONTWRITEBYTECODE="1")
        try:
            p = subprocess.run([sys.executable, "-m", "eval.coverage_score"],
                               cwd=str(dash.ROOT), env=env, capture_output=True,
                               text=True, timeout=90)
            m = re.search(r"TOTAL\s+(\d+)/(\d+)", (p.stdout or "") + (p.stderr or ""))
            if m:
                total = (f"{m.group(1)}/{m.group(2)} = "
                         f"{int(m.group(1)) / max(1, int(m.group(2))):.0%}")
            score = total or f"exit {p.returncode}"
        except (subprocess.TimeoutExpired, OSError) as exc:
            score = f"unavailable: {exc}"
    audit, audit_ok = recorded_audit()
    return {"score": score, "score_total": total,
            "audit": audit, "audit_ok": audit_ok}


def get_data(force: bool = False) -> dict:
    """Collect metrics under a lock; reuse a cached snapshot within TTL."""
    global _HITS
    now = time.time()
    with _LOCK:
        if (not force and _CACHE["data"] is not None and
                now - _CACHE["at"] < _TTL):
            return _CACHE["data"]
        # collect() skips its own subprocesses; this server chooses safe ones.
        data = dash.collect(True)
        data["gates"] = safe_gates(_SKIP_GATES)
        dash.PROVENANCE.append(
            ("Coverage score", "python3 -m eval.coverage_score (read-only subprocess)"))
        dash.PROVENANCE.append(
            ("Self-audit", f"recorded in {_AUDIT_REPORT.name}; orch.cli audit writes DB events and is never run here"))
        _CACHE["html"] = dash.render(data)
        _CACHE["data"] = data
        _CACHE["at"] = time.time()
        _HITS += 1
        return data


def portal_html(data: dict) -> str:
    base = _CACHE["html"] or dash.render(data)
    nav = "".join(
        f"<a href={PORTAL_URL}#{anchor} class=nav-link data-anchor={anchor}>{dash.esc(label)}</a>"
        for anchor, label in SECTIONS)
    css = """
:root{
  --bg:#050a12; --panel:#0d1117; --panel-elev:#161b22; --line:#21262d;
  --fg:#f1f5f9; --muted:#8b949e; --accent:#00d4aa; --accent-dim:#065f46;
  --warn:#fbbf24; --danger:#f85149; --info:#58a6ff;
  --font-sans:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto;
  --font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --shadow:0 8px 24px -4px rgba(0,0,0,.5),0 4px 12px -2px rgba(0,0,0,.4);
  --radius:10px; --radius-sm:6px; --transition:180ms cubic-bezier(.4,0,.2,1);
}
*{box-sizing:border-box}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
html,body{margin:0;height:100%;background:var(--bg);color:var(--fg);
  font:13px/1.6 var(--font-sans);overflow-x:hidden;-webkit-font-smoothing:antialiased}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--line);border-radius:6px}
::-webkit-scrollbar-thumb:hover{background:#30363d}
a{color:var(--accent);text-decoration:none;transition:color var(--transition)}
a:hover{color:var(--accent-dim);text-decoration:none}
::selection{background:var(--accent);color:#000}

.topbar{position:sticky;top:0;z-index:50;display:flex;align-items:center;
  gap:16px;padding:10px 20px;background:rgba(13,17,23,.95);
  backdrop-filter:saturate(180%) blur(12px);border-bottom:1px solid var(--line)}
.topbar-left{display:flex;align-items:center;gap:10px}
.brand{font-weight:700;font-size:15px;letter-spacing:.02em;color:var(--fg)}
.badge{font-size:10px;font-weight:600;padding:2px 8px;border-radius:9999px;
  text-transform:uppercase;letter-spacing:.05em}
.badge.portal{background:rgba(0,212,170,.15);color:var(--accent);border:1px solid rgba(0,212,170,.25)}
.topbar-center{position:absolute;left:50%;transform:translateX(-50%);
  display:flex;align-items:center;gap:10px}
.metric-pill{display:flex;align-items:center;gap:6px;padding:4px 12px;
  background:var(--panel-elev);border:1px solid var(--line);border-radius:9999px;
  font-size:12px;font-variant-numeric:tabular-nums;color:var(--fg);
  box-shadow:0 1px 2px rgba(0,0,0,.3);transition:all var(--transition)}
.metric-pill .metric-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.metric-pill .metric-value{font-weight:600;font-variant-numeric:tabular-nums;color:var(--fg)}
.metric-pill .clock{font-variant-numeric:tabular-nums;color:var(--accent)}
.topbar-right{display:flex;align-items:center;gap:10px;margin-left:auto}
.btn-ghost{display:flex;align-items:center;gap:6px;padding:6px 14px;
  font-size:12px;font-weight:500;color:var(--fg);background:transparent;
  border:1px solid var(--line);border-radius:8px;cursor:pointer;
  transition:all var(--transition)}
.btn-ghost:hover{border-color:var(--accent);color:var(--accent);
  background:rgba(0,212,170,.08)}
.btn-ghost:active{transform:scale(.98)}

.sidebar{position:fixed;top:0;left:0;bottom:0;width:260px;
  background:linear-gradient(180deg,var(--panel),var(--panel-elev));
  border-right:1px solid var(--line);padding:16px;z-index:40;
  display:flex;flex-direction:column;overflow-y:auto}
.sidebar-header{display:flex;align-items:center;justify-content:space-between;
  padding:8px 4px 16px;border-bottom:1px solid var(--line);margin-bottom:8px}
.sidebar-title{font-size:11px;font-weight:700;text-transform:uppercase;
  letter-spacing:.1em;color:var(--muted)}
.sidebar-close{display:none;background:none;border:none;color:var(--muted);cursor:pointer}
.nav{display:flex;flex-direction:column;gap:4px;flex:1}
.nav-link{display:flex;align-items:center;gap:10px;padding:10px 12px;
  color:var(--fg);border-radius:8px;font-size:13px;font-weight:500;
  transition:all var(--transition);border-left:3px solid transparent}
.nav-link:hover{background:rgba(0,212,170,.08);color:var(--accent);border-left-color:var(--accent)}
.nav-link.active{background:rgba(0,212,170,.12);color:var(--accent);border-left-color:var(--accent)}
.sidebar-footer{padding-top:16px;border-top:1px solid var(--line);font-size:11px;color:var(--muted)}

.wrap{margin-left:260px;min-height:100vh;display:flex;flex-direction:column}
.main-content{flex:1;padding:24px 32px;max-width:1600px;width:100%}
.section{background:var(--panel);border:1px solid var(--line);border-radius:10px;
  padding:24px;margin-bottom:20px;transition:all 180ms cubic-bezier(.4,0,.2,1)}
.section:hover{border-color:#30363d;box-shadow:var(--shadow)}
.section-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:20px}
.section-title{font-size:14px;font-weight:600;color:var(--fg)}
.section-sub{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
.kpi{display:flex;align-items:center;justify-content:space-between;
  padding:16px;background:var(--panel-elev);border:1px solid var(--line);border-radius:6px;
  font-size:12px;color:var(--muted)}
.kpi b{color:var(--fg)}
.kpi.good b{color:var(--accent)}
.kpi.bad b{color:#f85149}
.metric-card{background:var(--panel-elev);border:1px solid var(--line);border-radius:8px;
  padding:16px;transition:all 180ms cubic-bezier(.4,0,.2,1)}
.metric-card:hover{border-color:#30363d}
.metric-card-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.metric-card-label{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.metric-card-value{font-size:28px;font-weight:700;font-variant-numeric:tabular-nums;color:var(--fg)}
.metric-card-sub{font-size:11px;color:var(--muted);margin-top:4px}
.badge-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px}
.badge-dot.good{background:var(--accent)} .badge-dot.warn{background:var(--warn)}
.badge-dot.danger{background:var(--danger)} .badge-dot.info{background:var(--info)}

table{width:100%;border-collapse:collapse;font-size:12px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);background:var(--panel-elev);position:sticky;top:0;z-index:1}
td{color:var(--fg);overflow-wrap:anywhere}
tbody tr{transition:background 180ms cubic-bezier(.4,0,.2,1)}
tbody tr:hover{background:rgba(0,212,170,.03)}
tbody tr.filtered{display:none}
input[type="search"]{width:100%;padding:6px 10px;font-size:11px;color:var(--fg);
  background:#050a12;border:1px solid var(--line);border-radius:6px;outline:none}
input[type="search"]:focus{border-color:var(--accent);box-shadow:0 0 0 2px rgba(0,212,170,.2)}
.filter-row th{padding:6px 12px;background:#050a12;border-bottom:1px solid var(--line)}
.sortable{cursor:pointer;user-select:none}
.sortable::after{content:"\u2195";margin-left:4px;font-size:9px;opacity:.4}
.sortable.asc::after{content:"\u2191";opacity:1} .sortable.desc::after{content:"\u2193";opacity:1}

.bar-row{display:flex;align-items:center;gap:10px;margin:6px 0;font-size:12px}
.bar-label{width:180px;min-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted);font-size:12px}
.bar-track{flex:1;background:#050a12;border-radius:6px;height:14px;overflow:hidden;border:1px solid var(--line)}
.bar-fill{display:block;height:100%;background:linear-gradient(90deg,var(--accent),#22c55e);border-radius:6px;transition:width .3s ease;box-shadow:0 0 8px rgba(0,212,170,.4)}
.bar-value{min-width:80px;text-align:right;font-variant-numeric:tabular-nums;color:var(--fg);font-weight:600}

.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px}
.card-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px}
.card-title{font-size:14px;font-weight:600}
.card-sub{font-size:11px;color:var(--muted);margin-left:auto}
.footer{padding:16px 32px;color:var(--muted);font-size:11px;border-top:1px solid var(--line);margin-top:auto}

@media (max-width: 1024px){
  .sidebar{position:fixed;left:-260px;transition:left 180ms cubic-bezier(.4,0,.2,1);box-shadow:var(--shadow)}
  .sidebar.open{left:0}
  .wrap{margin-left:0}
}
@media (max-width: 640px){
  .topbar-center{display:none}
  .main-content{padding:16px}
  .grid{grid-template-columns:1fr}
}
"""
    bar = (
        "<header class=topbar><div class=topbar-left>"
        "<span class=brand>HERMES CYBER</span>"
        "<span class=badge portal>PORTAL</span></div>"
        "<div class=topbar-center>"
        "<div class=metric-pill id=metric-score><span class=metric-label>Score</span><span class=metric-value>\u2014</span></div>"
        "<div class=metric-pill id=metric-audit></div>"
        "<div class=metric-pill><span class=clock id=live-clock></span></div></div>"
        "<div class=topbar-right>"
        f"<a href={PORTAL_URL}?refresh=1 class=btn-ghost title=Force refresh metrics>\u27f3 Refresh</a>"
        "</div></header>"
    )
    script = """
<script>
(function(){
'use strict';
var BASE="/cyber", clock=document.getElementById("live-clock"), since=0;
function tick(){ if(clock) clock.textContent=new Date().toLocaleTimeString(); }
tick(); setInterval(tick,1000);
function enhance(tbl){
  if(!tbl || tbl.getAttribute("data-enhanced")) return;
  tbl.setAttribute("data-enhanced","1");
  var head=tbl.querySelector("thead"); if(!head) return;
  var first=head.querySelector("tr"); if(!first) return;
  var ths=[].slice.call(first.children);
  var filterRow=document.createElement("tr");
  ths.forEach(function(th,i){
    var cell=document.createElement("th"), input=document.createElement("input");
    input.type="search"; input.placeholder="filter "+(i+1);
    input.style.width="100%"; input.addEventListener("input",function(){applyFilter(tbl);});
    cell.appendChild(input); filterRow.appendChild(cell);
    th.style.cursor="pointer"; th.title="click to sort";
    th.addEventListener("click",function(){sortTable(tbl,i);});
  });
  head.appendChild(filterRow);
}
function applyFilter(tbl){
  var inputs=[].slice.call(tbl.querySelectorAll("thead tr:last-child input"));
  [].slice.call(tbl.querySelectorAll("tbody tr")).forEach(function(row){
    var cells=[].slice.call(row.cells).map(function(c){return c.textContent.toLowerCase();});
    row.style.display=inputs.every(function(x,i){
      var q=x.value.toLowerCase(); return !q || (cells[i]||"").indexOf(q)>=0;
    })?"":"none";
  });
}
function sortTable(tbl,i){
  var body=tbl.querySelector("tbody"); if(!body) return;
  var rows=[].slice.call(body.rows);
  rows.sort(function(a,b){
    var x=(a.cells[i]?a.cells[i].textContent:""),y=(b.cells[i]?b.cells[i].textContent:"");
    return x.localeCompare(y,undefined,{numeric:true});
  });
  rows.forEach(function(r){body.appendChild(r);});
}
function enhanceAll(){ [].slice.call(document.querySelectorAll("table")).forEach(enhance); }
enhanceAll();
async function refreshMetrics(){
  try{
    var r=await fetch(BASE+"/fragment",{cache:"no-store"});
    var html=await r.text(), doc=new DOMParser().parseFromString(html,"text/html");
    var main=document.getElementById("dash-main"), fresh=doc.querySelector("main");
    if(main&&fresh){ main.innerHTML=fresh.innerHTML; enhanceAll(); }
    updateHeaderMetrics();
  }catch(e){ console.warn("metrics refresh failed",e); }
}
function updateHeaderMetrics(){
  fetch(BASE+"/fragment",{cache:"no-store"})
    .then(function(r){return r.text();})
    .then(function(html){
      var doc=new DOMParser().parseFromString(html,"text/html");
      var sc=doc.querySelector("#metric-score .metric-value");
      if(sc) document.getElementById("metric-score").innerHTML=sc.outerHTML;
      var ac=doc.querySelector("#metric-audit .metric-value");
      if(ac) document.getElementById("metric-audit").innerHTML=ac.outerHTML;
    }).catch(function(e){console.warn("header metrics update failed",e);});
}
async function pollEvents(){
  try{
    var r=await fetch("/api/events.json?since="+since,{cache:"no-store"});
    var d=await r.json();
    if(d.events&&d.events.length){
      var body=document.getElementById("live-events-body");
      if(body){
        d.events.slice().reverse().forEach(function(ev){
          var tr=document.createElement("tr");
          ev.forEach(function(v){var td=document.createElement("td");td.textContent=v;tr.appendChild(td);});
          body.insertBefore(tr,body.firstChild);
        });
        while(body.rows.length>12) body.deleteRow(body.rows.length-1);
      }
      since=d.max_id||since;
    }
  }catch(e){}
}
fetch("/api/events.json?since=0",{cache:"no-store"})
  .then(function(r){return r.json();}).then(function(d){since=d.max_id||0;}).catch(function(){});
setInterval(function(){ if(document.getElementById("live-clock")) tick(); },1000);
setInterval(refreshMetrics,30000); setInterval(pollEvents,5000);
})();
</script>
"""
    # Inject CSS into the base HTML
    page = base.replace("</style>", css + "\n</style>", 1)
    # Inject main content wrapper
    page = page.replace("<main>", "<main id=\"dash-main\">", 1)
    # Replace events table with live version
    page = re.sub(
        r"<h3>Most recent events</h3><table><thead>(.*?)</thead><tbody>",
        "<h3>Recent Events <span class=\"badge\" style=\"background:rgba(0,212,170,.15);color:var(--accent);font-size:10px;padding:2px 6px;border-radius:4px;\">live</span></h3>"
        "<table id=\"live-events-table\"><thead>\\1</thead><tbody id=\"live-events-body\">",
        page, count=1, flags=re.S)
    # Replace body with full portal layout
    page = page.replace("<body>", 
        "<body>" 
        "<aside class=\"sidebar\" id=\"sidebar\"><div class=\"sidebar-header\">" 
        "<span class=\"sidebar-title\">Navigation</span></div>" 
        f"<nav class=\"nav\">{nav}</nav>" 
        "<div class=\"sidebar-footer\">127.0.0.1 \u00b7 stdlib \u00b7 read-only<br>" 
        "<span style=\"color:var(--accent)\">\u25cf</span> live</div></aside>" 
        "<div class=\"wrap\">" 
        "<header class=\"topbar\"><div class=\"topbar-left\">" 
        "<span class=\"brand\">HERMES CYBER</span>" 
        "<span class=\"badge portal\">PORTAL</span></div>" 
        "<div class=\"topbar-center\">" 
        "<div class=\"metric-pill\" id=\"metric-score\"><span class=\"metric-label\">Score</span><span class=\"metric-value\">\u2014</span></div>" 
        "<div class=\"metric-pill\" id=\"metric-audit\"></div>" 
        "<div class=\"metric-pill\"><span class=\"clock\" id=\"live-clock\"></span></div></div>" 
        "<div class=\"topbar-right\">" 
        f"<a href={PORTAL_URL}?refresh=1 class=\"btn-ghost\" title=\"Force refresh metrics\">\u27f3 Refresh</a>" 
        "</div></header>" 
        "<div class=\"wrap\">" 
        "<aside class=\"sidebar\" id=\"sidebar\"><div class=\"sidebar-header\">" 
        "<span class=\"sidebar-title\">Navigation</span></div>" 
        f"<nav class=\"nav\">{nav}</nav>" 
        "<div class=\"sidebar-footer\">127.0.0.1 \u00b7 stdlib \u00b7 read-only<br>" 
        "<span style=\"color:var(--accent)\">\u25cf</span> live</div></aside>" 
        "<div class=\"main-content\" id=\"dash-main\">", 1)
    page = page.replace("</body>", script + "</div></body>", 1)
    return page


class Handler(BaseHTTPRequestHandler):
    server_version = "HermesCyberPortal/1.0"

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(raw)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        parts = urlsplit(self.path)
        path = parts.path.rstrip("/") or "/"
        query = parse_qs(parts.query)
        if path == "/":
            self._redirect(PORTAL_URL)
            return
        if path == "/healthz":
            self._send(200, json.dumps({
                "ok": True,
                "cached": _CACHE["data"] is not None,
                "collects": _HITS,
                "ttl_seconds": _TTL,
            }), "application/json")
            return
        if path == "/api/metrics.json":
            data = get_data("refresh" in query)
            self._send(200, json.dumps(data, default=str, indent=2, sort_keys=True) + "\n",
                       "application/json")
            return
        if path == "/api/events.json":
            since = 0
            try:
                since = max(0, int((query.get("since") or ["0"])[0]))
            except ValueError:
                since = 0
            con = dash.connect_ro()
            try:
                rows = con.execute(
                    "SELECT id, kind, source, severity, substr(created_at,1,19), "
                    "substr(COALESCE(payload_json,''),1,90) FROM event "
                    "WHERE id>? ORDER BY id ASC LIMIT 20", (since,)).fetchall()
                max_id = con.execute("SELECT COALESCE(MAX(id),0) FROM event").fetchone()[0]
            finally:
                con.close()
            self._send(200, json.dumps({
                "events": [list(r) for r in rows],
                "max_id": int(max_id), "since": since,
            }), "application/json")
            return
        if path == PORTAL_URL + "/fragment":
            get_data("refresh" in query)
            with _LOCK:
                page = _CACHE["html"] or ""
            m = re.search(r"<main>(.*?)</main>", page, re.S)
            self._send(200, m.group(1) if m else "", "text/html; charset=utf-8")
            return
        if path == PORTAL_URL:
            data = get_data("refresh" in query)
            self._send(200, portal_html(data))
            return
        if path.startswith(PORTAL_URL + "/"):
            anchor = path[len(PORTAL_URL) + 1:]
            if any(anchor == a for a, _ in SECTIONS):
                self._redirect(f"{PORTAL_URL}#{anchor}")
                return
        self._send(404, "<!doctype html><title>Not found</title><h1>404</h1>"
                   f"<p><a href='{PORTAL_URL}'>portal</a></p>")

    def log_message(self, fmt: str, *args) -> None:
        print(f"[portal] {self.address_string()} - {fmt % args}", flush=True)


def main() -> int:
    global _SKIP_GATES, _TTL
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1", help="bind address; keep localhost")
    ap.add_argument("--port", type=int, default=2003)
    ap.add_argument("--ttl", type=float, default=60.0, help="metric cache seconds")
    ap.add_argument("--skip-gates", action="store_true")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("REFUSED: this portal is read-only and localhost-only; choose 127.0.0.1")
        return 2
    _SKIP_GATES = args.skip_gates
    _TTL = max(0.0, args.ttl)
    get_data(force=True)  # fail fast if the DB or generator is broken
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"PORTAL http://{args.host}:{args.port}{PORTAL_URL}", flush=True)
    print(f"metrics http://{args.host}:{args.port}/api/metrics.json", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
