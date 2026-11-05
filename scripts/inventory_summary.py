#!/usr/bin/env python3
"""Phase-2/4 inventory: file counts, duplication hashes, ncache inventory, DB row counts."""
import os, sqlite3, hashlib, json, collections

ROOT = '.'  # terminal CWD is the repo; avoids MSYS '/c/... -> sandbox remapped path
EXCL_DIRS = {'.git', '__pycache__', 'node_modules', '.pytest_cache', '.github', 'runtime/state'}

ext = collections.Counter()
total = 0
size_total = 0
file_rows = []
dup_sha1 = collections.defaultdict(list)
dup_sha256 = collections.defaultdict(list)
dup_path = collections.Counter()

for dirpath, dirs, fnames in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in EXCL_DIRS]
    for f in fnames:
        fp = os.path.join(dirpath, f)
        if os.path.basename(fp).lower() in ('nul', 'con', 'prn', 'aux', 'lpt1', '.db-shm', '.db-wal'):
            continue
        rel = os.path.relpath(fp, ROOT)
        e = os.path.splitext(f)[1].lower() or '(none)'
        ext[e] += 1
        total += 1
        sz = os.path.getsize(fp)
        size_total += sz
        file_rows.append((rel, e, sz))
        try:
            with open(fp, 'rb') as fh:
                h1 = hashlib.sha1(fh.read()).hexdigest()
                fh.seek(0)
                h256 = hashlib.sha256(fh.read()).hexdigest()
            dup_sha1[h1].append(rel)
            dup_sha256[h256].append(rel)
        except Exception as ex:
            pass

print('=== FILE INVENTORY ===')
print('TOTAL:', total)
print('SIZE_TOTAL_BYTES:', size_total)
print('BY_EXT:')
for e, c in sorted(ext.items(), key=lambda x: -x[1]):
    print(f'  {e}: {c}')

print('\n=== DUP: exact by SHA-256 ===')
n_dups = 0
for h, rels in sorted(dup_sha256.items(), key=lambda x: -len(x[1])):
    if len(rels) > 1:
        n_dups += 1
        print(f'  {h[:10]}: {len(rels)} copies -> {rels[:6]}')
print('distinct dup families:', n_dups)

print('\n=== DUP: exact by SHA-1 (full) ===')
n2 = 0
for h, rels in sorted(dup_sha1.items(), key=lambda x: -len(x[1])):
    if len(rels) > 1:
        n2 += 1
print('exact duplicate families (sha1 full):', n2)

# path-only collisions (different content, same basename)
for dirpath, dirs, fnames in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in EXCL_DIRS]
    for f in fnames:
        rel = os.path.join(os.path.relpath(dirpath, ROOT), f)
        dup_path[f] += 1
print('\n=== PATH COLLISIONS (same basename different dirs) ===')
for name, c in sorted(dup_path.items(), key=lambda x: -x[1]):
    if c > 1:
        print(f'  {name}: {c}')

print('\n=== NCACHE INVENTORY ===')
ncache = '/c/Users/Administrator/.hermes/cyber/knowledge/incoming/pending/network/ncache/index.json'
if os.path.exists(ncache):
    idx = json.load(open(ncache))
    tot = len(idx)
    ok200 = sum(1 for v in idx.values() if v.get('ok') and v.get('status') == 200)
    err = sum(1 for v in idx.values() if v.get('status') and v['status'] != 200)
    moved = sum(1 for v in idx.values() if v.get('moved_from'))
    chars = sum(v.get('chars', 0) for v in idx.values())
    hosts = collections.Counter()
    for v in idx.values():
        u = v.get('url', '')
        for h in ['attack.mitre.org', 'rfc-editor.org', 'learn.microsoft.com', 'owasp.org', 'cwe.mitre.org']:
            if h in u:
                hosts[h] += 1
                break
    else:
        hosts['other'] = tot - sum(hosts.values())
    print(f'  index entries: {tot}')
    print(f'  status 200 (ok): {ok200}')
    print(f'  status != 200 / errors: {err}')
    print(f'  moved_from: {moved}')
    print(f'  total chars: {chars}')
    print('  HOSTS:', dict(hosts))
else:
    print('  no index.json')

print('\n=== DB ROW COUNTS ===')
db = os.path.join(ROOT, 'db', 'wks.db')
con = sqlite3.connect(db)
cur = con.cursor()
for (t,) in cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
    try:
        n = cur.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
        print(f'  {t}: {n}')
    except Exception as ex:
        print(f'  {t}: (error {ex})')
con.close()
