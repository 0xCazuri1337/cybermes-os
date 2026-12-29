import sqlite3
con = sqlite3.connect('C:/Users/Administrator/.hermes/cyber-v3/db/v3_wks.db')
con.row_factory = sqlite3.Row
rows = con.execute("""
select i.item_key, i.class_id, i.claim, q.validation_state, q.gate_reasons, q.dims_state
from item i join quality q on q.item_id=i.id
where q.validation_state='under_review'
order by i.class_id
""").fetchall()
print(f'{len(rows)} under_review items')
for r in rows:
    print(f"{r['class_id']:30} {r['item_key']:50} | {r['validation_state']}")
    print(f"   reasons: {r['gate_reasons']}")
    print(f"   claim: {(r['claim'] or '')[:120]}")
