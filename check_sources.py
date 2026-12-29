import sqlite3
con = sqlite3.connect('C:/Users/Administrator/.hermes/cyber-v3/db/v3_wks.db')
con.row_factory = sqlite3.Row

# Check sources for a few representative items
items_to_check = [
    "authn.technique.ht_check_response_if_that_contains_an",
    "exposed_services.technique.remote_cve_2019_18988",
    "exposed_services.lead.bbd_silentsignal.eu",
    "open_redirect.webimprove2026.or_1_url_parser_differential_whatwg_brow",
    "cache_deception.fp_rule.a_404_response_cached_for_three_minutes_does_not_leak_anything",
    "smuggling.evidence.reject_a_smuggling_finding_until_it_is_disti",
    "ad_acl_abuse.fp_rule.bloodhound-edge-is-capability-not-exploitation",
    "deser.4",
]

for key in items_to_check:
    item = con.execute("SELECT i.id, i.item_key, i.class_id, i.claim FROM item i WHERE i.item_key=?", (key,)).fetchone()
    if not item:
        print(f"NOT FOUND: {key}")
        continue
    print(f"\n=== {key} (class={item['class_id']}) ===")
    print(f"claim: {item['claim'][:200]}")
    sources = con.execute("""
        SELECT s.url, s.host, s.source_type, s.authority, x.quote, x.locator
        FROM item_source x JOIN source s ON s.id=x.source_id
        WHERE x.item_id=?
    """, (item["id"],)).fetchall()
    for s in sources:
        print(f"  source: {s['url']} | host={s['host']} | type={s['source_type']} | auth={s['authority']}")
        print(f"  quote: {(s['quote'] or '')[:150]}")
        print(f"  locator: {s['locator']}")
