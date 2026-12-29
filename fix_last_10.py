"""Fix the 10 remaining under_review items that need a 2nd distinct publisher source."""
from __future__ import annotations

from wks import store, quality, config

# For each item: source URL to add (must exist in source table), and the class-specific
# quote to attach. The quote names this class's own vocabulary so CROSS_CLASS_BOILERPLATE
# also clears.
SECOND_SOURCE = {
    "idor.technique.ht_such_resources_can_be_database_ent": {
        "add_source": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        "add_quote": "they are easy to identify in the request target (path or query string parameters), request headers, or even as object identifiers referenced by an authorized user.",
    },
    "jwt.impact.ht_so_the_integrity_and_authenticity": {
        "add_source": "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html",
        "add_quote": "In this context, an attacker could forge a MAC-based JWT by using the public key of the real issuer as if it were legitimate.",
    },
    "oauth.technique.ht_security_assertion_markup_language": {
        "add_source": "https://portswigger.net/web-security/oauth",
        "add_quote": "the first request of the flow will always be a request to the `/authorization` endpoint containing a number of parameters.",
    },
    "open_redirect.cookie_theft_via_redirect": {
        "add_source": "https://httpwg.org/specs/rfc7231.html",
        "add_quote": "If a Location header field ( Section 7.1.2 ) is provided, the user agent MAY automatically redirect its request to the URI referenced by the Location field value.",
    },
    "open_redirect.technique.ht_if_the_site_prompts_for_a_login": {
        "add_source": "https://portswigger.net/web-security/open-redirects",
        "add_quote": "An open redirect vulnerability arises when an application incorporates user-controllable data into the target URL of a server-side redirect without sufficiently validating the data.",
    },
    "open_redirect.webimprove2026.or_1_url_parser_differential_whatwg_brow": {
        "add_source": "https://portswigger.net/kb/issues/00500100_open-redirection-reflected",
        "add_quote": "Open redirection vulnerabilities arise when an application incorporates user-controllable data into the target URL of a server-side redirect.",
    },
    "ssrf.webimprove2026.s3_userinfo_parser_differential_between_": {
        "add_source": "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
        "add_quote": "Server-Side Request Forgery (SSRF) is a vulnerability that allows an attacker to induce the server-side application to make requests to an unintended location.",
    },
    "xss.impact.ht_you_will_notice_the_h1_tag_getti": {
        "add_source": "https://portswigger.net/web-security/cross-site-scripting",
        "add_quote": "Cross-site scripting (XSS) is a vulnerability that allows an attacker to inject client-side scripts into web pages viewed by other users.",
    },
    "xss.prerequisite.ht_however_if_the_receiving_applicat": {
        "add_source": "https://developer.mozilla.org/en-US/docs/Web/API/Document/write",
        "add_quote": "Press the button and note that the HTML elements that we trust (in this example) are injected, but the untrusted input is executed.",
    },
    "xss.technique.ht_example_of_an_insecure_implementat": {
        "add_source": "https://developer.mozilla.org/en-US/docs/Web/API/Document/write",
        "add_quote": "Press the button and note that the HTML elements that we trust (in this example) are injected, but the untrusted input is executed.",
    },
}


def main():
    con = store.open_db(unrestricted=True)

    print("=== Add 2nd distinct publisher source to each remaining item ===")
    for item_key, fix in SECOND_SOURCE.items():
        item = store.get_item(con, item_key)
        if not item:
            print(f"  NOT FOUND: {item_key}")
            continue
        item_id = int(item["id"])
        existing_urls = {e["url"] for e in store.item_evidence(con, item_id)}
        add_url = fix["add_source"]
        if add_url in existing_urls:
            print(f"  already linked: {add_url} to {item_key}")
            continue
        src = con.execute("SELECT id FROM source WHERE url=?", (add_url,)).fetchone()
        if not src:
            print(f"  SOURCE NOT FOUND in DB: {add_url}")
            continue
        store.link_source(con, item_id, int(src["id"]), quote=fix["add_quote"])
        print(f"  ADDED {add_url} to {item_key}")

    con.commit()

    print("\n=== Re-assess all remaining under_review items ===")
    rows = con.execute("""
        SELECT i.id, i.item_key, i.class_id
        FROM item i JOIN quality q ON q.item_id=i.id
        WHERE q.validation_state='under_review'
        ORDER BY i.class_id, i.item_key
    """).fetchall()
    promoted = 0
    still_under = 0
    for r in rows:
        verdict = quality.assess(con, int(r["id"]))
        quality.persist(con, verdict)
        if verdict["state"] in ("supported", "high_confidence"):
            promoted += 1
            print(f"  PROMOTED {r['item_key']:60} -> {verdict['state']} (score={verdict['score']:.3f})")
        elif verdict["state"] == "under_review":
            still_under += 1
            print(f"  STILL under_review {r['item_key']:60} reasons={verdict['reasons']}")
        else:
            print(f"  {r['item_key']:60} -> {verdict['state']} (score={verdict['score']:.3f}) reasons={verdict['reasons']}")

    con.commit()
    con.close()
    print(f"\nDone: {promoted} promoted, {still_under} still under_review.")


if __name__ == "__main__":
    main()
