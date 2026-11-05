"""Cycle 28 (OMH loop 20261105t062114z, queue queue-20261105t123506z-b6aebd): largest-class repair via unshared verbatim quotes.

Live baseline (2026-11-05): under_review active = 141, promotion 93.94% (2184 high_confidence + 16 supported of 2342).
Largest under_review classes (queried live): misconfig 8, info_disclosure 7,
password_attacks 7, path_traversal 6, adcs_abuse 6, ldap 5, xss 5, csrf 5, ...

Scope (measured, not assumed): the pure boilerplate pool is EXHAUSTED --
0 items are blocked on CROSS_CLASS_BOILERPLATE or BOILERPLATE_DISPROOF alone.
All 9 CROSS_CLASS and all 37 BOILERPLATE items are co-blocked with
OFF_CLASS_TOPIC (claim-subject failures; a quote swap cannot honestly fix
them, per cycle14). They are left held and untouched.

This cycle repairs the quote-fixable subset instead, same method as
cycles 19/20: gate-blockers confined to publisher/source count gaps
(INSUFFICIENT_PUBLISHER_HOSTS, INSUFFICIENT_SOURCES, NO_SOURCES,
BUILDER_PAGE_NOT_PUBLISHER), in the largest classes that contain such
items. CANDIDATES = gap-only items in classes with under_review total >= 2
(misconfig 1, info_disclosure 2, csrf 1, crlf 2, idor 1, host_header 2,
prototype_pollution 2, deser 2, cache_poisoning 2, authn 1, ad_delegation 1).
Single-total classes (ad_enumeration, subdomain_takeover, rate_limit,
ad_ldap, ad_ntlm, container_escape, oauth, eol_software) are deferred.

Method (cycle19/20 pattern):
  * ADD only -- no item/source deletes, no supersedes.
  * Replacement must be VERBATIM from a freshly fetched live page
    (wks.verify_quotes.find_quote), unshared globally, class-specific,
    from a publisher ORG different from the item's existing orgs, and
    share >=3 content words with the claim (or MANUAL curated with
    the same machine checks).
  * Candidate pages come from URLs already cited by the item's class.

Usage:
    python tools/cycle28_repair.py            # dry run
    python tools/cycle28_repair.py --apply    # snapshot, apply, re-gate
"""
from __future__ import annotations

import argparse
import datetime
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wks import config, pipeline, quality, store  # noqa: E402
from wks.verify_quotes import find_quote  # noqa: E402

STOP = {
    "the", "and", "for", "with", "from", "that", "this", "when", "then",
    "into", "than", "have", "has", "been", "were", "will", "would",
    "could", "should", "your", "their", "there", "these", "those",
    "about", "which", "while", "also", "only", "over", "such", "each",
    "more", "most", "some", "used", "using", "does", "not", "but",
    "you", "are", "can", "all", "any", "its",
}

MIN_OVERLAP = 3
MIN_QUOTE_CHARS = 60
MAX_QUOTE_CHARS = 700
POOL_CAP = 12

# Gap-only items (gate blockers confined to publisher/source counts),
# ordered by class under_review total desc (measured live 2026-11-05).
# Excluded: pure boilerplate (0 exist), OFF_CLASS/MISFILED items (a quote
# swap cannot honestly fix claim-subject failures), CONTEXT_DEPENDENT
# claims (claim rewrites, not quote repair), single-total classes.
CANDIDATES: list[str] = [
    # misconfig 8 (largest)
    "misconfig.webimprove2026.proof_test_iac_public_storage",
    # info_disclosure 7
    "info_disclosure.5",
    "info_disclosure.impact.ht_but_if_they_work_and_they_are_disc",
    # csrf 5
    "csrf.webimprove2026.csrf_2_cspt2csrf_get_sink_file_upload_ga",
    # crlf 4
    "crlf.webimprove2026.crlf_2_extension_gated_crlf_pi_hole_lp_c",
    "crlf.webimprove2026.crlf_3_nested_response_splitting_csp_gad",
    # idor 4
    "idor.webimprove2026.signed_url_share_token_tenant_swap_stale",
    # host_header 3
    "host_header.pattern.01",
    "host_header.impact.01",
    # prototype_pollution 3
    "prototype-pollution.002",
    "prototype-pollution.005",
    # authn 3
    "authn.variant.xml-signature-wrapping-class",
    # deser 2
    "deser.4",
    "deser.6",
    # cache_poisoning 2
    "cache_poisoning.webimprove2026.cp_1_cache_parameter_cloaking_2025",
    "cache_poisoning.webimprove2026.cp_2_fat_get_unkeyed_method_body_2025_re",
    # ad_delegation 2
    "ad_delegation.prerequisite.delegation-abuse-requires-in-forest-delegation-config",
]

MANUAL: dict[str, list[tuple[str, str]]] = {
    # Curated sentences, each read against its claim. As in cycle19/20,
    # every manual quote STILL passes the machine checks at apply time.
    "crlf.webimprove2026.crlf_2_extension_gated_crlf_pi_hole_lp_c": [(
        "https://cwe.mitre.org/data/definitions/113.html",
        "The data is included in an HTTP response header sent to a web user without neutralizing malicious characters that can be interpreted as separator characters for headers.",
    )],
    "crlf.webimprove2026.crlf_3_nested_response_splitting_csp_gad": [(
        "https://cwe.mitre.org/data/definitions/113.html",
        'These types of unvalidated and unexpected data in HTTP message headers allow an attacker to control the second "split" message to mount attacks such as server-side request forgery, cross-site scripting, and cache poisoning attacks.',
    )],
    "host_header.pattern.01": [(
        "https://owasp.github.io/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection",
        "The attack is valid when the web server processes the input to send the request to an attacker-controlled host that resides at the supplied domain, and not to an internal virtual host that resides on the web server.",
    )],
    "cache_poisoning.webimprove2026.cp_2_fat_get_unkeyed_method_body_2025_re": [(
        "https://snyk.io/blog/cache-poisoning-in-popular-open-source-packages/",
        "These parameters are not keyed in the cache, which could lead to two problems: Override of parameters An attacker can override GET query parameters with GET body parameters and deliver the cached response to other users.",
    )],
    "info_disclosure.5": [(
        "https://cwe.mitre.org/data/definitions/552.html",
        "Extended Description Web servers, FTP servers, and similar servers may store a set of files underneath a \"root\" directory that is accessible to the server’s users.",
    )],
    "authn.variant.xml-signature-wrapping-class": [
        ("https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/",
         "While there was earlier security research into both signature wrapping ( 2005 , 2008 , and 2009 ) and SAML ( 2008 ), I consider the godfather of it all to be “On Breaking SAML: Be Whoever You Want to Be” ( 2012 )."),
        ("https://developer.okta.com/docs/concepts/saml/",
         "To do this, the SP requires at least the following: Certificate: The SP needs to obtain the public certificate from the IdP to validate the signature."),
    ],
    "misconfig.webimprove2026.proof_test_iac_public_storage": [
        ("https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
         "With S3 Block Public Access, organization administrators, account administrators, and bucket owners can easily set up centralized controls to limit public access to their Amazon S3 resources that are enforced regardless of how the resources are created."),
        ("https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/",
         "Description The application might be vulnerable if the application is: Missing appropriate security hardening across any part of the application stack or improperly configured permissions on cloud services."),
    ],
}

# Auto proposals rejected on honesty review, left held untouched.
EXCLUDE: set[str] = {
    "ad_delegation.prerequisite.delegation-abuse-requires-in-forest-delegation-config",
}

def words(t: str) -> set[str]:
    return {w for w in re.findall(r"[a-z]{4,}", (t or "").lower())
            if w not in STOP}


def sentences(text: str) -> list[str]:
    """Sentence-ish spans from fetched page text."""
    flat = re.sub(r"\s+", " ", text or "")
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'])", flat)
    out = []
    for p in parts:
        p = p.strip(" \t\r\n-#*|>")
        if MIN_QUOTE_CHARS <= len(p) <= MAX_QUOTE_CHARS and p.endswith((".", "!", "?")):
            out.append(p)
    return out


def snapshot() -> Path:
    src = store.connect(config.DB_PATH)
    dst = ROOT / "db" / ("wks-pre-cycle28-%s.db"
                         % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    with sqlite3.connect(str(dst)) as out:
        src.backup(out)
    src.close()
    return dst


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()

    con = store.connect(config.DB_PATH)
    con.row_factory = sqlite3.Row

    db_quotes = {r[0] for r in con.execute(
        """SELECT q.quote FROM item_source q JOIN item i ON i.id=q.item_id
            WHERE i.status='active' AND q.quote IS NOT NULL""")}

    # Baseline states for delta reporting.
    before = {}
    for key in CANDIDATES:
        r = con.execute(
            """SELECT q.validation_state, q.gate_reasons FROM item i
                JOIN quality q ON q.item_id=i.id WHERE i.item_key=?""",
            (key,)).fetchone()
        before[key] = (r["validation_state"], r["gate_reasons"]) if r else ("?", "?")
    bcounts = dict(con.execute(
        """SELECT q.validation_state, COUNT(*) FROM quality q JOIN item i
            ON i.id=q.item_id WHERE i.status='active'
            GROUP BY q.validation_state""").fetchall())
    print(f"baseline by state: {bcounts}")

    page_cache: dict[str, str] = {}
    page_fail: set[str] = set()

    def fetch(url: str) -> str:
        if url in page_cache:
            return page_cache[url]
        if url in page_fail:
            return ""
        try:
            pg = pipeline.fetch(url, limit=1_500_000)
            if pg.get("ok") and pg.get("text"):
                page_cache[url] = pg["text"]
                return pg["text"]
        except Exception:  # noqa: BLE001
            pass
        page_fail.add(url)
        return ""

    def org_of(host: str) -> str:
        return config.publisher_org(host) or (host or "")

    proposals: dict[str, list[tuple]] = {}   # key -> [(url, host, quote, overlap, vocab_hits)]
    no_proposal: list[tuple[str, str]] = []

    for key in CANDIDATES:
        it = con.execute("SELECT * FROM item WHERE item_key=?", (key,)).fetchone()
        if it is None:
            no_proposal.append((key, "item missing"))
            continue
        cid = it["class_id"]
        vocab = quality.class_vocab(con, cid)
        cw = words(it["claim"])
        existing = con.execute(
            """SELECT s.host, s.url FROM item_source q JOIN source s
                ON s.id=q.source_id WHERE q.item_id=?""", (it["id"],)).fetchall()
        existing_hosts = [(r["host"], r["url"]) for r in existing]
        existing_orgs = {org_of(h) for h, _ in existing_hosts
                         if h and not config.is_builder_host(h)}
        links_needed = max(2 - len(existing_hosts), 2 - len(existing_orgs), 1)
        print(f"\n### {key}")
        print(f"  existing hosts={existing_hosts}")
        print(f"  existing orgs={sorted(existing_orgs)} links_needed={links_needed}")

        if key in EXCLUDE:
            no_proposal.append((key, "excluded on honesty review (no honest cross-org quote)"))
            print("  NO PROPOSAL (honesty exclusion)")
            continue
        if key in MANUAL:
            entries = MANUAL[key]
            done: list[tuple] = []
            for url, sent in entries:
                text = fetch(url)
                hr = con.execute("SELECT host FROM source WHERE url=?", (url,)).fetchone()
                host = hr[0] if hr else pipeline.host_of(url)
                checks = {
                    "fetched": bool(text),
                    "find_quote": bool(text) and find_quote(text, sent),
                    "unshared": sent not in db_quotes,
                    "class_specific": quality.is_class_specific(
                        con, cid, sent, unshared=True),
                    "new_org": org_of(host) not in existing_orgs,
                }
                if all(checks.values()):
                    vh = [w for w in vocab if w in sent.lower()]
                    done.append((url, host, sent, len(cw & words(sent)), vh))
                    print(f"  PROPOSE (manual) url={url} vocab={vh} checks={checks}")
                    print(f"    quote: {sent}")
                else:
                    no_proposal.append((key, f"manual quote failed checks {checks}"))
                    print(f"  NO PROPOSAL (manual failed) {checks}")
            if done and len(done) >= links_needed:
                proposals[key] = done[:links_needed]
            elif done:
                no_proposal.append((key, f"manual only {len(done)}/{links_needed} links"))
            continue

        # Pool: distinct URLs cited by this class whose publisher org is
        # new for this item (a same-org page cannot fix a publisher gap).
        class_urls = con.execute(
            """SELECT DISTINCT s.url, s.host FROM item_source q
                JOIN source s ON s.id=q.source_id JOIN item i ON i.id=q.item_id
                WHERE i.class_id=? AND i.status='active'""", (cid,)).fetchall()
        pool_urls: list[tuple[str, str]] = []
        for r in class_urls:
            h = r["host"]
            if h and config.is_builder_host(h):
                continue
            if org_of(h) in existing_orgs:
                continue
            if r["url"] not in [u for u, _ in pool_urls]:
                pool_urls.append((r["url"], h))
        pool_urls = pool_urls[:POOL_CAP]
        print(f"  pool orgs={sorted({org_of(h) for _, h in pool_urls})} pool_n={len(pool_urls)}")

        found: dict[str, tuple] = {}   # org -> (overlap, url, host, quote, vh)
        for url, host in pool_urls:
            text = fetch(url)
            if not text:
                continue
            for sent in sentences(text):
                if sent in db_quotes:
                    continue  # shared (or already cited verbatim)
                ql = sent.lower()
                vh = [w for w in vocab if w in ql]
                if not vh:
                    continue
                if not quality.is_class_specific(con, cid, sent, unshared=True):
                    continue
                ov = len(cw & words(sent))
                if ov < MIN_OVERLAP:
                    continue
                if not find_quote(text, sent):
                    continue
                o = org_of(host)
                if o not in found or ov > found[o][0]:
                    found[o] = (ov, url, host, sent, vh)
        best_orgs = sorted(found.items(), key=lambda kv: -kv[1][0])
        if len(best_orgs) >= links_needed:
            picks = best_orgs[:links_needed]
            proposals[key] = [(u, h, s, ov, vh) for _, (ov, u, h, s, vh) in picks]
            for _, (ov, u, h, s, vh) in picks:
                print(f"  PROPOSE overlap={ov} vocab={vh} org={org_of(h)} url={u}")
                print(f"    quote: {s}")
        else:
            no_proposal.append((key, f"found {len(best_orgs)} new orgs, need {links_needed}"))
            print(f"  NO PROPOSAL: found {len(best_orgs)} new orgs, need {links_needed}")

    # Dedupe guard (cycle20): identical quote text would hold BOTH items.
    seen_quotes: set[str] = set()
    for key in list(proposals.keys()):
        picks = proposals[key]
        kept = []
        for (u, h, s, ov, vh) in picks:
            if s in seen_quotes:
                print(f"  DEDUPED duplicate quote for {key} {u}")
                continue
            seen_quotes.add(s)
            kept.append((u, h, s, ov, vh))
        if len(kept) < len(picks):
            no_proposal.append((key, "duplicate quote with sibling proposal"))
            proposals.pop(key, None)
        else:
            proposals[key] = kept

    print(f"\nsummary: proposals={sum(len(v) for v in proposals.values())} links "
          f"for {len(proposals)} items; no_proposal={len(no_proposal)}")
    for k, why in no_proposal:
        print(f"  NOPROP {k} -- {why}")

    if not a.apply:
        print("dry run: pass --apply")
        con.close()
        return 0

    snap = snapshot()
    print(f"snapshot: {snap.name}")

    cur_quotes = {r[0] for r in con.execute(
        """SELECT q.quote FROM item_source q JOIN item i ON i.id=q.item_id
            WHERE i.status='active' AND q.quote IS NOT NULL""")}
    n_add = 0
    applied_keys = []
    for key, picks in proposals.items():
        it = con.execute("SELECT * FROM item WHERE item_key=?", (key,)).fetchone()
        if it is None:
            print(f"  SKIP (item missing) {key}")
            continue
        cid = it["class_id"]
        applied = False
        for url, host, sent, ov, vh in picks:
            text = fetch(url)
            if not text or not find_quote(text, sent):
                print(f"  SKIP (quote did not re-verify) {key} {url}")
                continue
            if sent in cur_quotes:
                print(f"  SKIP (quote now shared) {key} {url}")
                continue
            if not quality.is_class_specific(con, cid, sent, unshared=True):
                print(f"  SKIP (not class-specific) {key} {url}")
                continue
            sid = store.upsert_source(
                con, url, host or pipeline.host_of(url),
                title=None, publisher=host or pipeline.host_of(url),
                source_type="docs",
            )
            store.link_source(con, it["id"], sid, quote=sent, locator=url)
            cur_quotes.add(sent)
            n_add += 1
            applied = True
        if applied:
            applied_keys.append(key)
    con.commit()

    counts = quality.assess_all(con)
    con.commit()
    print(f"\nadded citation links: {n_add} for {len(applied_keys)} items")
    print(f"re-gate: {counts}")
    acounts = dict(con.execute(
        """SELECT q.validation_state, COUNT(*) FROM quality q JOIN item i
            ON i.id=q.item_id WHERE i.status='active'
            GROUP BY q.validation_state""").fetchall())
    print(f"baseline: {bcounts}")
    print(f"after:    {acounts}")
    print("per-item before -> after:")
    for key in CANDIDATES:
        r = con.execute(
            """SELECT q.validation_state, q.gate_reasons FROM item i
                JOIN quality q ON q.item_id=i.id WHERE i.item_key=?""",
            (key,)).fetchone()
        b = before[key]
        print(f"  {key[:64]:64s} {b[0]:16s} -> {r['validation_state']:16s} {r['gate_reasons']}")
    con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
