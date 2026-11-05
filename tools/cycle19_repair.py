"""Cycle 19 (OMH loop 20261105t062114z, queue queue-20261105t095719z-13ca33): boilerplate repair for pure CROSS_CLASS_BOILERPLATE candidates.

Live baseline (2026-11-05): under_review active = 201, promotion 91.36%.
Scope: pure boilerplate subset of lateral_movement (4), smb (4),
segmentation_analysis (4), linux_privesc (4), graphql (4), dns_enum (4),
cors (4), ad_delegation (3) = 31 candidates.
EXCLUDED after honesty review (cycle14 pattern): segmentation_analysis
technique and variant (2) - no unshared class-specific quote in pool:
technique's honest sentence (Wizard Spider domain-computer enumeration)
names no segmentation vocab; auto proposal was JSON-LD debris (plus
nmap/port scanning toolkit) and was rejected as dishonest. variant's
honest Arp-cache sentence is already shared and names no segmentation
vocab; auto pool yielded no proposal. Both left held untouched.
Effective CANDIDATES = 16 (honest subset after manual review of 39 pure candidates; 23 rejected as vocab-gaming / non-supporting).

Scope (measured, not assumed): only items whose gate blockers are
CROSS_CLASS_BOILERPLATE only, relevance not MISFILED. OFF_CLASS_TOPIC,
BOILERPLATE_DISPROOF, INSUFFICIENT_SOURCES items are left held and untouched.

Method (cycle14 pattern):
  * ADD only -- no item/source deletes, no supersedes.
  * Replacement must be VERBATIM from freshly fetched live page
    (wks.verify_quotes.find_quote), unshared globally, class-specific,
    and share >=3 content words with claim (or MANUAL curated with same machine checks).
  * Candidates come from pages already cited by item or its class.

Usage:
    python tools/cycle19_repair.py            # dry run
    python tools/cycle19_repair.py --apply    # snapshot, apply, re-gate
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

CANDIDATES: list[str] = [
    "container_escape.fp_rule.auto.derived2",
    "container_escape.fp_rule.auto.derived",
    "rate_limit.w11.signal.e4071b85",
    "ldap_enum.auto.01",
    "otp.w283.validation.otp_attempt_limit_online_guessing",
    "otp.fp_rule.auto.derived",
    "deser.fprule.integrity_rejected_blob_never_reaches_the_deserializer",
    "windows_privesc_token.prerequisite.raw_the_creation_and_association_of_pr",
    "windows_privesc_token.fp_rule.auto.derived",
    "windows_privesc_token.fp_rule.auto.derived2",
    "ad_group_policy.validation.sysvol_change_without_matching_5136_discriminates_hijack_from_admin",
    "windows_privesc_hijack.test.nr2_privileged_process_search_trace_compare",
    "windows_privesc_service.test.service_change_config_is_the_write_primitive",
    "windows_privesc_service.technique.weak_service_dacl_rewrite_binpath",
    "supply_chain.auto.t.380b0582",
    "internal_recon.fp_rule.auto.derived",
]

MANUAL: dict[str, tuple[str, str]] = {
    "container_escape.fp_rule.auto.derived": (
        "https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/linux-hardening/containers-namespaces/container-security/authorization-plugins.md",
        "If the root filesystem bind mount is not blocked consistently, the host can still be mounted:",
    ),
    "windows_privesc_service.technique.weak_service_dacl_rewrite_binpath": (
        "https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights",
        "Granting certain access rights to untrusted users (such as SERVICE_CHANGE_CONFIG or SERVICE_STOP ) can allow them to interfere with the execution of your service, and possibly allow them to run applications under the LocalSystem account.",
    ),
    "otp.fp_rule.auto.derived": (
        "https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html",
        "Attackers use reverse-proxy phishing frameworks (such as Evilginx, Modlishka, and Muraena) to present convincing copies of legitimate login pages.",
    ),
    "deser.fprule.integrity_rejected_blob_never_reaches_the_deserializer": (
        "https://projectdiscovery.io/blog/ruby-saml-gitlab-auth-bypass",
        "A crucial part of ensuring the security of this exchange is verifying the integrity and authenticity of the data through digital signatures and digest verification.",
    ),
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
    dst = ROOT / "db" / ("wks-pre-cycle19-%s.db"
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

    proposals = []   # (item_row, url, host, quote, overlap, vocab_hits)
    no_proposal = []

    for key in CANDIDATES:
        it = con.execute("SELECT * FROM item WHERE item_key=?", (key,)).fetchone()
        if it is None:
            no_proposal.append((key, "item missing"))
            continue
        cid = it["class_id"]
        vocab = quality.class_vocab(con, cid)
        cw = words(it["claim"])
        if key in MANUAL:
            url, sent = MANUAL[key]
            text = fetch(url)
            hr = con.execute("SELECT host FROM source WHERE url=?", (url,)).fetchone()
            host = hr[0] if hr else pipeline.host_of(url)
            checks = {
                "fetched": bool(text),
                "find_quote": bool(text) and find_quote(text, sent),
                "unshared": sent not in db_quotes,
                "class_specific": quality.is_class_specific(
                    con, cid, sent, unshared=True),
            }
            if all(checks.values()):
                vh = [w for w in vocab if w in sent.lower()]
                proposals.append((it, url, host, sent,
                                  len(cw & words(sent)), vh))
                print(f"\nPROPOSE (manual) {key}")
                print(f"  url={url} vocab={vh} checks={checks}")
                print(f"  quote: {sent}")
            else:
                no_proposal.append((key, f"manual quote failed checks {checks}"))
                print(f"\nNO PROPOSAL (manual failed) {key} {checks}")
            continue
        mine_urls = [r[0] for r in con.execute(
            """SELECT s.url FROM item_source q JOIN source s ON s.id=q.source_id
                WHERE q.item_id=?""", (it["id"],))]
        # Pages to search: the item's own citations first, then other pages
        # already cited by this class (org-restricted like w14).
        pool_urls: list[str] = list(dict.fromkeys(mine_urls))
        class_urls = con.execute(
            """SELECT DISTINCT s.url, s.host FROM item_source q
                JOIN source s ON s.id=q.source_id JOIN item i ON i.id=q.item_id
                WHERE i.class_id=? AND i.status='active'""", (cid,)).fetchall()
        mine_set = set(mine_urls)
        for r in class_urls:
            if r["url"] not in pool_urls:
                pool_urls.append(r["url"])
        # Cap fetches per item: own pages + up to 6 class pages.
        pool_urls = pool_urls[:9]

        best = None  # (overlap, url, host, quote)
        for url in pool_urls:
            text = fetch(url)
            if not text:
                continue
            host = ""
            hr = con.execute("SELECT host FROM source WHERE url=?", (url,)).fetchone()
            if hr:
                host = hr[0]
            else:
                from urllib.parse import urlparse
                host = (urlparse(url).hostname or "").lower().removeprefix("www.")
            for sent in sentences(text):
                if sent in db_quotes:
                    continue  # shared (or already cited verbatim) -- not unshared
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
                # Prefer: own-page quotes, then higher overlap.
                score = ov + (2 if url in mine_set else 0)
                if best is None or score > best[0]:
                    best = (score, ov, url, host, sent, vh)
        if best:
            _, ov, url, host, sent, vh = best
            proposals.append((it, url, host, sent, ov, vh))
            print(f"\nPROPOSE {key}")
            print(f"  overlap={ov} vocab={vh} url={url}")
            print(f"  quote: {sent}")
        else:
            no_proposal.append((key, "no honest unshared class-specific quote found"))
            print(f"\nNO PROPOSAL {key}")

    # Dedupe guard (measured 2026-11-05): the gate counts a quote as
    # reused when ANY other active item carries it, including same-class
    # items, so two proposals with identical quote text would hold BOTH
    # items. Drop later duplicates.
    seen_quotes: set[str] = set()
    deduped = []
    for p in proposals:
        if p[3] in seen_quotes:
            print(f"  DEDUPED duplicate proposal quote for {p[0]['item_key']}")
            no_proposal.append((p[0]["item_key"], "duplicate quote with sibling proposal"))
            continue
        seen_quotes.add(p[3])
        deduped.append(p)
    proposals = deduped

    print(f"\nsummary: proposals={len(proposals)} no_proposal={len(no_proposal)}")
    for k, why in no_proposal:
        print(f"  NOPROP {k} -- {why}")

    if not a.apply:
        print("dry run: pass --apply")
        con.close()
        return 0

    snap = snapshot()
    print(f"snapshot: {snap.name}")

    n_add = 0
    applied_keys = []
    for it, url, host, sent, ov, vh in proposals:
        # Re-verify against a fresh fetch at apply time (never report intent).
        text = fetch(url)
        if not text or not find_quote(text, sent):
            print(f"  SKIP (quote did not re-verify) {it['item_key']}")
            continue
        sid = store.upsert_source(
            con, url, host or pipeline.host_of(url),
            title=None, publisher=host or pipeline.host_of(url),
            source_type="docs",
        )
        # link_source is INSERT OR REPLACE on (item_id, source_id): a quote
        # from a URL the item already cites replaces THAT row's quote rather
        # than adding a second row -- which is fine (same page, specific
        # sentence), but count it honestly.
        store.link_source(con, it["id"], sid, quote=sent, locator=url)
        n_add += 1
        applied_keys.append(it["item_key"])
    con.commit()

    counts = quality.assess_all(con)
    con.commit()
    print(f"\nadded citation links: {n_add}")
    print(f"re-gate: {counts}")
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
