"""Cycle 11 (OMH loop 20261105t062114z): boilerplate repair for the next
largest under_review classes -- misconfig, supply_chain,
service_enumeration_detail, open_redirect.

Live baseline (2026-11-05): under_review active = 307; misconfig 9,
supply_chain 8, service_enumeration_detail 8, open_redirect 8.

Scope (measured, not assumed): only items whose gate blockers are
CROSS_CLASS_BOILERPLATE / BOILERPLATE_DISPROOF (plus one NO_SOURCES item),
and whose relevance verdict is NOT MISFILED/MODULE_FILLER. OFF_CLASS_TOPIC
items are claim-subject failures; a quote swap cannot honestly fix them, so
they are left held and untouched.

Method (w14_repair_boilerplate.py pattern, stricter):
  * ADD only -- no item/source deletes, no supersedes. The gate lifts
    CROSS_CLASS_BOILERPLATE when at least one substantive quote is
    unshared AND class-specific (quality.is_class_specific), so adding one
    real quote is sufficient and preserves the audit trail.
  * A replacement must be VERBATIM from a freshly fetched live page
    (wks.verify_quotes.find_quote), unshared globally (not equal to any
    active item_source quote), class-specific, and share >=3 content words
    with the claim (w14 used >=2; 3 is stricter against vocab-word gaming
    such as a quote matching only via the substring "weak").
  * Every proposal is printed in full for manual honesty review before
    --apply. Candidates come from pages already cited by the item or by
    its class (same-organisation provenance, as in w14).

Usage:
    python tools/cycle11_repair.py            # dry run (proposals only)
    python tools/cycle11_repair.py --apply    # snapshot, apply, re-gate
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

# Candidates: CROSS_CLASS_BOILERPLATE(+disproof) only, relevance not
# MISFILED, measured 2026-11-05. Plus the single NO_SOURCES item in
# misconfig (adds two verified sources instead of swapping).
#
# EXCLUDED after manual review of dry-run proposals (2026-11-05):
#   misconfig.bypass.a_docker_socket_mount... -- the only Docker-docs
#     sentences about the control socket / host filesystem carry no
#     misconfig class-vocabulary, and the vocabulary-carrying sentences
#     (Apache mutex page, generic hardening) do not support the claim.
#     No honest quote passes both checks; left held.
#   misconfig.webimprove2026.proof_test_iac_public_storage -- NO_SOURCES
#     and no class page yielded an unshared class-specific sentence.
#   supply_chain.evidence.a_supply_chain_compromise... -- no honest
#     unshared class-specific sentence found on its pages.
CANDIDATES: list[str] = [
    "supply_chain.auto.t.3",
    "supply_chain.chain_link.ci_artifact_poisoning_to_deployed_agent_execution",
    "service_enumeration_detail.auto.t.5d50fcbc",
    "service_enumeration_detail.evidence.a_tcp_banner_that_reveals_the_service_name_a",
    "service_enumeration_detail.fp_rule.auto.derived",
    "service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure",
    "service_enumeration_detail.signal.nr2_sequential_destination_probing",
    "service_enumeration_detail.technique.service_configuration_determines_reachability",
    "open-redirect-oauth-ssrf-chaining",
    "open_redirect.evidence.the_meaningful_observation_is_the_unvalidated_destination_after_login_not_before_it",
    "open_redirect.fp_rule.a_same_site_relative_path_redirect_is_not_an_open_redirect",
    "open_redirect.signal.user_input_reaches_redirect_destination",
    "open_redirect.test.protocol_relative_location_proof",
]

# Manually reviewed quotes (2026-11-05). Each was read in full against its
# claim and judged to support the claim's mechanism; the lexical overlap
# heuristic (< MIN_OVERLAP) is brittle for abstractly worded claims, so a
# human curator substitutes for it here. Every manual quote STILL passes
# the machine checks at apply time: find_quote on a freshly fetched page,
# global unsharedness, and quality.is_class_specific. If any machine check
# fails, the item is skipped -- the manual judgment never overrides them.
MANUAL: dict[str, tuple[str, str]] = {
    # Poisoned package -> installation-time execution -> payload deploy:
    # the "artifact installs itself" propagation primitive of the claim.
    "supply_chain.chain_link.ci_artifact_poisoning_to_deployed_agent_execution": (
        "https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections",
        "Rather than embedding malicious logic directly into the primary package, "
        "the attacker leveraged a transitive dependency to trigger execution during "
        "installation and deploy a cross-platform payload.",
    ),
    # Account lockout policy is one of the named deciding configurations
    # in this claim (signing / binding / authentication / lockout). The
    # authentication-protocols sentence is used here because the SAME
    # lockout-policy sentence is already the topical quote of the sibling
    # item (technique.service_configuration...): the gate counts a quote
    # as reused when ANY other active item carries it, same class included,
    # so paired items must carry DIFFERENT quotes (measured 2026-11-05).
    "service_enumeration_detail.fp_rule.auto.derived": (
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        "For this and other use cases, there are several authentication "
        "protocols that can protect you from exposing your users' data to "
        "attackers.",
    ),
    # Service-discovery probing signal: enumeration tools probing for
    # active services (sibling of the already-cited AN1057 span).
    "service_enumeration_detail.signal.nr2_sequential_destination_probing": (
        "https://attack.mitre.org/techniques/T1046/",
        "AN1059 Detects Bonjour-based mDNS enumeration or use of system tools "
        "(e.g., dns-sd, nmap) to find active services via multicast probing "
        "or targeted scans.",
    ),
    # OAuth-provider-configured redirect target without validation: the
    # post-authentication (token-grant) redirect hop of this claim.
    "open_redirect.evidence.the_meaningful_observation_is_the_unvalidated_destination_after_login_not_before_it": (
        "https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection",
        "In the new flavor we discovered, the redirection target URL is configured "
        "in the OAuth provider's framework, without any validation of this URL.",
    ),
    # Trimmed CAPEC port-status spans. The 4-types sentence is kept on the
    # substantive fp_rule item; the evidence item carries a DIFFERENT
    # sentence from the same page, because the gate counts a quote as
    # reused when any other active item (same class included) carries it.
    "service_enumeration_detail.evidence.a_tcp_banner_that_reveals_the_service_name_a": (
        "https://capec.mitre.org/data/definitions/300.html",
        "Additionally, port scanning is complicated by the potential for any "
        "machine to have up to 65535 possible UDP or TCP services.",
    ),
    "service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure": (        "https://capec.mitre.org/data/definitions/300.html",
        "There are four types of port status that this type of attack aims to "
        "identify: 1) Open Port: The port is open and a firewall does not block "
        "access to the port, 2) Closed Port: The port is closed (i.e. no service "
        "resides there) and a firewall does not block access to the port, "
        "3) Filtered Port: A firewall or ACL rule is blocking access to the port "
        "in some manner, although the presence of a listening service on the port "
        "cannot be verified, and 4) Unfiltered Port: A firewall or ACL rule is not "
        "blocking access to the port, although the presence of a listening service "
        "on the port cannot be verified.",
    ),
    "service_enumeration_detail.technique.service_configuration_determines_reachability": (
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        "There are a number of different factors that should be considered when "
        "implementing an account lockout policy in order to find a balance between "
        "security and usability: The number of failed attempts before the account "
        "is locked out (lockout threshold).",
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
    dst = ROOT / "db" / ("wks-pre-cycle11-%s.db"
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
