"""Contract test for elided-quote verification.

Verified against wks/verify_quotes.py. An elided quote (one carrying an
ellipsis) is how an agent records "the relevant part of a long passage".
The verifier used to require the WHOLE quote to match, so every one of them
was reported as FABRICATED. This gate pins in both directions: a genuine
excerpt must match, a fabricated one must not.

Run:  python eval/test_elided_quotes.py
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from wks.verify_quotes import find_quote, _find_elided  # noqa: E402

PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label} -- {detail}")


def test_elided_segments_in_order():
    page = "A" * 40 + " ... " + "content beta and gamma marker here"
    q = "A" * 40 + " ... " + "gamma"
    assert _find_elided(page, q) is True, "in-order segments (lead >=40) must match"
    assert _find_elided(page, "gamma ... A" + "A" * 40) is False, "must be in page order"


def test_elided_short_lead_segment_rejected():
    page = "the quick brown fox jumps over the lazy dog"
    assert _find_elided(page, "the ... dog") is False, "leading segment too short"
    assert _find_elided(page, "jumps ... quick") is False, "out of order"


def test_non_elided_verbatim():
    page = "SELECT id FROM users WHERE id = 1"
    assert find_quote(page, "SELECT id FROM users WHERE id = 1") is True
    assert find_quote(page, "SELECT id FROM users WHERE") is True
    assert find_quote(page, "INSERT INTO admins VALUES (1)") is False


def test_elided_genuine_excerpt_not_fabricated():
    page = "SELECT id FROM users WHERE id = 1; -- A handler note"
    assert find_quote(page, "SELECT id FROM users WHERE id = 1; -- A handler ") is True
    assert find_quote(page, "INSERT INTO admins VALUES (1)") is False
    assert find_quote(page, "1; -- B handler ... ") is False


def test_elided_segments_ordered_across_normalisation():
    page = "B" * 40 + " fox jumps over the lazy dog. The dog sleeps."
    q = "B" * 40 + " ... dog"
    assert _find_elided(page, q) is True


def main():
    test_elided_segments_in_order()
    test_elided_short_lead_segment_rejected()
    test_non_elided_verbatim()
    test_elided_genuine_excerpt_not_fabricated()
    test_elided_segments_ordered_across_normalisation()
    print(f"\nPASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
