"""Mutation step of the recursive loop (W7, 'Road to 100').

MODEL -> HYPOTHESIS -> DISPATCH -> PROOF -> LEDGER -> MUTATE. A fixture
proof record states the capability the proof made possible; this module
derives the *next questions* from that capability and enqueues them as
``follow_up`` work orders in the campaign ledger. It never invents a finding:
the only inputs are the proof record's own fields, and the outputs are work
orders to be tested by a later campaign tick.

No I/O happens on import. No socket is opened. The only writes are into the
campaign.db passed in by the caller (a sandbox in tests).
"""
from __future__ import annotations

import json
from typing import Any

PROVEN_VERDICTS = ("poc_verified", "replay_differential")
MUTATED_EVENT = "mutated_from_proof"

# primitive established by the proof -> (class, surface, claim, differential)
FOLLOWUP_RULES: dict[str, tuple[tuple[str, str, str, str], ...]] = {
    "unauth": (
        ("graphql", "POST /graphql",
         "test whether the GraphQL endpoint resolves fields or exposes "
         "introspection without an authenticated session",
         "anonymous query vs authenticated control"),
        ("oauth_oidc", "GET /.well-known/openid-configuration",
         "test whether the OAuth/OIDC flows accept an anonymous actor",
         "anonymous token/code flow vs authenticated control"),
        ("api_authz", "GET /api/{object}",
         "test whether API objects enforce per-owner authorization",
         "anonymous vs owner session on the same object"),
    ),
}


def is_proven(proof: dict) -> bool:
    """Only a real W5 proof verdict may mutate the campaign queue."""
    return (proof.get("ok") is True
            and proof.get("verdict") in PROVEN_VERDICTS)


def derive_followups(proof: dict) -> list[dict]:
    """Derive follow-up work orders from a fixture proof record alone."""
    if not is_proven(proof):
        return []
    target = proof.get("target")
    rules = FOLLOWUP_RULES.get(str(proof.get("primitive", "")).lower(), ())
    source = proof.get("surface", "the proven surface")
    return [{
        "kind": "follow_up",
        "class": cls,
        "target": target,
        "surface": surface,
        "claim": f"From proof at {source}: {claim}",
        "differential": differential,
        "weight": 1.0,
        "cost": 1.0,
    } for cls, surface, claim, differential in rules]


def _proof_key(proof: dict) -> str:
    """Identity of one mutation: the source proof and the capability it gave."""
    return f"{proof.get('source_item_id')}|{str(proof.get('primitive', '')).lower()}"


def mutate(camp: Any, proof: dict) -> list[int]:
    """Enqueue the proof's derived follow-ups once; return their item ids.

    A repeated call for the same proof is a no-op: in a recursive loop that
    re-reads its own ledger, unbounded re-mutation would flood the queue.
    """
    if not is_proven(proof):
        return []
    key = _proof_key(proof)
    for event in camp.events(MUTATED_EVENT):
        try:
            detail = json.loads(event.get("detail") or "{}")
        except (TypeError, ValueError):
            continue
        if detail.get("key") == key:
            return []
    items = derive_followups(proof)
    ids = [camp.enqueue_followup(item) for item in items]
    if ids:
        camp.event(MUTATED_EVENT, proof.get("source_item_id"), json.dumps({
            "key": key,
            "source_item_id": proof.get("source_item_id"),
            "primitive": proof.get("primitive"),
            "followups": ids,
        }))
    return ids
