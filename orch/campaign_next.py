"""One campaign work order per tick (W4a / R8, 'Road to 100').

The campaign tick is the outer loop: each invocation claims at most one item
from the durable campaign.db queue under a lease, leaving the rest for the
next tick. A mutate step (orch/mutate.py, W7) enqueues follow-ups into that
same queue; the next tick consumes them like any other work order. No network
traffic happens here -- this module only decides *what* the next turn owns.
"""
from __future__ import annotations

from pathlib import Path

from . import campaign as campaign_mod


def tick(camp: campaign_mod.Campaign | Path | str, *, owner: str = "campaign-next",
         ttl_seconds: int | None = None,
         now_fn=None) -> dict | None:
    """Claim exactly one work order; return None when the queue is empty.

    Accepts a live Campaign or a path, so a scheduler can call the real API
    against a sandboxed campaign.db without keeping connection state.
    """
    own = not isinstance(camp, campaign_mod.Campaign)
    if own:
        camp = campaign_mod.Campaign(camp, owner=owner, now_fn=now_fn)
    try:
        return camp.claim_lease(owner=owner, ttl_seconds=ttl_seconds)
    finally:
        if own:
            camp.close()
