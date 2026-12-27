"""ACCESS STATE — source reachability classification for V3.

This module defines the closed vocabulary for `source.access_state`, mirroring
the SQL CHECK constraint in wks/schema.sql and the transport layer classification.

Vocabulary (7 states):
    ACTIVE            fetched, prose returned, quotes verifiable
    RATE_LIMITED      host returned 429 after retry budget spent
    BLOCKED           401/403/451 or another 4xx -- refused to this client
    PAYWALLED         the response requires a subscription
    BROWSER_REQUIRED  200 with a client-rendered shell and no prose
    STALE             previously ACTIVE, now unreachable or content-changed
    UNVERIFIED        never successfully fetched (the honest default)

A state is a FACT about an exchange, never an assertion.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# THE VOCABULARY — matches wks/schema.sql CHECK constraint exactly
# ---------------------------------------------------------------------------
ACTIVE = "ACTIVE"
RATE_LIMITED = "RATE_LIMITED"
BLOCKED = "BLOCKED"
PAYWALLED = "PAYWALLED"
BROWSER_REQUIRED = "BROWSER_REQUIRED"
STALE = "STALE"
UNVERIFIED = "UNVERIFIED"

ALL_ACCESS_STATES = (
    ACTIVE, RATE_LIMITED, BLOCKED, PAYWALLED,
    BROWSER_REQUIRED, STALE, UNVERIFIED,
)

# States that mean "do not retry this cycle without human help"
HARD_BLOCKED = (BLOCKED, PAYWALLED, BROWSER_REQUIRED)


def is_valid_access_state(value: str | None) -> bool:
    """Check if a value is a valid access_state enum member."""
    return value in ALL_ACCESS_STATES


def normalise_access_state(value: str | None) -> str:
    """Coerce anything to a valid access_state value.

    An unrecognised value becomes UNVERIFIED, never a guess. A source whose
    access_state column holds a typo must not be trusted, and it must not
    crash the reader either.
    """
    if value is None:
        return UNVERIFIED
    v = str(value).strip().upper()
    return v if v in ALL_ACCESS_STATES else UNVERIFIED


def describe() -> dict:
    """Machine-readable policy for audit/health checks."""
    return {
        "states": {s: s for s in ALL_ACCESS_STATES},
        "hard_blocked": list(HARD_BLOCKED),
        "default": UNVERIFIED,
    }


if __name__ == "__main__":  # pragma: no cover - operator convenience
    import json as _json
    print(_json.dumps(describe(), indent=1))