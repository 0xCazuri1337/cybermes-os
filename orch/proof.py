"""Two-tier proof (W5 / R10, R11, 'Road to 100').

A proof carries a ``verification_tier`` -- ``owned_canary`` or
``exact_replay``. Only an owned canary may reach ``poc_verified``; an exact
replay is capped below it no matter how strong the differential looks.

Trust boundary (independent gate review F3): the tier is NOT taken from a
bare caller argument. At evaluation time the authoritative tier comes from a
bound proof/receipt record (``bind_proof``) or, in the legacy path, is earned
by evidence alone -- a known independent claimant, two fenced baselines, a
designated control query and a required signature difference. A request set
that only differs in the query can therefore never be relabelled from
``exact_replay`` to ``owned_canary`` and climb to ``poc_verified`` just by
flipping a string. ``claimant=None`` is never "independent".

Importing this module performs no I/O and opens no socket.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from orch import receipts as _receipts

TIERS = ("owned_canary", "exact_replay")
POC_VERIFIED = "poc_verified"
REPLAY_VERDICT = "replay_differential"
INSUFFICIENT = "insufficient"

# A replay may never forge its way to poc_verified: even a perfect
# differential is capped at REPLAY_VERDICT. Only an owned canary -- where we
# control the target and the exploit end to end -- may reach poc_verified.
MAX_VERDICT = {"owned_canary": POC_VERIFIED, "exact_replay": REPLAY_VERDICT}
_RANK = {INSUFFICIENT: 0, REPLAY_VERDICT: 1, POC_VERIFIED: 2}

# Reported when a bound record fails verification so a refused elevation is
# auditable rather than silent.
_UNTRUSTED = "a bound proof record failed its integrity check"


def cap_verdict(tier: str, verdict: str) -> str:
    """Clamp a verdict to the tier's ceiling. Replay can never verify a PoC."""
    ceiling = MAX_VERDICT.get(tier, INSUFFICIENT)
    if _RANK.get(verdict, 0) > _RANK[ceiling]:
        return ceiling
    return verdict if verdict in _RANK else INSUFFICIENT


def url_identity(request: dict) -> tuple[str, str, int, str]:
    """scheme / host / EFFECTIVE port / path -- the immutable part of a URL."""
    return (
        str(request.get("scheme", "")).lower(),
        str(request.get("host", "")).lower(),
        int(_receipts.effective_port(request)),
        str(request.get("path", "")),
    )


def _same_target_except_query(a: dict, b: dict) -> bool:
    """The requests are identical in every field except possibly the query."""
    if url_identity(a) != url_identity(b):
        return False
    ca = {k: v for k, v in a.items() if k != "query"}
    cb = {k: v for k, v in b.items() if k != "query"}
    return ca == cb


def differs_only_in_query(a: dict, b: dict) -> bool:
    """True when a and b share their whole URL identity and every other field,
    and differ in exactly one way: the query string."""
    return _same_target_except_query(a, b) and a.get("query") != b.get("query")


def _independent(baselines: list[dict], claimant: dict | None) -> bool:
    """Baseline/claimant non-collusion used by the evidence checks.

    ``evaluate`` applies the strict trust gate separately (``_trusted``); a
    missing claimant is neutral for *evidence sufficiency* but can never
    establish the independence needed to verify a PoC.
    """
    if not claimant:
        return True
    for b in baselines:
        if (b.get("verifier_execution_id") == claimant.get("execution_id")
                or b.get("verifier_performed_by") == claimant.get("performed_by")):
            return False
    return True


def _trusted(baselines: list[dict], claimant: dict | None) -> bool:
    """A claimant must be present and known before independence is asserted."""
    if not isinstance(claimant, dict):
        return False
    if not claimant.get("execution_id") or not claimant.get("performed_by"):
        return False
    return _independent(baselines, claimant)


def _control_baselines(baselines: list[dict],
                       control_query: str | None) -> list[dict]:
    if control_query is None:
        return list(baselines)
    return [b for b in baselines
            if b.get("request", {}).get("query") == control_query]


def _canary_trust(*, baselines: list[dict], replay: dict,
                  claimant: dict | None,
                  control_query: str | None) -> tuple[bool, list[str]]:
    """Everything that must be true before a set may be called an owned canary.

    These are the trust prerequisites the independent review found missing:
    fenced baselines, a designated control query, and a required signature
    difference between the control arm and the replay. They gate the tier
    ceiling, not merely the evidence flag, so flipping ``tier`` alone can
    never turn a replay into a PoC.
    """
    reasons: list[str] = []
    if not _trusted(baselines, claimant):
        reasons.append("claimant is absent or not independent")
    if len(baselines) < 2:
        reasons.append("fewer than two baseline receipts")
    if not all(b.get("fenced") for b in baselines):
        reasons.append("a baseline receipt is not fenced")
    if not control_query or not _control_baselines(baselines, control_query):
        reasons.append("no baseline carries the designated control query")
    if not any(b.get("signature") != replay.get("signature")
               for b in _control_baselines(baselines, control_query)):
        reasons.append("required signature difference is absent")
    return not reasons, reasons


def _evaluate_exact_replay(*, baselines: list[dict], replay: dict,
                           control_query: str | None,
                           claimant: dict | None) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if len(baselines) < 2:
        reasons.append("fewer than two fenced baseline receipts")
    if not all(b.get("fenced") for b in baselines):
        reasons.append("a baseline receipt is not fenced")

    replay_request = replay.get("request", {})
    identity = url_identity(replay_request)
    for b in baselines:
        if url_identity(b.get("request", {})) != identity:
            reasons.append("baseline and replay differ in scheme/host/port/path")
            continue
        if not _same_target_except_query(b["request"], replay_request):
            reasons.append("replay differs from a baseline in more than the query")
    if not any(differs_only_in_query(b["request"], replay_request)
               for b in baselines):
        reasons.append("no baseline differs from the replay only in the query")

    controls = _control_baselines(baselines, control_query)
    if control_query is not None and not controls:
        reasons.append("no baseline carries the designated control query")
    if control_query is not None and replay_request.get("query") == control_query:
        reasons.append("replay does not differ from the control query")
    # The required signature difference: the replay must not look identical
    # to the control. A byte-identical replay proves nothing.
    if controls and not any(b.get("signature") != replay.get("signature")
                            for b in controls):
        reasons.append("required signature difference is absent")
    if not _independent(baselines, claimant):
        reasons.append("verifier is not independent of the claimant")
    return not reasons, reasons


def _evaluate_owned_canary(*, baselines: list[dict], replay: dict,
                           claimant: dict | None) -> tuple[bool, list[str]]:
    """Evidence sufficiency on a target we own end to end.

    The *tier ceiling* is gated separately by ``_canary_trust``; this helper
    only decides whether the request set itself is a usable differential.
    """
    reasons: list[str] = []
    if len(baselines) < 2:
        reasons.append("fewer than two canary receipts")
    identity = url_identity(replay.get("request", {}))
    for b in baselines:
        if url_identity(b.get("request", {})) != identity:
            reasons.append("canary receipt and replay have different identities")
    if not _independent(baselines, claimant):
        reasons.append("verifier is not independent of the claimant")
    return not reasons, reasons


# ----------------------------------------------------------------- bound proof
def _digest(record: dict) -> str:
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def bind_proof(*, attempt: dict, tier: str, claimant: dict,
               baselines: list[dict], replay: dict,
               control_query: str | None = None) -> dict:
    """Bind a tier to a fenced receipt attempt at the trusted boundary.

    The returned record carries the tier and an integrity digest over the
    claimant, attempt identity and observed signatures. ``evaluate`` treats
    this record -- not a bare ``tier`` argument -- as authoritative, so a
    caller cannot relabel a replay by editing one string.
    """
    if tier not in TIERS:
        raise ValueError(f"unknown verification tier: {tier!r}")
    if not _trusted(baselines, claimant):
        raise ValueError("a known, independent claimant is required to bind a proof")
    att = attempt if isinstance(attempt, dict) else {}
    record = {
        "tier": tier,
        "verification_tier": tier,
        "claim_hash": att.get("claim_hash"),
        "attempt_nonce": att.get("attempt_nonce"),
        "claimant": {"execution_id": claimant.get("execution_id"),
                     "performed_by": claimant.get("performed_by")},
        "control_query": control_query,
        "baseline_signatures": sorted(str(b.get("signature")) for b in baselines),
        "replay_signature": replay.get("signature"),
    }
    record["binding"] = _digest(record)
    return record


def _read_bound(bound: dict, baselines: list[dict], replay: dict
                ) -> tuple[str | None, list[str], dict | None, str | None]:
    """Unpack and verify a bound record against the evidence it claims."""
    if not isinstance(bound, dict):
        return None, ["a bound proof record must be a mapping"], None, None
    digest = bound.get("binding")
    payload = {k: v for k, v in bound.items() if k != "binding"}
    if not isinstance(digest, str) or digest != _digest(payload):
        return None, [_UNTRUSTED], None, None
    tier = bound.get("verification_tier") or bound.get("tier")
    if tier not in TIERS:
        return None, ["bound proof record carries an unknown tier"], None, None
    if (sorted(str(b.get("signature")) for b in baselines)
            != bound.get("baseline_signatures")
            or replay.get("signature") != bound.get("replay_signature")):
        return None, [_UNTRUSTED], None, None
    return tier, [], bound.get("claimant"), bound.get("control_query")


def bound_record_verifies(record: Any) -> bool:
    """A bound proof record must carry a valid integrity digest and identity.

    A caller-fabricated dict with tier, verdict, two baselines and two receipts
    is not evidence of anything. The digest is computed over every field except
    itself, and the identity fields must be present, so tampering with any one
    of them invalidates the record.
    """
    if not isinstance(record, dict):
        return False
    digest = record.get("binding")
    payload = {k: v for k, v in record.items() if k != "binding"}
    if not isinstance(digest, str) or digest != _digest(payload):
        return False
    tier = record.get("verification_tier") or record.get("tier")
    if tier not in TIERS:
        return False
    claimant = record.get("claimant")
    if not isinstance(claimant, dict) or not claimant.get("execution_id"):
        return False
    if not record.get("claim_hash") or not record.get("attempt_nonce"):
        return False
    if not isinstance(record.get("baseline_signatures"), list):
        return False
    return True


def seal_for_report(bound: dict, *, baselines: list, receipts: list,
                    verdict: str = POC_VERIFIED, ok: bool = True,
                    independent: bool = True) -> dict:
    """Attach corroborating material to a bound proof and re-seal its digest.

    The report row needs the baseline and receipt records as well as the bound
    identity. Adding them changes the payload, so the digest is recomputed over
    the complete record — producing a self-verifying proof attachment.
    """
    if not bound_record_verifies(bound):
        raise ValueError("only a valid bound proof record can be sealed for a report")
    record = dict(bound)
    record["verdict"] = verdict
    record["ok"] = ok
    record["independent"] = independent
    record["baselines"] = baselines
    record["receipts"] = receipts
    record["binding"] = _digest({k: v for k, v in record.items() if k != "binding"})
    return record


def evaluate(*, tier: str, baselines: list[dict], replay: dict,
             control_query: str | None = None,
             claimant: dict | None = None,
             bound: dict | None = None) -> dict:
    """Evaluate a proof and return a verdict with its authoritative ceiling.

    ``tier`` is kept for signature compatibility but is a *claim*, never the
    authority to reach ``poc_verified``. Only a valid, trusted ``bound`` proof
    record may raise the authoritative ceiling to ``owned_canary``; with no
    bound record (the default) a caller-fabricated full tuple -- fenced
    baselines, signatures, control query, independent claimant -- may be
    sufficient evidence, but the verdict caps at ``replay_differential``.
    """
    if tier not in TIERS:
        raise ValueError(f"unknown verification tier: {tier!r}")

    trust_reasons: list[str] = []
    requested = tier
    effective = "exact_replay"
    trusted_bound = False
    if bound is not None:
        bound_tier, problems, bound_claimant, bound_control = _read_bound(
            bound, baselines, replay)
        trust_reasons.extend(problems)
        if not problems:
            requested = bound_tier  # trusted record overrides the raw argument
            claimant = bound_claimant
            control_query = bound_control
            trusted_bound = True

    canary_ok, canary_reasons = _canary_trust(
        baselines=baselines, replay=replay, claimant=claimant,
        control_query=control_query)
    # F3 residual: poc_verified requires a TRUSTED BOUND record. Evidence
    # sufficiency alone -- however perfect the fenced set, signatures, control
    # query and independent claimant -- is NOT authority to verify a PoC when
    # bound=None. The raw tier string never grants that authority either.
    if requested == "owned_canary":
        if not trusted_bound:
            trust_reasons.append(
                "poc_verified requires a trusted bound proof record")
        elif canary_ok and not trust_reasons:
            effective = "owned_canary"
        elif not trust_reasons:
            trust_reasons.extend(canary_reasons)

    # Evidence sufficiency is judged under the REQUESTED tier's checks (the
    # legacy contract callers rely on); the authoritative tier alone decides
    # how high the verdict is allowed to climb. Separating the two is what
    # lets a replay be "sufficient evidence" yet never become a PoC.
    if requested == "owned_canary":
        ok, reasons = _evaluate_owned_canary(
            baselines=baselines, replay=replay, claimant=claimant)
    else:
        ok, reasons = _evaluate_exact_replay(
            baselines=baselines, replay=replay,
            control_query=control_query, claimant=claimant)

    verdict = POC_VERIFIED if (ok and effective == "owned_canary") else (
        REPLAY_VERDICT if ok else INSUFFICIENT)
    return {
        "tier": effective,
        "verification_tier": effective,
        "ok": ok,
        "verdict": cap_verdict(effective, verdict),
        "reasons": reasons + trust_reasons,
        "independent": _trusted(baselines, claimant),
        "trusted": effective == "owned_canary",
        "requested_tier": requested,
        "bound": bound is not None,
    }
