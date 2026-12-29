"""Hunt loop — exploit-first bug bounty hunting with write-back and learn-from-hunt.

Every hunt writes evidence, variant results, and skill updates back into WKS
so the next hunt starts stronger. Scope enforcement is hard at every step.

Design: one function per gated step, each returns a dataclass. The main loop
(chains them via run_hunt). No state is hidden; everything is written to disk
before the next step runs, so a paused hunt can be resumed exactly where it
stopped.

Steps:
  1. scope_preflight   — allowlist validation (hard gate, DENY = stop)
  2. skill_gate        — wks.cli search for the class, load every returned skill
  3. variant_test      — test one variable at a time, record every variant
  4. evidence_capture  — sha256 of request/response, save artifact per surface
  5. fp_gate           — signature-hash vs FP DB, downgrade matches
  6. writeback         — write evidence + variants + skills to WKS DB
  7. learn_from_hunt   — update variant ledger / skill gaps from this hunt
  8. hunt_score        — re-measure readiness after the hunt
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from lib.scope import (
    Allowlist,
    ScopeError,
    require_allowlist,
    validate_targets,
    assert_in_scope,
)
from lib.config import load_paths
from lib.hunt_checkpoint import CheckpointStore, CrashRecovery, CHECKPOINT_STAGES

WKS_ROOT = str(load_paths().root)

# Ledger for researched sources (articles/reports/write-ups) that feed hunting.
RESEARCH_LEDGER_PATH = Path(__file__).resolve().parents[1] / "loop" / "research_sources.tsv"

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class VariantResult:
    """Result of testing one variant on one surface."""

    surface: str
    variant: str  # e.g. "double_url_encode", "method_override"
    payload: str
    request_hash: str  # sha256 of the raw request
    response_hash: str  # sha256 of the raw response
    status_code: int
    effect: str  # "server_side" | "reflected" | "blocked" | "no_effect"
    evidence_path: str  # path to saved request/response artifact
    reproducible: bool  # confirmed on 2nd attempt
    fp_match: bool  # True if signature matches a known false positive
    notes: str = ""


@dataclass
class Evidence:
    """Captured evidence for a surface."""

    surface: str
    class_id: str
    variant: VariantResult
    sha256: str
    captured_at: str


@dataclass
class HuntRecord:
    """Complete record of one hunt session."""

    hunt_id: str
    target: str
    class_id: str
    allowlist_path: str
    started_at: str
    finished_at: Optional[str] = None
    scope_ok: bool = False
    skill_gate_ok: bool = False
    variants: list[VariantResult] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    fp_downgraded: int = 0
    confirmed_findings: int = 0
    learnings: list[str] = field(default_factory=list)
    status: str = "in_progress"  # in_progress | completed | blocked


@dataclass
class ResearchSource:
    """One researched source (article/report/write-up) tied to a bug class."""

    source_url: str
    class_id: str
    technique: str
    notes: str
    captured_at: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _hunt_artifacts_dir(program_name: str, hunt_id: str) -> Path:
    paths = load_paths()
    d = paths.root / "artifacts" / "hunt" / program_name.replace(" ", "_") / hunt_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def _run_wks(args: list[str], timeout: int = 60) -> str:
    """Run `python -m wks.cli <args>` under WKS_ROOT and return stdout."""
    env = dict(os.environ)
    env["WKS_ROOT"] = WKS_ROOT
    env["PYTHONPATH"] = str(Path(WKS_ROOT) / "wks")
    result = subprocess.run(
        [sys.executable, "-m", "wks.cli", *args],
        cwd=WKS_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"wks.cli {' '.join(args)} failed (rc={result.returncode}): {result.stderr.strip()}"
        )
    return result.stdout.strip()


# ---------------------------------------------------------------------------
# Step 1 — scope preflight
# ---------------------------------------------------------------------------


def scope_preflight(allowlist_path: str | Path, hosts: list[str]) -> tuple[Allowlist, list[str]]:
    """Validate targets against the allowlist. Hard gate.

    Returns (allowlist, in_scope_hosts). Raises ScopeError if nothing is in
    scope or the allowlist is missing/invalid.
    """
    allowlist = require_allowlist(str(allowlist_path))
    in_scope = validate_targets(allowlist, hosts)
    return allowlist, in_scope


# ---------------------------------------------------------------------------
# Step 2 — skill gate
# ---------------------------------------------------------------------------


def skill_gate(class_id: str) -> list[str]:
    """Run `wks.cli search "<class_id>"` and return the skills to load.

    Every returned skill must be loaded before any payload is tested. An empty
    result means no registered skill for this class — block until one exists.
    """
    out = _run_wks(["search", class_id, "--limit", "20"])
    if not out or out == "no hits":
        raise RuntimeError(
            f"No WKS skill registered for class {class_id}. "
            f"Register one (wks.cli add-class) before testing."
        )
    # Parse skill ids from search output lines like:
    # [supported] rel=... score=... (idor.web/...)
    skills: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("[") and "/" in line:
            # Extract the class/skill id from the parenthetical
            start = line.rfind("(")
            end = line.rfind(")")
            if start != -1 and end != -1 and end > start:
                skill_id = line[start + 1 : end]
                if skill_id not in skills:
                    skills.append(skill_id)
    return skills


# ---------------------------------------------------------------------------
# Step 3 — variant test
# ---------------------------------------------------------------------------


def variant_test(
    surface: str,
    variant: str,
    payload: str,
    request_text: str,
    response_text: str,
    status_code: int,
    effect: str,
    artifacts_dir: Path,
    notes: str = "",
) -> VariantResult:
    """Test one variable at a time. Records request/response hashes + artifact.

    The raw request and response are saved to artifacts_dir so the evidence is
    reproducible and auditable. One variable changes per call — never a bundle.
    """
    request_hash = _sha256(request_text)
    response_hash = _sha256(response_text)

    artifact = artifacts_dir / f"{variant}_{request_hash[:12]}.txt"
    artifact.write_text(
        f"=== REQUEST ===\n{request_text}\n\n=== RESPONSE ===\n{response_text}\n",
        encoding="utf-8",
    )

    return VariantResult(
        surface=surface,
        variant=variant,
        payload=payload,
        request_hash=request_hash,
        response_hash=response_hash,
        status_code=status_code,
        effect=effect,
        evidence_path=str(artifact),
        reproducible=False,  # set to True after 2nd confirmation
        fp_match=False,  # set by fp_gate
        notes=notes,
    )


def confirm_variant(variant: VariantResult) -> VariantResult:
    """Mark a variant as reproducible after a second successful test."""
    variant.reproducible = True
    return variant


# ---------------------------------------------------------------------------
# Step 4 — evidence capture
# ---------------------------------------------------------------------------


def capture_evidence(
    surface: str,
    class_id: str,
    variant: VariantResult,
    artifacts_dir: Path,
) -> Evidence:
    """Hash the variant artifact and record it as evidence."""

    # Hash the artifact file itself for chain-of-custody
    artifact_path = Path(variant.evidence_path)
    content = artifact_path.read_text(encoding="utf-8") if artifact_path.exists() else ""
    sha256 = _sha256(content)

    evidence = Evidence(
        surface=surface,
        class_id=class_id,
        variant=variant,
        sha256=sha256,
        captured_at=_now(),
    )

    # Persist evidence index
    index_file = artifacts_dir / "evidence_index.jsonl"
    with index_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(asdict(evidence), default=str) + "\n")

    return evidence


# ---------------------------------------------------------------------------
# Step 5 — FP gate
# ---------------------------------------------------------------------------


def fp_gate(evidence: Evidence, fp_signatures: list[str]) -> bool:
    """Signature-hash vs FP DB. Returns True if evidence is a false positive.

    If the response_hash or request_hash matches a known FP signature, the
    evidence is downgraded and the variant is marked fp_match.
    """
    for sig in fp_signatures:
        if evidence.variant.response_hash == sig or evidence.variant.request_hash == sig:
            evidence.variant.fp_match = True
            return True
    return False


def load_fp_signatures(fp_db_path: str | Path) -> list[str]:
    """Load known FP signatures from a JSON file (one per line or JSON array)."""
    p = Path(fp_db_path)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(s) for s in data]
    except json.JSONDecodeError:
        pass
    # Fallback: one signature per line
    return [line.strip() for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Step 6 — writeback to WKS
# ---------------------------------------------------------------------------


def writeback(hunt_record: HuntRecord, artifacts_dir: Path) -> None:
    """Write hunt results back to WKS so the next hunt starts stronger.

    Writes:
      - evidence_capture table (sha256, surface, class_id, variant, artifact)
      - variant_ledger table (variant, result, reproducible, fp_match)
      - skill_updates (skills loaded for this class, variants tested)
    """
    p = Path(WKS_ROOT) / "db" / "v3_wks.db"
    if not p.exists():
        # No WKS DB yet — writeback is optional, not fatal
        return

    import sqlite3

    con = sqlite3.connect(str(p))
    try:
        con.execute("PRAGMA busy_timeout=5000")

        # Hunt record
        con.execute(
            """CREATE TABLE IF NOT EXISTS hunt_record (
                hunt_id        TEXT PRIMARY KEY,
                target         TEXT,
                class_id       TEXT,
                allowlist_path TEXT,
                started_at     TEXT,
                finished_at    TEXT,
                scope_ok       INTEGER,
                skill_gate_ok  INTEGER,
                fp_downgraded  INTEGER,
                confirmed_findings INTEGER,
                status         TEXT,
                learnings_json TEXT
            )""",
        )

        con.execute(
            """INSERT OR REPLACE INTO hunt_record
                   (hunt_id, target, class_id, allowlist_path, started_at,
                    finished_at, scope_ok, skill_gate_ok, fp_downgraded,
                    confirmed_findings, status, learnings_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                hunt_record.hunt_id,
                hunt_record.target,
                hunt_record.class_id,
                hunt_record.allowlist_path,
                hunt_record.started_at,
                hunt_record.finished_at,
                int(hunt_record.scope_ok),
                int(hunt_record.skill_gate_ok),
                hunt_record.fp_downgraded,
                hunt_record.confirmed_findings,
                hunt_record.status,
                json.dumps(hunt_record.learnings),
            ),
        )

        # Variant ledger
        con.execute(
            """CREATE TABLE IF NOT EXISTS variant_ledger (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_id        TEXT,
                class_id       TEXT,
                surface        TEXT,
                variant        TEXT,
                payload        TEXT,
                request_hash   TEXT,
                response_hash  TEXT,
                status_code    INTEGER,
                effect         TEXT,
                evidence_path  TEXT,
                reproducible   INTEGER,
                fp_match       INTEGER,
                notes          TEXT,
                tested_at      TEXT
            )""",
        )
        # Backfill class_id for tables created before the column existed
        try:
            cols = [r[1] for r in con.execute("PRAGMA table_info(variant_ledger)").fetchall()]
            if "class_id" not in cols:
                con.execute("ALTER TABLE variant_ledger ADD COLUMN class_id TEXT")
        except sqlite3.OperationalError:
            pass
        con.execute(
            """UPDATE variant_ledger
                   SET class_id = (SELECT class_id FROM hunt_record hr
                                   WHERE hr.hunt_id = variant_ledger.hunt_id)
                 WHERE class_id IS NULL"""
        )

        for v in hunt_record.variants:
            con.execute(
                """INSERT INTO variant_ledger
                       (hunt_id, class_id, surface, variant, payload, request_hash,
                        response_hash, status_code, effect, evidence_path,
                        reproducible, fp_match, notes, tested_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    hunt_record.hunt_id,
                    hunt_record.class_id,
                    v.surface,
                    v.variant,
                    v.payload,
                    v.request_hash,
                    v.response_hash,
                    v.status_code,
                    v.effect,
                    v.evidence_path,
                    int(v.reproducible),
                    int(v.fp_match),
                    v.notes,
                    _now(),
                ),
            )

        # Evidence index
        con.execute(
            """CREATE TABLE IF NOT EXISTS evidence_capture (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_id     TEXT,
                surface     TEXT,
                class_id    TEXT,
                variant     TEXT,
                sha256      TEXT,
                captured_at TEXT
            )""",
        )

        for e in hunt_record.evidence:
            con.execute(
                """INSERT INTO evidence_capture
                       (hunt_id, surface, class_id, variant, sha256, captured_at)
                   VALUES (?,?,?,?,?,?)""",
                (
                    hunt_record.hunt_id,
                    e.surface,
                    e.class_id,
                    e.variant.variant,
                    e.sha256,
                    e.captured_at,
                ),
            )

        con.commit()
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Step 7 — learn from hunt
# ---------------------------------------------------------------------------


def learn_from_hunt(hunt_record: HuntRecord) -> list[str]:
    """Derive learnings from this hunt and return them as strings.

    Learnings are written to the hunt record and can be fed back into the
    skill registry / variant ledger for the next hunt.
    """
    learnings: list[str] = []

    # Which variants worked (server-side effect, reproducible, not FP)
    working = [
        v
        for v in hunt_record.variants
        if v.effect == "server_side" and v.reproducible and not v.fp_match
    ]
    if working:
        learnings.append(
            f"{len(working)} variant(s) confirmed server-side on "
            f"{hunt_record.target} ({hunt_record.class_id}): "
            + ", ".join(f"{v.variant}" for v in working)
        )

    # Which variants were FP
    fps = [v for v in hunt_record.variants if v.fp_match]
    if fps:
        learnings.append(
            f"{len(fps)} variant(s) matched known FP signatures: "
            + ", ".join(f"{v.variant}" for v in fps)
        )

    # Sealed negatives: blocked/no_effect / not-reproducible variants recorded
    # as scoped facts, NOT forced into findings. indrive lessons: client-side
    # auth surfaces (couriers/indrive.com web) limit authz testing — record as
    # info negative; pure redirector hosts (job/cargo) yield no findings.
    negatives = [
        v
        for v in hunt_record.variants
        if v.effect in ("blocked", "no_effect") and not v.reproducible and not v.fp_match
    ]
    if negatives:
        learnings.append(
            f"{len(negatives)} variant(s) sealed as negative (no exploitable effect, "
            f"not reproducible): " + ", ".join(f"{v.variant}" for v in negatives)
        )

    # Skill gate result
    if hunt_record.skill_gate_ok:
        learnings.append(f"Skill gate passed for class {hunt_record.class_id}")
    else:
        learnings.append(f"Skill gate NOT passed for class {hunt_record.class_id}")

    # FP downgrades
    if hunt_record.fp_downgraded:
        learnings.append(f"{hunt_record.fp_downgraded} evidence item(s) downgraded as FP")

    hunt_record.learnings = learnings
    return learnings


# ---------------------------------------------------------------------------
# Step 8 — hunt score
# ---------------------------------------------------------------------------


def hunt_score() -> dict:
    """Re-measure hunt readiness via tools/hunt_score.py.

    Returns the score dict (or {} if the scorer isn't available).
    """
    scorer = Path(WKS_ROOT) / "tools" / "hunt_score.py"
    if not scorer.exists():
        return {}
    try:
        # hunt_score.py is not a wks.cli command; run it directly
        env = dict(os.environ)
        env["WKS_ROOT"] = str(WKS_ROOT)
        env["PYTHONPATH"] = str(Path(WKS_ROOT) / "wks")
        result = subprocess.run(
            [sys.executable, str(scorer)],
            cwd=str(WKS_ROOT),
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        if result.returncode == 0:
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError:
                return {"raw": result.stdout.strip()}
    except Exception:
        pass
    return {}


# ---------------------------------------------------------------------------
# HTTP execution — real requests (stdlib only, per WKS stdlib-only rule)
# ---------------------------------------------------------------------------

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"


def _build_request(target: str, variant: str, payload: str, class_id: str) -> str:
    """Build a raw HTTP request string for one variant. One variable per call."""
    path_map = {
        "plain": "/",
        "url_encode": "/?q=" + payload,
        "double_url_encode": "/?q=" + payload.replace("%", "%25"),
        "method_override": "/",
        "header_case": "/",
        "null_byte": "/?q=" + payload + "%00",
    }
    path = path_map.get(variant, "/?q=" + payload)
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {target}\r\n"
        f"User-Agent: {DEFAULT_UA}\r\n"
        f"Accept: text/html,application/xhtml+xml\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    )


def _send_http_request(target: str, request_text: str, timeout: int = 15):
    """Send a raw HTTP request via stdlib urllib; return (status_code, response_text).

    Browser-like UA by default — indrive lesson: CloudFront/WAF blocks non-browser
    agents, so Chrome/125 is the baseline recon context. Connection failures are
    returned as status 0 (blocked), never raised, so a hunt never crashes mid-wave.
    """
    import urllib.error
    import urllib.request

    lines = request_text.split("\r\n")
    request_line = lines[0]
    method = request_line.split(" ")[0]
    full_url = request_line.split(" ")[1]
    url = f"https://{target}{full_url}" if not full_url.startswith("http") else full_url

    headers = {}
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    req = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            resp_text = f"HTTP/1.1 {resp.status} {resp.reason}\r\n"
            for k, v in resp.headers.items():
                resp_text += f"{k}: {v}\r\n"
            resp_text += f"\r\n{body}"
            return resp.status, resp_text
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        resp_text = f"HTTP/1.1 {e.code} {e.reason}\r\n"
        for k, v in e.headers.items():
            resp_text += f"{k}: {v}\r\n"
        resp_text += f"\r\n{body}"
        return e.code, resp_text
    except Exception as e:
        return 0, f"REQUEST_ERROR: {type(e).__name__}: {e}"


def _detect_effect(status_code: int, response_text: str) -> str:
    """Classify the observed effect of one variant (server_side / reflected / blocked / no_effect)."""
    if status_code == 0:
        return "blocked"
    if status_code in (401, 403, 429):
        return "blocked"
    body_low = response_text.lower()
    for marker in ("<script", "alert(", "root:", "etc/passwd", "syntax error", "warning:"):
        if marker in body_low:
            return "reflected"
    if 200 <= status_code < 400:
        return "server_side"
    return "no_effect"


def capture_research_source(source_url: str, class_id: str, technique: str,
                            notes: str = "") -> ResearchSource:
    """Record one researched source (article/report/write-up) to the loop.

    Appends a row to loop/research_sources.tsv so research feeds hunting:
    the hunter can pull techniques from this ledger into variant_test
    payloads for the class on the next hunt.
    """
    RESEARCH_LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
    rs = ResearchSource(
        source_url=source_url,
        class_id=class_id,
        technique=technique,
        notes=notes,
        captured_at=_now(),
    )
    line = "\t".join([
        rs.source_url,
        rs.class_id,
        rs.technique,
        rs.notes,
        rs.captured_at,
    ]) + "\n"
    with RESEARCH_LEDGER_PATH.open("a", encoding="utf-8") as f:
        f.write(line)
    print(f"[RESEARCH] captured {rs.technique} for {rs.class_id} -> {rs.source_url}")
    return rs


def research_techniques_for_class(class_id: str) -> list[dict]:
    """Return all researched techniques for a bug class from the loop ledger.

    Reads loop/research_sources.tsv and returns each matching row as a dict
    with keys source_url, class_id, technique, notes, captured_at. Empty list
    if the ledger doesn't exist or has no matches — callers fall back to
    built-in variant payloads.
    """
    if not RESEARCH_LEDGER_PATH.exists():
        return []
    techniques: list[dict] = []
    with RESEARCH_LEDGER_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            if parts[1] == class_id:
                techniques.append({
                    "source_url": parts[0],
                    "class_id": parts[1],
                    "technique": parts[2],
                    "notes": parts[3],
                    "captured_at": parts[4],
                })
    return techniques


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------


def run_hunt(
    target: str,
    class_id: str,
    allowlist_path: str | Path,
    variants: Optional[list[str]] = None,
    fp_db_path: str | Path | None = None,
    artifacts_dir: str | Path | None = None,
    resume: bool = True,
) -> HuntRecord:
    """Run one complete hunt: scope → skill gate → variant test → evidence →
    FP gate → writeback → learn → score.

    Returns the HuntRecord. Every step writes to disk before the next runs.
    Crash recovery: when `resume=True` and a previous checkpoint exists, stages
    that already completed are skipped and the hunt resumes at the next stage.
    """
    hunt_id = _sha256(f"{target}:{class_id}:{_now()}")[:16]
    record = HuntRecord(
        hunt_id=hunt_id,
        target=target,
        class_id=class_id,
        allowlist_path=str(allowlist_path),
        started_at=_now(),
    )

    # --- artifacts dir ---
    paths = load_paths()
    program_name = require_allowlist(str(allowlist_path)).program_name or "unknown"
    base_artifacts = Path(artifacts_dir) if artifacts_dir else _hunt_artifacts_dir(program_name, hunt_id)
    base_artifacts.mkdir(parents=True, exist_ok=True)

    # --- Crash recovery / resume ---
    con = None
    store = None
    skip_stages: list[str] = []
    if resume:
        db_path = paths.db
        if db_path.exists():
            import sqlite3
            con = sqlite3.connect(str(db_path))
            con.row_factory = sqlite3.Row
            recovery = CrashRecovery(con, hunt_id)
            rp = recovery.resume_point()
            skip_stages = rp.get("skip_stages", [])
            if skip_stages:
                print(f"[HUNT] resuming from checkpoint; skipping: {', '.join(skip_stages)}")
                record.status = "resumed"
            # Restore record fields if checkpoint state exists
            if rp.get("state"):
                st = rp["state"]
                record.scope_ok = st.get("scope_ok", record.scope_ok)
                record.skill_gate_ok = st.get("skill_gate_ok", record.skill_gate_ok)
                record.fp_downgraded = st.get("fp_downgraded", record.fp_downgraded)
                record.confirmed_findings = st.get("confirmed_findings", record.confirmed_findings)

    def _save_checkpoint(stage: str) -> None:
        if con is None:
            return
        CheckpointStore(con, hunt_id).save(stage, {
            "scope_ok": record.scope_ok,
            "skill_gate_ok": record.skill_gate_ok,
            "fp_downgraded": record.fp_downgraded,
            "confirmed_findings": record.confirmed_findings,
            "variants_tested": len(record.variants),
            "evidence_captured": len(record.evidence),
            "learnings": record.learnings,
            "status": record.status,
        })

    def _skip(stage: str) -> bool:
        return stage in skip_stages

    # --- Step 1: scope preflight (hard gate) ---
    if not _skip("scope_preflight"):
        try:
            allowlist, in_scope = scope_preflight(allowlist_path, [target])
            assert_in_scope(allowlist, target)
            record.scope_ok = True
        except ScopeError as e:
            record.status = "blocked"
            record.finished_at = _now()
            print(f"[HUNT] BLOCKED: {e}")
            writeback(record, base_artifacts)
            if con:
                con.close()
            return record

        print(f"[HUNT] {hunt_id} target={target} class={class_id} scope=OK")
        _save_checkpoint("scope_preflight")
    else:
        allowlist = require_allowlist(str(allowlist_path))
        print(f"[HUNT] {hunt_id} target={target} class={class_id} scope=OK (resumed)")

    # --- Step 2: skill gate ---
    if not _skip("skill_gate"):
        try:
            skills = skill_gate(class_id)
            record.skill_gate_ok = True
            print(f"[HUNT] skill gate: {len(skills)} skill(s) loaded for {class_id}")
        except RuntimeError as e:
            print(f"[HUNT] skill gate BLOCKED: {e}")
            record.status = "blocked"
            record.finished_at = _now()
            writeback(record, base_artifacts)
            if con:
                con.close()
            return record

        _save_checkpoint("skill_gate")
    else:
        skills = skill_gate(class_id)
        record.skill_gate_ok = True
        print(f"[HUNT] skill gate: {len(skills)} skill(s) loaded for {class_id} (resumed)")

    # --- Step 3-5: variant test → evidence capture → FP gate ---
    fp_signatures = load_fp_signatures(fp_db_path) if fp_db_path else []
    variant_list = variants or [
        "plain",
        "url_encode",
        "double_url_encode",
        "method_override",
        "header_case",
        "null_byte",
    ]

    for variant_name in variant_list:
        stage = f"variant_test.{variant_name}"
        if not _skip(stage):
            payload = payload_placeholder(class_id, variant_name)
            request_text = _build_request(target, variant_name, payload, class_id)
            status_code, response_text = _send_http_request(target, request_text)
            effect = _detect_effect(status_code, response_text)

            # Hard scope guard on every request — out-of-scope discipline (indrive lesson)
            assert_in_scope(allowlist, target)

            vr = variant_test(
                surface=target,
                variant=variant_name,
                payload=payload,
                request_text=request_text,
                response_text=response_text,
                status_code=status_code,
                effect=effect,
                artifacts_dir=base_artifacts,
                notes=f"Real HTTP {variant_name} against {target}",
            )

            # --- Step 4: evidence capture ---
            ev = capture_evidence(target, class_id, vr, base_artifacts)
            record.evidence.append(ev)

            # --- Step 5: FP gate ---
            if fp_gate(ev, fp_signatures):
                record.fp_downgraded += 1
                print(f"[HUNT] variant {variant_name}: FP downgraded")

            record.variants.append(vr)
            print(f"[HUNT] variant {variant_name}: effect={vr.effect} fp={vr.fp_match}")
            _save_checkpoint(stage)
        else:
            # On resume, we don't re-test; rebuild minimal record entries
            record.variants.append(VariantResult(
                surface=target,
                variant=variant_name,
                payload="",
                request_hash="",
                response_hash="",
                status_code=0,
                effect="resumed",
                evidence_path="",
                reproducible=False,
                fp_match=False,
                notes="restored from checkpoint",
            ))

    # --- Step 6: writeback ---
    if not _skip("writeback"):
        writeback(record, base_artifacts)
        _save_checkpoint("writeback")

    # --- Step 7: learn from hunt ---
    if not _skip("learn_from_hunt"):
        learnings = learn_from_hunt(record)
        for l in learnings:
            print(f"[HUNT] learn: {l}")
        _save_checkpoint("learn_from_hunt")

    # --- Step 8: hunt score ---
    if not _skip("hunt_score"):
        score = hunt_score()
        if score:
            print(f"[HUNT] score after hunt: {score}")
        _save_checkpoint("hunt_score")

    record.finished_at = _now()
    record.status = "completed"
    writeback(record, base_artifacts)

    if con:
        con.commit()
        con.close()

    print(f"[HUNT] {hunt_id} complete. Evidence: {len(record.evidence)}, "
          f"variants: {len(record.variants)}, FP downgraded: {record.fp_downgraded}")
    return record


def payload_placeholder(class_id: str, variant: str) -> str:
    """Build a payload for a variant, preferring real payloads from WKS skills.

    Tries, in order:
      1. `wks.cli show <class_id>` — parse the class digest for payload strings
         (anything in backticks or fenced code blocks).
      2. Read `skills/<surface>/<class>/SKILL.md` under WKS_ROOT and extract
         fenced-code-block payloads.
      3. Fall back to a descriptive placeholder that names the class + variant,
         so the hunter knows exactly which slot to fill with a real payload.

    The hunter replaces this with real payloads from the loaded WKS skills for
    this class. One variable changes per variant.
    """
    # --- 1. Try wks.cli show for the class digest ---
    try:
        out = _run_wks(["show", class_id, "--limit", "5"], timeout=30)
        if out and out != "no hits":
            payloads = _extract_payloads(out)
            if payloads:
                return payloads[0]
    except Exception:
        pass

    # --- 2. Try reading the SKILL.md file on disk ---
    skill_path = Path(WKS_ROOT) / "skills" / class_id.replace(".", "/") / "SKILL.md"
    if skill_path.exists():
        try:
            text = skill_path.read_text(encoding="utf-8")
            payloads = _extract_payloads(text)
            if payloads:
                return payloads[0]
        except Exception:
            pass

    # --- 3. Fallback: descriptive placeholder naming the slot to fill ---
    return f"<payload:{class_id}:{variant}>"


def _extract_payloads(text: str) -> list[str]:
    """Extract candidate payload strings from fenced code blocks or backticks."""
    import re

    payloads: list[str] = []
    # Fenced code blocks
    for block in re.findall(r"```(?:[^\n]*)\n(.*?)```", text, flags=re.DOTALL):
        for line in block.splitlines():
            line = line.strip()
            if line and len(line) < 200:
                payloads.append(line)
    # Inline backticks (single line)
    for m in re.finditer(r"`([^`]+)`", text):
        s = m.group(1).strip()
        if s and len(s) < 200:
            payloads.append(s)
    # Dedup, preserve order
    seen = set()
    uniq = []
    for p in payloads:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(prog="hunt_loop", description="Run one exploit-first hunt")
    parser.add_argument("--target", required=True, help="Target host")
    parser.add_argument("--class", dest="class_id", required=True, help="Bug class id")
    parser.add_argument("--allowlist", "-a", required=True, help="Allowlist path")
    parser.add_argument(
        "--variants", help="Comma-separated variant names to test"
    )
    parser.add_argument("--fp-db", help="Path to FP signatures file")
    parser.add_argument("--artifacts", help="Artifacts directory")
    args = parser.parse_args()

    variant_list = args.variants.split(",") if args.variants else None
    run_hunt(
        target=args.target,
        class_id=args.class_id,
        allowlist_path=args.allowlist,
        variants=variant_list,
        fp_db_path=args.fp_db,
        artifacts_dir=args.artifacts,
    )