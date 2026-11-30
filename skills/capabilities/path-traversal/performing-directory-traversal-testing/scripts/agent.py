"""Directory-traversal response analysis: FP-safe, never auto-CRITICAL.

Restores the helper referenced by SKILL.md
(`performing-directory-traversal-testing/scripts/agent.py`) and by
`tests/test_path_traversal_agent.py`. The previous migration flattened the
`performing-directory-traversal-testing` sub-skill into
`references/performing-directory-traversal-testing.md` but left the reference
to `scripts/agent.py` dangling; this module makes the reference real.

Honesty contract (mirrors wks.quality "a citation is not proof"):
  * A long HTTP 200 page is NOT a vulnerability. Status code and length are
    not evidence; only *meaningful retrieved file content* is.
  * A retrieved OS-file signature proves the sink reads attacker-controlled
    paths -> vulnerable. Severity is MEDIUM/HIGH by sensitivity, NEVER
    auto-CRITICAL. `CRITICAL` is a human triage decision, not an automatic
    label from a substring match.
  * `sensitive` is set only for high-value secrets (private keys, shadow
    hashes, credentials), never inferred from length.
  * Payload normalization is for *analysis*, not for sending traffic; this
    module performs no network I/O against arbitrary targets.
"""
from __future__ import annotations

import re
import urllib.parse

# --- Retrieved-file signatures (a hit means content was actually returned) ---
# Unix /etc/passwd style records: name:x:uid:gid:...  (a bare word is not enough)
_PASSWD_RECORD = re.compile(r"^[A-Za-z0-9._-]+:[x*!]:\d+:\d+:", re.M)
# Shadow hashes (high value)
_SHADOW_HASH = re.compile(r"^[A-Za-z0-9._-]+:\$(?:1|2a|2b|2y|5|6|y)\$", re.M)
# Windows ini signatures
_WIN_INI = re.compile(r"\[(?:fonts|extensions|mci extensions|files)\]", re.I)
# Private key material (high value, sensitive)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")
# Generic credential leakage markers
_CRED_LEAK = re.compile(
    r"(?:aws_secret_access_key|secret_key|api[_-]?key|password\s*[:=]\s*\S|"
    r"authorization:\s*bearer\s+\S)", re.I)

# --- Traversal payload detection -------------------------------------------
_TRAVERSAL_RE = re.compile(
    r"(?:\.\.[\\/])|(?:[\\/]\.\.)|(?:\.\.%2f)|(?:%2e%2e)|(?:\.\.%5c)|"
    r"(?:\.\.%252f)|(?:%c0%af)|(?:\.\.\\)", re.I)

_MEANINGFUL_MIN = 1  # a signature match is sufficient; length is not evidence


def _decoded_variants(value: str) -> list[str]:
    """Return raw + URL-decoded (single + double) variants for analysis."""
    out = [value]
    once = urllib.parse.unquote(value)
    if once != value:
        out.append(once)
    twice = urllib.parse.unquote(once)
    if twice != once:
        out.append(twice)
    return out


def normalize_traversal_value(value: str) -> str:
    """Canonicalize a path for analysis.

    Removes NUL, normalizes backslashes to forward slashes, URL-decodes
    (single + double), collapses repeated separators, and resolves `.`/`..`
    segments *lexically* (no filesystem access). Traversal above root is
    preserved (`../../..`) so it remains detectable; it is never executed.
    """
    if value is None:
        return ""
    s = str(value).replace("\x00", "")
    # URL-decode up to twice (WAF single-decode bypass uses double encoding).
    s = urllib.parse.unquote(urllib.parse.unquote(s))
    s = s.replace("\x00", "")
    s = s.replace("\\", "/")
    # Collapse repeated separators.
    s = re.sub(r"/{2,}", "/", s)
    # Strip a leading drive letter or UNC for lexical comparison only.
    parts = s.split("/")
    out: list[str] = []
    for seg in parts:
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if out and out[-1] != "..":
                out.pop()
            else:
                out.append("..")
        else:
            out.append(seg)
    # Preserve leading slash for absolute paths.
    prefix = "/" if s.startswith("/") else ""
    return prefix + "/".join(out)


def is_traversal_payload(value: str) -> bool:
    """True if `value` contains a directory-traversal pattern (any encoding)."""
    if not value:
        return False
    norm = normalize_traversal_value(value)
    if ".." in norm.split("/"):
        return True
    for v in _decoded_variants(str(value)):
        if _TRAVERSAL_RE.search(v.replace("\x00", "")):
            return True
        if re.search(r"(^|[\\/])\.\.([\\/]|$)", v):
            return True
    return False


def evaluate_traversal_response(status: int, body: str) -> dict:
    """Classify one HTTP response. FP-safe; never auto-CRITICAL.

    Returns ``{vulnerable, severity, sensitive, reasons}``. A response is
    vulnerable ONLY when meaningful retrieved-file content is present; HTTP
    status and length alone are not evidence. Severity is None when not
    vulnerable; MEDIUM for retrieved OS-file signatures; HIGH when sensitive
    secrets are present. CRITICAL is never emitted.
    """
    text = body or ""
    reasons: list[str] = []

    passwd = bool(_PASSWD_RECORD.search(text))
    shadow = bool(_SHADOW_HASH.search(text))
    winini = bool(_WIN_INI.search(text))
    privkey = bool(_PRIVATE_KEY.search(text))
    cred = bool(_CRED_LEAK.search(text))

    retrieved_file = passwd or shadow or winini
    sensitive = shadow or privkey or cred
    vulnerable = retrieved_file or privkey or sensitive

    if passwd:
        reasons.append("unix passwd record retrieved")
    if shadow:
        reasons.append("shadow hash retrieved")
    if winini:
        reasons.append("windows ini signature retrieved")
    if privkey:
        reasons.append("private key material retrieved")
    if cred:
        reasons.append("credential material retrieved")

    if not vulnerable:
        severity = None
    elif sensitive or shadow or privkey:
        severity = "HIGH"
    else:
        severity = "MEDIUM"

    return {
        "vulnerable": bool(vulnerable),
        "severity": severity,
        "sensitive": bool(sensitive),
        "reasons": reasons,
        "status": status,
    }


def test_wrapper_protocols(url: str, param: str, session=None) -> list:
    """Probe PHP-wrapper LFI via an injected session; FP-safe.

    `session` must expose ``get(url, ...)`` returning an object with
    ``status_code`` and ``text`` (e.g. a ``requests.Session`` or a test
    double). No traffic is generated unless a session is explicitly provided.
    Returns a list of confirmed findings; an empty list means nothing was
    proven (a long/boring 200 is not a finding). Never emits CRITICAL.
    """
    if session is None:
        return []
    findings: list[dict] = []
    # Wrappers that disclose file content; read-only intent, caller controls
    # session/scope. We only *interpret* responses, never target arbitrary
    # hosts ourselves.
    wrappers = [
        "php://filter/convert.base64-encode/resource=",
        "file:///",
    ]
    base = url
    for w in wrappers:
        probe = base + ("&" if "?" in base else "?") + param + "=" + w
        try:
            resp = session.get(probe)
        except Exception:
            continue
        status = getattr(resp, "status_code", None)
        text = getattr(resp, "text", "") or ""
        verdict = evaluate_traversal_response(status or 0, text)
        if verdict["vulnerable"]:
            findings.append({"wrapper": w, "url": probe, **verdict})
    return findings
