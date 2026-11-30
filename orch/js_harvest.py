"""JS harvest (W3 / R9, 'Road to 100'): endpoint literals from a local bundle.

This module is a *reader*, not a crawler. It never opens a socket and never
executes JavaScript: it only scans text handed to it by the caller. Input is a
fixture bundle (``{"target": ..., "files": [{"path": ..., "source": ...}]}``)
or a local directory of ``*.js`` files. Every value it reports is copied from
that input; nothing is fetched and nothing is invented.

The spec's "82 files / 814 literals / 304 sink hits / 33 candidates" are the
Paysafe target's measurements, not WKS results, so no count is hardcoded here.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

# A path literal: a quoted string whose FIRST character after the quote is '/'.
# Absolute URLs (https://...) and protocol-relative URLs (//cdn/...) are not
# endpoint literals and are deliberately not matched. Template placeholders
# like ${id} / {id} are kept — they are part of the literal's route shape.
_ENDPOINT_RE = re.compile(r"['\"`](/[^\s'\"`]{1,200})['\"`]")


def _dedup(items: Iterable[str]) -> list[str]:
    return sorted(set(items))


def endpoint_literals(source: str) -> list[str]:
    """Path-shaped string literals in one JS source string, sorted unique."""
    return _dedup(m.group(1) for m in _ENDPOINT_RE.finditer(source or ""))


def _hits(source: str, patterns, key: str, path: str) -> list[dict[str, Any]]:
    """Locate sink/source tokens in one source string, with line numbers."""
    out: list[dict[str, Any]] = []
    for name, rx in patterns:
        for m in rx.finditer(source or ""):
            out.append({"file": path, key: name,
                        "line": source.count("\n", 0, m.start()) + 1})
    return sorted(out, key=lambda d: (d["line"], d[key]))


def _patterns(names, *, call_names=()):
    pats = []
    for name in names:
        escaped = re.escape(name)
        suffix = r"\s*\(" if name in call_names else r""
        pats.append((name, re.compile(r"(?<![\w$])" + escaped + suffix)))
    return tuple(pats)


# Tokens are TEXT SIGNALS, not proof of a vulnerability. A candidate is a
# hypothesis input for the model layer, never a finding.
SINKS = ("innerHTML", "outerHTML", "eval", "document.write", "fetch",
         "$.get", "$.post", "XMLHttpRequest", "setTimeout",
         "dangerouslySetInnerHTML")
SOURCES = ("location.hash", "location.search", "document.cookie",
           "document.referrer", "window.name", "req.query", "params")
CALL_SINKS = ("eval", "document.write", "fetch", "$.get", "$.post",
              "setTimeout")
SINK_PATTERNS = _patterns(SINKS, call_names=CALL_SINKS)
SOURCE_PATTERNS = _patterns(SOURCES)
FUNCTION_RE = re.compile(
    r"(?<![\w$])(?:function\s+([A-Za-z_$][\w$]*)\s*\("
    r"|([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*=>)"
)


def harvest_source(path: str, source: str) -> dict[str, Any]:
    """Harvest one in-memory JS file. `source` is text, never a URL."""
    literals = endpoint_literals(source)
    sink_hits = _hits(source, SINK_PATTERNS, "sink", path)
    source_hits = _hits(source, SOURCE_PATTERNS, "source", path)
    flows = [
        {"file": path, "source": s["source"], "sink": k["sink"],
         "source_line": s["line"], "sink_line": k["line"],
         "endpoints": list(literals)}
        for s in source_hits for k in sink_hits
    ]
    functions = [
        {"name": name, "file": path, "endpoints": list(literals)}
        for name in _dedup(m.group(1) or m.group(2)
                           for m in FUNCTION_RE.finditer(source or ""))
    ]
    return {
        "path": path,
        "sha256": hashlib.sha256((source or "").encode("utf-8")).hexdigest(),
        "size": len(source or ""),
        "endpoint_literals": literals,
        "functions": functions,
        "sink_hits": sink_hits,
        "source_hits": source_hits,
        "source_to_sink": flows,
    }


def harvest_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Harvest a fixture bundle dict. No I/O, no network, no evaluation."""
    files = [harvest_source(str(f.get("path", "inline-%d" % i)),
                            str(f.get("source", "")))
             for i, f in enumerate(bundle.get("files", []))]
    literals = _dedup(lit for f in files for lit in f["endpoint_literals"])
    sinks = [h for f in files for h in f["sink_hits"]]
    sources = [h for f in files for h in f["source_hits"]]
    flows = [flow for f in files for flow in f["source_to_sink"]]
    functions = [fn for f in files for fn in f["functions"]]
    return {
        "target": bundle.get("target"),
        "files": files,
        "endpoint_literals": literals,
        "functions": functions,
        "sink_hits": sinks,
        "source_hits": sources,
        "source_to_sink": flows,
        "counts": {
            "files": len(files),
            "endpoint_literals": len(literals),
            "sink_hits": len(sinks),
            "source_to_sink": len(flows),
        },
    }


def harvest_directory(root: str | Path, pattern: str = "*.js") -> dict[str, Any]:
    """Harvest local JS files under `root` (fixture use only)."""
    base = Path(root)
    files = []
    for path in sorted(base.rglob(pattern)):
        if path.is_file():
            files.append({"path": str(path.relative_to(base)).replace("\\", "/"),
                          "source": path.read_text(encoding="utf-8",
                                                   errors="replace")})
    return harvest_bundle({"target": base.name, "files": files})


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("directory", help="local directory of JS files (no URLs)")
    args = ap.parse_args(argv)
    h = harvest_directory(args.directory)
    print(json.dumps(h, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
