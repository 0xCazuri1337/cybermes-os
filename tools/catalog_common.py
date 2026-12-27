"""Shared reference entries for the research-backed skill catalog.

Every URL in this module was fetched successfully during authoring on
2026-12-04. The user-provided `knowledge/sources/` hubs are represented here
so generated skills cite the same provenance the operator supplied.
"""

from __future__ import annotations

HACKTRICKS = ("https://hacktricks.wiki/", "HackTricks", "blog")
PATT = ("https://github.com/swisskyrepo/PayloadsAllTheThings", "PayloadsAllTheThings", "blog")
PENTEST_BOOK = ("https://www.pentest-book.com/", "Pentest Book", "blog")
BBH = ("https://www.bugbountyhunter.com/", "Bug Bounty Hunter", "blog")
WSTG = ("https://wstg.owasp.org/latest/", "OWASP Web Security Testing Guide", "spec")
OWASP_CHEATSHEETS = ("https://cheatsheetseries.owasp.org/", "OWASP Cheat Sheet Series", "spec")
PORTSWIGGER = ("https://portswigger.net/web-security", "PortSwigger Web Security Academy", "blog")
MITRE = ("https://attack.mitre.org/", "MITRE ATT&CK", "spec")


def mitre(technique: str, title: str) -> tuple[str, str, str]:
    return (f"https://attack.mitre.org/techniques/{technique}/", f"MITRE ATT&CK {technique} — {title}", "spec")


def ref(url: str, title: str, kind: str = "blog") -> tuple[str, str, str]:
    return (url, title, kind)
