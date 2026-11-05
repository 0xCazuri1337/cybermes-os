#!/usr/bin/env python3
"""Generate (or verify) SKILL_ROUTING_MATRIX.json — the single authoritative
dependency/routing graph for the unified hunting architecture.

Deterministic: output is a pure function of SKILL_INVENTORY.json +
SKILL_DEPENDENCY_GRAPH.json + the on-disk skills/ tree. No hand-maintained
mirrors: the matrix file must always equal this generator's output.

Usage:
    python3 tools/generate_routing_matrix.py                 # regenerate
    python3 tools/generate_routing_matrix.py --check         # verify, exit 1 on drift
"""
import argparse
import json
import os
import sys
from collections import Counter

WKS_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS = os.path.join(WKS_ROOT, "reports", "unified_hunting_architecture")
INV_PATH = os.path.join(REPORTS, "SKILL_INVENTORY.json")
DEP_PATH = os.path.join(REPORTS, "SKILL_DEPENDENCY_GRAPH.json")
MATRIX_PATH = os.path.join(REPORTS, "SKILL_ROUTING_MATRIX.json")

# --- Phase-1 blocker resolutions, encoded as data (not special-cased logic) ---

# Same-id collisions: canonical root wins; legacy file is a pointer stub and is
# never emitted as a route target. (Frontmatter name collisions, overlap report §1.)
COLLISION_RESOLUTION = {
    "api": {
        "canonical": "skills/capabilities/api/SKILL.md",
        "pointer_stub": "skills/capabilities/api/rest/api-hunter/SKILL.md",
    },
    "oauth": {
        "canonical": "skills/capabilities/oauth/SKILL.md",
        "pointer_stub": "skills/capabilities/oauth/oauth-hunter/SKILL.md",
    },
    "xss": {
        "canonical": "skills/capabilities/xss/SKILL.md",
        "pointer_stub": "skills/capabilities/xss/xss-hunter/SKILL.md",
    },
    "hunting-for-t1098-account-manipulation": {
        "canonical": "skills/capabilities/business-logic/hunting-for-t1098-account-manipulation/SKILL.md",
        "pointer_stub": "skills/capabilities/redteam/ad/hunting-for-t1098-account-manipulation/SKILL.md",
    },
    "hunting-for-process-injection-techniques": {
        "canonical": "skills/capabilities/redteam/process-inject/detection/hunting-for-process-injection-techniques/SKILL.md",
        "pointer_stub": "skills/capabilities/redteam/ad/hunting-for-process-injection-techniques/SKILL.md",
    },
}

# authn/authz disambiguation: generic api/* capabilities are excluded unless they
# are auth-discriminating. authn = authentication identity; authz = authorization.
AUTH_DISCRIMINATORS = {
    "authn": ("authentication", "identity/authentication", "auth-", "hunt-auth", "mfa", "credential"),
    "authz": ("authorization", "identity/authorization", "idor", "bola", "broken-access"),
}

# Class -> alias substrings matched against capability path/category/id/classes.
# Covers taxonomy roots whose name differs from the class_id (Phase-1 over-match fix).
CLASS_ALIASES = {
    "api_trust": ["capabilities/api"],
    "authn": ["identity/authentication", "testing-api-authentication-weaknesses"],
    "authz": ["identity/authorization", "api/api-authorization"],
    "bizlogic": ["capabilities/business-logic"],
    "cache_deception": ["capabilities/cache-poisoning"],
    "cache_poisoning": ["capabilities/cache-poisoning"],
    "clickjacking": ["capabilities/clickjacking"],
    "cmd": ["capabilities/command-injection"],
    "cors": ["capabilities/cors"],
    "csrf": ["capabilities/csrf"],
    "deser": ["capabilities/deserialization"],
    "file_upload": ["capabilities/file-upload"],
    "graphql": ["capabilities/api/graphql"],
    "host_header": ["capabilities/host-header"],
    "idor": ["identity/authorization", "idor"],
    "info_disclosure": ["capabilities/info-disclosure"],
    "jwt": ["capabilities/jwt"],
    "mass_assign": ["api/api-authorization", "mass-assignment"],
    "misconfig": ["hunt-api-misconfig", "hunt-cloud-misconfig"],
    "nosql": ["capabilities/nosqli"],
    "oauth": ["capabilities/oauth"],
    "open_redirect": ["capabilities/open-redirect"],
    "path_traversal": ["capabilities/path-traversal"],
    "prototype_pollution": ["capabilities/prototype-pollution"],
    "race": ["capabilities/race-conditions"],
    "sqli": ["capabilities/sqli"],
    "ssrf": ["capabilities/ssrf"],
    "ssti": ["capabilities/ssti"],
    "smuggling": ["capabilities/request-smuggling"],
    "supply_chain": ["capabilities/redteam/supply-chain"],
    "websocket": ["capabilities/api/websocket"],
    "xss": ["capabilities/xss"],
    "xxe": ["capabilities/xxe"],
    "session": ["capabilities/identity/session"],
    "ldap": ["hunt-ldap"],
    "rate_limit": ["rate-limiting"],
}

# Gate/proof definition: an inventory item is gate-bearing when any of these tokens
# appears in its section list. Skills without a gate are INVESTIGATION, never
# AUTHORITATIVE evidence (routing rule §5.4).
GATE_TOKENS = ("validation", "gate", "false-positive")


def has_gate(item) -> bool:
    text = " ".join(item.get("sections") or []).lower()
    return ("validation" in text) or ("gate" in text) or ("false-positive" in text)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify on-disk matrix matches, exit 1 on drift")
    args = ap.parse_args(argv)

    inv = json.load(open(INV_PATH, encoding="utf-8"))
    dep = json.load(open(DEP_PATH, encoding="utf-8"))
    items = inv["items"]
    by_path = {it["canonical_path"]: it for it in items}
    by_id = {}
    for it in items:
        by_id.setdefault(it["id"], []).append(it)

    indeg = Counter(e["to"] for e in dep["edges"])
    canonical_paths = {v["canonical"] for v in COLLISION_RESOLUTION.values()}
    stub_paths = {v["pointer_stub"] for v in COLLISION_RESOLUTION.values()}

    # trust map: every inventory item gets AUTHORITATIVE or INVESTIGATION
    trust = {}
    for it in items:
        gated = has_gate(it)
        tier = "AUTHORITATIVE" if (gated or it["tier"] in ("web", "network")) else "INVESTIGATION"
        trust[it["canonical_path"]] = {
            "trust": tier,
            "gate_present": gated,
            "indegree": indeg.get(it["canonical_path"], 0),
            "orphan_indegree0": indeg.get(it["canonical_path"], 0) == 0,
        }

    orphan_caps = sorted(p for p, t in trust.items()
                         if t["orphan_indegree0"] and by_path[p]["tier"] == "capabilities")
    investigation = sorted(p for p, t in trust.items() if t["trust"] == "INVESTIGATION")

    # classes: 40 web + 30 network class skills (only dirs that hold a SKILL.md)
    web = sorted(d for d in os.listdir(os.path.join(WKS_ROOT, "skills", "web"))
                 if os.path.exists(os.path.join(WKS_ROOT, "skills", "web", d, "SKILL.md")))
    network = []
    for sub in ("active-directory", "infrastructure", "internal-network"):
        d = os.path.join(WKS_ROOT, "skills", "network", sub)
        if os.path.isdir(d):
            network += sorted(x for x in os.listdir(d)
                              if os.path.exists(os.path.join(d, x, "SKILL.md")))

    def caps_for(class_id):
        matched = []
        for it in items:
            if it["tier"] != "capabilities":
                continue
            p = it["canonical_path"]
            if p in stub_paths:  # pointer stubs are never route targets
                continue
            haystack = f"{p} {it['id']} {it.get('title') or ''} {it.get('category') or ''} " \
                       f"{' '.join(it.get('classes') or [])}".lower()
            aliases = CLASS_ALIASES.get(class_id, [])
            hit = (class_id in haystack) or any(a in haystack for a in aliases)
            if not hit:
                continue
            # authn/authz disambiguation: drop generic api/* without discriminator
            if class_id in AUTH_DISCRIMINATORS and "/api/" in p:
                if not any(d in haystack for d in AUTH_DISCRIMINATORS[class_id]):
                    continue
            matched.append(p)
        # canonical collision winners first, then alphabetical
        matched.sort(key=lambda p: (p not in canonical_paths, p))
        return matched

    mapping = []
    for class_id, tier_dir in ([(c, f"skills/web/{c}/SKILL.md") for c in web] +
                               [(c, f"skills/network/{c}/SKILL.md") for c in network]):
        # network classes live under a subdir; resolve via inventory
        canon = tier_dir
        if class_id in ("ad_acl_abuse", "ad_delegation", "ad_enumeration", "ad_group_policy",
                        "ad_kerberos", "ad_ldap", "ad_ntlm", "ad_trust_abuse", "adcs_abuse",
                        "credential_access", "pass_the_hash", "password_attacks",
                        "windows_privesc_hijack", "windows_privesc_service",
                        "windows_privesc_token"):
            canon = f"skills/network/active-directory/{class_id}/SKILL.md"
        elif tier_dir.startswith("skills/web/"):
            canon = tier_dir
        else:
            # infrastructure / internal-network subdirs
            for sub in ("infrastructure", "internal-network"):
                cand = f"skills/network/{sub}/{class_id}/SKILL.md"
                if cand in by_path:
                    canon = cand
                    break
        mapping.append({
            "class_id": class_id,
            "canonical_skill": canon,
            "canonical_id": f"{class_id}-hunting",
            "capability_skills": caps_for(class_id),
        })
    mapping.sort(key=lambda e: e["class_id"])

    payload = {
        "generated_at": "2026-11-04",
        "generated_by": "tools/generate_routing_matrix.py",
        "version": "v2-phase2",
        "web_class_count": len(web),
        "network_class_count": len(network),
        "mapping": mapping,
        "duplicate_id_resolution": COLLISION_RESOLUTION,
        "orphan_capabilities": orphan_caps,
        "orphan_capability_count": len(orphan_caps),
        "trust": {k: v for k, v in sorted(trust.items())},
        "trust_summary": {
            "authoritative": sum(1 for t in trust.values() if t["trust"] == "AUTHORITATIVE"),
            "investigation": sum(1 for t in trust.values() if t["trust"] == "INVESTIGATION"),
        },
        "unresolved_refs_per_skill": dep.get("unresolved_refs_per_skill", {}),
        "note": ("Single authoritative routing graph. Generated deterministically from "
                 "SKILL_INVENTORY.json + SKILL_DEPENDENCY_GRAPH.json. "
                 "Pointer stubs are never route targets; authn/authz use discriminator "
                 "subtrees; gate-less skills are INVESTIGATION. Verify with --check."),
    }

    if args.check:
        if not os.path.exists(MATRIX_PATH):
            print("FAIL: matrix file missing")
            return 1
        on_disk = json.load(open(MATRIX_PATH, encoding="utf-8"))
        same = (on_disk.get("mapping") == payload["mapping"] and
                on_disk.get("trust_summary") == payload["trust_summary"] and
                on_disk.get("duplicate_id_resolution") == payload["duplicate_id_resolution"] and
                on_disk.get("orphan_capability_count") == payload["orphan_capability_count"])
        # verify every referenced path exists on disk
        missing = [e["canonical_skill"] for e in payload["mapping"]
                   if not os.path.exists(os.path.join(WKS_ROOT, e["canonical_skill"]))]
        if not same:
            print("FAIL: matrix drift vs generator output — rerun without --check")
            return 1
        if missing:
            print(f"FAIL: missing canonical skills: {missing}")
            return 1
        print(f"OK: matrix in sync ({len(payload['mapping'])} classes, "
              f"trust {payload['trust_summary']}, orphans {len(orphan_caps)})")
        return 0

    with open(MATRIX_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=1, sort_keys=False)
        f.write("\n")
    print(f"wrote {MATRIX_PATH} ({len(payload['mapping'])} classes, "
          f"trust {payload['trust_summary']}, orphans {len(orphan_caps)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

