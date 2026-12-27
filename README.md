<p align="center">
  <img src="assets/cybermes-poster.png" alt="CyberMes v3" width="100%">
</p>

<h1 align="center">🕵️‍♂️ CyberMes v3 — Web & API Hunting Knowledge System</h1>

<p align="center">
  <a href="https://github.com/0xCazuri1337/cybermes-os"><img alt="repo" src="https://img.shields.io/badge/repo-cybermes--os-181717?logo=github"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.14-3776AB?logo=python&logoColor=white">
  <img alt="deps" src="https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen">
  <img alt="store" src="https://img.shields.io/badge/store-SQLite%20%2B%20FTS5-blue">
  <img alt="classes" src="https://img.shields.io/badge/classes-70%20bug%20classes-00d4aa">
  <img alt="gate" src="https://img.shields.io/badge/gate-10%20dimensions%20%7C%2015%20blocks-orange">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-00d4aa">
</p>

<p align="center">
  <strong>An evidence-backed, retrievable, validation-aware hunting knowledge system.</strong><br>
  It fetches published documentation, gates every claim on live quote verification,<br>
  and generates per-class hunting skills from a canonical SQLite store.
</p>

<p align="center">
  <sub>Built for hunters who would rather read a source than trust a summary.</sub><br>
  <em>The WKS layer performs no active testing. Active hunting requires explicit authorization in <code>orch/</code>.</em>
</p>

---

## 🎯 What It Is

**CyberMes** is a dual-domain (WEB + NETWORK) offensive security knowledge system built around a single invariant:

> **A citation is not proof.**

Every claim must pass:
- **Live quote verification** — the cited quote must actually appear on the cited page
- **2-publisher corroboration** — at least 2 distinct publisher hosts
- **10-dimension quality gate** — source credibility, specificity, evidence strength, reproducibility, corroboration, usefulness, recency, consistency, real-world demonstration, limitations
- **15 blocking tags** — fabricated refs, unfalsifiable claims, label-only quotes, off-class topics, discovery-only sources, and more

Knowledge that cannot change a hunter's next request does not belong here.

---

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      CYBERMES v3                                │
├─────────────────┬─────────────────┬─────────────────────────────┤
│   wks/          │   orch/         │   CONTROL/                  │
│   knowledge     │   orchestration │   constitution              │
│   engine        │   layer         │   rules · state             │
│   (writes       │   (writes       │   hand-authored             │
│    knowledge)   │    work)        │                             │
└─────────────────┴─────────────────┴─────────────────────────────┘
                              │
                    ┌─────────▼─────────┐
                    │   db/wks.db       │
                    │   SQLite + FTS5   │
                    │   canonical store │
                    └─────────┬─────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
        classes/          skills/         chains/
        (generated)       (generated)     (generated)
```

**The database is canonical.** Everything else — `classes/`, `skills/`, `chains/`, `methodology/derived/` — is a disposable projection generated from `db/wks.db`. Delete it, rebuild it. `CONTROL/` is hand-authored and is **not** a projection.

### Layer Ownership

| Layer | Responsibility |
|---|---|
| `wks/` | Knowledge engine: schema, gate, retrieval, pipeline, cycle, metrics, domains |
| `orch/` | Orchestration layer: work graph, priority, validation, agents, executor |
| `CONTROL/` | Constitution: rules, live state, operator grammar (hand-authored) |
| `db/wks.db` | Canonical structured store — single source of truth |

---

## 📐 Taxonomy (70 Classes)

```
CYBER
├── WEB              browser- and API-mediated HTTP surfaces
├── NETWORK          internal network, infrastructure, and on-premises AD
│    ├── INTERNAL_NETWORK
│    ├── INFRASTRUCTURE
│    └── ACTIVE_DIRECTORY
└── SHARED CORE      learning · methodology · validation · evidence · reporting
```

- **70 bug classes** across WEB + NETWORK
- **Active Directory is a specialization under NETWORK** — not a third domain
- **One canonical home per class** — pointer stubs carry links and reasons, never second copies
- Classes without gated items report `researching`, never fabricated knowledge

---

## 🚀 Quick Start

```bash
# Clone
git clone https://github.com/0xCazuri1337/cybermes-os.git
cd cybermes-os

# Gate & health checks
python -m wks.cli selftest          # quality gate assertions
python -m wks.cli verify-seeds      # every seed URL live, ≥2 hosts per class
python -m wks.cli gaps              # weakest classes first
python -m wks.cli metrics           # 28 quality metrics
python -m wks.cli probe             # 8 retrieval relevance probes
python -m wks.cli report            # last run summary
python -m wks.cli reconcile         # detect orphaned items

# Seed & search
python -m wks.cli seed              # register taxonomy (WEB + NETWORK, 70 classes)
python -m wks.cli search "coupon redemption"
python -m wks.cli show idor         # full class digest as JSON

# Unsupervised improvement loop
python -m wks.cli cycle             # one autonomous improvement cycle
python -m wks.cli overnight --cycles 6 --sleep 300
```

### Research Intake

```bash
python -m wks.cli sources --list                    # research-source registry, by tier
python -m wks.cli sources --register                # register a source
python -m wks.ingest knowledge/incoming/idor.json   # verify quotes, then gate
python -m wks.verify_quotes --file knowledge/incoming/idor.json
python -m wks.fp log --class idor --hypothesis ...  # false-positive learning
python -m wks.cli audit-legacy                      # triage old corpus
```

---

## 🔓 The Quality Gate

**10 dimensions**, weighted in `config.QUALITY_WEIGHTS`:

| dimension | purpose |
|---|---|
| Source credibility | who published it |
| Technical specificity | how precise is the claim |
| Evidence strength | how well-supported |
| Reproducibility | can a hunter verify it |
| Corroboration | ≥2 distinct publisher hosts |
| Practical usefulness | does it change a hunter's next request |
| Recency | how current |
| Internal consistency | no self-contradiction |
| Real-world demonstration | actual exploitation evidence |
| Limitations documented | what it does not cover |

**Hard gates** (15 blocking tags) are necessary conditions, not inputs to the average:

- `NO_SOURCES` / `INSUFFICIENT_SOURCES` — no provenance, no claim
- `INSUFFICIENT_PUBLISHER_HOSTS` — two pages on one host is one publisher
- `DISCOVERY_ONLY_SOURCE` — social media is a lead, never knowledge
- `FABRICATED_REFS` — invented citations → rejected, not held
- `UNFALSIFIABLE_CLAIM` — "this may be vulnerable" is not testable
- `OFF_CLASS_TOPIC` / `MODULE_FILLER` — about another class, or course prose
- `LABEL_ONLY_QUOTE` — a publisher quoting only a CWE label

**Every cited quote must actually appear on the cited page** — `wks/verify_quotes.py` fetches the page and checks. The verifier is tested in both directions: it must not cry wolf on genuine quotes, and it must catch fabricated ones.

**States:** `discovered · under_review · supported · high_confidence · disputed · outdated · rejected · unresolved`. Unresolved is legitimate; it is never presented as established knowledge.

---

## 🔗 Attack Chains

Chains are rows, not prose, and **every step must reference an item that exists and has passed the gate**. `chains.py` refuses to build a step on a missing or unpromoted item. Each step carries a `why` and, where the underlying item has one, its `disproof`. An unjustified chain is a story — and a story in a knowledge base is worse than no chain.

---

## ✅ Maturity

`quality.maturity()` computes the definition of done: taxonomy placement, methodology, ≥12 items, ≥4 supported, ≥2 FP rules, ≥1 chain, an independently usable skill. A class missing any of these reports `researching` and names exactly what is missing. `gaps` orders the work queue by a cost model.

---

## 📜 Operating Rules

See `CONTROL/rules.md` — each rule with how it is checked. The short form:

```bash
python -m wks.cli selftest              # gate enforcement
python -m wks.cli verify-seeds          # seed URL liveness
python -m wks.cli gaps                  # coverage weakness
python -m wks.cli metrics               # quality metrics
python -m wks.cli report                # run summary
```

**Research-first, active testing when authorized.** `config.RESEARCH_ONLY = True` and `config.CAN_AUTHORIZE = False` in `wks/config.py` — the WKS layer cannot authorize itself. Active testing lives in `orch/` and requires explicit user-provided authorization (`python -m orch.cli hunt`, or "start hunt"/"begin hunting"/"get the flag"/etc.).

---

## ⚠️ Known Limitations

Stated plainly, because a knowledge system that hides its gaps is worse than one that reports them:

1. **Retrieval is lexical.** A paraphrase sharing no vocabulary will not match. No semantic fallback.
2. **26 of 70 classes are still `researching`.** 44 mature, 26 researching, 0 planned. `service_enumeration_detail` carries zero items.
3. **The gate measures evidence structure, not technical truth.** Two credible sources can both be wrong. 192 conflicts raised; 8 currently open.
4. **No automatic staleness re-review.** `outaged` is holdable but not self-applied.
5. **The 1,380 quarantined items were not migrated** — 0 passed the gate. Verdicts in `runtime/state/legacy-audit.json`.
6. **A promoted item can rest on the wrong text.** The gate proves a quote is real and cited; it cannot prove the quote entails the claim.

---

## 🛠 Tech Stack

| Category | Skills |
|---|---|
| **Cyber Security** | Bug bounty, pentesting, vulnerability research |
| **Knowledge Engineering** | SQLite + FTS5, BM25 retrieval, taxonomy design |
| **AI-Powered Hunting** | Autonomous cycles, agent orchestration, skill generation |
| **Hunting OS** | Custom tooling, evidence verification, quality gates |

---

## 🎨 Focus Areas

| Area | Description |
|---|---|
| **Hunting OS** | Purpose-built environment for bug bounty & pentest workflows |
| **Knowledge Engineering** | Structured, verifiable, retrievable security knowledge |
| **Security Research** | Evidence-backed deep-dive analysis |
| **AI-Powered Hunting** | Autonomous agents that learn, verify, and improve |

---

## 🤝 Contributing

This is a personal research system, but issues and discussions are welcome. The gate is strict: every claim must pass live quote verification and the 10-dimension quality vector. No PR will add knowledge that cannot be sourced.

---

## 📄 License

MIT License — see `LICENSE` for details.

<p align="center">
  <sub>Developed by <a href="https://github.com/0xCazuri1337">0xCazuri</a> • CyberMes Project • Hermes Cyber</sub>
</p>

<p align="center">
  <sub>Learn & Master • Hunt Vulnerabilities • Improve Skills • Build the Future</sub>
</p>