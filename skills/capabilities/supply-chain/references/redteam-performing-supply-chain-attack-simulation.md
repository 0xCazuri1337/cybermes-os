---
name: performing-supply-chain-attack-simulation
description: >-
  Simulates and detects software supply chain attacks: typosquatting
  detection via Levenshtein distance against popular PyPI package names,
  dependency confusion testing against private registries, SHA-256 package
  hash verification, and known-CVE scanning with pip-audit. Use when auditing
  a project's dependencies for malicious or confused packages, or when
  assessing package-registry supply-chain risk.
domain: cybersecurity
subdomain: application-security
tags:
- supply-chain
- typosquatting
- dependency-confusion
- package-verification
- pip-audit
- PyPI
- software-composition-analysis
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.PS-01
- PR.PS-04
- ID.RA-01
- PR.DS-10
mitre_attack:
- T1078
- T1190
- T1059
- T1195
- T1554
---

# Performing Supply Chain Attack Simulation

## Overview

Software supply chain attacks exploit trust in package registries through typosquatting (registering names similar to popular packages), dependency confusion (publishing higher-version public packages matching private names), and compromised package distribution. This skill detects these attack vectors by computing Levenshtein distance between package names and popular PyPI packages, verifying package integrity via SHA-256 hash comparison, scanning for known CVEs with pip-audit, and testing dependency resolution order for confusion vulnerabilities.


## When to Use

- When conducting security assessments that involve performing supply chain attack simulation
- When following incident response procedures for related security events
- When performing scheduled security testing or auditing activities
- When validating security controls through hands-on testing

## Prerequisites

- Python 3.9+ with `pip-audit`, `Levenshtein`, `requests`
- Access to PyPI JSON API (https://pypi.org/pypi/{package}/json)
- Network access for package metadata retrieval


> **Legal Notice:** This skill is for authorized security testing and educational purposes only. Unauthorized use against systems you do not own or have written permission to test is illegal and may violate computer fraud laws.

## Key Detection Areas

1. **Typosquatting** — compare package names against top PyPI packages using edit distance thresholds
2. **Dependency confusion** — check if internal package names exist on public PyPI with higher version numbers
3. **Hash verification** — download packages and verify SHA-256 digests match published hashes
4. **Vulnerability scanning** — audit installed packages against OSV and PyPA advisory databases
5. **Metadata anomalies** — flag packages with suspicious author emails, missing homepages, or very recent first upload dates

## Output

JSON report with risk scores per package, detected attack vectors, hash verification results, and CVE findings.


## Skill Improvement Loop — Authoritative Supply-Chain Reference

### 1. Prerequisites

Already assumed (keep): Python 3.9+ with pip-audit, Levenshtein, requests; PyPI JSON API access; read-only network for metadata; legal notice for authorized-only testing.

Add for expanded scope:

| Capability | Tooling | Why |
|---|---|---|
| Ecosystem-agnostic vuln scanning | osv-scanner, govulncheck (Go), cargo-audit (Rust) | pip-audit alone is PyPI-only |
| Provenance / SLSA verification | slsa-verifier, cosign verify, slsa-github-generator reusable workflow | Validates "where, when, how" an artifact was built |
| SBOM generation + ingestion | cyclonedx-cli, CycloneDX Python SDK | SBOM is the inventory that turns "unknown dependency" into "known, tracked" |
| CI/CD posture checks | zizmor, actionlint | Detects unpinned actions, pull_request_target, secrets-in-logs, mutable tags |
| Secret/credential scanning | gitleaks, trufflehog | Pre-auth supply-chain leaks: auth tokens, registry URLs, AWS keys |
| Package-risk scoring (optional) | packj, Phylum/Snyk DB via api.osv.dev | Independent risk signals beyond CVE presence |
| Sandbox for safe probing | Docker / isolated venv | Dependency-confusion and hash-tamper probes must not touch prod registries |

Network: read-only public registries + api.osv.dev, nvd.nist.gov, cisa.gov/known-exploited-vulnerabilities-catalog. Lab-only probing (publish benign probe packages under internal names) only in a fully isolated, authorized environment.

### 2. Signals (indicators the skill should detect)

2.1 Typosquatting — edit-distance below a calibrated threshold vs. top-N package; package created very recently (<~90 days) with low download count; single new maintainer with no other packages; maintainer change on a 100K+ download package in the last 90 days (event-stream 2018 pattern); missing Project-URL homepage, suspicious author email, placeholder description.

2.2 Dependency confusion — internal-looking name that 404s on public registry AND whose build config falls through to public (evidence required); leaked registry credentials (_authToken, //corp.registry.io/:_authToken=) in .npmrc/pip.conf/gradle.properties; internal package name claimed on public registry with higher version than internal one.

2.3 Package integrity / hash verification — downloaded artifact SHA-256 differs from index/owner-published hash; no reproducible-build provenance; digest unverifiable against any trusted source.

2.4 Vulnerability / metadata risk signals — pinned dependency still vulnerable to a known advisory (fix not reflected in lockfile); CISA KEV-listed package; CVSS >= 9.0 advisory reachable; transitive depth beyond auditable threshold; packages with preinstall/postinstall/prepare/prebuild scripts that run arbitrary code.

2.5 Build-time / CI signals (shared with detecting-supply-chain-attacks-in-ci-cd) — unpinned third-party uses: action (@v1, @main, @latest) vs 40-hex SHA; pull_request_target + actions/checkout with ref: pull_request.head.sha; ${{ github.event.* }} into run: blocks; secrets/registry tokens in GitHub Actions logs; self-hosted runner reachable from a public repo without isolation.

2.6 Maintainer / publisher account signals — high-value maintainer with no 2FA; account registered days before the package; flood of unrelated packages by a new maintainer; maintainer takeover via social engineering.

### 3. Techniques (detection methods)

1. Edit-distance scoring. Levenshtein vs. top-N packages, converted to a risk score (not binary), weighted by name length, target download count, confusion type, and package age.
2. Resolution-order simulation. Re-run the resolver against internal + public (read-only lab) to determine which source wins for a given internal name — turns "name is unclaimed" into "build would fetch the attacker's copy."
3. Registry scoping checks. Verify .npmrc/pip.conf/gradle.properties use a single source for internal packages (--index-url not --extra-index-url, @scope:registry= mapping).
4. SHA-256 / integrity verification. Compare downloaded artifact against the index-published hash, a signed sha256 file, or keyed attestation; flag mismatches.
5. OSV / CVE cross-referencing. Query api.osv.dev (package + version, plus transitive closure); filter by KEV; check the lockfile is at the patched version.
6. Provenance verification. Fetch in-toto attestations; run slsa-verifier / cosign verify; confirm builder.id matches the CI platform and provenance is signed by the trusted build platform.
7. SBOM consumption. Generate CycloneDX/SPDX SBOMs in CI, ingest automatically, map every dependency to a version, compare against OSV/NVD/KEV.
8. Maintainer trust scoring. npm view <pkg> maintainers + recent changes; cross-check account 2FA where public; score "high-value, low-defence" accounts.
9. CI/CD posture scanning. Delegated to zizmor/actionlint (shared skill) plus smoke checks: no unpinned uses:; no github.event.* into run:; no pull_request_target with secrets.
10. Artifact behavioral smoke tests (lab only). In an isolated container, install the probe and observe side effects (network, file writes, env reads).

### 4. Validation

| Test | Procedure | Pass criterion |
|---|---|---|
| Golden corpus (typosquatting) | Hand-craft known-bad names + legitimate ones; run the skill. | Bad flagged at calibrated score; clean not flagged. |
| Golden corpus (CVE) | Pin vulnerable version + patched version; run pip-audit/OSV. | Vulnerable flagged; patched clean. |
| Dependency confusion (lab) | Publish a benign probe under an internal-looking name on public PyPI in a fully isolated lab; verify read-only correctors detect squattable name + registry-fallback evidence. | Finds squattable name; marks "exploitability = conditional". |
| Hash-tamper detection | Sign a tarball, flip a byte, re-publish; skill reports mismatch. | Mismatch flagged; original cleanly verified. |
| Provenance validation | Download a real SLSA-provenanced artifact; slsa-verifier it; tamper and verify verifier fails. | Passes clean; fails tampered. |
| Lockfile/pinned-version check | Introduce known CVE in lockfile; confirm detection; update to patched version. | Detection fires; clean after fix. |
| FP audit | Run against 20+ org-approved clean projects. | FP rate at target (e.g., <=1% of packages). |
| Detection-chain validation | Coordinate with hunting-for-supply-chain-compromise: simulate attack, confirm SIEM/EDR alerting fires. | Alert produced with expected telemetry. |

Golden corpus: keep curated test packages (hash-verified clean + known-bad) in a private repo so detection can be re-run as advisories update.

### 5. False-positive rules (FP rules)

1. Edit distance is never binary. Distance 1 on a short name/common word is not a typo; distance 2 on a long, niche name can be a real squat. Threshold must scale with name length and target popularity.
2. "Name unclaimed on public registry" != exploitable. Requires: (a) build config actually falls through to public, and (b) the package is actually installed by builds (not dead-code references). A 404 alone is informational.
3. Recent creation date alone is not malicious. Popular, long-lived projects are occasionally re-registered. Require corroborating signals: abnormal download curve, suspicious author, postinstall scripts, or handoff history.
4. Scoped packages with single-source registry config are NOT confusion-vulnerable. @org:registry= mapping disables the fallback; flag only configs that omit the mapping or use --extra-index-url.
5. CVE noise. Suppress alerts for distro-bundled libraries already patched in the OS (provide distro patch version); dedupe repeated CVEs across duplicate transitive versions. No build-fail on transitive 3rd-party advisories without a reachability check.
6. Hash mismatch at install time is a client-side repack, not a verified attack. Only flag when comparing against a trusted published hash (signed index / official sha256 file / attestation) — a self-generated hash of a repacked wheel in CI must not be reported as malicious.
7. "Provenance missing" is hygiene, not compromise. Absence of SLSA provenance is a control-coverage finding, not evidence of tampering.
8. Maintainer changes are legitimate on popular projects. Flag only in combination with low defence (no 2FA), recent account creation, or sudden high-value-package takeover.
9. Obfuscated test fixtures (XZ Utils pattern) are invisible to static scanning. Do not over-claim; report as "signal present, requires human/code-review triage."

### 6. Edge cases

- Registry semantics differ by ecosystem. Scoped npm (@org/pkg), Go modules (URL-based paths), NuGet (ID prefixes), Rust crates, Yarn PnP, Flatpak — do not apply npm-only rules verbatim.
- Monorepos / workspaces. Hoisted vs. nested dependencies and lockfile inconsistency cause false "vulnerable version reported" — validate against the real lockfile your tooling installs from.
- Air-gapped / private registries. Internal names must exist in the local mirror; confusion check is meaningless where public fallback is impossible by policy. Registry-URL disclosure is low-severity info only.
- AI-generated packages & agent skill files. Recent, low-download packages and SKILL.md-style instructions are increasing; detect packages with a single new maintainer, near-zero downloads, and preinstall scripts, plus skill files that reference outbound network calls.
- Transitive depth. Beyond ~N hops the lockfile is unreliable; require an SBOM + OSV transitive query before treating a CVE as actionable.
- Build-platform compromise. Provenance can be forged by a compromised build platform (SLSA Level 3 mitigates this). Validate builder identity and platform controls, not just the signature.
- Single-maintainer critical OSS. xz-utils case: social-engineering a maintainer over years leaves few external signals; watch for high-trust grants to low-history accounts and commit-history anomalies.
- Cascading supply chain. A third-party vendor's compromise is a supplier risk; record supplier names and their SBOM provenance status (OWASP: "Assess suppliers").

### 7. Examples (real-world cases mapped to detection areas)

| Case | Year | Attack vector | Detected by (skill area) |
|---|---|---|---|
| PyPI typosquats (colourama, python3-dateutil, jeIlyfish) | 2018–2024 | Visually similar names with postinstall exfiltration | Edit-distance scoring; recent-creation, low-download signal |
| Alex Birsan dependency confusion | 2021 | Internal npm scopes leaked in public package.json/JS bundles; public publish with higher version | Resolution-order simulation; registry-scope check; 404 = squattable |
| Codecov bash uploader | 2021 | Build process modified the served bash script; env-var exfiltration for ~2 months | SHA-256 integrity verification (customer-triggered by hash mismatch) |
| event-stream / ua-parser-js | 2018 / 2021 | Maintainer takeover + preinstall hooks; cryptominer + credential stealer | Maintainer-change signal; preinstall/postinstall code review |
| Log4Shell (CVE-2021-44228) | 2021 | Transitive dependency + unsafe JNDI substitution | SBOM/dependencies inventory; transitive-depth triage |
| SolarWinds SUNBURST (T1195.002) | 2020 | Build-pipeline compromise; code-signed malicious DLL via auto-update | Provenance absence; build-platform trust; CI posture checks |
| tj-actions/changed-files (CVE-2025-30066) | 2025 | Mutable action tags repointed to malicious commit; ~23,000 repos; secrets leaked to logs | Unpinned action check; pull_request_target; secrets-in-logs |
| xz-utils (CVE-2024-3094) | 2024 | Social engineering a single maintainer; backdoor slipped into build fixtures | Maintainer-trust scoring; high-trust grants to low-history accounts; code-review gate |
| 3CX / X_TRADER (cascading) | 2023 | Vendor-vendor compromise; signed desktop-app payload | Supplier SBOM/pipeline review; cascading-chain awareness |

### Concrete reproduction guidance (lab)
1. Typosquatting probe: pick colorama (canonical) vs colourama; verify edit distance + age signal distinguishes them.
2. Hash probe: sign a toy wheel, publish; flip a byte; re-run the skill and confirm the mismatch report; restore and confirm clean.
3. Confusion probe (lab-only): publish a benign probe under an internal-looking name on public PyPI; confirm the skill reports "name squattable + conditional exploitability"; do NOT pip install the probe outside the lab.
4. CVE probe: pin a vulnerable package version; run pip-audit/osv-scanner; confirm the advisory fires; update to patched version; confirm it clears.

### 8. Sources

Authoritative standards & guidance:
- MITRE ATT&CK — T1195 (Supply Chain Compromise) + T1195.001/002/003; T1554; T1078; T1190; T1059. attack.mitre.org/techniques/T1195/
- NIST SP 800-218 — SSDF v1.1 (PO / PS / PW / RV). csrc.nist.gov/projects/ssdf
- NIST SP 800-204D — Software Supply Chain Security in DevSecOps CI/CD. nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-204D.pdf
- NIST SP 800-161r1 — Supply Chain Risk Management Practices (SBOM/attestation).
- OMB M-22-18 / EO 14028 §4(e) — SBOM mandate; NTIA Minimum Elements for an SBOM.
- SLSA v1.2 — build levels, in-toto attestations, provenance, slsa-verifier. slsa.dev
- OWASP Software Supply Chain Security Cheat Sheet — dependency mitigation, supplier assessment, SBOM automation, ephemeral isolated builds, code signing, provenance verification.

Real-world incident references (examples):
- SolarWinds / SUNBURST — CISA AA20-352A.
- Codecov bash uploader — about.codecov.io/security-update.
- event-stream — GitHub advisory GHSA-mh6f-8j2x-4483; npm post-mortem (2018).
- ua-parser-js — GitHub advisory GHSA-pjwm-rvh2-c87w; CISA alert 2021-10-22.
- Log4Shell — CISA AA21-356A; Apache log4j security page.
- tj-actions/changed-files — CISA KEV 2025-03-18; Wiz/StepSecurity analyses.
- XZ Utils — CISA AA24-065A/AA24-066A; Andres Freund disclosure (2024).
- 3CX — CrowdStrike / Mandiant cascading-analysis.
- Alex Birsan dependency confusion — Medium (2021), Microsoft white paper.

Tooling references (techniques/validation):
- pip-audit, osv-scanner, slsa-verifier, cosign, zizmor, actionlint, gitleaks, trufflehog, CycloneDX CLI, packj, OpenSSF Scorecard.
- Incident data: CISA KEV catalog; api.osv.dev; NVD; GitHub Advisory Database.

Verification note: research-synthesis deliverable from public sources; no live tooling executed to verify the skill's code (the skill contains detection guidance only, no runnable scripts). Full markdown saved at C:\Users\Administrator\supply-chain-research-improving-performing-supply-chain-attack-simulation.md.

