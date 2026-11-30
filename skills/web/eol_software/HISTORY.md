# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-03 05:19 — 1 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
(initial generation, 2026-10-03)
```

## 2026-10-04 00:43 — 77 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- eol_software@current
+++ eol_software@new
@@ -18,42 +18,57 @@
 
 ## Prerequisites (do not start without these)
 
-- Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral movement, and remediation guidance makes each asset's internet exposure an explicit evaluation axis.
+- Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral movement, and remediation guidance makes each asset's internet exposure an explicit evaluation axis.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the same unpatchable device is demonstrated to be unreachable from the public internet, for example by a verified negative result from an external scan of the full port range plus a confirmed internal-only routing path, which would move the finding from this class to an internal exposure record.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
-- Vendor end of support is the exact moment at which future remediation becomes impossible: after that date every later vulnerability is still disclosed and assigned a CVE, but no fix is ever produced, so the disclosure record grows while the remediation surface stays fixed.
+- Vendor end of support is the exact moment at which future remediation becomes impossible: after that date every later vulnerability is still disclosed and assigned a CVE, but no fix is ever produced, so the disclosure record grows while the remediation surface stays fixed.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the vendor resumes security support for the affected version line, or publishes a backported fix for a post-end-of-life CVE, which would show the end-of-support date did not in fact close the remediation path.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
 ## Recon signals (where to look)
 
-- The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.
+- The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
+  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+- The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the disconnect or no-update instruction is shown to have been issued for a reason other than lifecycle state, for example a temporary withdrawal pending a legal or safety hold that the vendor later reversed with a supported build.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts>
-- The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.
-  - **Disproof:** Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
-  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
 ## Techniques (what to change)
 
-- Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.
+- Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
+  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+- When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts>
+- Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the vendor supplies a compensating control that removes the exploited condition without updating the product, for example disabling the affected service or protocol entirely, which would satisfy the guidance without decommissioning the platform.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
-- When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.
-  - **Disproof:** Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.
-  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts>
-- Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.
-  - **Disproof:** Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
-  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
 ## False-positive rules (when to reject it)
 
-- Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
+  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+- Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
-- An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.
-  - **Disproof:** Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
-  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/eol_software/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id eol_software`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- eol_software@current
+++ eol_software@new
@@ -72,6 +72,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/eol_software/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id eol_software`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 22:28 — 49 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 9 items, 9 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
 
@@ -27,6 +27,9 @@
 
 ## Recon signals (where to look)
 
+- An internet-facing host past its product's end-of-support date keeps completing TLS handshakes on the certificate it already holds for exactly as long as that certificate's Not After date allows, because holding a certificate valid past expiry requires someone to re-issue it and nobody does that once the vendor has stopped supporting the product, so a successful handshake proves reachability and says nothing about whether a patch path exists.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the served leaf certificate's notBefore is later than the product's end-of-support date and re-issuance is attributable to an identified party that is demonstrably still shipping signed updates to the host, since that establishes a live remediation path and shows the certificate dates cannot separate maintained assets from abandoned ones.
+  - Sources: <https://cabforum.org/working-groups/server/baseline-requirements/requirements/> · <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html>
 - The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
@@ -46,6 +49,12 @@
   - **Disproof:** Refuted if the vendor supplies a compensating control that removes the exploited condition without updating the product, for example disabling the affected service or protocol entirely, which would satisfy the guidance without decommissioning the platform.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
+## Tests
+
+- An asset on a release line whose last phase carrying security updates has already ended is unpatchable even while the same product name is still supported, because support end is published per release line and per servicing channel rather than per product, so a non-LTS line or a build past its own end-of-servicing date has no patch path that the product-level date would wrongly suggest still exists.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the vendor's lifecycle documentation shows a single support-end date for the product that applies to every release line and servicing channel regardless of LTS designation or service pack, for example one date and no per-line rows, since that would remove the per-line boundary and make the product-level end date the only unpatchability test.
+  - Sources: <https://learn.microsoft.com/en-us/lifecycle/definitions> · <https://www.oracle.com/java/technologies/java-se-support-roadmap.html>
+
 ## False-positive rules (when to reject it)
 
 - An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.  _(merged 1 duplicate row(s))_
@@ -54,6 +63,12 @@
 - Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+
+## Variants
+
+- An internet-facing application whose third-party component comes from an abandoned upstream project can never receive a fix for a CVE assigned after the abandonment, because no maintainer exists to accept and ship the patch, so the unpatchable condition is inherited from the dependency and survives every patch-management cycle applied to the application itself.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>
 
 
 ## Hunt procedure
```

## 2026-10-31 06:41 — 40 diff lines
- items: 12 (supported 9), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- eol_software@current
+++ eol_software@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 12 items, 9 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
 
@@ -33,7 +33,7 @@
 - The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
-- The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.  _(merged 1 duplicate row(s))_
+- The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted if the disconnect or no-update instruction is shown to have been issued for a reason other than lifecycle state, for example a temporary withdrawal pending a legal or safety hold that the vendor later reversed with a supported build.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts>
 
@@ -42,7 +42,7 @@
 - Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
-- When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.  _(merged 1 duplicate row(s))_
+- When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts>
 - Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.  _(merged 1 duplicate row(s))_
@@ -60,7 +60,7 @@
 - An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
-- Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 12 (supported 9), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- eol_software@current
+++ eol_software@new
@@ -86,7 +86,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/eol_software/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id eol_software`
+Full class document: `skills/web/eol_software/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id eol_software`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 12 (supported 9), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- eol_software@current
+++ eol_software@new
@@ -5,7 +5,8 @@
 
 # End-of-life and unpatchable platform — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 35 diff lines
- items: 12 (supported 9), FP rules 5, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 12 items, 9 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 12 items, 9 supported, 5 FP rules, 1 chains
+> maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
 
@@ -62,6 +62,21 @@
   - **Disproof:** Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>
 
+## Rejected before you report
+
+- **A version string in a banner proves the software is end-of-life**
+  - Killed by: the banner version was listed as supported and the vendor published a current patch for it, so the banner alone did not establish end-of-life status
+  - Rule: a banner version is not an end-of-life finding until it is matched against the vendor support lifecycle and shown to be unsupported
+- **An old-looking error page proves an unpatched server**
+  - Killed by: the error page carried a generic template with no version and the normal request reported a current version, so the error page proved nothing about patch state
+  - Rule: an error page is not a version oracle; require a version signal that agrees across a normal request and is shown unsupported by the vendor lifecycle
+- **A missing security header proves the server software is outdated**
+  - Killed by: the current deployment also omitted the header by configuration, so the absence was a configuration choice and not a software age signal
+  - Rule: a missing header is configuration, not software age; end-of-life requires a version-to-lifecycle match, not a hardening checklist
+- **A self-signed certificate proves the service software is unmaintained**
+  - Killed by: the vendor documented self-signed certificates for this deployment mode and the software version was current, so the certificate proved deployment style not age
+  - Rule: a certificate type is not a software lifecycle signal; require an unsupported version matched to the vendor published support window
+
 
 ## Hunt procedure
 
```

## 2026-11-04 02:37 — 50 diff lines
- items: 20 (supported 13), FP rules 6, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 12 items, 9 supported, 5 FP rules, 1 chains
+> evidence: 20 items, 13 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
@@ -46,9 +46,18 @@
 
 ## Tests
 
+- A component that reached end-of-life years earlier is proved unpatchable when the installed build carries multiple published vulnerabilities and the vendor documents no remediation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the published vulnerabilities name previous builds below the installed one, or if the reached end-of-life milestone is cosmetic and the security-fix branch for the installed build remains open.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
 - An asset on a release line whose last phase carrying security updates has already ended is unpatchable even while the same product name is still supported, because support end is published per release line and per servicing channel rather than per product, so a non-LTS line or a build past its own end-of-servicing date has no patch path that the product-level date would wrongly suggest still exists.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the vendor's lifecycle documentation shows a single support-end date for the product that applies to every release line and servicing channel regardless of LTS designation or service pack, for example one date and no per-line rows, since that would remove the per-line boundary and make the product-level end date the only unpatchability test.
   - Sources: <https://learn.microsoft.com/en-us/lifecycle/definitions> · <https://www.oracle.com/java/technologies/java-se-support-roadmap.html>
+- An unpatchable end-of-life software release line is proved when the vulnerable build's support boundary is past and the vendor documents no security-fix path for that branch.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the vendor's lifecycle page shows the branch still receives security fixes, or if the perceived old version string is a static custom template that is not tied to the shipped build.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
+- End-of-life software exposure is proved when the exact product and version in use is a member of the known-exploited catalog and the catalog entry is reachable through the exposed endpoint.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the catalog entry covers an adjoining version, or a different edition of the product, and the documented probe returns the same response on the tested build as on the fixed build.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
 
 ## False-positive rules (when to reject it)
 
@@ -58,6 +67,9 @@
 
 ## Variants
 
+- A variant of end-of-life software is a dormant build installed years before support ended, so no single request proves staleness without a version-dated baseline comparison.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the version string is pinned by a fixed test fixture and the live build reports a newer value over the endpoint, or if the vendor documents a long-term support branch that still covers the installed build.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
 - An internet-facing application whose third-party component comes from an abandoned upstream project can never receive a fix for a CVE assigned after the abandonment, because no maintainer exists to accept and ship the patch, so the unpatchable condition is inherited from the dependency and survives every patch-management cycle applied to the application itself.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>
@@ -76,6 +88,9 @@
 - **A self-signed certificate proves the service software is unmaintained**
   - Killed by: the vendor documented self-signed certificates for this deployment mode and the software version was current, so the certificate proved deployment style not age
   - Rule: a certificate type is not a software lifecycle signal; require an unsupported version matched to the vendor published support window
+- **An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.**
+  - Killed by: Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
+  - Rule: An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.
 
 
 ## Hunt procedure
```

## 2026-11-04 02:37 — 49 diff lines
- items: 20 (supported 17), FP rules 6, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 20 items, 13 supported, 6 FP rules, 1 chains
+> evidence: 20 items, 17 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
@@ -58,6 +58,15 @@
 - End-of-life software exposure is proved when the exact product and version in use is a member of the known-exploited catalog and the catalog entry is reachable through the exposed endpoint.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the catalog entry covers an adjoining version, or a different edition of the product, and the documented probe returns the same response on the tested build as on the fixed build.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
+- Internet-reachable end-of-life software that is unpatchable is proved by combining the lifecycle miss with an unauthenticated probe reaching the vulnerable endpoint.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the unauthenticated probe returns the same status and body as the baseline, or if the endpoint requires an internal credential that the exploited path cannot bypass.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
+
+## Validation bar (how to prove it)
+
+- Reliance on unmaintained components is validated only when a deliberate defect test on the component fails to produce any vendor remediation signal, not merely when a scanner flags age.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the vendor issues a fix or acknowledges the branch in response to the probe, or if the probe no longer alters the response after an upgrade within the same branch.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
 
 ## False-positive rules (when to reject it)
 
@@ -67,12 +76,21 @@
 
 ## Variants
 
+- A shadow build is a variant where the version banner names a supported release while the shipped binaries or package manifests are older and unpatchable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the manifest and banner agree on the same build, or if the delta between the two is a cosmetic template string that never reaches executable code.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
 - A variant of end-of-life software is a dormant build installed years before support ended, so no single request proves staleness without a version-dated baseline comparison.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the version string is pinned by a fixed test fixture and the live build reports a newer value over the endpoint, or if the vendor documents a long-term support branch that still covers the installed build.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
 - An internet-facing application whose third-party component comes from an abandoned upstream project can never receive a fix for a CVE assigned after the abandonment, because no maintainer exists to accept and ship the patch, so the unpatchable condition is inherited from the dependency and survives every patch-management cycle applied to the application itself.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>
+
+## Defence bypasses
+
+- A registry miss is a bypass variant of end-of-life software: an asset absent from the inventory escapes the patch channel while still serving the unpatchable build.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the host is managed by a different inventory that does run regular patch cycles and the unpatched build is scheduled for decommission before the next window.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
 
 ## Rejected before you report
 
```

## 2026-11-04 02:41 — 21 diff lines
- items: 21 (supported 18), FP rules 6, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 20 items, 17 supported, 6 FP rules, 1 chains
+> evidence: 21 items, 18 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
@@ -82,6 +82,9 @@
 - A variant of end-of-life software is a dormant build installed years before support ended, so no single request proves staleness without a version-dated baseline comparison.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the version string is pinned by a fixed test fixture and the live build reports a newer value over the endpoint, or if the vendor documents a long-term support branch that still covers the installed build.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
+- A variant of end-of-life software is a retired upstream version where the fix was never provided in an upstream release of that version, so only a distribution backport can close it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the vendor did provide a fix in an upstream release of the same version, or if the distribution backported build and the upstream release are byte-identical so the retired label no longer describes the shipped artifact.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
 - An internet-facing application whose third-party component comes from an abandoned upstream project can never receive a fix for a CVE assigned after the abandonment, because no maintainer exists to accept and ship the patch, so the unpatchable condition is inherited from the dependency and survives every patch-management cycle applied to the application itself.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>
```

## 2026-11-04 05:08 — 36 diff lines
- items: 23 (supported 18), FP rules 6, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 21 items, 18 supported, 6 FP rules, 1 chains
+> evidence: 23 items, 18 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
@@ -52,18 +52,18 @@
 - An asset on a release line whose last phase carrying security updates has already ended is unpatchable even while the same product name is still supported, because support end is published per release line and per servicing channel rather than per product, so a non-LTS line or a build past its own end-of-servicing date has no patch path that the product-level date would wrongly suggest still exists.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the vendor's lifecycle documentation shows a single support-end date for the product that applies to every release line and servicing channel regardless of LTS designation or service pack, for example one date and no per-line rows, since that would remove the per-line boundary and make the product-level end date the only unpatchability test.
   - Sources: <https://learn.microsoft.com/en-us/lifecycle/definitions> · <https://www.oracle.com/java/technologies/java-se-support-roadmap.html>
-- An unpatchable end-of-life software release line is proved when the vulnerable build's support boundary is past and the vendor documents no security-fix path for that branch.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not a finding if the vendor's lifecycle page shows the branch still receives security fixes, or if the perceived old version string is a static custom template that is not tied to the shipped build.
-  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
-- End-of-life software exposure is proved when the exact product and version in use is a member of the known-exploited catalog and the catalog entry is reachable through the exposed endpoint.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not a finding if the catalog entry covers an adjoining version, or a different edition of the product, and the documented probe returns the same response on the tested build as on the fixed build.
-  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
+- An end-of-life software test is proven when reliance on unmaintained components prevents fixing known vulnerabilities, because the unmaintained component cannot receive security patches.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the unmaintained component has a current patch for the CVE and the status matches the maintained baseline, so end-of-life did not leave it vulnerable. The distinguishing check is the patch status versus the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
 - Internet-reachable end-of-life software that is unpatchable is proved by combining the lifecycle miss with an unauthenticated probe reaching the vulnerable endpoint.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the unauthenticated probe returns the same status and body as the baseline, or if the endpoint requires an internal credential that the exploited path cannot bypass.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
 
 ## Validation bar (how to prove it)
 
+- A temporary wrapper mitigation for end-of-life software is proven when the wrapper blocks the vulnerable dependency while the upgrade is pending, because the wrapper isolates the unmaintained component.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the wrapper does not block the vulnerable response and it matches the unmitigated baseline, so the mitigation failed. The distinguishing check is the wrapped response versus the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
 - Reliance on unmaintained components is validated only when a deliberate defect test on the component fails to produce any vendor remediation signal, not merely when a scanner flags age.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the vendor issues a fix or acknowledges the branch in response to the probe, or if the probe no longer alters the response after an upgrade within the same branch.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
```

## 2026-11-04 16:26 — 11 diff lines
- items: 26 (supported 18), FP rules 6, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 23 items, 18 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 18 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
```

## 2026-11-05 00:27 — 24 diff lines
- items: 26 (supported 20), FP rules 6, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 26 items, 18 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 20 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
@@ -37,6 +37,12 @@
 
 ## Techniques (what to change)
 
+- 28.96% of KEVs were exploited within 24h of disclosure in 2025; UNC5221 repeatedly exploited successive Ivanti CVEs (2023-46805, 2024-21887, 2025-22457) on devices that could never be patched — EOL turns each new disclosure into immediate initial access with no remediation path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** The installed version is patched for the chained CVE (or the device is removed from the edge before the next disclosure) and an unauthenticated probe no longer reaches the vulnerable endpoint.
+  - Sources: <https://compliancehub.wiki/openeox-cisas-new-standard-for-end-of-life-tracking-is-about-to-transform-compliance/> · <https://www.cisa.gov/sites/default/files/2026-08/cisa-vulnerability-review-fy-2024-2025-508.pdf>
+- Edge-device breaches jumped from 3% (2024) to 22% of all breaches (2025, DBIR); 42.5% of vulnerabilities exploited in 2025 affected EOL devices (VulnCheck, 181 edge vulns, only 23.7% in CISA KEV), with consumer networking = 56% of exploited edge vulns. DIGEST covers generic EOL, not this measured surge / KEV gap.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** The device is on a vendor-supported version with a current patch for the CVE and is not internet-reachable (verified external scan + internal-only routing).
+  - Sources: <https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C04-Infrastructure/C04-03-Edge-Distributed-Security.md> · <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/>
 - Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
```

## 2026-11-05 14:14 — 63 diff lines
- items: 26 (supported 26), FP rules 7, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `infra` · CWE — · OWASP —
-> evidence: 26 items, 20 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 26 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.
@@ -34,18 +34,27 @@
 - The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+- The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the disconnect or no-update instruction is shown to have been issued for a reason other than lifecycle state, for example a temporary withdrawal pending a legal or safety hold that the vendor later reversed with a supported build.
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
 ## Techniques (what to change)
 
 - 28.96% of KEVs were exploited within 24h of disclosure in 2025; UNC5221 repeatedly exploited successive Ivanti CVEs (2023-46805, 2024-21887, 2025-22457) on devices that could never be patched — EOL turns each new disclosure into immediate initial access with no remediation path.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** The installed version is patched for the chained CVE (or the device is removed from the edge before the next disclosure) and an unauthenticated probe no longer reaches the vulnerable endpoint.
   - Sources: <https://compliancehub.wiki/openeox-cisas-new-standard-for-end-of-life-tracking-is-about-to-transform-compliance/> · <https://www.cisa.gov/sites/default/files/2026-08/cisa-vulnerability-review-fy-2024-2025-508.pdf>
+- BOD 26-02 (5 Feb 2026) requires FCEB agencies to inventory EOS edge devices within 3 months, decommission listed EOS devices within 12 months, all EOS edge devices within 18 months, and run continuous lifecycle discovery by 24 months — a citable regulatory deadline, not just "upgrade when possible."  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** The agency inventory shows the device is vendor-supported (not EOS) or has been decommissioned/replaced with a supported device by the deadline and reported to CISA.
+  - Sources: <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/> · <https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices> · <https://www.cisa.gov/news-events/news/cisa-orders-federal-agencies-strengthen-edge-device-security-amid-rising-cyber-threats>
 - Edge-device breaches jumped from 3% (2024) to 22% of all breaches (2025, DBIR); 42.5% of vulnerabilities exploited in 2025 affected EOL devices (VulnCheck, 181 edge vulns, only 23.7% in CISA KEV), with consumer networking = 56% of exploited edge vulns. DIGEST covers generic EOL, not this measured surge / KEV gap.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** The device is on a vendor-supported version with a current patch for the CVE and is not internet-reachable (verified external scan + internal-only routing).
-  - Sources: <https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C04-Infrastructure/C04-03-Edge-Distributed-Security.md> · <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/>
+  - Sources: <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/> · <https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C04-Infrastructure/C04-03-Edge-Distributed-Security.md>
 - Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+- When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.
+  - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts> · <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/>
 - Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the vendor supplies a compensating control that removes the exploited condition without updating the product, for example disabling the affected service or protocol entirely, which would satisfy the guidance without decommissioning the platform.
   - Sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
@@ -61,6 +70,12 @@
 - An end-of-life software test is proven when reliance on unmaintained components prevents fixing known vulnerabilities, because the unmaintained component cannot receive security patches.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the unmaintained component has a current patch for the CVE and the status matches the maintained baseline, so end-of-life did not leave it vulnerable. The distinguishing check is the patch status versus the baseline.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
+- An unpatchable end-of-life software release line is proved when the vulnerable build's support boundary is past and the vendor documents no security-fix path for that branch.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the vendor's lifecycle page shows the branch still receives security fixes, or if the perceived old version string is a static custom template that is not tied to the shipped build.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://endoflife.ai/article-eol-calendar-alerts>
+- End-of-life software exposure is proved when the exact product and version in use is a member of the known-exploited catalog and the catalog entry is reachable through the exposed endpoint.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the catalog entry covers an adjoining version, or a different edition of the product, and the documented probe returns the same response on the tested build as on the fixed build.
+  - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 - Internet-reachable end-of-life software that is unpatchable is proved by combining the lifecycle miss with an unauthenticated probe reaching the vulnerable endpoint.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the unauthenticated probe returns the same status and body as the baseline, or if the endpoint requires an internal credential that the exploited path cannot bypass.
   - Sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
@@ -78,6 +93,9 @@
 
 - An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
+  - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
+- Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
 
 ## Variants
```

## 2026-11-29 04:15 — 11 diff lines
- items: 26 (supported 26), FP rules 7, chains 1, state mature

```diff
--- eol_software@current
+++ eol_software@new
@@ -1,6 +1,8 @@
 ---
 name: eol_software-hunting
 description: Use when hunting End-of-life and unpatchable platform in a infra target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
