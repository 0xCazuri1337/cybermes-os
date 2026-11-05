# Methodology — End-of-life and unpatchable platform

> Derived from 26 verified items. Regenerate with `python -m wks.methodgen --class eol_software --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral movement, and remediation guidance makes each asset's internet exposure an explicit evaluation axis.**

An unpatchable host that is not reachable from the internet is a different finding from one that is. Edge devices sit at the network perimeter, so a single vulnerability on them that has no fix converts directly into an entry point: initial access, lateral movement, operational disruption and data exfiltration. CISA's own remediation language for catalogued exploited vulnerabilities makes the same distinction operationally, placing the burden on the stakeholder to evaluate each asset's internet exposure rather than treating exposure as implicit in the entry.

- *Disproof:* Refuted if the same unpatchable device is demonstrated to be unreachable from the public internet, for example by a verified negative result from an external scan of the full port range plus a confirmed internal-only routing path, which would move the finding from this class to an internal exposure record.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

**Vendor end of support is the exact moment at which future remediation becomes impossible: after that date every later vulnerability is still disclosed and assigned a CVE, but no fix is ever produced, so the disclosure record grows while the remediation surface stays fixed.**

The defect is not the vulnerability that revealed the product; it is the lifecycle state. On one side of the end-of-life date a fix is a normal vendor deliverable. On the other side the same vulnerability class produces disclosure without remedy, permanently and predictably. A finding raised against such a product is therefore valid even if the specific CVE tests clean: the unpatchability is the reportable condition, not the exploitability of the sample.

- *Disproof:* Refuted when the vendor resumes security support for the affected version line, or publishes a backported fix for a post-end-of-life CVE, which would show the end-of-support date did not in fact close the remediation path.
- *Evidence:* high_confidence — [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**An internet-facing host past its product's end-of-support date keeps completing TLS handshakes on the certificate it already holds for exactly as long as that certificate's Not After date allows, because holding a certificate valid past expiry requires someone to re-issue it and nobody does that once the vendor has stopped supporting the product, so a successful handshake proves reachability and says nothing about whether a patch path exists.**

Read the leaf certificate's validity dates off the target and compare Not After with the vendor's end-of-support date. The mechanism is that certificate validity is bounded by an explicit date pair: the CA baseline requirements define the validity period as the period from notBefore through notAfter inclusive and define the expiry date as the Not After value that closes it, so a publicly trusted certificate cannot be issued with an open-ended lifetime and the window an unmaintained host can serve in is fixed at issuance, independently of the product's support state. Keeping that window open is an action somebody must take, which is why an asset past end of support eventually stops validating. Concretely: probe the host, capture the served chain, record notBefore and notAfter for the leaf, and note the product version the certificate is fronting. If notAfter is still in the future the host is inside its own validity window and no vendor action is required for it to keep answering; if notAfter has passed, validation fails and the asset is offline whatever the remediation record claims. A leaf whose notBefore is later than the end-of-support date is the one observation that shows an external party is still maintaining the host, and that observation must be resolved before the asset is filed as unpatchable.

- *Disproof:* Refuted when the served leaf certificate's notBefore is later than the product's end-of-support date and re-issuance is attributable to an identified party that is demonstrably still shipping signed updates to the host, since that establishes a live remediation path and shows the certificate dates cannot separate maintained assets from abandoned ones.
- *Evidence:* high_confidence — [cabforum.org](https://cabforum.org/working-groups/server/baseline-requirements/requirements/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)

**The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.**

A version string alone cannot tell a hunter whether a product is unpatchable, and routine vulnerability scanners do not raise the condition: end-of-life dates do not trigger a scanner alert, do not open a ticket and do not appear on a sprint board. The observable that does distinguish the condition is a statement in the authoritative entry that no update exists, because the remediation text itself is the lifecycle assertion. Reading that text is the cheap triage step that separates this finding from ordinary version disclosure.

- *Disproof:* Refuted if the disconnect or no-update instruction is shown to have been issued for a reason other than lifecycle state, for example a temporary withdrawal pending a legal or safety hold that the vendor later reversed with a supported build.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print); [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

**The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.**

Proving unpatchability per asset requires a lifecycle answer from the vendor of the exact device, and that is where the determination has to be made. Government does maintain lists of unsupported edge hardware internally, but they are not published, which means a hunter cannot cite a list and must instead resolve support status from vendor lifecycle documentation. Versions are also declared end of life years ahead, so the date is public and dated rather than inferred from age.

- *Disproof:* Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
- *Evidence:* high_confidence — [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.**

CISA's KEV catalog carries entries whose remediation text is not a patch instruction but a disconnection instruction, because the affected product is past end of life and no fix is coming. The catalog therefore functions as a machine-readable list of unpatchable exposures: a hunter matching a target's product and version against a KEV row whose action is 'disconnect' has found a defect that no future update can remediate, only migration can. Remediation is migration, not patching.

- *Disproof:* Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print); [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [www.cybersecuritydive.com](https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/)

**Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.**

CISA files 'use of unsupported (or end-of-life) software' in its catalog of Bad Practices alongside default passwords and single-factor administrative access, calling it dangerous and, for internet-accessible technology, especially egregious. The operational half of the same observation is that nation-state-linked actors are already exploiting these devices in the wild, so an unpatchable edge box is an occupied position rather than a latent one.

- *Disproof:* Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
- *Evidence:* high_confidence — [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

**Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.**

Remediation guidance for catalogued exploited vulnerabilities carries an explicit branch for the case where mitigation does not exist: the instruction is to discontinue use of the product. The same shape appears in the operational directive for unsupported edge hardware, which pairs an immediate update-to-supported requirement with a dated decommission requirement and an inventory step in between. The hunter's action is unchanged by these schedules: the exposure is removed, so there is no patch to wait for.

- *Disproof:* Refuted if the vendor supplies a compensating control that removes the exploited condition without updating the product, for example disabling the affected service or protocol entirely, which would satisfy the guidance without decommissioning the platform.
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

**BOD 26-02 (5 Feb 2026) requires FCEB agencies to inventory EOS edge devices within 3 months, decommission listed EOS devices within 12 months, all EOS edge devices within 18 months, and run continuous lifecycle discovery by 24 months — a citable regulatory deadline, not just "upgrade when possible."**

2026 web-improve research (A2A/OpenCode cross-checked). Title: EO-2 CISA BOD 26-02 mandated decommission timeline (2026)

- *Disproof:* ** The agency inventory shows the device is vendor-supported (not EOS) or has been decommissioned/replaced with a supported device by the deadline and reported to CISA.
- *Evidence:* high_confidence — [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/); [www.cisa.gov](https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices)

**Edge-device breaches jumped from 3% (2024) to 22% of all breaches (2025, DBIR); 42.5% of vulnerabilities exploited in 2025 affected EOL devices (VulnCheck, 181 edge vulns, only 23.7% in CISA KEV), with consumer networking = 56% of exploited edge vulns. DIGEST covers generic EOL, not this measured surge / KEV gap.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: EO-1 Edge-device exploitation surge on EOL platforms (2025)

- *Disproof:* ** The device is on a vendor-supported version with a current patch for the CVE and is not internet-reachable (verified external scan + internal-only routing).
- *Evidence:* high_confidence — [github.com](https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C04-Infrastructure/C04-03-Edge-Distributed-Security.md); [www.cybersecuritydive.com](https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/)

**28.96% of KEVs were exploited within 24h of disclosure in 2025; UNC5221 repeatedly exploited successive Ivanti CVEs (2023-46805, 2024-21887, 2025-22457) on devices that could never be patched — EOL turns each new disclosure into immediate initial access with no remediation path.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: EO-3 Same-day / zero-day chaining on unpatchable edge (2025-2026)

- *Disproof:* ** The installed version is patched for the chained CVE (or the device is removed from the edge before the next disclosure) and an unauthenticated probe no longer reaches the vulnerable endpoint.
- *Evidence:* supported — [compliancehub.wiki](https://compliancehub.wiki/openeox-cisas-new-standard-for-end-of-life-tracking-is-about-to-transform-compliance/); [www.cisa.gov](https://www.cisa.gov/sites/default/files/2026-08/cisa-vulnerability-review-fy-2024-2025-508.pdf)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A temporary wrapper mitigation for end-of-life software is proven when the wrapper blocks the vulnerable dependency while the upgrade is pending, because the wrapper isolates the unmaintained component.**

Test procedure: record the vulnerable dependency response as the baseline, then apply the wrapper and compare the response against the baseline and against a patched dependency as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A blocked response under the wrapper that matches the patched control proves the mitigation worked temporarily.

- *Disproof:* Refuted when the wrapper does not block the vulnerable response and it matches the unmitigated baseline, so the mitigation failed. The distinguishing check is the wrapped response versus the baseline.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/1104.html)

**Reliance on unmaintained components is validated only when a deliberate defect test on the component fails to produce any vendor remediation signal, not merely when a scanner flags age.**

Establish a baseline by recording the component's build and support state, then apply a deliberate defect probe (the described payload from the related advisory) and compare the endpoint, status code, and body against the unperturbed baseline. If the probe succeeds and no remediation channel responds (no fixed build, no backport, no acknowledgment that names the branch), the unmaintained state is validated. Re-run the paired probe after mitigation to confirm the state closes.

- *Disproof:* Not a finding if the vendor issues a fix or acknowledges the branch in response to the probe, or if the probe no longer alters the response after an upgrade within the same branch.
- *Evidence:* high_confidence — [access.redhat.com](https://access.redhat.com/security/updates/backporting); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/1104.html)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral...

Adjacent behaviour that produces the same observable result: The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or...

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

**An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.**

Age alone is not a defect and must not be filed as one. The falsifiable test is lifecycle state: does this product still receive security fixes from its vendor, and has the vendor published an end of life announcement covering it. A dated end-of-life announcement plus the absence of security fixes is what makes the finding, and it is also what an assessor checks, which is why an annual review to confirm continued vendor security fixes is a control requirement rather than a formality. Without that vendor-side fact, a version banner is only an age observation.

- *Disproof:* Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
- *Evidence:* high_confidence — [endoflife.ai](https://endoflife.ai/article-eol-calendar-alerts); [federalnewsnetwork.com](https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/)

## 6. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**A registry miss is a bypass variant of end-of-life software: an asset absent from the inventory escapes the patch channel while still serving the unpatchable build.**

Enumerate the network's disclosed builds (banner responses across hosts) and compare each against the inventory's recorded patch state. If a host serving an unsupported build is missing from the patch inventory, the bypass variant is proved: the asset never receives even the upgrade offer for its branch. Verify the bypass by checking that the same host is also absent from the vulnerability-scan result set for the same period.

- *Disproof:* Not a finding if the host is managed by a different inventory that does run regular patch cycles and the unpatched build is scheduled for decommission before the next window.
- *Evidence:* high_confidence — [access.redhat.com](https://access.redhat.com/security/updates/backporting); [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); [cwe.mitre.org](https://cwe.mitre.org/data/definitions/1104.html)

## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
