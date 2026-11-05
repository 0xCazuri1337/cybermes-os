<!-- GENERATED from db/wks.db — do not edit -->
# End-of-life and unpatchable platform

## Definition

A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.

- **CWE:** None
- **OWASP:** None
- **Surface:** infra

Canonical home for `eol_software`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral movement, and remediation guidance makes each asset's internet exposure an explicit evaluation axis.**

An unpatchable host that is not reachable from the internet is a different finding from one that is. Edge devices sit at the network perimeter, so a single vulnerability on them that has no fix converts directly into an entry point: initial access, lateral movement, operational disruption and data exfiltration. CISA's own remediation language for catalogued exploited vulnerabilities makes the same distinction operationally, placing the burden on the stakeholder to evaluate each asset's internet exposure rather than treating exposure as implicit in the entry.

*Disproof:* Refuted if the same unpatchable device is demonstrated to be unreachable from the public internet, for example by a verified negative result from an external scan of the full port range plus a confirmed internal-only routing path, which would move the finding from this class to an internal exposure record.

**Vendor end of support is the exact moment at which future remediation becomes impossible: after that date every later vulnerability is still disclosed and assigned a CVE, but no fix is ever produced, so the disclosure record grows while the remediation surface stays fixed.**

The defect is not the vulnerability that revealed the product; it is the lifecycle state. On one side of the end-of-life date a fix is a normal vendor deliverable. On the other side the same vulnerability class produces disclosure without remedy, permanently and predictably. A finding raised against such a product is therefore valid even if the specific CVE tests clean: the unpatchability is the reportable condition, not the exploitability of the sample.

*Disproof:* Refuted when the vendor resumes security support for the affected version line, or publishes a backported fix for a post-end-of-life CVE, which would show the end-of-support date did not in fact close the remediation path.

## Attack Surface

Surface: **infra**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**An internet-facing host past its product's end-of-support date keeps completing TLS handshakes on the certificate it already holds for exactly as long as that certificate's Not After date allows, because holding a certificate valid past expiry requires someone to re-issue it and nobody does that once the vendor has stopped supporting the product, so a successful handshake proves reachability and says nothing about whether a patch path exists.**

Read the leaf certificate's validity dates off the target and compare Not After with the vendor's end-of-support date. The mechanism is that certificate validity is bounded by an explicit date pair: the CA baseline requirements define the validity period as the period from notBefore through notAfter inclusive and define the expiry date as the Not After value that closes it, so a publicly trusted certificate cannot be issued with an open-ended lifetime and the window an unmaintained host can serve in is fixed at issuance, independently of the product's support state. Keeping that window open is an action somebody must take, which is why an asset past end of support eventually stops validating. Concretely: probe the host, capture the served chain, record notBefore and notAfter for the leaf, and note the product version the certificate is fronting. If notAfter is still in the future the host is inside its own validity window and no vendor action is required for it to keep answering; if notAfter has passed, validation fails and the asset is offline whatever the remediation record claims. A leaf whose notBefore is later than the end-of-support date is the one observation that shows an external party is still maintaining the host, and that observation must be resolved before the asset is filed as unpatchable.

*Disproof:* Refuted when the served leaf certificate's notBefore is later than the product's end-of-support date and re-issuance is attributable to an identified party that is demonstrably still shipping signed updates to the host, since that establishes a live remediation path and shows the certificate dates cannot separate maintained assets from abandoned ones.

**The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.**

A version string alone cannot tell a hunter whether a product is unpatchable, and routine vulnerability scanners do not raise the condition: end-of-life dates do not trigger a scanner alert, do not open a ticket and do not appear on a sprint board. The observable that does distinguish the condition is a statement in the authoritative entry that no update exists, because the remediation text itself is the lifecycle assertion. Reading that text is the cheap triage step that separates this finding from ordinary version disclosure.

*Disproof:* Refuted if the disconnect or no-update instruction is shown to have been issued for a reason other than lifecycle state, for example a temporary withdrawal pending a legal or safety hold that the vendor later reversed with a supported build.

**The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.**

Proving unpatchability per asset requires a lifecycle answer from the vendor of the exact device, and that is where the determination has to be made. Government does maintain lists of unsupported edge hardware internally, but they are not published, which means a hunter cannot cite a list and must instead resolve support status from vendor lifecycle documentation. Versions are also declared end of life years ahead, so the date is public and dated rather than inferred from age.

*Disproof:* Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.

## Exploitation

**Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.**

Remediation guidance for catalogued exploited vulnerabilities carries an explicit branch for the case where mitigation does not exist: the instruction is to discontinue use of the product. The same shape appears in the operational directive for unsupported edge hardware, which pairs an immediate update-to-supported requirement with a dated decommission requirement and an inventory step in between. The hunter's action is unchanged by these schedules: the exposure is removed, so there is no patch to wait for.

*Disproof:* Refuted if the vendor supplies a compensating control that removes the exploited condition without updating the product, for example disabling the affected service or protocol entirely, which would satisfy the guidance without decommissioning the platform.

**When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.**

CISA's KEV catalog carries entries whose remediation text is not a patch instruction but a disconnection instruction, because the affected product is past end of life and no fix is coming. The catalog therefore functions as a machine-readable list of unpatchable exposures: a hunter matching a target's product and version against a KEV row whose action is 'disconnect' has found a defect that no future update can remediate, only migration can. Remediation is migration, not patching.

*Disproof:* Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.

**Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.**

CISA files 'use of unsupported (or end-of-life) software' in its catalog of Bad Practices alongside default passwords and single-factor administrative access, calling it dangerous and, for internet-accessible technology, especially egregious. The operational half of the same observation is that nation-state-linked actors are already exploiting these devices in the wild, so an unpatchable edge box is an occupied position rather than a latent one.

*Disproof:* Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.

**Edge-device breaches jumped from 3% (2024) to 22% of all breaches (2025, DBIR); 42.5% of vulnerabilities exploited in 2025 affected EOL devices (VulnCheck, 181 edge vulns, only 23.7% in CISA KEV), with consumer networking = 56% of exploited edge vulns. DIGEST covers generic EOL, not this measured surge / KEV gap.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: EO-1 Edge-device exploitation surge on EOL platforms (2025)

*Disproof:* ** The device is on a vendor-supported version with a current patch for the CVE and is not internet-reachable (verified external scan + internal-only routing).

**BOD 26-02 (5 Feb 2026) requires FCEB agencies to inventory EOS edge devices within 3 months, decommission listed EOS devices within 12 months, all EOS edge devices within 18 months, and run continuous lifecycle discovery by 24 months — a citable regulatory deadline, not just "upgrade when possible."**

2026 web-improve research (A2A/OpenCode cross-checked). Title: EO-2 CISA BOD 26-02 mandated decommission timeline (2026)

*Disproof:* ** The agency inventory shows the device is vendor-supported (not EOS) or has been decommissioned/replaced with a supported device by the deadline and reported to CISA.

**28.96% of KEVs were exploited within 24h of disclosure in 2025; UNC5221 repeatedly exploited successive Ivanti CVEs (2023-46805, 2024-21887, 2025-22457) on devices that could never be patched — EOL turns each new disclosure into immediate initial access with no remediation path.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: EO-3 Same-day / zero-day chaining on unpatchable edge (2025-2026)

*Disproof:* ** The installed version is patched for the chained CVE (or the device is removed from the edge before the next disclosure) and an unauthenticated probe no longer reaches the vulnerable endpoint.

## Variations

**A registry miss is a bypass variant of end-of-life software: an asset absent from the inventory escapes the patch channel while still serving the unpatchable build.**

Enumerate the network's disclosed builds (banner responses across hosts) and compare each against the inventory's recorded patch state. If a host serving an unsupported build is missing from the patch inventory, the bypass variant is proved: the asset never receives even the upgrade offer for its branch. Verify the bypass by checking that the same host is also absent from the vulnerability-scan result set for the same period.

*Disproof:* Not a finding if the host is managed by a different inventory that does run regular patch cycles and the unpatched build is scheduled for decommission before the next window.

**An internet-facing application whose third-party component comes from an abandoned upstream project can never receive a fix for a CVE assigned after the abandonment, because no maintainer exists to accept and ship the patch, so the unpatchable condition is inherited from the dependency and survives every patch-management cycle applied to the application itself.**

Resolve every third-party component in the stack back to its upstream project and check whether that project still maintains it before treating the host as patchable. The mechanism is the absence of a maintainer, not the age of the code: CWE-1104 records that a product relying on components which are not actively supported or maintained by the original developer makes it difficult or impossible to fix significant bugs and vulnerabilities, and its own observed examples are components that reached end-of-life years before the CVE was assigned to the product that shipped them. On a reachable surface the check is concrete: for each component, find the upstream repository or distribution channel, probe its release history, compare the last release or commit date against the CVE's publication date, and record whether anything was published afterwards. Where nothing has been released since the CVE, the only remediation is replacement or a maintained fork, and OWASP's guidance for that case is a virtual patch that monitors or detects the issue rather than a vendor update that will never exist. The differential is the component's own upstream activity against the host application's own patch cadence: an application can be fully patched while shipping a dependency no one maintains.

*Disproof:* Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.

**A variant of end-of-life software is a dormant build installed years before support ended, so no single request proves staleness without a version-dated baseline comparison.**

Capture the build's version disclosure (banner, headers, package metadata) and compare it against the vendor's release timeline at three points: first release, last fixed release on the branch, and the support-boundary date. If the installed build matches a release that predates the boundary by a wide margin and no newer build honors the same configuration, the dormant variant is proved. Re-verify by requesting the exposed endpoint and confirming the build disclosure is unchanged.

*Disproof:* Not a finding if the version string is pinned by a fixed test fixture and the live build reports a newer value over the endpoint, or if the vendor documents a long-term support branch that still covers the installed build.

**A variant of end-of-life software is a retired upstream version where the fix was never provided in an upstream release of that version, so only a distribution backport can close it.**

Record the upstream version retirement from the vendor lifecycle page and compare it against the distribution advisory for the same version. If the advisory states the fix was not provided in an upstream release of the retired version and instead backported it to the shipped build, the variant is proved. Verify the build is live by requesting the exposed endpoint and comparing its version disclosure and response against the documented vulnerable baseline for that version.

*Disproof:* Not a finding if the vendor did provide a fix in an upstream release of the same version, or if the distribution backported build and the upstream release are byte-identical so the retired label no longer describes the shipped artifact.

**A shadow build is a variant where the version banner names a supported release while the shipped binaries or package manifests are older and unpatchable.**

Compare the banner-disclosed version against the package manifest and asset checksums fetched over the wire (for example file metadata, changelog, or embedded version comments). If the banner reports a supported release but the served artifacts match an older unpatched build, the shadow variant is proved. Then send the documented probe for the older build's vulnerability and compare the response against the newer banner's fixed baseline.

*Disproof:* Not a finding if the manifest and banner agree on the same build, or if the delta between the two is a cosmetic template string that never reaches executable code.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.eol_software.auto.01` — eol_software: observe, exercise, confirm (goal: `Establish, exercise and confirm a eol_software condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral...

Adjacent behaviour that produces the same observable result: The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or...

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.**

Age alone is not a defect and must not be filed as one. The falsifiable test is lifecycle state: does this product still receive security fixes from its vendor, and has the vendor published an end of life announcement covering it. A dated end-of-life announcement plus the absence of security fixes is what makes the finding, and it is also what an assessor checks, which is why an annual review to confirm continued vendor security fixes is a control requirement rather than a formality. Without that vendor-side fact, a version banner is only an age observation.

*Disproof:* Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
**Hypothesis:** An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.
- Invalidated by: Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
- **Rejection rule:** An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.

**Hypothesis:** A version string in a banner proves the software is end-of-life
- Invalidated by: the banner version was listed as supported and the vendor published a current patch for it, so the banner alone did not establish end-of-life status
- **Rejection rule:** a banner version is not an end-of-life finding until it is matched against the vendor support lifecycle and shown to be unsupported

**Hypothesis:** An old-looking error page proves an unpatched server
- Invalidated by: the error page carried a generic template with no version and the normal request reported a current version, so the error page proved nothing about patch state
- **Rejection rule:** an error page is not a version oracle; require a version signal that agrees across a normal request and is shown unsupported by the vendor lifecycle

**Hypothesis:** A missing security header proves the server software is outdated
- Invalidated by: the current deployment also omitted the header by configuration, so the absence was a configuration choice and not a software age signal
- **Rejection rule:** a missing header is configuration, not software age; end-of-life requires a version-to-lifecycle match, not a hardening checklist

**Hypothesis:** A self-signed certificate proves the service software is unmaintained
- Invalidated by: the vendor documented self-signed certificates for this deployment mode and the software version was current, so the certificate proved deployment style not age
- **Rejection rule:** a certificate type is not a software lifecycle signal; require an unsupported version matched to the vendor published support window

## Validation

**A temporary wrapper mitigation for end-of-life software is proven when the wrapper blocks the vulnerable dependency while the upgrade is pending, because the wrapper isolates the unmaintained component.**

Test procedure: record the vulnerable dependency response as the baseline, then apply the wrapper and compare the response against the baseline and against a patched dependency as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A blocked response under the wrapper that matches the patched control proves the mitigation worked temporarily.

*Disproof:* Refuted when the wrapper does not block the vulnerable response and it matches the unmitigated baseline, so the mitigation failed. The distinguishing check is the wrapped response versus the baseline.

**Reliance on unmaintained components is validated only when a deliberate defect test on the component fails to produce any vendor remediation signal, not merely when a scanner flags age.**

Establish a baseline by recording the component's build and support state, then apply a deliberate defect probe (the described payload from the related advisory) and compare the endpoint, status code, and body against the unperturbed baseline. If the probe succeeds and no remediation channel responds (no fixed build, no backport, no acknowledgment that names the branch), the unmaintained state is validated. Re-run the paired probe after mitigation to confirm the state closes.

*Disproof:* Not a finding if the vendor issues a fix or acknowledges the branch in response to the probe, or if the probe no longer alters the response after an upgrade within the same branch.

**An asset on a release line whose last phase carrying security updates has already ended is unpatchable even while the same product name is still supported, because support end is published per release line and per servicing channel rather than per product, so a non-LTS line or a build past its own end-of-servicing date has no patch path that the product-level date would wrongly suggest still exists.**

Resolve support state against the exact release line the asset reports, never against the product family name. Microsoft's own lifecycle definitions separate the point at which a specific version, feature update or servicing channel stops receiving quality OR security updates from the product's end of support, and its fixed policy keeps security updates flowing through a dated Extended Support phase, so a build that has passed its own servicing date stops receiving fixes while the product it belongs to is still supported. Oracle publishes the same per-line split for Java SE: the support roadmap gives every line its own Premier, Extended and Sustaining columns, and marks Extended Support 'Not Available' for the non-LTS feature lines while the LTS lines carry dated extended windows. Test on the target: probe the reported product, version and build string, look up that exact line in the vendor's own roadmap rather than the product entry, and verify whether any dated security-update window remains for it after the CVE's disclosure date. Where the row shows no extended or sustaining window, no fix will ever be issued for that asset no matter what the product-level support statement says. The differential that decides the case is the target's line against the vendor's per-line row, not the product name against a single end-of-support date.

*Disproof:* Refuted when the vendor's lifecycle documentation shows a single support-end date for the product that applies to every release line and servicing channel regardless of LTS designation or service pack, for example one date and no per-line rows, since that would remove the per-line boundary and make the product-level end date the only unpatchability test.

**An end-of-life software test is proven when reliance on unmaintained components prevents fixing known vulnerabilities, because the unmaintained component cannot receive security patches.**

Test procedure: record the vulnerability status for a maintained component as the baseline, then check the unmaintained component for a known CVE and compare the patch status against the baseline and against a patched version as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A known vulnerability with no available patch on the unmaintained component proves end-of-life exposure.

*Disproof:* Refuted when the unmaintained component has a current patch for the CVE and the status matches the maintained baseline, so end-of-life did not leave it vulnerable. The distinguishing check is the patch status versus the baseline.

**A component that reached end-of-life years earlier is proved unpatchable when the installed build carries multiple published vulnerabilities and the vendor documents no remediation.**

List every published vulnerability that names the disclosed component and version, then compare each entry's fixed version against the asset's build. If the installed build sits below every fix and the vendor's own advisory offers no newer build for that branch, the unpatchable state is proved. Verify the component is live by requesting the disclosed endpoint and comparing its response header and body against the documented vulnerable behavior.

*Disproof:* Not a finding if the published vulnerabilities name previous builds below the installed one, or if the reached end-of-life milestone is cosmetic and the security-fix branch for the installed build remains open.

**End-of-life software exposure is proved when the exact product and version in use is a member of the known-exploited catalog and the catalog entry is reachable through the exposed endpoint.**

Look up the bannered product and version in the catalog and compare the entry's vendor, product, and vulnerability description against the asset's disclosed build. Then confirm exploitability by sending the documented probe request to the endpoint and comparing the response status and body against a patched-version baseline. If the catalog entry and the probe both match the live asset, the end-of-life software finding is proved end to end, not assumed from a version string alone.

*Disproof:* Not a finding if the catalog entry covers an adjoining version, or a different edition of the product, and the documented probe returns the same response on the tested build as on the fixed build.

**Internet-reachable end-of-life software that is unpatchable is proved by combining the lifecycle miss with an unauthenticated probe reaching the vulnerable endpoint.**

First record the support-boundary miss (build past its fix window), then send an unauthenticated request that carries the documented exploit probe and compare its status code and body against the same request without the probe payload. If the probe changes the response in the documented vulnerable direction, the asset is both unpatchable and reachable. Hash the evidence by saving the raw request, the raw response, and the lifecycle page that names the branch as unsupported.

*Disproof:* Not a finding if the unauthenticated probe returns the same status and body as the baseline, or if the endpoint requires an internal credential that the exploited path cannot bypass.

**An unpatchable end-of-life software release line is proved when the vulnerable build's support boundary is past and the vendor documents no security-fix path for that branch.**

Compare the asset's exact build and release branch against the vendor lifecycle page: record the last release date and the documented end of the security-update window in the response headers, login banner, and package metadata. If the build sits on a branch whose security updates ended and the vendor offers only an upgrade to a different branch, the test is proved. Then verify the build is actually reachable by sending a request to the exposed endpoint and comparing its version disclosure against the vendor list.

*Disproof:* Not a finding if the vendor's lifecycle page shows the branch still receives security fixes, or if the perceived old version string is a static custom template that is not tied to the shipped build.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **access.redhat.com** (vendor_docs)
  - <https://access.redhat.com/security/updates/backporting>
- **cabforum.org** (docs)
  - <https://cabforum.org/working-groups/server/baseline-requirements/requirements/>
- **cheatsheetseries.owasp.org** (cheatsheet)
  - <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html>
  - <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
- **cisa.gov** (taxonomy)
  - <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
  - <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print>
- **compliancehub.wiki** (research)
  - <https://compliancehub.wiki/openeox-cisas-new-standard-for-end-of-life-tracking-is-about-to-transform-compliance/>
- **cwe.mitre.org** (taxonomy)
  - <https://cwe.mitre.org/data/definitions/1104.html>
- **endoflife.ai** (docs)
  - <https://endoflife.ai/article-eol-calendar-alerts>
- **federalnewsnetwork.com** (docs)
  - <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **github.com** (research)
  - <https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C04-Infrastructure/C04-03-Edge-Distributed-Security.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/lifecycle/definitions>
- **oracle.com** (docs)
  - <https://www.oracle.com/java/technologies/java-se-support-roadmap.html>
- **owasp.org** (taxonomy)
  - <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>
- **www.cisa.gov** (research)
  - <https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices>
  - <https://www.cisa.gov/news-events/news/cisa-orders-federal-agencies-strengthen-edge-device-security-amid-rising-cyber-threats>
  - <https://www.cisa.gov/sites/default/files/2026-08/cisa-vulnerability-review-fy-2024-2025-508.pdf>
- **www.cybersecuritydive.com** (docs)
  - <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
