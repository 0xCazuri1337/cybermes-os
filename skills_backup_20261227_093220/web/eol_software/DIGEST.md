<!-- GENERATED from db/wks.db — do not edit -->
# End-of-life and unpatchable platform

> surface: `infra` · CWE: — · OWASP: —
> maturity: **mature** — 26 items, 26 supported, 7 FP rules, 1 chains

A platform or version past end of life that receives no fixes, on an internet-reachable surface. Distinct from version disclosure: the defect is that no future fix is possible.

## Prerequisite

- **Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral movement, and remediation guidance makes each asset's internet exposure an explicit evaluation axis.**  
  `high_confidence` · score 0.85 · disproved by: Refuted if the same unpatchable device is demonstrated to be unreachable from the public internet, for example by a verified negative result from an external scan of the full port range plus a confirmed internal-only routing path, which would move the finding from this class to an internal exposure record.
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **Vendor end of support is the exact moment at which future remediation becomes impossible: after that date every later vulnerability is still disclosed and assigned a CVE, but no fix is ever produced, so the disclosure record grows while the remediation surface stays fixed.**  
  `high_confidence` · score 0.784 · disproved by: Refuted when the vendor resumes security support for the affected version line, or publishes a backported fix for a post-end-of-life CVE, which would show the end-of-support date did not in fact close the remediation path.
  sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>

## Signal

- **An internet-facing host past its product's end-of-support date keeps completing TLS handshakes on the certificate it already holds for exactly as long as that certificate's Not After date allows, because holding a certificate valid past expiry requires someone to re-issue it and nobody does that once the vendor has stopped supporting the product, so a successful handshake proves reachability and says nothing about whether a patch path exists.**  
  `high_confidence` · score 0.8665 · disproved by: Refuted when the served leaf certificate's notBefore is later than the product's end-of-support date and re-issuance is attributable to an identified party that is demonstrably still shipping signed updates to the host, since that establishes a live remediation path and shows the certificate dates cannot separate maintained assets from abandoned ones.
  sources: <https://cabforum.org/working-groups/server/baseline-requirements/requirements/> · <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html>
- **The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or a long gap since release.**  
  `high_confidence` · score 0.866 · disproved by: Refuted if the disconnect or no-update instruction is shown to have been issued for a reason other than lifecycle state, for example a temporary withdrawal pending a legal or safety hold that the vendor later reversed with a supported build.
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **The authoritative signal for whether a product is unpatchable is the vendor's own support lifecycle statement for that specific model and version, and it is not obtainable from any published government list of unsupported devices.**  
  `high_confidence` · score 0.784 · disproved by: Refuted if a published, authoritative list of end-of-service devices with per-model support status becomes available from a government publisher, since that would displace the per-vendor lifecycle lookup as the primary determination path.
  sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>

## Technique

- **When a known-exploited vulnerability lands on a product that is already past its end-of-life date, the required action is disconnect or replacement, because the vendor will never ship a fix and the entry has no patch path at all.**  
  `high_confidence` · score 0.866 · disproved by: Refuted when the vendor's own security advisory for the same CVE publishes a fixed build that is still downloadable and supported, or when CISA later replaces the disconnect action on that KEV row with an 'apply update' action, which would show a patch path existed after all.
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog-print> · <https://endoflife.ai/article-eol-calendar-alerts> · <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/>
- **Use of unsupported or end-of-life software is filed as a dangerous practice rather than a routine hygiene gap, and the observed exploitation of such devices is by state-linked actors who target them precisely because no vendor updates arrive.**  
  `high_confidence` · score 0.82 · disproved by: Refuted if the named device class is shown to still receive vendor firmware or security patches under a paid or contractual support arrangement, or if a government attestation attributes exploitation of that exact device class to a commodity crimeware operator with no state linkage, which would weaken the severity without refuting the practice classification.
  sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **Where mitigations are unavailable, the mandated action for an unpatchable product is to discontinue or decommission it on a fixed deadline, so an unpatchable exposure is closed by removal from the network rather than by any future patch.**  
  `high_confidence` · score 0.814 · disproved by: Refuted if the vendor supplies a compensating control that removes the exploited condition without updating the product, for example disabling the affected service or protocol entirely, which would satisfy the guidance without decommissioning the platform.
  sources: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **BOD 26-02 (5 Feb 2026) requires FCEB agencies to inventory EOS edge devices within 3 months, decommission listed EOS devices within 12 months, all EOS edge devices within 18 months, and run continuous lifecycle discovery by 24 months — a citable regulatory deadline, not just "upgrade when possible."**  
  `high_confidence` · score 0.7785 · disproved by: ** The agency inventory shows the device is vendor-supported (not EOS) or has been decommissioned/replaced with a supported device by the deadline and reported to CISA.
  sources: <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/> · <https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices> · <https://www.cisa.gov/news-events/news/cisa-orders-federal-agencies-strengthen-edge-device-security-amid-rising-cyber-threats>
- **Edge-device breaches jumped from 3% (2024) to 22% of all breaches (2025, DBIR); 42.5% of vulnerabilities exploited in 2025 affected EOL devices (VulnCheck, 181 edge vulns, only 23.7% in CISA KEV), with consumer networking = 56% of exploited edge vulns. DIGEST covers generic EOL, not this measured surge / KEV gap.**  
  `high_confidence` · score 0.7625 · disproved by: ** The device is on a vendor-supported version with a current patch for the CVE and is not internet-reachable (verified external scan + internal-only routing).
  sources: <https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/> · <https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C04-Infrastructure/C04-03-Edge-Distributed-Security.md>
- **28.96% of KEVs were exploited within 24h of disclosure in 2025; UNC5221 repeatedly exploited successive Ivanti CVEs (2023-46805, 2024-21887, 2025-22457) on devices that could never be patched — EOL turns each new disclosure into immediate initial access with no remediation path.**  
  `supported` · score 0.7125 · disproved by: ** The installed version is patched for the chained CVE (or the device is removed from the edge before the next disclosure) and an unauthenticated probe no longer reaches the vulnerable endpoint.
  sources: <https://compliancehub.wiki/openeox-cisas-new-standard-for-end-of-life-tracking-is-about-to-transform-compliance/> · <https://www.cisa.gov/sites/default/files/2026-08/cisa-vulnerability-review-fy-2024-2025-508.pdf>

## Test

- **End-of-life software exposure is proved when the exact product and version in use is a member of the known-exploited catalog and the catalog entry is reachable through the exposed endpoint.**  
  `high_confidence` · score 0.976 · disproved by: Not a finding if the catalog entry covers an adjoining version, or a different edition of the product, and the documented probe returns the same response on the tested build as on the fixed build.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **An unpatchable end-of-life software release line is proved when the vulnerable build's support boundary is past and the vendor documents no security-fix path for that branch.**  
  `high_confidence` · score 0.976 · disproved by: Not a finding if the vendor's lifecycle page shows the branch still receives security fixes, or if the perceived old version string is a static custom template that is not tied to the shipped build.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://endoflife.ai/article-eol-calendar-alerts>
- **Internet-reachable end-of-life software that is unpatchable is proved by combining the lifecycle miss with an unauthenticated probe reaching the vulnerable endpoint.**  
  `high_confidence` · score 0.96 · disproved by: Not a finding if the unauthenticated probe returns the same status and body as the baseline, or if the endpoint requires an internal credential that the exploited path cannot bypass.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>
- **An end-of-life software test is proven when reliance on unmaintained components prevents fixing known vulnerabilities, because the unmaintained component cannot receive security patches.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the unmaintained component has a current patch for the CVE and the status matches the maintained baseline, so end-of-life did not leave it vulnerable. The distinguishing check is the patch status versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
- **A component that reached end-of-life years earlier is proved unpatchable when the installed build carries multiple published vulnerabilities and the vendor documents no remediation.**  
  `high_confidence` · score 0.916 · disproved by: Not a finding if the published vulnerabilities name previous builds below the installed one, or if the reached end-of-life milestone is cosmetic and the security-fix branch for the installed build remains open.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- **An asset on a release line whose last phase carrying security updates has already ended is unpatchable even while the same product name is still supported, because support end is published per release line and per servicing channel rather than per product, so a non-LTS line or a build past its own end-of-servicing date has no patch path that the product-level date would wrongly suggest still exists.**  
  `high_confidence` · score 0.8665 · disproved by: Refuted when the vendor's lifecycle documentation shows a single support-end date for the product that applies to every release line and servicing channel regardless of LTS designation or service pack, for example one date and no per-line rows, since that would remove the per-line boundary and make the product-level end date the only unpatchability test.
  sources: <https://learn.microsoft.com/en-us/lifecycle/definitions> · <https://www.oracle.com/java/technologies/java-se-support-roadmap.html>

## Validation

- **A temporary wrapper mitigation for end-of-life software is proven when the wrapper blocks the vulnerable dependency while the upgrade is pending, because the wrapper isolates the unmaintained component.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the wrapper does not block the vulnerable response and it matches the unmitigated baseline, so the mitigation failed. The distinguishing check is the wrapped response versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
- **Reliance on unmaintained components is validated only when a deliberate defect test on the component fails to produce any vendor remediation signal, not merely when a scanner flags age.**  
  `high_confidence` · score 0.924 · disproved by: Not a finding if the vendor issues a fix or acknowledges the branch in response to the probe, or if the probe no longer alters the response after an upgrade within the same branch.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>

## Fp Rule

- **Reject a eol_software finding until it is distinguished from the adjacent behaviour this class also covers. "Internet reachability is the amplifier that separates a reportable unpatchable-platform finding from an inventory note, because a perimeter-positioned unpatched device converts one known or novel flaw into initial access and lateral..." and "The recognition signal for an unpatchable product is a stated absence of update availability in the advisory or catalog entry itself, such as an entry that tells the defender to disconnect the product, rather than an old version number or..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.839 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The recognition signal for an unpatchable product is a stated absence " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>
- **An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.**  
  `high_confidence` · score 0.784 · disproved by: Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
  sources: <https://endoflife.ai/article-eol-calendar-alerts> · <https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/>

## Variant

- **A shadow build is a variant where the version banner names a supported release while the shipped binaries or package manifests are older and unpatchable.**  
  `high_confidence` · score 0.94 · disproved by: Not a finding if the manifest and banner agree on the same build, or if the delta between the two is a cosmetic template string that never reaches executable code.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
- **A variant of end-of-life software is a retired upstream version where the fix was never provided in an upstream release of that version, so only a distribution backport can close it.**  
  `high_confidence` · score 0.924 · disproved by: Not a finding if the vendor did provide a fix in an upstream release of the same version, or if the distribution backported build and the upstream release are byte-identical so the retired label no longer describes the shipped artifact.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html>
- **A variant of end-of-life software is a dormant build installed years before support ended, so no single request proves staleness without a version-dated baseline comparison.**  
  `high_confidence` · score 0.916 · disproved by: Not a finding if the version string is pinned by a fixed test fixture and the live build reports a newer value over the endpoint, or if the vendor documents a long-term support branch that still covers the installed build.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- **An internet-facing application whose third-party component comes from an abandoned upstream project can never receive a fix for a CVE assigned after the abandonment, because no maintainer exists to accept and ship the patch, so the unpatchable condition is inherited from the dependency and survives every patch-management cycle applied to the application itself.**  
  `high_confidence` · score 0.8885 · disproved by: Refuted when the upstream project has since shipped a release that fixes the specific CVE, or when the deployment consumes a maintained downstream fork maintained by the original developer or a trusted proxy for that developer, since either fact restores an accepting maintainer and a real patch path and demotes the asset to ordinary component patching.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/>

## Bypass

- **A registry miss is a bypass variant of end-of-life software: an asset absent from the inventory escapes the patch channel while still serving the unpatchable build.**  
  `high_confidence` · score 0.8965 · disproved by: Not a finding if the host is managed by a different inventory that does run regular patch cycles and the unpatched build is scheduled for decommission before the next window.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · <https://access.redhat.com/security/updates/backporting>

## False-positive rules

- **Hypothesis:** A version string in a banner proves the software is end-of-life
  - **Invalidated by:** the banner version was listed as supported and the vendor published a current patch for it, so the banner alone did not establish end-of-life status
  - **Rule:** a banner version is not an end-of-life finding until it is matched against the vendor support lifecycle and shown to be unsupported

- **Hypothesis:** An old-looking error page proves an unpatched server
  - **Invalidated by:** the error page carried a generic template with no version and the normal request reported a current version, so the error page proved nothing about patch state
  - **Rule:** an error page is not a version oracle; require a version signal that agrees across a normal request and is shown unsupported by the vendor lifecycle

- **Hypothesis:** A missing security header proves the server software is outdated
  - **Invalidated by:** the current deployment also omitted the header by configuration, so the absence was a configuration choice and not a software age signal
  - **Rule:** a missing header is configuration, not software age; end-of-life requires a version-to-lifecycle match, not a hardening checklist

- **Hypothesis:** A self-signed certificate proves the service software is unmaintained
  - **Invalidated by:** the vendor documented self-signed certificates for this deployment mode and the software version was current, so the certificate proved deployment style not age
  - **Rule:** a certificate type is not a software lifecycle signal; require an unsupported version matched to the vendor published support window

- **Hypothesis:** An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.
  - **Invalidated by:** Refuted if the vendor is shown to have issued a security fix, or an extended-support contract covering the exact version, within the period the finding calls unpatchable, since either fact restores a remediation path and demotes the item to ordinary version disclosure.
  - **Rule:** An old product is not an unpatchable one: the test that separates the two is vendor support termination, verified by confirming the product no longer receives security fixes from its vendor, not the age of the version or the length of time since its last release.
