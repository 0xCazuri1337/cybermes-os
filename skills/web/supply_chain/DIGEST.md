<!-- GENERATED from db/wks.db — do not edit -->
# Dependency / Supply-Chain Risk

> surface: `web` · CWE: 1104 · OWASP: A06:2021
> maturity: **mature** — 33 items, 31 supported, 5 FP rules, 1 chains

Trust placed in a component, its registry or its build exceeds what was actually verified.

**Aliases:** dependency confusion, supply chain, outdated component, vulnerable dependency

## Signal

- **Supply-chain attacks that avoid embedding malicious logic in the primary package and instead introduce a secondary dependency executed at install time are identifiable by a Node.js process spawning an OS-native execution path that fetches a remote payload, detached from the original process.**  
  `high_confidence` · score 0.8715 · disproved by: Build pipelines that block post-install scripts and never permit a package install to reach the network would refute the claim as a hunting premise.
  sources: <https://labs.watchtowr.com/8-million-requests-later-we-made-the-solarwinds-supply-chain-attack-look-amateur/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>

## Technique

- **A dependency's postinstall script that reaches the network is a delivery stage, detectable by a child process fetching a remote payload detached from the original process.**  
  `high_confidence` · score 0.8655 · disproved by: Refuted if no lifecycle script executed during the install - because the install ran with --ignore-scripts, in a mode that suppresses them, or because the script's condition did not match your platform. It is also false if the only effect was a compilation step confined to the package's own build directory. A script whose observed outbound connection is to a registry or CDN the package's own dependency tree legitimately resolves at install time is not exfiltration.
  sources: <https://cwe.mitre.org/data/definitions/506.html> · <https://docs.npmjs.com/cli/v11/using-npm/scripts>
- **An unpinned CI action or workflow reference is a demonstrable supply-chain exposure only when two resolutions of the same tag name yield different commit SHAs.**  
  `high_confidence` · score 0.8575 · disproved by: The claim is false when both resolutions return the same SHA, which means the ref was stable across the observation window. It is also false if the consumer already pins a full-length commit SHA and merely carries a comment naming a friendly tag. A moved ref that re-points at identical bytes changes nothing; verify the commit before reporting.
  sources: <https://cwe.mitre.org/data/definitions/829.html> · <https://cwe.mitre.org/data/definitions/1357.html> · <https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions>
- **A compromised maintainer account publishing malicious versions to a namespace with many dependents propagates with no new vulnerability required.**  
  `high_confidence` · score 0.808 · disproved by: Refuted when the token is scoped to a single immutable version, already revoked, or otherwise unable to publish, no further version can be shipped and propagation does not occur. If the compromised account has no write access to the namespace, the finding reduces to scope hygiene.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **A stolen package publish token lets an attacker ship further malicious versions, so one credential compromise propagates with no additional vulnerability required.**  
  `high_confidence` · score 0.808 · disproved by: If the token is scoped to a single immutable version, already revoked, or otherwise unable to publish, no further version can be shipped and propagation does not occur.
  sources: <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://www.stepsecurity.io/blog/introducing-deny-list-egress-policies-for-harden-runner>
- **If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that JVM.\n\n## Setting up detection for Java deserialization attacks\n1.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If it does not, the inner `get()` can still run unfiltered code in whatever *is*”) does not occur under a test that isolates that control.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **Chained together, they let an attacker-controlled object graph deserialize with no filter applied.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chained together, they let an attacker-controlled object graph deserialize with ”) does not occur under a test that isolates that control.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **The receiver can still look healthy and fall back to `SimpleMessage(messageString)`.\n\n`MarshalledObject.get()` deserializes `objBytes` on an inner `ObjectInputStream` that is not a `FilteredObjectInputStream`.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The receiver can still look healthy and fall back to `SimpleMessage(messageStrin”) does not occur under a test that isolates that control.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredObjectInputStream` both ship in core, so a stock deployment using the built-in socket server is exposed without any leftover or custom receiver. #4255 bypasses the CVE-2017-5645 fix inside the same release that introduced it.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredO”) does not occur under a test that isolates that control.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **After confirming the bypass against Log4j `2.26.1` via PoC validation and peeling back the layers on the prerequisites, we concluded this is not another Log4Shell. \n\nEither way, the detections we shared fire on what comes post-exploit for this family of vulnerabilities.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“After confirming the bypass against Log4j `2.26.1` via PoC validation and peelin”) does not occur under a test that isolates that control.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **Apache does not class allowlist bypasses like this one as product vulnerabilities, because Log4j does not deserialize data during normal logging.**  
  `high_confidence` · score 0.772 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Apache does not class allowlist bypasses like this one as product vulnerabilitie”) does not occur under a test that isolates that control.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections>
- **Analysis of 10M webpages found 1,748 distinct credentials (14 providers, incl. banks/firmware vendors) across ~10,000 pages, *mostly introduced during dynamic bundling, deployment, or third-party resource inclusion* — not static code — and persisting from a month to years in archives. This supply-chain/bundling vector extends DIGEST's static JS-bundle note with a dynamic, long-lived exposure mechanism.**  
  `supported` · score 0.7125 · disproved by: ** Scan the live bundle + all third-party inclusions and archived versions for credential patterns and replay each hit. If every hit is a public/publishable key and replay returns the same unauthenticated baseline, no live credential disclosure reproduces.
  sources: <https://ar5iv.labs.arxiv.org/html/2603.12498> · <https://www.nature.com/articles/s41598-026-68075-8_reference.pdf?error=cookies_not_supported&code=c440f38e-f257-459c-9107-976f082dc415>
- **A postinstall/preinstall worm harvests npm/GitHub/cloud tokens, exfiltrates to public `Shai-Hulud` repos, then authenticates as the compromised maintainer and publishes malicious versions of *all* their packages — 500+ packages (Sep 2025), 25,000+ repos / 640 packages in 2.0 (Nov 2025). DIGEST covers postinstall delivery but not autonomous self-propagation.**  
  `supported` · score 0.7125 · disproved by: ** No lifecycle script executes (or tokens are scoped/phishing-resistant MFA prevents publish), and no unauthorized publish event occurs; resolved hashes match the registry.
  sources: <https://unit42.paloaltonetworks.com/npm-supply-chain-attack/> · <https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem>
- **Attackers build legitimacy then ship a malicious update: `aiocpa` (Nov 2024, legitimate crypto client turned malicious) and `@solana/web3.js` (two trojanized versions stealing secrets). Distinct from typosquatting / stolen-token publish.**  
  `supported` · score 0.7125 · disproved by: ** The update's hash matches the maintainer's signed release and no new network/exfiltration code is present versus the prior version; consumers pin to a pre-compromise version.
  sources: <https://blog.trailofbits.com/2025/09/24/supply-chain-attacks-are-exploiting-our-assumptions/> · <https://www.reversinglabs.com/blog/crypto-gets-a-target-on-its-back>

## Test

- **A vulnerable dependency in the software supply chain is proven when a build consumes a component with a known vulnerability, because the shipped package inherits the component flaw.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a build that references a vulnerable package fails to include it or the scanner shows no vulnerability in the shipped artifact, so the dependency flaw did not ship. The distinguishing check is the scanner result for the vulnerable build versus the clean baseline.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html>
- **An unpinned CI action or workflow reference is a demonstrable supply-chain exposure only when two resolutions of the same tag name yield different commit SHAs, proving the ref is mutable and the build's meaning changes without any change to your repository.**  
  `high_confidence` · score 0.8815 · disproved by: The claim is false when both resolutions return the same SHA, which means the ref was stable across the observation window - the exposure is real but the mutation was not observed, and the report must be worded as a mutable reference rather than as a demonstrated tag move. It is also false if the consumer already pins a full-length commit SHA and merely carries a comment naming a friendly tag, since the executed code is fixed. And it is false as an active compromise if the resolved commit's content matches the reviewed version and its signature verifies against the maintainer's key, since a moved ref that re-points at identical bytes changes nothing; verify the commit before reporting a supply-chain event rather than assuming one from the ref syntax.
  sources: <https://cwe.mitre.org/data/definitions/829.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html> · <https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions> · <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>
- **An install-time execution finding requires the dependency's lifecycle script to actually run during the install you performed and to produce an observable effect you captured - a spawned process, a file written outside the package directory, or an outbound connection - not merely a postinstall entry existing in the published package.json.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false if no lifecycle script executed during your install - because the install ran with --ignore-scripts, in a mode that suppresses them, or because the script's condition did not match your platform - and a script you never observed running proves nothing about execution. It is also false if the only effect was a compilation step confined to the package's own build directory producing the artifact the package documents it produces, which is normal packaging behaviour rather than a second delivery stage. And it is false where the observed outbound connection is to a registry or CDN the package's own dependency tree legitimately resolves at install time; trace the connection to a host that appears nowhere in the declared dependencies before treating it as exfiltration.
  sources: <https://cwe.mitre.org/data/definitions/506.html> · <https://docs.npmjs.com/cli/v11/using-npm/scripts>
- **A supply-chain compromise is confirmed only by a mismatch between the artifact the build actually resolved and the artifact the upstream registry published for that version, corroborated by an unauthorized publish event.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when the integrity hash of the resolved artifact matches the registry-published hash for that exact version and no unauthorized publish, yank, or token-scope event exists on the package account. Absent either the byte mismatch or the publish-event evidence, the CVE in the scan report is a patchability finding, not a compromise.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q4-2025-q1-2026/>
- **A tampered dependency is proved by recomputing the digest of the bytes your build actually consumed and showing it differs from the digest recorded in the lockfile or published by the registry - a version diff alone never establishes this.**  
  `high_confidence` · score 0.8105 · disproved by: The claim is false if the recomputed digest matches the lockfile and the registry, since then the installed bytes are the published bytes and no substitution occurred on that path. It is also false if the version you flagged is simply newer than the one pinned - a version difference is an update decision, not evidence of tampering, and the digest is what settles it. And it is false as a compromise claim when the mismatch is confined to files the build never executes - a README, a test fixture, or a metadata file excluded from the install path - because the running code is unchanged; re-hash only the files actually loaded before reporting, and state which ones you excluded.
  sources: <https://cwe.mitre.org/data/definitions/494.html> · <https://go.dev/ref/mod>

## Validation

- **A supply-chain compromise is confirmed only by a mismatch between the artifact your build or runtime actually resolved and the artifact the upstream registry published for that version, corroborated by an unauthorized publish event on the package account.**  
  `high_confidence` · score 0.915 · disproved by: Refuted when the integrity hash of the resolved artifact matches the registry-published hash for that exact version and no unauthorized publish, yank, or token-scope event exists on the package account; absent either the byte mismatch or the publish-event evidence, the CVE in the scan report is a patchability finding.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html> · <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q4-2025-q1-2026>
- **A software supply chain that spans the entire SDLC with a wide range of components requires an SBOM inventory to prove no outdated dependency ships, because each component must be listed with its version before vulnerabilities can be checked.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when the SBOM lists every component in the artifact with versions matching the build, so no outdated dependency can hide outside the inventory. The distinguishing check is the SBOM contents versus the artifact component list.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html> · <https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions>

## Fp Rule

- **A CVE recorded against a third-party library in your dependency tree is evidence of an unmaintained or vulnerable component, not of supply-chain compromise, because compromise requires the attacker to have published or substituted the artifact your build actually consumed.**  
  `high_confidence` · score 0.854 · disproved by: Refuted as a compromise claim when the version your build resolved matches the legitimate published release of the package, no unauthorized publish or account-takeover event exists on the registry, and the finding reduces to the CVE identifier in a scan report; refuted as unmaintained-component exposure only when the CVE's fixed version is already present in your lockfile.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q4-2025-q1-2026>

## Evidence

- **A convincing observation for this class is: Both halves of that statement - the publish and the consumer-side injection - are observable.**  
  `high_confidence` · score 0.824 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (supply_chain.validation.installed_artifact_matches_registry_publish_event) states the full boundary.
  sources: <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/> · <https://slsa.dev/spec/v1.2/threats> · <https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q4-2025-q1-2026>

## Variant

- **A product that relies on third-party components that are not actively supported or maintained creates a supply chain variant where unpatched component vulnerabilities remain exploitable, because no maintainer fixes the flaw.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when every third-party component is actively maintained with current security fixes, so no unmaintained component variant remains. The distinguishing check is the support status of the oldest component versus a maintained control.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html>
- **A supply chain variant relies on an unmaintained third-party component, so the shipped dependency receives no security fixes and a known vulnerability in it remains exploitable in the application.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so every loaded component is actively maintained and patched, so no unmaintained component is present in the running application.
  sources: <https://cwe.mitre.org/data/definitions/1104.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html>
- **Sourcing a CI action from a third-party repository creates a supply chain variant where a compromised action injects a backdoor, because the workflow executes third-party code with token privileges.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when every action is pinned by hash to a vetted publisher with least-privilege tokens and no third-party code runs unpinned, so the variant has no execution path. The distinguishing check is the provenance and pinning of the executed action versus the baseline inventory.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html> · <https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions>
- **A supply chain variant rests the application's security posture on a dependency, because a vulnerable dependency compromises the whole application.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when the vulnerable dependency does not change the security status and matches the patched baseline, so the posture did not depend on it. The distinguishing check is the status versus the baseline.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html> · <https://slsa.dev/spec/v1.0/>

## Bypass

- **Dependency confusion: a private package registry can be bypassed when an attacker publishes a package with the same name to a public registry, and the build tooling resolves the public version because it is not explicitly configured to prefer the private source for that namespace.**  
  `high_confidence` · score 0.808 · disproved by: Refuted when the build explicitly configures the private registry with a scope mapping and the public fallback is disabled, or when the attacker's package name does not collide with any private namespace. If the build never reaches the network for the package name, or the resolution is pinned to a single authoritative source, the bypass does not occur.
  sources: <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://www.stepsecurity.io/blog/introducing-deny-list-egress-policies-for-harden-runner>
- **Typosquatting: a package name one or two characters off from a popular dependency bypasses exact-name allowlisting because resolution is by string match, not semantic equivalence.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when the dependency scanner compares the requested name against an allowlist that includes semantic variants, or when the package registry rejects the typosquatted name on creation. If the scanner is whitelist-based but compares by fuzzy match, the bypass fails.
  sources: <https://cwe.mitre.org/data/definitions/1357.html> · <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/>

## Chain Link

- **A CI runner or publish credential that leaves its intended environment supplies both the propagation primitive and the delivery stage, so a poisoned artifact reaches hosts by installing itself as an agent rather than by exploiting them.**  
  `high_confidence` · score 0.915 · disproved by: Refuted if the CI runner's egress is restricted to the registry and no publish token exists on the runner, or if the delivered component is a passive data artifact with no execution hook on install; a compromised credential with no propagation path and no agent behaviour stops at build compromise without host execution.
  sources: <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections> · <https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q4-2025-q1-2026>
- **Chain: a stolen CI credential to a self-propagating poisoned artifact reaches hosts by installing itself as an agent rather than by exploiting them.**  
  `high_confidence` · score 0.8715 · disproved by: Refuted if the CI runner's egress is restricted to the registry and no publish token exists on the runner, or if the delivered component is a passive data artifact with no execution hook on install. A compromised credential with no propagation path and no agent behavior stops at build compromise without host execution.
  sources: <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q4-2025-q1-2026/>

## False-positive rules

- **Hypothesis:** A CVE recorded against a third-party library in the dependency tree means the build was compromised by a supply-chain attack.
  - **Invalidated by:** The resolved artifact matched the registry-published hash and no unauthorized publish, yank, or token-scope event existed on the account; the CVE described a defect in the legitimate release, which is a patch, not a compromise.
  - **Rule:** A CVE in a dependency scan is a patchability finding, not a supply-chain compromise. Compromise requires either a byte-level mismatch between the resolved artifact and the registry-published one, or an unauthorized publish event on the package account. Check both before filing.

- **Hypothesis:** A CVE recorded against a third-party library in your dependency tree is evidence of an unmaintained or vulnerable component, not of supply-chain compromise, because compromise requires the attacker to have published or substituted the artifact your build actually consumed.
  - **Invalidated by:** Refuted as a compromise claim when the version your build resolved matches the legitimate published release of the package, no unauthorized publish or account-takeover event exists on the registry, and the finding reduces to the CVE identifier in a scan report; refuted as unmaintained-component exposure only when the CVE's fixed version is already present in your lockfile.
  - **Rule:** A CVE recorded against a third-party library in your dependency tree is evidence of an unmaintained or vulnerable component, not of supply-chain compromise, because compromise requires the attacker to have published or substituted the artifact your build actually consumed.

- **Hypothesis:** A lockfile entry with no integrity hash proves dependency tampering
  - **Invalidated by:** the resolved bytes matched the registry hash and the publish event was from the maintainer account, so no tampering occurred
  - **Rule:** a missing integrity field in a lockfile is hygiene, not compromise; require a byte mismatch or unauthorized publish before reporting supply-chain compromise

- **Hypothesis:** A package name resolving from a public registry proves dependency confusion
  - **Invalidated by:** the public package was published after the internal project adopted a scoped name and no internal build consumed the public artifact, so no confusion reached the build
  - **Rule:** a public name is not a confused build; require the internal build to actually consume the public artifact before reporting dependency confusion

## Related classes (via chains)

- `exposed_rmm` Remote Monitoring and Management Abuse (3 chains)
