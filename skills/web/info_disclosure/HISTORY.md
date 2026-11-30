# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 15 (supported 15), FP rules 2, chains 2, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 15 (supported 15), FP rules 2, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -95,4 +95,4 @@
 - `ad_enumeration` (1 shared chain(s))
 
 ---
-Full class document: `domains/web/info_disclosure/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id info_disclosure`
+Full class document: `domains/web/info_disclosure/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id info_disclosure`
```

## 2026-10-02 19:37 — 63 diff lines
- items: 15 (supported 14), FP rules 2, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 15 items, 15 supported, 2 FP rules, 2 chains
+> evidence: 15 items, 14 supported, 2 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -20,9 +20,6 @@
 
 ## Prerequisites (do not start without these)
 
-- In an Active Directory environment a non-privileged domain user can enumerate the domain forest, domain controllers, group membership and domain trust relationships, and that enumeration is the prerequisite for kerberoasting and ACL abuse rather than an end in itself.
-  - **Disproof:** If the same enumeration queries fail for a standard domain user and only succeed with an explicit administrative credential or a host-specific privilege, then low-privilege enumeration is not available in that domain and this prerequisite does not hold.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-ad-module-without-rsat-or-admin-privileges.md> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-enumeration-with-powerview.md>
 - An internet-exposed SSH, SMB, RDP or Postgres service is discovered and compromised within minutes of exposure, so the exposure-to-compromise window is bounded by minutes rather than by the patch cycle.
   - **Disproof:** If the exposed service is reachable only from inside a segmented trust boundary, or sits behind an authenticated gateway that rejects anonymous and weak-credential connections, then the minutes-scale compromise window does not apply.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>
@@ -41,15 +38,24 @@
 
 ## Techniques (what to change)
 
-- A GraphQL API with introspection enabled in production discloses the types and operations the endpoint supports, including operations reserved for high-privilege users, and an undocumented endpoint absent from the gateway route table discloses by existing at all.
-  - **Disproof:** If introspection is disabled or restricted to authenticated administrators in production, or the deployment enforces field-level authorisation inside the resolver rather than at the gateway, then the schema reveals no operation the caller could not already reach by name.
-  - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
 - Any application on an EC2 instance can read instance metadata including IAM role credentials from the link-local address 169.254.169.254, and EKS pods by default can reach the worker node's metadata the same way.
   - **Disproof:** If the instance enforces IMDSv2 so a session token must be obtained by PUT before any read is honoured, and the token hop limit is left at default so intermediate proxies do not forward it, then a blind SSRF cannot retrieve credentials.
   - Sources: <https://securitylabs.datadoghq.com/articles/misconfiguration-spotlight-imds/> · <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/eks-pods-can-steal-host-credentials/> · <https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/>
-- A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext.
+- A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext. _(unverified)_
   - **Disproof:** If the trace feature is disabled in the production build or the handler requires the server's root authentication, or request-body logging redacts credential fields, then no other user's plaintext credentials are recoverable.
   - Sources: <https://www.zaproxy.org/docs/alerts/10095/> · <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/>
+
+## Tests
+
+- To decide this case, observe: m many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples. Only when both are true does the item clear the bar, and the write-up should carry the collected series as evidence rather than the single instance that triggered it.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.aggregate_to_exploitable_pattern) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
+- To decide this case, observe: ut to the object under test. Vary one dimension per pair, hold the rest fixed, and record the baseline so later changes can be distinguished from output that was always there.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+- To decide this case, observe: GraphQL queries against public objects all return data. Because these paths are public by design, requests produce HTTP 200 responses and generate no failed-auth signal, and an operator can build a detailed map of an organization, such as its public repositories, its members, who those members follow, and which projects they touch, entirely from public data. The traffic blends
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.fp_rule.public_scraping_without_privilege_crossing) states the full boundary.
+  - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
 
 ## Validation bar (how to prove it)
 
@@ -81,12 +87,6 @@
   - **Disproof:** If the account already logs resource-explorer-2 as a management event, or the enumeration is performed with the compromised key directly rather than through the service role's index, then the requests remain attributable to the identity and the laundering bypass does not apply.
   - Sources: <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>
 
-## Chaining opportunities
-
-- Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack them offline without triggering account lockout.
-  - **Disproof:** If the domain enforces AES-only encryption with no RC4 fallback for the service tickets, or every service account has a long random password of full entropy, then the disclosed account list yields no crackable material and the chain terminates.
-  - Sources: <https://capec.mitre.org/data/definitions/191.html> · <https://capec.mitre.org/data/definitions/497.html> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md>
-
 ## Chains to
 
 - `sqli` (3 shared chain(s))
```

## 2026-10-03 01:46 — 72 diff lines
- items: 18 (supported 15), FP rules 2, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 15 items, 14 supported, 2 FP rules, 2 chains
+> evidence: 18 items, 15 supported, 2 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -38,6 +38,9 @@
 
 ## Techniques (what to change)
 
+- Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.
+  - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
 - Any application on an EC2 instance can read instance metadata including IAM role credentials from the link-local address 169.254.169.254, and EKS pods by default can reach the worker node's metadata the same way.
   - **Disproof:** If the instance enforces IMDSv2 so a session token must be obtained by PUT before any read is honoured, and the token hop limit is left at default so intermediate proxies do not forward it, then a blind SSRF cannot retrieve credentials.
   - Sources: <https://securitylabs.datadoghq.com/articles/misconfiguration-spotlight-imds/> · <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/eks-pods-can-steal-host-credentials/> · <https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/>
@@ -47,15 +50,12 @@
 
 ## Tests
 
-- To decide this case, observe: m many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples. Only when both are true does the item clear the bar, and the write-up should carry the collected series as evidence rather than the single instance that triggered it.
+- To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.aggregate_to_exploitable_pattern) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
-- To decide this case, observe: ut to the object under test. Vary one dimension per pair, hold the rest fixed, and record the baseline so later changes can be distinguished from output that was always there.
+- To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
-- To decide this case, observe: GraphQL queries against public objects all return data. Because these paths are public by design, requests produce HTTP 200 responses and generate no failed-auth signal, and an operator can build a detailed map of an organization, such as its public repositories, its members, who those members follow, and which projects they touch, entirely from public data. The traffic blends
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.fp_rule.public_scraping_without_privilege_crossing) states the full boundary.
-  - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
 
 ## Validation bar (how to prove it)
 
@@ -64,7 +64,7 @@
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 - An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.
   - **Disproof:** If the unauthenticated and authenticated responses are byte-identical, or the only difference is a session cookie or CSRF token carrying no server-side data, then no information crossed the authorisation boundary and there is no disclosure to validate.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/s3-bucket-public-acl/> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+  - Sources: <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/s3-bucket-public-acl/> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 
 ## False-positive rules (when to reject it)
 
@@ -75,11 +75,23 @@
   - **Disproof:** If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
   - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
 
+## Evidence requirements
+
+- A convincing observation for this class is: Identical responses mean no session-dependent disclosure.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack... _(unverified)_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+
 ## Impact framing
 
 - Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.
   - **Disproof:** If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
   - Sources: <https://capec.mitre.org/data/definitions/158.html> · <https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk> · <https://www.claroty.com/blog/cyberattack-on-norwegian-dam-highlights-password-exposure-risks>
+- An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak. _(unverified)_
+  - **Disproof:** The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
 
 ## Defence bypasses
 
```

## 2026-10-03 05:00 — 33 diff lines
- items: 18 (supported 15), FP rules 6, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 18 items, 15 supported, 2 FP rules, 2 chains
+> evidence: 18 items, 15 supported, 6 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -99,6 +99,21 @@
   - **Disproof:** If the account already logs resource-explorer-2 as a management event, or the enumeration is performed with the compromised key directly rather than through the service role's index, then the requests remain attributable to the identity and the laundering bypass does not apply.
   - Sources: <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>
 
+## Rejected before you report
+
+- **JavaScript source maps are fetchable unauthenticated and expose the unminified application, therefore this is sensitive information disclosure**
+  - Killed by: Zero hits across roughly a megabyte of sourcesContent. The single token-like literal was a public SDK application id already present in the served bundle, and one map was vendor boilerplate. The maps are live and genuinely reveal structure, but they contain nothing sensitive
+  - Rule: Source maps being served is a hardening gap. It becomes a sensitive disclosure only when the sourcesContent carries credentials, keys, PII or internal endpoints. Scan the extracted sources for those patterns and report the count; zero hits means the finding reduces to unminified code, which most programmes explicitly exclude
+- **A path discovered in source maps is an internal API contract, therefore the application exposes undocumented internal endpoints**
+  - Killed by: The paths appear only as page-route constants or as placeholder field values inside a public documentation example; neither is a reachable server endpoint. The 'internal contract' framing did not survive the check
+  - Rule: Before reporting an endpoint discovered in source or docs, prove the client issues a request to it. A string that is only a page-route constant, or an example value inside a public docs example, is not an exposed endpoint
+- **An admin information endpoint discloses project configuration including a registration flag, therefore the deployment is misconfigured**
+  - Killed by: Collections and users returned forbidden, schema introspection was disabled, and authentication rejected the credentials. The disclosed flag described a configuration that was in fact enforced, and the version was not disclosed so no known vulnerability maps to it
+  - Rule: A config endpoint that reports a hardening flag is not a finding when the endpoints that flag protects actually enforce it. Enumerate the protected surface before reporting the disclosure; if it is all forbidden or disabled, the disclosure documents a working control
+- **The application lacks HSTS, therefore it is vulnerable to downgrade attacks**
+  - Killed by: HSTS is present on all the real application and API paths; only the root redirect lacks it, and that response is a redirect rather than content. Session cookies on the media host carried HttpOnly, SameSite and Secure
+  - Rule: Measure a security header on the paths that actually serve content and set session state, not on a root redirect. HSTS absent only from the redirect while present on every real path is cosmetic
+
 ## Chains to
 
 - `sqli` (3 shared chain(s))
```

## 2026-10-04 00:43 — 140 diff lines
- items: 18 (supported 15), FP rules 6, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -20,82 +20,82 @@
 
 ## Prerequisites (do not start without these)
 
-- An internet-exposed SSH, SMB, RDP or Postgres service is discovered and compromised within minutes of exposure, so the exposure-to-compromise window is bounded by minutes rather than by the patch cycle.
+- An internet-exposed SSH, SMB, RDP or Postgres service is discovered and compromised within minutes of exposure, so the exposure-to-compromise window is bounded by minutes rather than by the patch cycle.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the exposed service is reachable only from inside a segmented trust boundary, or sits behind an authenticated gateway that rejects anonymous and weak-credential connections, then the minutes-scale compromise window does not apply.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>
 
 ## Recon signals (where to look)
 
-- An AWS account where resource-explorer-2:ListResources is called from a long-lived access key before July 2025 was a cloud information disclosure with no CloudTrail record, because the call was classified as a data event logging only if the customer enabled data-event logging.
+- A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If each response carries a timestamp derived only from the moment of the request, or no second timestamp from the same source exists to correlate against, then there is nothing to aggregate and the disclosure does not materialise.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
+- A response header naming a specific framework version such as X-AspNet-Version is a passive-signal information disclosure because it lets an attacker select a matching public exploit without further probing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the header carries a pinned non-version value with no build number, or a gateway strips the field before it reaches the client, then no version oracle exists for the attacker.
+  - Sources: <https://capec.mitre.org/data/definitions/497.html> · <https://www.zaproxy.org/docs/alerts/10061/>
+- An AWS account where resource-explorer-2:ListResources is called from a long-lived access key before July 2025 was a cloud information disclosure with no CloudTrail record, because the call was classified as a data event logging only if the customer enabled data-event logging.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account already records resource-explorer-2 as a management event, or the calls originate from an ephemeral role session rather than a long-lived access key, then the enumeration leaves a log and the silence is genuine rather than structural.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/>
-- A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.
-  - **Disproof:** If each response carries a timestamp derived only from the moment of the request, or no second timestamp from the same source exists to correlate against, then there is nothing to aggregate and the disclosure does not materialise.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
-- A response header naming a specific framework version such as X-AspNet-Version is a passive-signal information disclosure because it lets an attacker select a matching public exploit without further probing.
-  - **Disproof:** If the header carries a pinned non-version value with no build number, or a gateway strips the field before it reaches the client, then no version oracle exists for the attacker.
-  - Sources: <https://capec.mitre.org/data/definitions/497.html> · <https://www.zaproxy.org/docs/alerts/10061/>
 
 ## Techniques (what to change)
 
-- Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.
+- A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** If the trace feature is disabled in the production build or the handler requires the server's root authentication, or request-body logging redacts credential fields, then no other user's plaintext credentials are recoverable.
+  - Sources: <https://www.zaproxy.org/docs/alerts/10095/> · <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/>
+- Any application on an EC2 instance can read instance metadata including IAM role credentials from the link-local address 169.254.169.254, and EKS pods by default can reach the worker node's metadata the same way.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the instance enforces IMDSv2 so a session token must be obtained by PUT before any read is honoured, and the token hop limit is left at default so intermediate proxies do not forward it, then a blind SSRF cannot retrieve credentials.
+  - Sources: <https://securitylabs.datadoghq.com/articles/misconfiguration-spotlight-imds/> · <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/eks-pods-can-steal-host-credentials/> · <https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/>
+- Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
-- Any application on an EC2 instance can read instance metadata including IAM role credentials from the link-local address 169.254.169.254, and EKS pods by default can reach the worker node's metadata the same way.
-  - **Disproof:** If the instance enforces IMDSv2 so a session token must be obtained by PUT before any read is honoured, and the token hop limit is left at default so intermediate proxies do not forward it, then a blind SSRF cannot retrieve credentials.
-  - Sources: <https://securitylabs.datadoghq.com/articles/misconfiguration-spotlight-imds/> · <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/eks-pods-can-steal-host-credentials/> · <https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/>
-- A production ASP.NET application with the trace viewer reachable without root authentication discloses the physical webroot path, the last 80 requested files and the credentials of recent logins in plaintext. _(unverified)_
-  - **Disproof:** If the trace feature is disabled in the production build or the handler requires the server's root authentication, or request-body logging redacts credential fields, then no other user's plaintext credentials are recoverable.
-  - Sources: <https://www.zaproxy.org/docs/alerts/10095/> · <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/>
 
 ## Tests
 
-- To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.
+- To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+- To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.aggregate_to_exploitable_pattern) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
-- To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 
 ## Validation bar (how to prove it)
 
-- A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.
+- A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.  _(merged 1 duplicate row(s))_
   - **Disproof:** If each collected value is unique per request and no cross-response or cross-host relationship exists, then no aggregation is possible and the disclosure remains noise regardless of how many instances were sampled.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
-- An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.
+- An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the unauthenticated and authenticated responses are byte-identical, or the only difference is a session cookie or CSRF token carrying no server-side data, then no information crossed the authorisation boundary and there is no disclosure to validate.
   - Sources: <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/s3-bucket-public-acl/> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 
 ## False-positive rules (when to reject it)
 
-- Reject a info_disclosure finding until it is distinguished from the adjacent behaviour this class also covers. "Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes..." and "Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
+  - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
+- Reject a info_disclosure finding until it is distinguished from the adjacent behaviour this class also covers. "Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes..." and "Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Disclosed SPN-bearing account names from directory enumeration are the" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
-- Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.
-  - **Disproof:** If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
-  - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Identical responses mean no session-dependent disclosure.
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack...  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+- A convincing observation for this class is: Identical responses mean no session-dependent disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack... _(unverified)_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 
 ## Impact framing
 
-- Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.
+- An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
+- Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
   - Sources: <https://capec.mitre.org/data/definitions/158.html> · <https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk> · <https://www.claroty.com/blog/cyberattack-on-norwegian-dam-highlights-password-exposure-risks>
-- An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak. _(unverified)_
-  - **Disproof:** The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
 
 ## Defence bypasses
 
-- An attacker bypasses attribution of cloud enumeration by querying a service-linked-role-backed resource index rather than calling resource APIs directly, because the resulting requests are logged against the AWS service role and not against the compromised identity.
+- An attacker bypasses attribution of cloud enumeration by querying a service-linked-role-backed resource index rather than calling resource APIs directly, because the resulting requests are logged against the AWS service role and not against the compromised identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account already logs resource-explorer-2 as a management event, or the enumeration is performed with the compromised key directly rather than through the service role's index, then the requests remain attributable to the identity and the laundering bypass does not apply.
   - Sources: <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>
 
@@ -121,5 +121,20 @@
... (truncated)
```

## 2026-10-04 19:46 — 9 diff lines
- items: 18 (supported 15), FP rules 6, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -138,6 +138,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/info_disclosure/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id info_disclosure`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-07 00:45 — 4 DoD-session rules (pre-gate, no skillgen run)
- items: unchanged; 4 FP-kill rules filed in `research/pending/fp/fp-dod-session-2026-10-03.json` (source: `/mnt/e/bugbounty/DOD/sessions/2026-10-03-kh`)

```diff
--- info_disclosure@current
+++ info_disclosure@pending
+- info_disclosure.fprule.impossible_name_control: pair real names with impossible names through the identical code path — 403 AccessDenied next to 404 NoSuchBucket proves existence AND a working access control; name-in-JS alone is not access.
+- info_disclosure.fprule.content_type_not_a_signal: a JSON content-type on a Go-router 404 body is not exposure; content-type must pair with a body diff vs the per-host canary.
+- info_disclosure.fprule.byte_identical_catch_all_is_working: uniform bytes across real + nonsense paths = catch-all landing, reported only when data content-type and body differ from canary.
+- info_disclosure.fprule.platform_fingerprint_before_classing: fingerprint the platform first (x-amzn-errortype MissingAuthenticationTokenException = API Gateway, not Strapi); re-verify staleness of inherited DSN/bucket evidence against the current bundle.
```

## 2026-10-28 17:55 — 21 diff lines
- items: 17 (supported 14), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 18 items, 15 supported, 6 FP rules, 2 chains
+> evidence: 17 items, 14 supported, 5 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -71,9 +71,6 @@
 - Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
   - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
-- Reject a info_disclosure finding until it is distinguished from the adjacent behaviour this class also covers. "Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes..." and "Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Disclosed SPN-bearing account names from directory enumeration are the" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 
 ## Evidence requirements
 
```

## 2026-10-28 21:00 — 59 diff lines
- items: 24 (supported 18), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 17 items, 14 supported, 5 FP rules, 2 chains
+> evidence: 24 items, 18 supported, 5 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -35,6 +35,9 @@
 - An AWS account where resource-explorer-2:ListResources is called from a long-lived access key before July 2025 was a cloud information disclosure with no CloudTrail record, because the call was classified as a data event logging only if the customer enabled data-event logging.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account already records resource-explorer-2 as a management event, or the calls originate from an ephemeral role session rather than a long-lived access key, then the enumeration leaves a log and the silence is genuine rather than structural.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/>
+- Directory listings and crawler files expose hidden resources and structure  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting> · <https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html>
 
 ## Techniques (what to change)
 
@@ -47,6 +50,9 @@
 - Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
+- Session IDs and credentials exposed via URLs, logs, and Referer headers  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://github.com/OWASP/CheatSheetSeries/blob/f64984ef/cheatsheets/Session_Management_Cheat_Sheet.md>
 
 ## Tests
 
@@ -80,12 +86,27 @@
 - A convincing observation for this class is: Identical responses mean no session-dependent disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+- Hard-coded secrets, API keys, and credentials in source code  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://blog.certcube.com/information-disclosure-guide/> · <https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-information-disclosure-vulnerabilities>
+- Verbose error messages and stack traces disclose sensitive internals  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://blog.certcube.com/information-disclosure-guide/>
+- Version disclosure chains to CVE exploitation  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages> · <https://www.tenable.com/cve/CVE-2017-5638>
 
 ## Impact framing
 
 - An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
+- Password reset poisoning via Host header rewrites reset links  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning>
+- Source code disclosure via backup files, temp files, and .git metadata  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting>
 - Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
   - Sources: <https://capec.mitre.org/data/definitions/158.html> · <https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk> · <https://www.claroty.com/blog/cyberattack-on-norwegian-dam-highlights-password-exposure-risks>
```

## 2026-10-31 05:42 — 46 diff lines
- items: 24 (supported 18), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -35,7 +35,7 @@
 - An AWS account where resource-explorer-2:ListResources is called from a long-lived access key before July 2025 was a cloud information disclosure with no CloudTrail record, because the call was classified as a data event logging only if the customer enabled data-event logging.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account already records resource-explorer-2 as a management event, or the calls originate from an ephemeral role session rather than a long-lived access key, then the enumeration leaves a log and the silence is genuine rather than structural.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/>
-- Directory listings and crawler files expose hidden resources and structure  _(merged 1 duplicate row(s))_
+- Directory listings and crawler files expose hidden resources and structure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting> · <https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html>
 
@@ -50,7 +50,7 @@
 - Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
-- Session IDs and credentials exposed via URLs, logs, and Referer headers  _(merged 1 duplicate row(s))_ _(unverified)_
+- Session IDs and credentials exposed via URLs, logs, and Referer headers.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://github.com/OWASP/CheatSheetSeries/blob/f64984ef/cheatsheets/Session_Management_Cheat_Sheet.md>
 
@@ -86,13 +86,13 @@
 - A convincing observation for this class is: Identical responses mean no session-dependent disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
-- Hard-coded secrets, API keys, and credentials in source code  _(merged 1 duplicate row(s))_
+- Hard-coded secrets, API keys, and credentials in source code.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://blog.certcube.com/information-disclosure-guide/> · <https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-information-disclosure-vulnerabilities>
-- Verbose error messages and stack traces disclose sensitive internals  _(merged 1 duplicate row(s))_
+- Verbose error messages and stack traces disclose sensitive internals.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://blog.certcube.com/information-disclosure-guide/>
-- Version disclosure chains to CVE exploitation  _(merged 1 duplicate row(s))_
+- Version disclosure chains to CVE exploitation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages> · <https://www.tenable.com/cve/CVE-2017-5638>
 
@@ -101,7 +101,7 @@
 - An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
-- Password reset poisoning via Host header rewrites reset links  _(merged 1 duplicate row(s))_ _(unverified)_
+- Password reset poisoning via Host header rewrites reset links.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning>
 - Source code disclosure via backup files, temp files, and .git metadata  _(merged 1 duplicate row(s))_ _(unverified)_
```

## 2026-10-31 06:41 — 49 diff lines
- items: 24 (supported 13), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 24 items, 18 supported, 5 FP rules, 2 chains
+> evidence: 24 items, 13 supported, 5 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -26,7 +26,7 @@
 
 ## Recon signals (where to look)
 
-- A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.  _(merged 1 duplicate row(s))_
+- A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If each response carries a timestamp derived only from the moment of the request, or no second timestamp from the same source exists to correlate against, then there is nothing to aggregate and the disclosure does not materialise.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 - A response header naming a specific framework version such as X-AspNet-Version is a passive-signal information disclosure because it lets an attacker select a matching public exploit without further probing.  _(merged 1 duplicate row(s))_
@@ -56,16 +56,16 @@
 
 ## Tests
 
-- To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
-- To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.aggregate_to_exploitable_pattern) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 
 ## Validation bar (how to prove it)
 
-- A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.  _(merged 1 duplicate row(s))_
+- A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If each collected value is unique per request and no cross-response or cross-host relationship exists, then no aggregation is possible and the disclosure remains noise regardless of how many instances were sampled.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 - An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.  _(merged 1 duplicate row(s))_
@@ -83,7 +83,7 @@
 - A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack...  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
-- A convincing observation for this class is: Identical responses mean no session-dependent disclosure.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: Identical responses mean no session-dependent disclosure.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 - Hard-coded secrets, API keys, and credentials in source code.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 24 (supported 13), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -155,7 +155,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/info_disclosure/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id info_disclosure`
+Full class document: `skills/web/info_disclosure/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id info_disclosure`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 24 (supported 13), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -5,7 +5,8 @@
 
 # Information Disclosure — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:50 — 24 diff lines
- items: 25 (supported 14), FP rules 5, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 24 items, 13 supported, 5 FP rules, 2 chains
+> evidence: 25 items, 14 supported, 5 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -76,6 +76,12 @@
   - **Disproof:** If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
   - Sources: <https://capec.mitre.org/data/definitions/158.html> · <https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk> · <https://www.claroty.com/blog/cyberattack-on-norwegian-dam-highlights-password-exposure-risks>
 
+## Variants
+
+- An information disclosure variant leaks technical detail through verbose error messages, so a malformed request parameter returns an error response containing framework, path or query details that aid further attacks.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the error response contains no implementation detail and matches the generic error baseline, showing errors are handled without disclosure.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
+
 ## Defence bypasses
 
 - An attacker bypasses attribution of cloud enumeration by querying a service-linked-role-backed resource index rather than calling resource APIs directly, because the resulting requests are logged against the AWS service role and not against the compromised identity.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 02:09 — 71 diff lines
- items: 33 (supported 22), FP rules 6, chains 2, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 25 items, 14 supported, 5 FP rules, 2 chains
+> evidence: 33 items, 22 supported, 6 FP rules, 2 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -46,8 +46,26 @@
   - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
 
+## Tests
+
+- A production endpoint that serves a debugging or diagnostic feature proves information disclosure when the diagnostic output is reachable without an internal-only credential.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the diagnostic path returns 403 to unauthenticated callers and only serves its output over an internal-only interface, or if the response body is a static public status page with no internal data.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
+- A robots.txt or directory listing that reveals paths to internal or backup files proves information disclosure when an unauthenticated request retrieves the listed file and its content is not publicly served.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the listed file returns the generic 404 body for both the exact name and a random name, or if the listing is only a decoy honeypot that serves identical public marketing content to anonymous and authenticated callers.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
+- An error response that names a database table or column proves information disclosure, because it hands the tester schema knowledge that can be fed into an injection payload.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the message names only generic client-side field labels (for example 'invalid email') with no backend identifiers, and the same response is returned for a wrong-type probe as for a missing-field probe.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
+- Information disclosure that only appears when the website is interacted with in unexpected ways is proved by replaying the eliciting request and recording the unexpected response bytes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the unexpected interaction only returns the standard WAF block page, or if the technical details shown are also published in the vendor's public documentation for the tested version.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
+
 ## Validation bar (how to prove it)
 
+- An application that returns distinct responses for different error states confirms information disclosure through observable discrepancy, even when no sensitive field is printed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if every error state returns the same byte-identical generic response from the same endpoint, or if the only difference is a per-request nonce or trace id that does not correlate with the probed state.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
 - An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the unauthenticated and authenticated responses are byte-identical, or the only difference is a session cookie or CSRF token carrying no server-side data, then no information crossed the authorisation boundary and there is no disclosure to validate.
   - Sources: <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/s3-bucket-public-acl/> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
@@ -78,6 +96,12 @@
 
 ## Variants
 
+- A disclosed framework version is a variant of information disclosure that becomes a high-severity weapon when an old version with a known vulnerability is confirmed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding as a standalone issue if the disclosed version is fully patched and no documented exploit for that build exists; the observation is then a hardening note, not a vulnerability.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
+- A hard-coded API key, IP address, or database credential in client source is a variant of information disclosure that leads directly to compromise when the secret is replayed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the identified string is a public publishable key scoped to a single demo tenant, and a replay from an unrelated endpoint returns the same unauthenticated response as the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
 - An information disclosure variant leaks technical detail through verbose error messages, so a malformed request parameter returns an error response containing framework, path or query details that aid further attacks.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the error response contains no implementation detail and matches the generic error baseline, showing errors are handled without disclosure.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
@@ -87,6 +111,9 @@
 - An attacker bypasses attribution of cloud enumeration by querying a service-linked-role-backed resource index rather than calling resource APIs directly, because the resulting requests are logged against the AWS service role and not against the compromised identity.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the account already logs resource-explorer-2 as a management event, or the enumeration is performed with the compromised key directly rather than through the service role's index, then the requests remain attributable to the identity and the laundering bypass does not apply.
   - Sources: <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>
+- Developer comments left in production markup bypass the sensitive-data policy, because a comment mentioning an internal endpoint or secret makes the value reachable to any client.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding if the comment contains only generic author credits with no endpoints, credentials, or internal hostnames, and the commented-out route returns 404 to every caller.
+  - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
 
 ## Rejected before you report
 
@@ -102,6 +129,9 @@
 - **The application lacks HSTS, therefore it is vulnerable to downgrade attacks**
   - Killed by: HSTS is present on all the real application and API paths; only the root redirect lacks it, and that response is a redirect rather than content. Session cookies on the media host carried HttpOnly, SameSite and Secure
   - Rule: Measure a security header on the paths that actually serve content and set session state, not on a root redirect. HSTS absent only from the redirect while present on every real path is cosmetic
+- **Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.**
+  - Killed by: If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
+  - Rule: Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.
 
 ## Chains to
 
```

## 2026-11-04 02:09 — 11 diff lines
- items: 33 (supported 22), FP rules 6, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 33 items, 22 supported, 6 FP rules, 2 chains
+> evidence: 33 items, 22 supported, 6 FP rules, 3 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
```

## 2026-11-04 16:26 — 11 diff lines
- items: 36 (supported 22), FP rules 6, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 33 items, 22 supported, 6 FP rules, 3 chains
+> evidence: 36 items, 22 supported, 6 FP rules, 3 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
```

## 2026-11-05 00:27 — 24 diff lines
- items: 36 (supported 24), FP rules 6, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 36 items, 22 supported, 6 FP rules, 3 chains
+> evidence: 36 items, 24 supported, 6 FP rules, 3 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -45,6 +45,12 @@
 - Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
+- Internet-wide measurement found 320,102 public LLM services; >40% on plain HTTP, >210,000 without valid TLS, Ollama answering >35% of unauthenticated requests with ~15% leaking model/system info via `/show` (model metadata) and `/history` (prior inference/fine-tuning traces), plus system-prompt extraction from custom GPTs. A new disclosure surface (AI endpoints) entirely absent from DIGEST's IMDS/error/version set.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Probe the endpoint unauthenticated: `GET /show`, `/history`, system-prompt extraction, and check scheme/TLS. If all return 401/403 or public-only metadata with no system prompt, history, or keys, the LLM disclosure does not reproduce on that deployment.
+  - Sources: <https://arxiv.org/html/2505.02502> · <https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai>
+- LLM "share" features marked discoverable caused >143,000 conversations (ChatGPT, Claude, Copilot, Qwen, Mistral, Grok) containing API keys, JWT secrets, PII and business strategy to be indexed by search engines and permanently archived; separately, Truffle Security (Feb 2025) found >12,000 live keys in open-source LLM training datasets (Common Crawl), and healthcare LLM repos showed a 3.4× YoY rise (0.203%→0.698%) in exposed keys 2024→2025. Search/archive/training-data persistence is not in DIGEST.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** Search engines/archives for the share URLs and scan the training/repo corpus for the alleged keys, then replay. If no indexed/archived copy exists or every key is revoked/inactive (replay = unauthenticated baseline), the disclosure does not reproduce for that corpus.
+  - Sources: <https://airisk.mit.edu/ai-incidents/1186-reported-public-exposure-of-over-100-000-llm> · <https://www.nature.com/articles/s41598-026-68075-8_reference.pdf?error=cookies_not_supported&code=c440f38e-f257-459c-9107-976f082dc415> · <https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai>
 
 ## Tests
 
```

## 2026-11-05 14:14 — 63 diff lines
- items: 36 (supported 31), FP rules 6, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 36 items, 24 supported, 6 FP rules, 3 chains
+> evidence: 36 items, 31 supported, 6 FP rules, 3 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -27,6 +27,9 @@
 
 ## Recon signals (where to look)
 
+- A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If each response carries a timestamp derived only from the moment of the request, or no second timestamp from the same source exists to correlate against, then there is nothing to aggregate and the disclosure does not materialise.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 - A response header naming a specific framework version such as X-AspNet-Version is a passive-signal information disclosure because it lets an attacker select a matching public exploit without further probing.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the header carries a pinned non-version value with no build number, or a gateway strips the field before it reaches the client, then no version oracle exists for the attacker.
   - Sources: <https://capec.mitre.org/data/definitions/497.html> · <https://www.zaproxy.org/docs/alerts/10061/>
@@ -66,9 +69,18 @@
 - Information disclosure that only appears when the website is interacted with in unexpected ways is proved by replaying the eliciting request and recording the unexpected response bytes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the unexpected interaction only returns the standard WAF block page, or if the technical details shown are also published in the vendor's public documentation for the tested version.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
+- To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
+- To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.aggregate_to_exploitable_pattern) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 
 ## Validation bar (how to prove it)
 
+- A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If each collected value is unique per request and no cross-response or cross-host relationship exists, then no aggregation is possible and the disclosure remains noise regardless of how many instances were sampled.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
 - An application that returns distinct responses for different error states confirms information disclosure through observable discrepancy, even when no sensitive field is printed.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if every error state returns the same byte-identical generic response from the same endpoint, or if the only difference is a per-request nonce or trace id that does not correlate with the probed state.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
@@ -84,6 +96,9 @@
 
 ## Evidence requirements
 
+- A convincing observation for this class is: Identical responses mean no session-dependent disclosure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 - Hard-coded secrets, API keys, and credentials in source code.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
   - Sources: <https://blog.certcube.com/information-disclosure-guide/> · <https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-information-disclosure-vulnerabilities>
@@ -96,6 +111,12 @@
 
 ## Impact framing
 
+- An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
+- Source code disclosure via backup files, temp files, and .git metadata  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
+  - Sources: <https://cwe.mitre.org/data/definitions/552.html> · <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting>
 - Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
   - Sources: <https://capec.mitre.org/data/definitions/158.html> · <https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk> · <https://www.claroty.com/blog/cyberattack-on-norwegian-dam-highlights-password-exposure-risks>
```

## 2026-11-05 14:27 — 21 diff lines
- items: 37 (supported 32), FP rules 7, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 36 items, 31 supported, 6 FP rules, 3 chains
+> evidence: 37 items, 32 supported, 7 FP rules, 3 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -90,6 +90,9 @@
 
 ## False-positive rules (when to reject it)
 
+- A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
 - Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
   - Sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
```

## 2026-11-05 15:22 — 43 diff lines
- items: 36 (supported 36), FP rules 7, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 200 · OWASP A01:2021
-> evidence: 37 items, 32 supported, 7 FP rules, 3 chains
+> evidence: 36 items, 36 supported, 7 FP rules, 3 chains
 > maturity: **mature**
 
 Error output, directory listings or metadata reveal more about the system than the caller should learn.
@@ -48,12 +48,21 @@
 - Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
   - Sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
+- Exposed .git, .env and backup files, enabled directory listing, dangerous HTTP methods, and public cloud storage buckets give attackers direct reads and writes to secrets and application data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The exposure depends entirely on the actual ACL state: a bucket or file path with explicit deny settings, signed URLs, and anonymous read disabled does not allow anonymous reads or writes, and a server without autoindex and with restricted static-file serving is not vulnerable to directory listing. A finding must state what specific misconfiguration exposes which data, not merely name the class.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html> · <https://github.com/harshdhamaniya/web-application-security/blob/main/24-misconfiguration/README.md>
 - Internet-wide measurement found 320,102 public LLM services; >40% on plain HTTP, >210,000 without valid TLS, Ollama answering >35% of unauthenticated requests with ~15% leaking model/system info via `/show` (model metadata) and `/history` (prior inference/fine-tuning traces), plus system-prompt extraction from custom GPTs. A new disclosure surface (AI endpoints) entirely absent from DIGEST's IMDS/error/version set.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** Probe the endpoint unauthenticated: `GET /show`, `/history`, system-prompt extraction, and check scheme/TLS. If all return 401/403 or public-only metadata with no system prompt, history, or keys, the LLM disclosure does not reproduce on that deployment.
   - Sources: <https://arxiv.org/html/2505.02502> · <https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai>
+- It does not indicate successful exploitation on patched devices.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a patched host that was successfully exploited produces the query hit while a patched host with no exploitation does not, showing the query does distinguish exploitation and does indicate it on patched devices. Settle it by comparing query results across both patched cases and checking host telemetry; if the hit tracks exploitation rather than patch level, the claim fails.
+  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - LLM "share" features marked discoverable caused >143,000 conversations (ChatGPT, Claude, Copilot, Qwen, Mistral, Grok) containing API keys, JWT secrets, PII and business strategy to be indexed by search engines and permanently archived; separately, Truffle Security (Feb 2025) found >12,000 live keys in open-source LLM training datasets (Common Crawl), and healthcare LLM repos showed a 3.4× YoY rise (0.203%→0.698%) in exposed keys 2024→2025. Search/archive/training-data persistence is not in DIGEST.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** Search engines/archives for the share URLs and scan the training/repo corpus for the alleged keys, then replay. If no indexed/archived copy exists or every key is revoked/inactive (replay = unauthenticated baseline), the disclosure does not reproduce for that corpus.
   - Sources: <https://airisk.mit.edu/ai-incidents/1186-reported-public-exposure-of-over-100-000-llm> · <https://www.nature.com/articles/s41598-026-68075-8_reference.pdf?error=cookies_not_supported&code=c440f38e-f257-459c-9107-976f082dc415> · <https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai>
+- Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when submitting a nonexistent file parameter returns a generic error without the full pathname, or when the error does not disclose the resolved path. Settle it by requesting a file that does not exist and inspecting the error response; if the full pathname is absent, the information leak does not occur.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 
 ## Tests
 
@@ -69,6 +78,9 @@
 - Information disclosure that only appears when the website is interacted with in unexpected ways is proved by replaying the eliciting request and recording the unexpected response bytes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not a finding if the unexpected interaction only returns the standard WAF block page, or if the technical details shown are also published in the vendor's public documentation for the tested version.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
+- To decide this case, observe: Discard the report when the only artefact is your own filename echoed back in an error message, a stack trace, a directory listing of the web root, or a session cookie dropped on a custom 404 page, because none of those read a file outside the intended root.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 - To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 36 (supported 36), FP rules 7, chains 3, state mature

```diff
--- info_disclosure@current
+++ info_disclosure@new
@@ -1,6 +1,8 @@
 ---
 name: info_disclosure-hunting
 description: Use when hunting Information Disclosure in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
