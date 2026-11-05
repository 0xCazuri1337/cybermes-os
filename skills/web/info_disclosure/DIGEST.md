<!-- GENERATED from db/wks.db — do not edit -->
# Information Disclosure

> surface: `web` · CWE: 200 · OWASP: A01:2021
> maturity: **mature** — 36 items, 36 supported, 7 FP rules, 3 chains

Error output, directory listings or metadata reveal more about the system than the caller should learn.

**Aliases:** info disclosure, information exposure, verbose errors, debug exposure, secrets exposure

## Prerequisite

- **An internet-exposed SSH, SMB, RDP or Postgres service is discovered and compromised within minutes of exposure, so the exposure-to-compromise window is bounded by minutes rather than by the patch cycle.**  
  `high_confidence` · score 0.874 · disproved by: If the exposed service is reachable only from inside a segmented trust boundary, or sits behind an authenticated gateway that rejects anonymous and weak-credential connections, then the minutes-scale compromise window does not apply.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>

## Signal

- **A response header naming a specific framework version such as X-AspNet-Version is a passive-signal information disclosure because it lets an attacker select a matching public exploit without further probing.**  
  `high_confidence` · score 0.8965 · disproved by: If the header carries a pinned non-version value with no build number, or a gateway strips the field before it reaches the client, then no version oracle exists for the attacker.
  sources: <https://capec.mitre.org/data/definitions/497.html> · <https://www.zaproxy.org/docs/alerts/10061/>
- **An AWS account where resource-explorer-2:ListResources is called from a long-lived access key before July 2025 was a cloud information disclosure with no CloudTrail record, because the call was classified as a data event logging only if the customer enabled data-event logging.**  
  `high_confidence` · score 0.874 · disproved by: If the account already records resource-explorer-2 as a management event, or the calls originate from an ephemeral role session rather than a long-lived access key, then the enumeration leaves a log and the silence is genuine rather than structural.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/>
- **A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.**  
  `high_confidence` · score 0.8415 · disproved by: If each response carries a timestamp derived only from the moment of the request, or no second timestamp from the same source exists to correlate against, then there is nothing to aggregate and the disclosure does not materialise.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
- **Directory listings and crawler files expose hidden resources and structure.**  
  `high_confidence` · score 0.7425 · disproved by: Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
  sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting> · <https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html>

## Technique

- **Exposed .git, .env and backup files, enabled directory listing, dangerous HTTP methods, and public cloud storage buckets give attackers direct reads and writes to secrets and application data.**  
  `high_confidence` · score 0.921 · disproved by: The exposure depends entirely on the actual ACL state: a bucket or file path with explicit deny settings, signed URLs, and anonymous read disabled does not allow anonymous reads or writes, and a server without autoindex and with restricted static-file serving is not vulnerable to directory listing. A finding must state what specific misconfiguration exposes which data, not merely name the class.
  sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html> · <https://github.com/harshdhamaniya/web-application-security/blob/main/24-misconfiguration/README.md>
- **Any application on an EC2 instance can read instance metadata including IAM role credentials from the link-local address 169.254.169.254, and EKS pods by default can reach the worker node's metadata the same way.**  
  `high_confidence` · score 0.915 · disproved by: If the instance enforces IMDSv2 so a session token must be obtained by PUT before any read is honoured, and the token hop limit is left at default so intermediate proxies do not forward it, then a blind SSRF cannot retrieve credentials.
  sources: <https://securitylabs.datadoghq.com/articles/misconfiguration-spotlight-imds/> · <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/eks-pods-can-steal-host-credentials/> · <https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/>
- **Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.**  
  `high_confidence` · score 0.818 · disproved by: Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md>
- **Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided.**  
  `high_confidence` · score 0.8055 · disproved by: Refuted when submitting a nonexistent file parameter returns a generic error without the full pathname, or when the error does not disclose the resolved path. Settle it by requesting a file that does not exist and inspecting the error response; if the full pathname is absent, the information leak does not occur.
  sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
- **It does not indicate successful exploitation on patched devices.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when a patched host that was successfully exploited produces the query hit while a patched host with no exploitation does not, showing the query does distinguish exploitation and does indicate it on patched devices. Settle it by comparing query results across both patched cases and checking host telemetry; if the hit tracks exploitation rather than patch level, the claim fails.
  sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
- **Internet-wide measurement found 320,102 public LLM services; >40% on plain HTTP, >210,000 without valid TLS, Ollama answering >35% of unauthenticated requests with ~15% leaking model/system info via `/show` (model metadata) and `/history` (prior inference/fine-tuning traces), plus system-prompt extraction from custom GPTs. A new disclosure surface (AI endpoints) entirely absent from DIGEST's IMDS/error/version set.**  
  `high_confidence` · score 0.7675 · disproved by: ** Probe the endpoint unauthenticated: `GET /show`, `/history`, system-prompt extraction, and check scheme/TLS. If all return 401/403 or public-only metadata with no system prompt, history, or keys, the LLM disclosure does not reproduce on that deployment.
  sources: <https://arxiv.org/html/2505.02502> · <https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai>
- **LLM "share" features marked discoverable caused >143,000 conversations (ChatGPT, Claude, Copilot, Qwen, Mistral, Grok) containing API keys, JWT secrets, PII and business strategy to be indexed by search engines and permanently archived; separately, Truffle Security (Feb 2025) found >12,000 live keys in open-source LLM training datasets (Common Crawl), and healthcare LLM repos showed a 3.4× YoY rise (0.203%→0.698%) in exposed keys 2024→2025. Search/archive/training-data persistence is not in DIGEST.**  
  `high_confidence` · score 0.7285 · disproved by: ** Search engines/archives for the share URLs and scan the training/repo corpus for the alleged keys, then replay. If no indexed/archived copy exists or every key is revoked/inactive (replay = unauthenticated baseline), the disclosure does not reproduce for that corpus.
  sources: <https://airisk.mit.edu/ai-incidents/1186-reported-public-exposure-of-over-100-000-llm> · <https://www.nature.com/articles/s41598-026-68075-8_reference.pdf?error=cookies_not_supported&code=c440f38e-f257-459c-9107-976f082dc415> · <https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai>

## Test

- **A production endpoint that serves a debugging or diagnostic feature proves information disclosure when the diagnostic output is reachable without an internal-only credential.**  
  `high_confidence` · score 0.984 · disproved by: Not a finding if the diagnostic path returns 403 to unauthenticated callers and only serves its output over an internal-only interface, or if the response body is a static public status page with no internal data.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
- **A robots.txt or directory listing that reveals paths to internal or backup files proves information disclosure when an unauthenticated request retrieves the listed file and its content is not publicly served.**  
  `high_confidence` · score 0.984 · disproved by: Not a finding if the listed file returns the generic 404 body for both the exact name and a random name, or if the listing is only a decoy honeypot that serves identical public marketing content to anonymous and authenticated callers.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
- **An error response that names a database table or column proves information disclosure, because it hands the tester schema knowledge that can be fed into an injection payload.**  
  `high_confidence` · score 0.954 · disproved by: Not a finding if the message names only generic client-side field labels (for example 'invalid email') with no backend identifiers, and the same response is returned for a wrong-type probe as for a missing-field probe.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
- **To decide this case, observe: The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test.**  
  `high_confidence` · score 0.948 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
- **Information disclosure that only appears when the website is interacted with in unexpected ways is proved by replaying the eliciting request and recording the unexpected response bytes.**  
  `high_confidence` · score 0.918 · disproved by: Not a finding if the unexpected interaction only returns the standard WAF block page, or if the technical details shown are also published in the vendor's public documentation for the tested version.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
- **To decide this case, observe: The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples.**  
  `high_confidence` · score 0.869 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (info_disclosure.validation.aggregate_to_exploitable_pattern) states the full boundary.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>
- **To decide this case, observe: Discard the report when the only artefact is your own filename echoed back in an error message, a stack trace, a directory listing of the web root, or a session cookie dropped on a custom 404 page, because none of those read a file outside the intended root.**  
  `high_confidence` · score 0.863 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
  sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>

## Validation

- **An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.**  
  `high_confidence` · score 0.954 · disproved by: If the unauthenticated and authenticated responses are byte-identical, or the only difference is a session cookie or CSRF token carrying no server-side data, then no information crossed the authorisation boundary and there is no disclosure to validate.
  sources: <https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/s3-bucket-public-acl/> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
- **An application that returns distinct responses for different error states confirms information disclosure through observable discrepancy, even when no sensitive field is printed.**  
  `high_confidence` · score 0.918 · disproved by: Not a finding if every error state returns the same byte-identical generic response from the same endpoint, or if the only difference is a per-request nonce or trace id that does not correlate with the probed state.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
- **A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.**  
  `high_confidence` · score 0.8415 · disproved by: If each collected value is unique per request and no cross-response or cross-host relationship exists, then no aggregation is possible and the disclosure remains noise regardless of how many instances were sampled.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.zaproxy.org/docs/alerts/10096/>

## Fp Rule

- **Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.**  
  `high_confidence` · score 0.899 · disproved by: If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
  sources: <https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/> · <https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/>
- **A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable.**  
  `high_confidence` · score 0.8905 · disproved by: It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.
  sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>

## Evidence

- **A convincing observation for this class is: Identical responses mean no session-dependent disclosure.**  
  `high_confidence` · score 0.893 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.validation.differential_response_comparison) states the full boundary.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
- **Verbose error messages and stack traces disclose sensitive internals.**  
  `high_confidence` · score 0.8815 · disproved by: Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure> · <https://blog.certcube.com/information-disclosure-guide/>
- **Version disclosure chains to CVE exploitation.**  
  `high_confidence` · score 0.842 · disproved by: Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
  sources: <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages> · <https://www.tenable.com/cve/CVE-2017-5638>
- **Hard-coded secrets, API keys, and credentials in source code.**  
  `high_confidence` · score 0.7375 · disproved by: Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
  sources: <https://blog.certcube.com/information-disclosure-guide/> · <https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-information-disclosure-vulnerabilities>

## Impact

- **Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.**  
  `high_confidence` · score 0.89 · disproved by: If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
  sources: <https://capec.mitre.org/data/definitions/158.html> · <https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk> · <https://www.claroty.com/blog/cyberattack-on-norwegian-dam-highlights-password-exposure-risks>
- **An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.**  
  `high_confidence` · score 0.8575 · disproved by: The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
  sources: <https://capec.mitre.org/data/definitions/118.html> · <https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/> · <https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md>
- **Source code disclosure via backup files, temp files, and .git metadata**  
  `high_confidence` · score 0.824 · disproved by: Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
  sources: <https://cwe.mitre.org/data/definitions/552.html> · <https://portswigger.net/web-security/information-disclosure> · <https://portswigger.net/web-security/information-disclosure/exploiting>

## Variant

- **A hard-coded API key, IP address, or database credential in client source is a variant of information disclosure that leads directly to compromise when the secret is replayed.**  
  `high_confidence` · score 0.984 · disproved by: Not a finding if the identified string is a public publishable key scoped to a single demo tenant, and a replay from an unrelated endpoint returns the same unauthenticated response as the baseline.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
- **A disclosed framework version is a variant of information disclosure that becomes a high-severity weapon when an old version with a known vulnerability is confirmed.**  
  `high_confidence` · score 0.918 · disproved by: Not a finding as a standalone issue if the disclosed version is fully patched and no documented exploit for that build exists; the observation is then a hardening note, not a vulnerability.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
- **An information disclosure variant leaks technical detail through verbose error messages, so a malformed request parameter returns an error response containing framework, path or query details that aid further attacks.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the error response contains no implementation detail and matches the generic error baseline, showing errors are handled without disclosure.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>

## Bypass

- **Developer comments left in production markup bypass the sensitive-data policy, because a comment mentioning an internal endpoint or secret makes the value reachable to any client.**  
  `high_confidence` · score 0.948 · disproved by: Not a finding if the comment contains only generic author credits with no endpoints, credentials, or internal hostnames, and the commented-out route returns 404 to every caller.
  sources: <https://cwe.mitre.org/data/definitions/200.html> · <https://portswigger.net/web-security/information-disclosure>
- **An attacker bypasses attribution of cloud enumeration by querying a service-linked-role-backed resource index rather than calling resource APIs directly, because the resulting requests are logged against the AWS service role and not against the compromised identity.**  
  `high_confidence` · score 0.899 · disproved by: If the account already logs resource-explorer-2 as a management event, or the enumeration is performed with the compromised key directly rather than through the service role's index, then the requests remain attributable to the identity and the laundering bypass does not apply.
  sources: <https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/> · <https://unit42.paloaltonetworks.com/exposed-services-public-clouds/>

## False-positive rules

- **Hypothesis:** JavaScript source maps are fetchable unauthenticated and expose the unminified application, therefore this is sensitive information disclosure
  - **Invalidated by:** Zero hits across roughly a megabyte of sourcesContent. The single token-like literal was a public SDK application id already present in the served bundle, and one map was vendor boilerplate. The maps are live and genuinely reveal structure, but they contain nothing sensitive
  - **Rule:** Source maps being served is a hardening gap. It becomes a sensitive disclosure only when the sourcesContent carries credentials, keys, PII or internal endpoints. Scan the extracted sources for those patterns and report the count; zero hits means the finding reduces to unminified code, which most programmes explicitly exclude

- **Hypothesis:** A path discovered in source maps is an internal API contract, therefore the application exposes undocumented internal endpoints
  - **Invalidated by:** The paths appear only as page-route constants or as placeholder field values inside a public documentation example; neither is a reachable server endpoint. The 'internal contract' framing did not survive the check
  - **Rule:** Before reporting an endpoint discovered in source or docs, prove the client issues a request to it. A string that is only a page-route constant, or an example value inside a public docs example, is not an exposed endpoint

- **Hypothesis:** An admin information endpoint discloses project configuration including a registration flag, therefore the deployment is misconfigured
  - **Invalidated by:** Collections and users returned forbidden, schema introspection was disabled, and authentication rejected the credentials. The disclosed flag described a configuration that was in fact enforced, and the version was not disclosed so no known vulnerability maps to it
  - **Rule:** A config endpoint that reports a hardening flag is not a finding when the endpoints that flag protects actually enforce it. Enumerate the protected surface before reporting the disclosure; if it is all forbidden or disabled, the disclosure documents a working control

- **Hypothesis:** The application lacks HSTS, therefore it is vulnerable to downgrade attacks
  - **Invalidated by:** HSTS is present on all the real application and API paths; only the root redirect lacks it, and that response is a redirect rather than content. Session cookies on the media host carried HttpOnly, SameSite and Secure
  - **Rule:** Measure a security header on the paths that actually serve content and set session state, not on a root redirect. HSTS absent only from the redirect while present on every real path is cosmetic

- **Hypothesis:** Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.
  - **Invalidated by:** If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
  - **Rule:** Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.

## Related classes (via chains)

- `sqli` SQL Injection (3 chains)
- `lateral_movement` Lateral Movement (1 chains)
- `internal_recon` Internal Network Reconnaissance (1 chains)
- `ad_enumeration` Active Directory Enumeration (1 chains)
