# Methodology — Information Disclosure

> Derived from 36 verified items. Regenerate with `python -m wks.methodgen --class info_disclosure --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Error output, directory listings or metadata reveal more about the system than the caller should learn.

**References.** CWE-200 · A01:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**An internet-exposed SSH, SMB, RDP or Postgres service is discovered and compromised within minutes of exposure, so the exposure-to-compromise window is bounded by minutes rather than by the patch cycle.**

Unit 42 deployed 320 honeypots across North America, APAC and Europe running SSH, Samba, Postgres and RDP and measured the gap between exposure and first successful authentication. 80 percent of the honeypots were compromised within 24 hours and every honeypot within a week; the most attacked SSH honeypot was compromised 169 times in a single day and the average SSH honeypot 26 times daily. One actor compromised 96 percent of the Postgres honeypots globally within 30 seconds. Two results matter for hunting. The exposure-to-compromise interval is minutes, so a remediation SLA expressed in days describes a different world than the one the attacker acts in. And 85 percent of attacker IPs were seen on only a single day, meaning a blocklist generated from yesterday protects nothing today; the study notes layer-3 IP-based firewalls are ineffective for exactly this reason. Detection must move to the authentication layer where the repeated weak-credential pattern is visible even though the source address is new each time.

- *Disproof:* If the exposed service is reachable only from inside a segmented trust boundary, or sits behind an authenticated gateway that rejects anonymous and weak-credential connections, then the minutes-scale compromise window does not apply.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/118.html); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/exposed-services-public-clouds/)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**A response header naming a specific framework version such as X-AspNet-Version is a passive-signal information disclosure because it lets an attacker select a matching public exploit without further probing.**

ZAP ships a passive scan rule dedicated to this header pair, which is itself the evidence the signal is worth acting on: the alert fires on response traffic alone, with no crafted request. The rule summary states that the server leaks information via the X-AspNet-Version and X-AspNetMvc-Version response header fields, and the remediation is a server configuration change rather than a code change, meaning the fix is available wherever the platform supports suppressing the field. The Other Info names the attacker's use directly: the disclosed information can be used to exploit known vulnerabilities. That is why the class matters despite a Low rating. The information content is one version number, but it converts an open-ended search across all ASP.NET CVEs into a lookup against a version-keyed list. The hunting action is to inventory every host emitting a version-bearing header, confirm whether the value is a real version or a redacted constant, and where real, correlate against the advisory feed for that exact version rather than filing it as cosmetic.

- *Disproof:* If the header carries a pinned non-version value with no build number, or a gateway strips the field before it reaches the client, then no version oracle exists for the attacker.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/497.html); [zaproxy.org](https://www.zaproxy.org/docs/alerts/10061/)

**An AWS account where resource-explorer-2:ListResources is called from a long-lived access key before July 2025 was a cloud information disclosure with no CloudTrail record, because the call was classified as a data event logging only if the customer enabled data-event logging.**

Datadog Security Research reported that resource-explorer-2:ListResources previously did not log to AWS CloudTrail without additional configuration through data events, and that without this configuration customers were unlikely to detect the technique or know it was being used. The mechanism makes this a disclosure signal rather than a logging bug. Resource Explorer works through a service-linked role, AWSServiceRoleForResourceExplorer, that regularly enumerates AWS resources in the account and adds them to an index. An attacker with any valid credential queries that index instead of calling Describe APIs directly, so the traffic is attributed to the service role and carries none of the attacker's own calls. The inventory returned includes ARNs, resource types, owning account IDs and regions for every indexed resource. AWS reclassified the call as a management event on 15 July 2025 so it now logs by default; before that date absence of the log line proved nothing. The general lesson: for every cloud API, check whether its event class means an auditor sees it by default or only after deliberate configuration.

- *Disproof:* If the account already records resource-explorer-2 as a management event, or the calls originate from an ephemeral role session rather than a long-lived access key, then the enumeration leaves a log and the silence is genuine rather than structural.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/118.html); [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/)

**A bare Unix epoch timestamp in an otherwise generic response is an information disclosure only when it can be aggregated across responses to expose an exploitable pattern, making aggregation the deciding test rather than presence.**

ZAP's timestamp-disclosure rule is classified Passive with CWE-497 and its summary is deliberately narrow: a timestamp was disclosed by the application or web server. The remediation guidance is the part worth internalising because it makes the signal conditional. Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns. That is the disproof test written by the tool authors. A single epoch value is near noise and says almost nothing about the system; the series carries the information. A build timestamp on every response across many hosts reveals a shared deploy window and therefore a fleet that restarts together. A timestamp inside a signed token or cache key reveals the secret rotation epoch. A timestamp differing per response by a fixed interval leaks the internal scheduler period. The hunting action is not to flag and move on: collect the timestamp across responses from the same host, plot the deltas, and escalate only when a repeating interval or cross-host shared window appears.

- *Disproof:* If each response carries a timestamp derived only from the moment of the request, or no second timestamp from the same source exists to correlate against, then there is nothing to aggregate and the disclosure does not materialise.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/118.html); [zaproxy.org](https://www.zaproxy.org/docs/alerts/10096/)

**Directory listings and crawler files expose hidden resources and structure.**

Web servers configured to list directory contents, or that reveal crawler files such as robots.txt and sitemap.xml, disclose resource structure and the existence/location of sensitive files.

- *Disproof:* Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
- *Evidence:* high_confidence — [portswigger.net](https://portswigger.net/web-security/information-disclosure); [top10.owasp.org](https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Exposed .git, .env and backup files, enabled directory listing, dangerous HTTP methods, and public cloud storage buckets give attackers direct reads and writes to secrets and application data.**

Treat misconfiguration as a checklist of sub-classes rather than one bug. Defaults and weak configuration: default credentials on admin panels, databases, and devices, and sample or example applications left installed. Verbose errors and information disclosure: stack traces, framework debug pages such as the Flask interactive debugger and Django yellow error page, ASP.NET detailed errors, internal file paths and hostnames in error text, and Server or X-Powered-By version banners. Directory listing and exposed files: autoindex left on, and individually reachable files that should not be public such as .git/, .env, .bak and editor backups like config.php~, .DS_Store, Spring Boot /actuator and /debug endpoints, Swagger or OpenAPI docs, and phpinfo pages. Missing or weak security headers are a defence-in-depth gap rather than a standalone bug. Permissive CORS, dangerous HTTP methods such as TRACE, PUT, DELETE and OPTIONS where not needed, overly permissive file permissions, and public object-storage buckets round out the class. Public buckets are where the class turns critical, because the secrets usually authenticate to systems well beyond the web application.

- *Disproof:* The exposure depends entirely on the actual ACL state: a bucket or file path with explicit deny settings, signed URLs, and anonymous read disabled does not allow anonymous reads or writes, and a server without autoindex and with restricted static-file serving is not vulnerable to directory listing. A finding must state what specific misconfiguration exposes which data, not merely name the class.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/16.html); [github.com](https://github.com/harshdhamaniya/web-application-security/blob/main/24-misconfiguration/README.md); [top10.owasp.org](https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html)

**Any application on an EC2 instance can read instance metadata including IAM role credentials from the link-local address 169.254.169.254, and EKS pods by default can reach the worker node's metadata the same way.**

Datadog's Misconfiguration Spotlight states the exposure precisely: instance metadata is accessible to any application running on an EC2 instance via a link-local address, 169.254.169.254. The metadata is described as important information about each individual instance including the AMI ID, hostname and associated security groups, and in a security context, if an IAM role is associated with the instance, then IAM credentials for that role are available in the instance metadata. The attacker path is therefore generic: find any SSRF or RCE on the instance, then read metadata. A common technique for cloud attackers is to steal IAM credentials from instance metadata via server-side request forgery, and their guidance is to look for SSRF in web applications running on EC2 and, when found, access the instance metadata and steal IAM credentials; Mandiant had already identified a threat actor doing this with CVE-2021-21311. IMDSv2 is the control and it is specifically an information-disclosure control: session-oriented, requiring a token from a PUT request passed in a header, which blocks the blind SSRF a GET-based reader cannot satisfy. Adoption is the weak point, with as many as 93 percent of all EC2 instances not enforcing IMDSv2. The container variant matters separately because pods by default can reach the worker node metadata.

- *Disproof:* If the instance enforces IMDSv2 so a session token must be obtained by PUT before any read is honoured, and the token hop limit is left at default so intermediate proxies do not forward it, then a blind SSRF cannot retrieve credentials.
- *Evidence:* high_confidence — [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/misconfiguration-spotlight-imds/); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/)

**Client-side disclosure is mined from shipped JavaScript, which routinely exposes API base URLs, internal hostnames, and commented-out credentials absent from the HTML.**

In practice on HTB this shows up as: Obfuscation is a technique used to make a script more difficult to read by humans but allows it to function the same from a technical point of view, though performance may be slower. This is usually achieved automatically by using an obfuscation tool, which takes code as an input, and attempts to re-write the code in a way that is much more difficult to read, depending on its design.
For example, code obfuscators often turn the code into a dictionary of all of the words and symbols used within the code and then attempt to rebuild the original code during execution by referring to each word and symbol from the dictionary. The following is an example of a simple JavaScript code being obfuscated:
	http://beautifytools.com/javascript-obfuscator.php

Write-up provenance: Esther7171/HackTheBox-Writeups-Walkthroughs :: Write-ups/Academy/01. Pre-Engagement/07. JavaScript Deobfuscation/JavaScript Deobfuscation.md (4818 words, classified web).

- *Disproof:* Refuted when the shipped bundle contains no internal hostname, key, or credential and every reference is a public endpoint already visible in the HTML.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/200.html); [portswigger.net](https://portswigger.net/web-security/information-disclosure); [raw.githubusercontent.com](https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/01.%20Pre-Engagement/07.%20JavaScript%20Deobfuscation/JavaScript%20Deobfuscation.md)

**Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided.**

(result) 
 
 
  
 
 
 
 
 
 /users/cwe/profiles/../../../etc/passwd 
 
 
 
 
 
 
 
 
 
 
 
 When the file is opened, the operating system resolves the "../" during path canonicalization and actually accesses this file: 
 
 
 
 
 
 
 
 
 (result) 
 
 
  
 
 
 
 
 
 /etc/passwd 
 
 
 
 
 
 
 
 
 
 
 
 As a result, the attacker could read the entire text of the password file. 
 
 
 
 
 Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided. Because of the lack of output encoding of the file that is retrieved, there might also be a cross-site scripting problem ( CWE-79 ) if profile contains any HTML, but other code would need to be examined. 
 
 
 
 
 
 
 Example 2 
 
 
 In the example below, the path to a dictionary file is read from a system property and used to initialize a File object. 
 
 
 
 
 
 
 
 
 
 
 (bad code) 
 
 
 Examp

- *Disproof:* Refuted when submitting a nonexistent file parameter returns a generic error without the full pathname, or when the error does not disclose the resolved path. Settle it by requesting a file that does not exist and inspecting the error response; if the full pathname is absent, the information leak does not occur.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/22.html); [owasp.org](https://owasp.org/www-community/attacks/Path_Traversal)

**It does not indicate successful exploitation on patched devices.**

dating and patching will not remove access for attackers that have already established persistence within a compromise the network. 
 As of Sept. 27, 2026, Palo Alto Networks Cortex Xpanse has identified the presence of 50,277 exposed instances potentially vulnerable to these CVEs based on our telemetry. 
 Unit 42 Managed Threat Hunting Queries 
 This query looks for CVE-2026-88771 log poisoning. It does not indicate successful exploitation on patched devices. Unpatched devices will lead to execution if this log poisoning is present on a system. 

 
 
 
 
 
 
dataset = citrix_adc_raw 
 
| filter _raw_log contains "pitboss" 
 
| alter log_type = arrayindex(regextract(_raw_log, " ]+>(?:[A-Za-z]{3}[ ]+[0-9]{1,2}[ ]+|[ ]+[0-9]{2}/[0-9]{2}/[0-9]{4}:)[0-9]{2}:[0-9]{2}:[0-9]{2}.+default ([\w]+)"), 0), 
 
log_sub_type = arrayindex(regextract(_raw_log, " ]+>(?:

- *Disproof:* Refuted when a patched host that was successfully exploited produces the query hit while a patched host with no exploitation does not, showing the query does distinguish exploitation and does indicate it on patched devices. Settle it by comparing query results across both patched cases and checking host telemetry; if the hit tracks exploitation rather than patch level, the claim fails.
- *Evidence:* high_confidence — [blog.trailofbits.com](https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/); [helpnetsecurity.com](https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/)

**Internet-wide measurement found 320,102 public LLM services; >40% on plain HTTP, >210,000 without valid TLS, Ollama answering >35% of unauthenticated requests with ~15% leaking model/system info via `/show` (model metadata) and `/history` (prior inference/fine-tuning traces), plus system-prompt extraction from custom GPTs. A new disclosure surface (AI endpoints) entirely absent from DIGEST's IMDS/error/version set.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ID-1. Public LLM endpoint disclosure — model/system info, /show, /history, plain-HTTP (2025 measurement)

- *Disproof:* ** Probe the endpoint unauthenticated: `GET /show`, `/history`, system-prompt extraction, and check scheme/TLS. If all return 401/403 or public-only metadata with no system prompt, history, or keys, the LLM disclosure does not reproduce on that deployment.
- *Evidence:* high_confidence — [arxiv.org](https://arxiv.org/html/2505.02502); [www.scworld.com](https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai)

**LLM "share" features marked discoverable caused >143,000 conversations (ChatGPT, Claude, Copilot, Qwen, Mistral, Grok) containing API keys, JWT secrets, PII and business strategy to be indexed by search engines and permanently archived; separately, Truffle Security (Feb 2025) found >12,000 live keys in open-source LLM training datasets (Common Crawl), and healthcare LLM repos showed a 3.4× YoY rise (0.203%→0.698%) in exposed keys 2024→2025. Search/archive/training-data persistence is not in DIGEST.**

2026 web-improve research (A2A/OpenCode cross-checked). Title: ID-3. Discoverable share-link / training-data disclosure — 143k LLM conversations indexed & archived (2024-2025)

- *Disproof:* ** Search engines/archives for the share URLs and scan the training/repo corpus for the alleged keys, then replay. If no indexed/archived copy exists or every key is revoked/inactive (replay = unauthenticated baseline), the disclosure does not reproduce for that corpus.
- *Evidence:* high_confidence — [airisk.mit.edu](https://airisk.mit.edu/ai-incidents/1186-reported-public-exposure-of-over-100-000-llm); [www.nature.com](https://www.nature.com/articles/s41598-026-68075-8_reference.pdf?error=cookies_not_supported&code=c440f38e-f257-459c-9107-976f082dc415); [www.scworld.com](https://www.scworld.com/feature/leaky-chatbots-understanding-sensitive-information-disclosure-in-ai)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**An information disclosure is confirmed by comparing the same request sent unauthenticated and with a valid session and by differencing responses across object identifiers: if a field the unauthenticated caller should not influence differs, the response content is the disclosure.**

CAPEC frames the underlying condition: by exploiting weaknesses in the design or configuration of the target and its communications, an adversary is able to get the target to reveal more information than intended, and the information retrieved may aid the adversary in making inferences about potential weaknesses. The word intended is what makes this a differential test rather than an inventory. The procedure is a baseline and a comparison. The baseline is the request sent with no credentials, captured byte for byte including status, headers and body length. The comparison is the identical request under a valid session, or with a single identifier changed. Three outcomes are distinguishable. Identical responses mean no session-dependent disclosure. A status change alone is an existence oracle, still a disclosure because the caller learned something they had no right to know. A body or header field populated in only one response is a direct disclosure of server-side data. The trap is diffing against an unrelated endpoint: two pages on the same application share headers, so a naive comparison attributes ordinary template output to the object under test. Vary one dimension per pair, hold the rest fixed, and record the baseline so later changes can be distinguished from output that was always there.

- *Disproof:* If the unauthenticated and authenticated responses are byte-identical, or the only difference is a session cookie or CSRF token carrying no server-side data, then no information crossed the authorisation boundary and there is no disclosure to validate.
- *Evidence:* high_confidence — [checkmarx.com](https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/); [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/s3-bucket-public-acl/)

**An application that returns distinct responses for different error states confirms information disclosure through observable discrepancy, even when no sensitive field is printed.**

Capture a baseline response for a valid request, then replay the identical request with each error state varied one at a time (unknown identifier, invalid format, wrong type) and compare status code, body length, and timing. If two error states produce systematically different responses, the attacker gains an enumeration oracle. Verify the oracle is end-to-end (reproducible across ten replays) before reporting, and confirm it survives session-expiry and cache-busting headers.

- *Disproof:* Not a finding if every error state returns the same byte-identical generic response from the same endpoint, or if the only difference is a per-request nonce or trace id that does not correlate with the probed state.
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html); [portswigger.net](https://portswigger.net/web-security/information-disclosure)

**A low-entropy disclosure such as a timestamp, build identifier or repeated internal hostname is promoted from finding to vulnerability only when values collected across multiple responses or hosts aggregate into a pattern that narrows an attacker's search space.**

The aggregation requirement is stated by the tool authors themselves. ZAP's remediation guidance for its timestamp-disclosure rule says to manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns. Both clauses matter. The first asks whether the individual value is itself sensitive, which for an epoch timestamp is usually no. The second asks whether the sequence is, which is sometimes decisively yes. Aggregation succeeds when a value is drawn from a small space. Build timestamps let an attacker restrict candidate advisories to versions released before the build date. A repeated internal hostname or staging subdomain turns guessing into a lookup against a candidate list. A monotonically increasing identifier discloses the record count of a table, which directly answers a question the caller had no right to ask. A constant delta between successive values leaks the internal scheduler or batching period. The validation procedure is to sample the same field from many responses and hosts, then ask two questions: is the value space small, and is the pattern stable across samples. Only when both are true does the item clear the bar, and the write-up should carry the collected series as evidence rather than the single instance that triggered it.

- *Disproof:* If each collected value is unique per request and no cross-response or cross-host relationship exists, then no aggregation is possible and the disclosure remains noise regardless of how many instances were sampled.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/118.html); [zaproxy.org](https://www.zaproxy.org/docs/alerts/10096/)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**Coordinated scraping of a platform's public API surface, including public repositories, gists, followers and org memberships, all returning HTTP 200 with no failed-auth signal, is the platform working as designed and is a false positive for information disclosure unless the activity is shown to have crossed into private data.**

Datadog Security Research observed a sustained pattern of this and wrote the disproof conditions into their own analysis. A large share of GitHub's API surface is reachable without authentication: listing an organization's public repositories, walking a user's followers and following lists, enumerating gists, starred repos and org memberships, and running GraphQL queries against public objects all return data. Because these paths are public by design, requests produce HTTP 200 responses and generate no failed-auth signal, and an operator can build a detailed map of an organization, such as its public repositories, its members, who those members follow, and which projects they touch, entirely from public data. The traffic blends into normal API usage, and GitHub does not populate geolocation data for events on external resources, which limits attribution. Datadog tracked more than 50 ghost accounts, created two to five years earlier and left dormant before activation, using user agents like GitHub-Company-Scraper. None of that makes the platform vulnerable. The false-positive rule is narrow and checkable: no authentication boundary was crossed, so there is no disclosure. The escalation trigger is equally explicit, since the same activity escalated past public information enumeration, appearing to successfully clone private repositories; that converts a detection into a breach finding. Hunt the correlation fields rather than the volume: user agent, token type, source ASN, attempted actions.

- *Disproof:* If the activity is shown to have successfully cloned private repositories or used a compromised token to read non-public objects, then it crossed the design boundary and the finding is a real disclosure rather than a false positive.
- *Evidence:* high_confidence — [checkmarx.com](https://checkmarx.com/blog/move-over-verbose-error-messages-graphql-apis-are-here/); [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/coordinated-github-api-enumeration/)

**A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable.**

Mechanism: A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable. How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.

- *Disproof:* It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.
- *Evidence:* high_confidence — [docs.docker.com](https://docs.docker.com/engine/security/); [httpd.apache.org](https://httpd.apache.org/docs/2.4/mod/core.html)

## 6. Known bypasses

_Filters and controls that have defeated the techniques above. Treat these as the reason a naive test fails, not as proof of safety._

**Developer comments left in production markup bypass the sensitive-data policy, because a comment mentioning an internal endpoint or secret makes the value reachable to any client.**

Retrieve each production page as an unauthenticated client and compare the rendered DOM against the raw response bytes; search the raw payload for comment syntax, TODO markers, and internal hostnames. If a comment names an internal API, a test credential, or a staging host, verify it by replaying that endpoint with the disclosed parameter and observing a differential response. Hash the proof by recording the exact comment text and the endpoint that answered.

- *Disproof:* Not a finding if the comment contains only generic author credits with no endpoints, credentials, or internal hostnames, and the commented-out route returns 404 to every caller.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/200.html); [portswigger.net](https://portswigger.net/web-security/information-disclosure)

**An attacker bypasses attribution of cloud enumeration by querying a service-linked-role-backed resource index rather than calling resource APIs directly, because the resulting requests are logged against the AWS service role and not against the compromised identity.**

The technique is described by Datadog as proxying enumeration activity through an AWS service, so that those API calls aren't traced back to the identity the threat actor compromised. AWS Resource Explorer is a resource search and discovery service that works using a service-linked role named AWSServiceRoleForResourceExplorer, which regularly enumerates AWS resources in the account and adds them to an index. From the offensive perspective attackers can avoid making direct API calls themselves: instead they query the index and launder their enumeration calls through the service, disassociating that activity from themselves. Invoked with no additional parameters, resource-explorer-2:ListResources returns the default view, which by default includes all resources currently indexed, each entry carrying ARN, OwningAccountId, Region, ResourceType, Service and LastReportedAt. That is a full account inventory from one call, and it is the same shape as any exposed-service inventory an attacker builds before choosing an entry point: once an attacker knows which services exist and are reachable, the choice of first foothold narrows to a small known-vulnerable set, which is exactly how exposed services became a primary initial-access route. AWS reclassified the call as a management event on 15 July 2025, closing the bypass for new accounts; the defensive replacements Datadog proposes are an SCP blocking the Resource Explorer service, and alerts when CreateIndex or ListResources is called from a long-lived access key, which is the only identity signal left once the call is attributed to the role.

- *Disproof:* If the account already logs resource-explorer-2 as a management event, or the enumeration is performed with the compromised key directly rather than through the service role's index, then the requests remain attributable to the identity and the laundering bypass does not apply.
- *Evidence:* high_confidence — [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/enumerating-aws-the-quiet-way-cloudtrail-free-discovery-with-resource-explorer/); [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/exposed-services-public-clouds/)

## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 7. Impact

_What is actually demonstrable, and what to stop claiming._

**Where exposure measurement reports that more than 80 percent of OT control, power monitoring and IoT systems communicate over legacy insecure protocols such as BACnet and MODBUS, the disclosed asset and protocol inventory is what makes physical disruption a reachable outcome rather than a theoretical one.**

Claroty's Team82 data centre research quantifies the chain rather than asserting it, over a data set of more than 750,000 assets. Its critical qualifier is that while it's rare that assets are directly connected to the internet, they are not inherently protected from cyberattacks, and direct connectivity is not always a prerequisite for compromise. The mechanism is proximity: attackers can often find success moving laterally after the compromise of an asset that is usually no more than one hop from an exposed CPS asset. Data center asset exposures are reached via indirect pathways into operational environments through interconnected IT systems, third-party remote access, remote management services, and trusted network relationships. The exposure profile follows: more than 80 percent of OT control systems, power monitoring and IoT systems communicate over legacy, insecure protocols such as BACnet and MODBUS, 88 percent of BMS communicate over insecure protocols with 40 percent containing outdated firmware, and 23 percent of IoT devices are vulnerable to known exploited vulnerabilities. Claroty's own Norwegian dam case shows the terminal outcome of this chain, where attackers compromised a weak password and manipulated valves, causing an increase in water discharge above the mandated minimum flow, undetected for four hours. The hunting use is to treat a disclosed OT asset inventory as a prioritisation input: the one-hop rule tells you which disclosed assets to trace forward to physical consequence.

- *Disproof:* If the disclosed inventory cannot be reached from the adversary's compromised asset, or the OT segment is segmented such that no path exists from IT to the affected devices, then the disclosure informs attack planning without enabling physical impact.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/158.html); [claroty.com](https://www.claroty.com/blog/data-center-exposures-and-the-pathways-putting-data-center-assets-at-risk)

**An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.**

An endpoint surfaced by web page source review is a triage lead whose severity depends on what that endpoint exposes, ranging from an authentication bypass to a sensitive information leak.

HackTricks reference: codereviewtips (https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md)

- *Disproof:* The endpoint turns out to be unreachable or fully authorized and exposes neither sensitive data nor an authentication decision.
- *Evidence:* high_confidence — [capec.mitre.org](https://capec.mitre.org/data/definitions/118.html); [checkmarx.com](https://checkmarx.com/blog/ericsson-sensitive-data-exposure-via-trace-axd/); [kathan19.gitbook.io](https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md)

**Source code disclosure via backup files, temp files, and .git metadata**

Temporary backup files (e.g., .bak, ~ suffix), source files placed under web roots, and exposed .git directories let attackers download application source, including hard-coded credentials and internal paths.

- *Disproof:* Refuted if the exposure vector is removed: generic error responses, disabled directory listing, non-URL session exchange, allowlisted Host for password resets, excluded backup/.git files, no hardcoded secrets, sanitized version banners and patched frameworks.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/552.html); [portswigger.net](https://portswigger.net/web-security/information-disclosure)

## Coverage gap

These stages have no verified evidence and are therefore absent above: Chaining.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
