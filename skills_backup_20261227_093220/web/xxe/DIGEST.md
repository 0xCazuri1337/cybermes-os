<!-- GENERATED from db/wks.db — do not edit -->
# XML External Entity Injection

> surface: `web` · CWE: 611 · OWASP: A05:2021
> maturity: **mature** — 46 items, 46 supported, 8 FP rules, 1 chains

An XML parser resolves external or entity-expanded content the attacker controls.

**Aliases:** xxe, xml external entity, blxxe

## Prerequisite

- **XXE arises because the XML specification includes DTD and external-entity features that standard XML parsers support even when the application does not intend to use them.**  
  `high_confidence` · score 0.8715 · disproved by: A parser configured with DOCTYPE and external-entity resolution completely disabled cannot be exploited by XXE; the OWASP cheat sheet states that the safest way to prevent XXE is always to disable DTDs (external entities) completely.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/xxe>

## Signal

- **A parser that accepts a DOCTYPE declaration and resolves its entity is the enabling condition for XXE; the submitted payload alone proves nothing.**  
  `high_confidence` · score 0.899 · disproved by: If the parser rejects the DOCTYPE outright or returns a parse error, entity processing is disabled and the XXE signal is absent.
  sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/nokogiri-xxe-vulnerabilities/>
- **An attacker-controlled out-of-band callback plus entity-derived data arriving on the error channel in the same probe is the positive confirmation that external entity resolution succeeded, not merely that the parser tolerated a DOCTYPE.**  
  `high_confidence` · score 0.8355 · disproved by: Refuted if the out-of-band endpoint never receives a request or the error channel returns no entity-derived data, since a clean rejection or a DOCTYPE-only parse produces neither.
  sources: <https://lxml.de/parsing.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/xxe-xee-xml-external-entity.md>

## Technique

- **Submitting a DOCTYPE with an external SYSTEM or PUBLIC identifier is the probe that reveals whether the parser resolves entities at all.**  
  `high_confidence` · score 0.915 · disproved by: If no callback arrives and the response shows the DOCTYPE passed through unparsed, the parser has external entity resolution disabled and the probe is negative.
  sources: <https://portswigger.net/web-security/xxe> · <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **XML external entity injection is provable by defining an entity that expands to a known local file and observing that content in the response.**  
  `high_confidence` · score 0.9005 · disproved by: Refuted when a DOCTYPE declaring external entities is rejected by the parser, so the entity is never expanded.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/30.%20Web%20Attacks/Web%20Attacks.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Cheatsheets/Mix-OSCP-CPTS/Windows/3.%20Lateral%20Movement.md>
- **When egress/HTTP OOB is blocked, blind XXE can still exfiltrate local files by chaining parameter entities through a local DTD (present on the target) and surfacing file content in verbose XML parser error messages, without any outbound HTTP request.**  
  `high_confidence` · score 0.8635 · disproved by: ** If a local-DTD parameter-entity chain produces no file-derived content in error responses and no OOB callback — identical to a nonexistent-file control — the local DTD is not present or errors are not verbose on that parser.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe> · <https://appsec.fyi/xxe.html>
- **The risk lives in how the parser resolves external data sources, so the probe is a document that carries a DOCTYPE and an entity declaration; parameter entities are the escalation path once a plain external entity is refused.**  
  `high_confidence` · score 0.863 · disproved by: Refuted if the parser rejects the DOCTYPE outright, or resolves internal entities only and never attempts to retrieve the external identifier - there is then no external resolution to test.
  sources: <https://lxml.de/parsing.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/xxe-xee-xml-external-entity.md>
- **In isolation, this gives an attacker read-only access to data, but it can reveal information useful for escalating to a more damaging attack.**  
  `high_confidence` · score 0.843 · disproved by: Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In isolation, this gives an attacker read-only access to data, but it can reveal”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/xxe/blind> · <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **In a payload with ten or more levels of nested entities, the resulting file can be hundreds of gigabytes, typically causing an out-of-memory error for the server attempting to parse the SVG file — and a denial of service for our users.**  
  `high_confidence` · score 0.843 · disproved by: Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a payload with ten or more levels of nested entities, the resulting file can ”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/xxe/blind> · <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **Data retrieval The most common XXE injection vulnerability lets attackers prompt a server to disclose sensitive data or files in an HTTP response.**  
  `high_confidence` · score 0.8295 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Data retrieval The most common XXE injection vulnerability lets attackers prompt”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **Error-based information disclosure Our server is vulnerable to blind XXE injection methods if an attacker can retrieve valuable data by examining the error messages our server emits.**  
  `high_confidence` · score 0.827 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Error-based information disclosure Our server is vulnerable to blind XXE injecti”) does not occur under a test that isolates that control.
  sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **Defining an external entity that references a local file, then embedding that entity inside a data value echoed back in the response, retrieves the file contents.**  
  `high_confidence` · score 0.8255 · disproved by: If the parser disables external entities or rejects DOCTYPE declarations, the same payload is inert, and the response contains only the literal entity reference rather than file data.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe/lab-exploiting-xxe-to-retrieve-files>
- **5 ]> In this code, the targeted server will try to send the HTTP request to the attacker’s server URL.**  
  `high_confidence` · score 0.802 · disproved by: Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“5 ]> In this code, the targeted server will try to send the HTTP request to the ”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **In a server-side request forgery (SSRF) attack, an attacker will typically inject a URL or address pointing to the vulnerable server’s local file system instance or other restricted-access resources — especially when user inputs are not properly filtered by the XML parser.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In a server-side request forgery (SSRF) attack, an attacker will typically injec”) does not occur under a test that isolates that control.
  sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **9 userInfo > The ifconfig command in this example returns the server’s network configuration when the XML parser evaluates the xxe entity.**  
  `high_confidence` · score 0.7995 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“9 userInfo > The ifconfig command in this example returns the server’s network c”) does not occur under a test that isolates that control.
  sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **By default you should be set, but if you’ve made those changes you’re currently vulnerable.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“By default you should be set, but if you’ve made those changes you’re currently ”) does not occur under a test that isolates that control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html> · <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/nokogiri-xxe-vulnerabilities/>
- **However, if a user were to set the DTDLOAD option to true and also set the NONET option to false, then the vulnerability is open to be exploited by any malicious attackers.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, if a user were to set the DTDLOAD option to true and also set the NONET”) does not occur under a test that isolates that control.
  sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/nokogiri-xxe-vulnerabilities/>
- **4 EOX If an XML parser is set to include external entities, it opens the door for attackers to execute an XML External Entities attack by injecting a malicous entity.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“4 EOX If an XML parser is set to include external entities, it opens the door fo”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/xxe> · <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/nokogiri-xxe-vulnerabilities/>
- **9 staffInfo > Implementing a robust data encryption protocol is effective in preventing data retrieval, as it renders the stored data unreadable and unusable — even if an attacker successfully infiltrates the target’s server.**  
  `high_confidence` · score 0.7745 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“9 staffInfo > Implementing a robust data encryption protocol is effective in pre”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **Why XXE represents a security risk XXE injection attacks let attackers take advantage of external entity declarations to gain access to files or infrastructure on their target server or network.**  
  `high_confidence` · score 0.7745 · disproved by: Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Why XXE represents a security risk XXE injection attacks let attackers take adva”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **Missing authentication lets anyone proxy requests unauthenticated, and a regex bypass defeats the private IP block.**  
  `high_confidence` · score 0.7745 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Missing authentication lets anyone proxy requests unauthenticated, and a regex b”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/nokogiri-xxe-vulnerabilities/>
- **An application in which if an attacker does breach security, they should only encounter encrypted data and a n.**  
  `high_confidence` · score 0.747 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“And, if an attacker does breach security, they should only encounter encrypted d”) does not occur under a test that isolates that control.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>

## Test

- **An XXE test is proven when a crafted DTD in the XML lets the attacker read application data, because the external entity is expanded and included in the response.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the external entity is not expanded and the response matches the disabled control, so XXE did not read data. The distinguishing check is the entity response versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>
- **XXE external entity is proved by supplying an XML document with an external entity referencing a local file and observing the file content in the response.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the external entity is not resolved and the response contains no file content, only the document as supplied.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>
- **To decide this case, observe: Hypothesis under test: A parser that accepts a DOCTYPE declaration and resolves its entity is the enabling condition for XXE; the submitted payload alone proves nothing.**  
  `high_confidence` · score 0.9065 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (xxe.fp_rule.auto.derived) states the full boundary.
  sources: <https://portswigger.net/web-security/xxe> · <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **To decide this case, observe: Mechanism: A parsed document that returned 200 with a defined entity reflected in the output is not an XXE finding; the entity may have been expanded from the document's own internal DTD, which is normal XML processing, and the flaw requires the parser to resolve a reference to an external resource or a local file.**  
  `high_confidence` · score 0.879 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (xxe.fp_rule.an_expanded_custom_entity_proves_nothing_without_evidence_the_parser_resolved_an_external_reference) states the full boundary.
  sources: <https://portswigger.net/web-security/xxe> · <https://lxml.de/FAQ.html> · <https://tomcat.apache.org/security-8.html>

## Validation

- **An XXE is proved by the parser resolving an external reference to a resource the submitted document never contained — a request the server issued to an attacker-controlled listener, or file content appearing that only exists on the host — because that is the observable effect entity resolution causes.**  
  `high_confidence` · score 0.9065 · disproved by: The claim is false when the environment blocks resolution so the payload produces a silent parse error or empty result with no outbound request; in that case the finding is a configuration weakness established by the parser defaults rather than a live XXE, and it must be reported as such instead of as a demonstrated read.
  sources: <https://lxml.de/parsing.html> · <https://lxml.de/FAQ.html> · <https://www.php.net/manual/en/function.simplexml-load-string.php>
- **An XXE finding is validated only when an inbound HTTP request to the supplied entity URL was actually observed on a listener you control.**  
  `high_confidence` · score 0.874 · disproved by: No inbound request to the entity URL means entity resolution did not occur and the XXE finding is not reproducible, no matter how alarming the submitted payload looked.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/nokogiri-xxe-vulnerabilities/>
- **The most reliable remediation is to disable DTD processing and external entity resolution in every parser instance, and never parse untrusted XML with default settings.**  
  `high_confidence` · score 0.7995 · disproved by: Enabling only one control, such as only disabling external entities, leaves other features exposed; the OWASP parser security features matrix shows that missing 'Disallow DOCTYPE Declaration' or 'Disable External DTD Loading' still leaves classic XXE or blind XXE exploitable.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/xxe>

## Fp Rule

- **An XXE filter that greps for a keyword in one encoding is a false-negative source, so a single clean probe never proves the target is safe.**  
  `high_confidence` · score 0.915 · disproved by: If both the UTF-8 and alternate-encoding probes are rejected with the entity never resolved, the blocklist holds for the encodings tested and the bypass does not reproduce.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html> · <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory>
- **Reject a xxe finding until it is distinguished from the adjacent behaviour this class also covers. "A parser that accepts a DOCTYPE declaration and resolves its entity is the enabling condition for XXE; the submitted payload alone proves nothing." and "An XXE finding is validated only when an inbound HTTP request to the supplied entity URL was actually observed on a listener you control." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.9065 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "An XXE finding is validated only when an inbound HTTP request to the s" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://portswigger.net/web-security/xxe/blind> · <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **A parser configured with network access disabled is not thereby safe against XXE, because a file:// or relative entity reference needs no network and the local-file read is the higher-value impact; a tester who stops at the network probe will miss it.**  
  `high_confidence` · score 0.9065 · disproved by: The rule is wrong when entity resolution is disabled outright — not merely network-restricted — because with resolve_entities off the external entity is never substituted and neither local nor remote disclosure is possible; the network flag alone is the insufficient control, the resolution flag is the effective one.
  sources: <https://lxml.de/parsing.html> · <https://portswigger.net/web-security/xxe/blind> · <https://www.php.net/manual/en/function.simplexml-load-string.php>
- **A parsed document that returned 200 with a defined entity reflected in the output is not an XXE finding; the entity may have been expanded from the document's own internal DTD, which is normal XML processing, and the flaw requires the parser to resolve a reference to an external resource or a local file.**  
  `high_confidence` · score 0.879 · disproved by: The rule is wrong when the reflected value could only have come from outside the submitted document — a system property, a well-known file path, or a uniquely identifying marker the tester planted out of band — because then the internal-definition explanation is excluded and an external resolution actually occurred.
  sources: <https://portswigger.net/web-security/xxe/blind> · <https://lxml.de/FAQ.html> · <https://tomcat.apache.org/security-8.html>

## Evidence

- **A convincing observation for this class is: If the parser resolves the identifier, the fetch happens and you get either content in the response or an inbound callback to your listener.**  
  `high_confidence` · score 0.879 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (xxe.technique.external_dtd_reference_is_the_core_probe) states the full boundary.
  sources: <https://portswigger.net/web-security/xxe> · <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
- **The standard that hardened against this class states the expected safe behaviour directly — entity references are disallowed in the XML stream — which gives the tester a concrete baseline for deciding whether a parser's default is safe rather than an opinion about what looks dangerous.**  
  `high_confidence` · score 0.8655 · disproved by: The claim is false when the surrounding protocol genuinely requires entity references for its correctness, because a parser that honours the disallow rule would break interoperability and the application must accept the risk in a narrower form; the baseline then applies to the untrusted-data boundary only, not to the whole document.
  sources: <https://lxml.de/FAQ.html> · <https://tomcat.apache.org/security-8.html>
- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: An XXE finding is validated only when an inbound HTTP request to the supplied entity URL was actually observed on a listener you control.**  
  `high_confidence` · score 0.8105 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (xxe.fp_rule.auto.derived) states the full boundary.
  sources: <https://bishopfox.com/blog/phpspreadsheet-versions1.5.0-xxe-advisory> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>

## Impact

- **XXE external entities that use http:// URIs force the server to make outbound requests, enabling SSRF against internal systems, internal port scanning, and use of the server's trust relationship to bypass firewalls.**  
  `high_confidence` · score 0.8655 · disproved by: If the parser refuses HTTP(S) external entities and disables file:// entities, or the server lacks outbound network access, the SSRF impact is not exploitable; and if responses to the triggered requests are not observable, blind SSRF becomes a harder signal that requires out-of-band detection.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>

## Variant

- **A blind XXE variant exfiltrates server file contents through XML parsing error messages, so an external entity payload in the request causes the response to disclose sensitive data even though no entity value is returned directly.**  
  `high_confidence` · score 0.984 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the error response contains no file content and matches the control document's error, showing the parser does not echo entity data into errors.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>
- **An XXE variant performs SSRF through an external entity defined by URL, so the XML parser makes an outbound HTTP request to a back-end system the attacker cannot reach directly.**  
  `high_confidence` · score 0.984 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no outbound request reaches the collaborator and the control behaves identically, showing the parser does not fetch external entity URLs.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>
- **XXE parameter entity is a variant where a parameter entity in the XML DTD exfiltrates data through an external DTD request.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when no external DTD request is made and the parameter entity is not expanded in the response.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>
- **An XXE variant reaches hidden attack surface through SVG file upload, because the SVG format uses XML so a malicious SVG image submitted as an upload is parsed as XML by the image processing endpoint.**  
  `high_confidence` · score 0.948 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the SVG response contains no file content and matches the PNG control, showing the image library does not resolve XML entities in uploaded SVG.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://portswigger.net/web-security/xxe>
- **Blind XXE, where the application does not reflect entity values in-band, can be exploited by hosting a malicious DTD and invoking it through a parameter entity to exfiltrate data out-of-band, or by triggering error messages that contain the data.**  
  `high_confidence` · score 0.875 · disproved by: If outbound network connections from the server are blocked, or the parser refuses external DTD loading, the out-of-band and external-DTD techniques fail; the only remaining option is error-based retrieval, which requires a parser that echoes the exception message into its response.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/xxe/blind>
- **Any upload surface that accepts SVG inherits the parser exposure, because the format is XML and a crafted image is a delivery channel for external entity resolution inside the backend.**  
  `high_confidence` · score 0.808 · disproved by: Refuted if the SVG upload path rasterises or sanitises the image with no XML parsing of the stored file, or strips the DOCTYPE before any entity resolution is attempted.
  sources: <https://lxml.de/parsing.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/xxe-xee-xml-external-entity.md>

## Bypass

- **Configuring the entity policy on the application's own XML parser call does not cover the parsers a framework or container instantiate internally for XSLT, tag library descriptors, JSP documents or configuration files, so those secondary parsers can bypass the entity limits the application believes it set.**  
  `high_confidence` · score 0.9065 · disproved by: The rule is false when the framework's internal parsers are the same configured object the application controls, or when the container or library applies a process-wide default that the application cannot override in either direction; then there is only one parser and the endpoint-level configuration does govern it.
  sources: <https://lxml.de/parsing.html> · <https://portswigger.net/web-security/xxe> · <https://tomcat.apache.org/security-8.html>
- **Defenses that block ampersand-based entity references can be bypassed with XML parameter entities, which are declared with % and referenced with %; and are evaluated inside the DTD rather than as data values.**  
  `high_confidence` · score 0.839 · disproved by: Parameter-entity techniques fail if the parser disables DTD processing entirely or refuses to resolve external DTDs, and they are useless against applications that ignore DOCTYPE elements or never parse DTDs.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/xxe/blind>

## Chain Link

- **CWE-611 (XXE) and CWE-918 (SSRF) are closely related weaknesses that chain: XXE can be leveraged as an SSRF primitive, using the vulnerable parser to forge outbound requests against internal systems the attacker cannot reach directly.**  
  `high_confidence` · score 0.8415 · disproved by: If the application does not process DTDs or the parser blocks all external URIs, the XXE primitive cannot be chained to SSRF or data exfiltration, and CWE-611 mapping would not apply to a DTD-less parser.
  sources: <https://cwe.mitre.org/data/definitions/611.html> · <https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html>

## False-positive rules

- **Hypothesis:** An XML parser that accepts a DOCTYPE proves XXE
  - **Invalidated by:** the internal entity was not expanded and the external entity produced no file content, so the parser accepted the doctype but did not resolve external entities
  - **Rule:** a DOCTYPE alone is not XXE; require evidence that an external entity is resolved, such as file content or a resolver request, before reporting

- **Hypothesis:** A 400 error naming an undefined entity proves external entity resolution
  - **Invalidated by:** the defined-entity document also returned 400 naming the parser entity limits, so the error reflected a parser restriction not a resolution path
  - **Rule:** entity-error text is not proof of external resolution; require a resolved external resource, not an error that a restricted parser emits for any entity

- **Hypothesis:** An XML endpoint that returns the request body proves blind XXE
  - **Invalidated by:** neither document produced a resolver hit and both returned the same generic success, so no external resolution occurred on either request
  - **Rule:** a reflected body is not blind XXE; blind XXE requires an out-of-band resolution event, so log the collaborator hit or do not report

- **Hypothesis:** A SOAP fault that echoes the XML proves the backend parses untrusted XML
  - **Invalidated by:** the plain-text body produced the identical fault echo, so the echo came from generic error handling and not from XML parsing of the payload
  - **Rule:** an echoed payload in a fault is not XXE; require a parser-specific signal, such as entity expansion or an external resolution, that the plain-text control does not produce
