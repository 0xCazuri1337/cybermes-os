<!-- GENERATED from db/wks.db — do not edit -->
# LDAP / XPath / NoSQL-Style Injection

> surface: `web` · CWE: 90 · OWASP: A03:2021
> maturity: **mature** — 33 items, 33 supported, 17 FP rules, 1 chains

A filter or path expression is built from attacker input, changing the query structure.

**Aliases:** ldap injection, xpath injection, orm injection

## Signal

- **A widened or non-empty result set for a filter that should have matched nothing, carrying directory attributes the application never renders on a normal miss, is the observable signature of a request-controlled filter structure.**  
  `high_confidence` · score 0.954 · disproved by: Show that the application's own empty-result path already returns a populated template, or that the attributes in the response are rendered by the frontend from data it fetched on a separate call. Then the widened response is application behaviour rather than directory-side filter evaluation.
  sources: <https://trustedsec.com/blog/exploring-ntds-dit-part-1-cracking-the-surface-with-dit-explorer> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>

## Technique

- **Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.**  
  `high_confidence` · score 0.899 · disproved by: Show that the application's LDAPS bind presents a channel binding token and that the target DC enforces validation, so a relayed bind is rejected at the TLS layer. Then the bind is not relayable and the post-injection step does not exist.
  sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
- **Some LDAP servers treat a bind with a DN but empty password as a successful unauthenticated bind, so an application that checks only bind success (not verified identity) authenticates an attacker supplying any username with an empty password — the pattern behind Gladinet CentreStack CVE-2024-37782, where LDAP injection via the username field combined with this logic yielded unauthorised access and RCE.**  
  `high_confidence` · score 0.8085 · disproved by: ** If an empty-password bind for a valid DN is rejected (or the application verifies the bound identity / requires a non-empty password before bind) while a correct password succeeds and a wrong password fails, bind confusion does not authenticate the attacker on that stack.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md> · <https://www.openldap.org/doc/admin24/security.html>
- **The Mendix LDAP module (< V1.1.2, disclosed Jan 2025) allowed an unauthenticated remote attacker to bypass username verification via LDAP injection in the module's search construction — injection in a vendor authentication module, not in application-written filter strings.**  
  `high_confidence` · score 0.8085 · disproved by: ** If metacharacter-bearing usernames return the same no-match control as escaped forms on a patched module (>= V1.1.2) and no widened result set or bypass occurs, the module is not injectable on that version.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://cert-portal.siemens.com/productcert/html/ssa-314390.html>
- **LDAP query manipulation in Windows Active Directory Domain Services (CVE-2025-29810, CVSS 7.5) allows privilege escalation to SYSTEM, showing LDAP injection impact beyond directory read/auth bypass when the query runs with directory-service privileges.**  
  `high_confidence` · score 0.8085 · disproved by: ** If crafted filter metacharacters produce no widened result set and no privilege change on a patched DC, while a benign search does, the query-manipulation primitive is not present on that deployment.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md> · <https://portswigger.net/kb/issues/00100500_ldap-injection>
- **A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.**  
  `high_confidence` · score 0.762 · disproved by: Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerability was published in 2019 revealing a flaw that allowed an attacker ”) does not occur under a test that isolates that control.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>

## Test

- **LDAP injection from inadequate input sanitization lets a malicious user glean restricted information, because unsanitized input becomes directory query syntax.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when metacharacter input returns only the baseline entries and matches the never-matching control, so input was treated as data. The distinguishing check is the entries with metacharacters versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
- **LDAP filter injection is proved by adding LDAP filter syntax to a search parameter and observing the search return all entries instead of one.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the filter syntax is escaped and the search returns only the expected entry, identical to the baseline.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
- **When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.**  
  `high_confidence` · score 0.8355 · disproved by: If the connection uses anonymous or unauthenticated bind, or if the application performs the credential check in application code and then opens a separate anonymous LDAP connection to run the filter, the wildcard payload reaches the parser and can widen the result set - in which case the bind-auth reasoning does not hold and the negative control must be discarded. Showing a widened result set on such a connection is what refutes it.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>

## Validation

- **An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.**  
  `high_confidence` · score 0.915 · disproved by: Show that the benign response's attribute set is constant regardless of the submitted value and contains no directory identifier, DN, or SID, while the server demonstrably issues an LDAP search as visible in LDAP diagnostic logging. Then the request value does not enter the filter and no injection test on that field is valid.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
- **Injection is proven only when a wildcard-bearing filter and a byte-identical filter whose metacharacters have been escaped as \XX produce measurably different result sets against the same directory, which isolates filter structure as the only differing variable.**  
  `high_confidence` · score 0.893 · disproved by: If the escaped and unescaped forms return identical result sets, the application escaped the value and there is no injection to report, however many entries the plain wildcard form returned. Equally, if the two forms are not actually byte-identical apart from the escaping - different attribute, different base DN, different HTTP method, or a different session - the comparison is void and any observed difference is unattributable.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
- **The convincing LDAP injection proof is a request/response pair where a crafted username field returns directory entries that the equivalent legitimate login must not be able to see, confirming the attacker supplied filter structure rather than a literal value.**  
  `high_confidence` · score 0.8655 · disproved by: If the crafted request returns exactly zero entries or a generic authentication error and never widens the matched set, the injection did not take effect; if the endpoint never passes the field into a filter at all but looks it up by a bind, then the finding is not LDAP injection regardless of the metacharacters sent.
  sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>

## Fp Rule

- **A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.**  
  `high_confidence` · score 0.899 · disproved by: Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
- **A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.**  
  `high_confidence` · score 0.8655 · disproved by: It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting the request; a flat generic rejection with no structural difference gives no signal that the input reached the filter parser at all.
  sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
- **A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.**  
  `high_confidence` · score 0.863 · disproved by: It IS injection if the directory evaluated the payload as filter structure rather than as an assertion value - for example the filter parsed as a SubstringFilter with an 'any' component, or the result set differs between '(cn=x)' and '(cn=*\2a*)' in a way that reveals the * was honoured as a wildcard. Showing only that the client's HTTP parameter contained an asterisk proves nothing either way.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
- **A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.**  
  `high_confidence` · score 0.838 · disproved by: It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd listens on loopback, since interface binding and source restriction are separate mechanisms and the guide recommends a firewall for selective restriction.
  sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
- **Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.**  
  `high_confidence` · score 0.838 · disproved by: It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating implementation would let the attacker supply; it is NOT injection when the library escapes the metacharacters before the query is built, or when the identical change appears for a random nonsense username too, which points at application logic rather than filter control.
  sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
- **Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.838 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "LDAP reachability is not bounded by enumeration: when the domain's CA " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
- **Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.**  
  `high_confidence` · score 0.8355 · disproved by: It is a real finding if the application concatenates the value into the DN rather than the filter and the DN metacharacters reach the parser unescaped, since a comma or equals sign in the value then splits or rewrites RDNs. The claim is about the shared-list reasoning being wrong, not that injection is impossible.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access...**  
  `high_confidence` · score 0.8815 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.fp_rule.auto.derived) states the full boundary.
  sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
- **A convincing observation for this class is: The falsification test: if a benign request with a known-good value returns an attribute set that does not change when you submit different values, and no directory identifier appears anywhere in the response, then the request value is not reaching a directory filter at all and there is no injection point here.**  
  `high_confidence` · score 0.838 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.validation.confirm-which-directory-attribute-your-input-maps-to) states the full boundary.
  sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>

## Impact

- **LDAP injection (CWE-90) is an OWASP A03:2021 injection weakness that, when exploitable, undermines confidentiality, integrity, and availability of directory-backed data.**  
  `high_confidence` · score 0.814 · disproved by: LDAP injection is not confined to reading directory content: the same filter manipulation can alter or insert objects and, in some configurations, be abused to cause denial of service through expensive or repeated searches. Treating it as a read-only data-leakage issue underestimates its impact.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html> · <https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/06-LDAP_Injection>

## Variant

- **An LDAP injection variant applies distinguished-name escaping to a search filter, so filter metacharacters such as asterisks and parentheses survive into the LDAP query and widen the directory search.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the wildcard and escaped forms return the same entries, showing the filter metacharacters were neutralized in the search context.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
- **An LDAP injection variant uses boolean logic in a search filter to widen a directory query, so a crafted parameter containing parentheses and operators returns users matching an arbitrary constraint rather than the intended single entry.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the boolean payload returns the same single entry as the benign baseline, showing the operators were treated as literal data in the filter.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
- **An LDAP injection variant exploits applications that construct LDAP statements based on user input, because the input is inserted into the statement and changes its meaning.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when the injection search returns only literal matches matching the control, so user input did not modify the statement. The distinguishing check is the injection entries versus the literal control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax>
- **An unsanitized input variant modifies LDAP statements when an application fails to sanitize user input, because the unsanitized characters are interpreted as query syntax.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when unsanitized input returns the same result as the escaped baseline, so it did not modify the statement. The distinguishing check is the unsanitized result versus the escaped control.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax>

## Bypass

- **An escaping routine that only replaces the printable metacharacters ( * ) \ will leave non-UTF-8 octets above 0x7F unencoded, so a payload containing a stray high byte is a practical way to test whether the implementation covers the full assertion-value encoding rather than a denylist.**  
  `high_confidence` · score 0.893 · disproved by: It is a false alarm if the application normalises input to valid UTF-8 before escaping, or if the differing response is the application's own input-validation layer rejecting the string before any LDAP call is made. Show that the request never produced a bind or search operation - no LDAP session in the capture or logs - and the high-byte test proved nothing about escaping.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>

## Chain Link

- **LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access into a credential path.**  
  `high_confidence` · score 0.874 · disproved by: Show the CA has HTTP enrollment disabled, or request disposition set to pending or manual approval, so no certificate can be issued unattended. Then LDAP reachability stops at read access and the chain does not close.
  sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>

## Variant-Oauth

- **LDAP injection also appears in OAuth/SSO paths: ForgeRock OpenAM Webfinger embedded an unsanitized resource parameter into an LDAP filter, enabling character-by-character password-hash extraction without authentication.**  
  `high_confidence` · score 0.85 · disproved by: LDAP injection is not limited to custom login screens or directory-search features: any component that interpolates user input into an LDAP filter is a vector, including standard endpoints such as Webfinger. Testing must search the whole request path for interpolation into LDAP queries, not only the authentication form.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/kb/issues/00100500_ldap-injection> · <https://portswigger.net/research/hidden-oauth-attack-vectors>

## Vulnerability

- **LDAP injection arises when user-controllable data is concatenated into an LDAP query, letting an attacker inject metacharacters to alter query logic and retrieve data or bypass authentication.**  
  `high_confidence` · score 0.814 · disproved by: If user input is never inserted into an LDAP filter (parameterized queries), if all input is strictly validated against an allowlist of short alphanumeric values, or if the application rejects any input containing LDAP metacharacters ( ) ; , * | & = or whitespace, injection is neutralized. A sanitized filter that does not evaluate to a different result set disproves exploitation.
  sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://db.gcve.eu/cwe/CWE-90> · <https://portswigger.net/kb/issues/00100500_ldap-injection>

## Variant-Blind

- **Blind LDAP injection can be confirmed and leveraged for enumeration by observing response differences, error leakage, and timing side-channels.**  
  `high_confidence` · score 0.7865 · disproved by: LDAP injection cannot be proven by a single malicious payload; it must be inferred from behavioral signals (content match, timing delta, or status-code change). A payload that happens to produce a forged error or a 200 does not by itself establish injectable filter logic.
  sources: <https://db.gcve.eu/cwe/CWE-90> · <https://portswigger.net/kb/issues/00100500_ldap-injection> · <https://portswigger.net/research/hidden-oauth-attack-vectors>

## Remediation

- **Defense-in-depth for LDAP injection combines parameterized LDAP APIs, context-aware library encoders, input allow-listing, and least-privilege bindings.**  
  `high_confidence` · score 0.7505 · disproved by: Escaping metacharacters with a blacklist or a naive replace is not sufficient: filters can still be crafted around a narrow escape set, and authentication checks that merely verify user existence leak usernames (e.g., the LibreNMS pattern). A defense that relies only on escaping, or only on validation, is incomplete; allow-list, encoder/parameterization, and least privilege must be layered.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/kb/issues/00100500_ldap-injection> · <https://xygeni.io/iw/sscs-glossary/what-is-ldap-injection/>

## Variant-Metachar

- **LDAP filter metacharacters (), ; , * | & = and whitespace form the injection surface; porting SQL-escape assumptions to LDAP is a known false path.**  
  `high_confidence` · score 0.723 · disproved by: There is no universal LDAP escaping function that neutralizes every metacharacter in every context; reusing a generic SQL encoder or a homemade sanitize routine leaves filter characters unescaped. Robust defense is a library encoder for the correct context or a parameterized LDAP API (OWASP Injection Prevention Cheat Sheet).
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html> · <https://portswigger.net/kb/issues/00100500_ldap-injection> · <https://www.mathworks.com/help/bugfinder/ref/cwe90.html>

## False-positive rules

- **Hypothesis:** A wildcard in a username field proves LDAP filter injection
  - **Invalidated by:** both requests returned the same single-entry result, so the wildcard reached the directory as a literal and the filter did not widen
  - **Rule:** a metacharacter in input is not LDAP injection until the unescaped form widens the result set against the escaped control; compare the two result sets

- **Hypothesis:** An LDAP bind error on every input proves filter injection
  - **Invalidated by:** the correct password bound successfully and the incorrect one failed, so the error path was ordinary authentication and not a filter fault
  - **Rule:** a uniform bind error is authentication behaviour; injection requires a result-set differential between a metacharacter form and its escaped control

- **Hypothesis:** A DN with a comma in it proves DN injection
  - **Invalidated by:** both forms resolved to the same entry, so the comma was parsed as part of the value rather than as a DN separator
  - **Rule:** a comma in a DN is not injection until the unescaped form resolves a different entry than the escaped control; compare the resolved entries

- **Hypothesis:** Directory attributes in a response prove the search filter was widened
  - **Invalidated by:** the no-match search returned no entries and the known-good search returned only the expected attributes, so no widening occurred
  - **Rule:** directory attributes in a legitimate result are not widening; require a no-match control that returns entries only in the unescaped form

- **Hypothesis:** A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.
  - **Invalidated by:** Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
  - **Rule:** A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.

- **Hypothesis:** A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.
  - **Invalidated by:** It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd listens on loopback, since interface binding and source restriction are separate mechanisms and the guide recommends a firewall for selective restriction.
  - **Rule:** A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.

- **Hypothesis:** Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.
  - **Invalidated by:** It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating implementation would let the attacker supply; it is NOT injection when the library escapes the metacharacters before the query is built, or when the identical change appears for a random nonsense username too, which points at application logic rather than filter control.
  - **Rule:** Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.

- **Hypothesis:** A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.
  - **Invalidated by:** It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting the request; a flat generic rejection with no structural difference gives no signal that the input reached the filter parser at all.
  - **Rule:** A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.

- **Hypothesis:** Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.
  - **Invalidated by:** It is a real finding if the application concatenates the value into the DN rather than the filter and the DN metacharacters reach the parser unescaped, since a comma or equals sign in the value then splits or rewrites RDNs. The claim is about the shared-list reasoning being wrong, not that injection is impossible.
  - **Rule:** Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.

- **Hypothesis:** A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.
  - **Invalidated by:** It IS injection if the directory evaluated the payload as filter structure rather than as an assertion value - for example the filter parsed as a SubstringFilter with an 'any' component, or the result set differs between '(cn=x)' and '(cn=*\2a*)' in a way that reveals the * was honoured as a wildcard. Showing only that the client's HTTP parameter contained an asterisk proves nothing either way.
  - **Rule:** A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.
