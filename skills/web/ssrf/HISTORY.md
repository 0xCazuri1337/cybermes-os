# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 17 (supported 17), FP rules 16, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 17 (supported 17), FP rules 16, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -134,4 +134,4 @@
 - `api_trust` (3 shared chain(s))
 
 ---
-Full class document: `domains/web/ssrf/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ssrf`
+Full class document: `domains/web/ssrf/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ssrf`
```

## 2026-10-02 19:37 — 47 diff lines
- items: 20 (supported 17), FP rules 16, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 17 items, 17 supported, 16 FP rules, 1 chains
+> evidence: 20 items, 17 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -32,13 +32,13 @@
 
 ## Techniques (what to change)
 
-- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions.
+- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly".
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header
+- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SSRF in LLM application development framework because the URL retriever allows connections".
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).
+- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ). _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enabl".
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - Cloud instance metadata services are reachable at 169.254.169.254 and by vendor DNS name, unauthenticated by default, making them the primary SSRF target.
@@ -50,6 +50,18 @@
 - Allowlist validators and the back-end HTTP client parse URLs differently, so a URL the validator accepts can still resolve elsewhere.
   - **Disproof:** If every one of these variants is rejected identically by both validator and fetcher, no parser differential exists on this endpoint.
   - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://portswigger.net/web-security/ssrf>
+
+## Tests
+
+- To decide this case, observe: ent would have parsed it differently. Prefer evidence from the fetcher's own resolution (observed connection, response, timing) over reasoning about the regex.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.validation.identify_which_component_parsed) states the full boundary.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
+- To decide this case, observe: er makes attacker-directed requests' and state the unproven parts explicitly. Escalate only with additional evidence: a reflected internal response, a distinguishable internal state change, or a second-stage result observed out of band. Otherwise the finding is real but its impact ceiling is unknown.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.oast_callback_is_not_exfil) states the full boundary.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
+- To decide this case, observe: tion error, or a silent drop with no collaborator traffic is the expected outcome of working filtering. Report bypasses only when a connection to the blocked resource is demonstrated, and pair every candidate bypass with a baseline request that the filter legitimately refuses.
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.rejected_payload_without_egress) states the full boundary.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 
 ## Validation bar (how to prove it)
 
```

## 2026-10-03 01:46 — 177 diff lines
- items: 49 (supported 41), FP rules 18, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 20 items, 17 supported, 16 FP rules, 1 chains
+> evidence: 49 items, 41 supported, 18 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -20,12 +20,30 @@
 
 ## Prerequisites (do not start without these)
 
+- A user-registrable callback URL is the precondition that turns any later server-side fetch into an SSRF pivot, so callback and webhook registration fields are the first surface to inventory for blind SSRF.
+  - **Disproof:** Refuted if a registered callback value is never fetched by the server - it only appears in outbound mail or client-side rendering, or registration is pinned to a fixed allowlisted host.
+  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
 - Exploitability of any SSRF is bounded by the vulnerable server's outbound egress: DNS, HTTP, and allowed destinations.
   - **Disproof:** If even DNS resolution of your unique domain never occurs, the parameter never triggers a server-side lookup and the SSRF hypothesis is wrong.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
 
 ## Recon signals (where to look)
 
+- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead. _(unverified)_
+  - **Disproof:** A response that returns the fetched content, or a repeatable distinguishable error or timing difference, shows the fetch is directly observable and the endpoint is not blind.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
+- Errors that depart from the baseline of a well-formed URL - DNS failure, TLS validation error, 401 from a metadata service, scheme-parsing error - are usable as positive proof that a server-side outbound request was issued and reached internal-only destinations.
+  - **Disproof:** Refuted if the same error class is returned for an empty or syntactically invalid URL that can never produce an outbound request, meaning the errors track input validation rather than a request leaving the host.
+  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated. _(unverified)_
+  - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
+- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead.
+  - **Disproof:** A response that returns the fetched content, or a repeatable distinguishable error or timing difference, shows the fetch is directly observable and the endpoint is not blind.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
+- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.
+  - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
 - A server-originated HTTP request to a unique domain you control is the definitive signal of blind SSRF.
   - **Disproof:** If no unique token ever appears in inbound logs and no correlated DNS resolution occurs, the field did not trigger a server-side request.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
@@ -41,9 +59,33 @@
 - Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ). _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enabl".
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
+- A server-side request forgery is confirmed when a URL supplied by the client is fetched by the server and its response body is reflected back to the client.
+  - **Disproof:** Refuted when the server performs the fetch but returns no attacker-observable signal (status, timing, or body difference), in which case no request forgery is provable.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/oouch-write-up.md>
 - Cloud instance metadata services are reachable at 169.254.169.254 and by vendor DNS name, unauthenticated by default, making them the primary SSRF target.
   - **Disproof:** If the metadata IP and DNS name both fail to connect or the metadata service rejects unauthenticated GETs, there is no metadata exposure via SSRF.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
+- Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.
+  - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
+  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- When a VM has several user-assigned managed identities and no system-assigned one, the metadata service errors out instead of issuing a token, so identity enumeration has to pivot to the platform configuration endpoint to learn which identities exist.
+  - **Disproof:** Refuted if requesting a token from the metadata endpoint without naming an identity succeeds and returns a token for the intended user-assigned identity, or if the platform configuration endpoint lists no identities at all.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md>
+- Newlines smuggled through a filename field can inject extra headers into the outbound request, which is how a cloud metadata service that demands specific headers is reached from a server-side request.
+  - **Disproof:** Refuted if a filename containing encoded newlines adds no headers to the outbound request because the request line is percent-encoded, or if the metadata endpoint answers identically regardless of the injected headers.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
+- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for. _(unverified)_
+  - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
+- A TLS ClientHello whose SNI carries the tester's target host steers the server-side connection, so a user-controlled SNI echoed verbatim from input is a probe for server-side request forgery.
+  - **Disproof:** Refuted if changing the SNI value does not change the host the server connects to - behaviour is identical for an attacker SNI, a bogus SNI and no SNI at all.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
+- Enumerate the whole parameter surface with an automated sweep rather than by hand, because a single enumeration script bundles SSRF detection together with dispatcher-bypass attempts, making untrusted-origin reachability the first property to establish on the target.
+  - **Disproof:** Refuted when the automated sweep reports no SSRF yet a manual request to the same bypassed URL with an attacker-controlled host does produce an outbound callback, which shows the tool missed a live sink.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-web/aem-adobe-experience-cloud.md>
+- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.
+  - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
 - SSRF impact is highest when the server is trusted by its own front-end controls, bypassing access control on loopback or private back-ends.
   - **Disproof:** If loopback and private-range requests are refused at the network layer with no connection at all, the trust-escalation path is unavailable in this deployment.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://portswigger.net/web-security/ssrf>
@@ -53,18 +95,21 @@
 
 ## Tests
 
-- To decide this case, observe: ent would have parsed it differently. Prefer evidence from the fetcher's own resolution (observed connection, response, timing) over reasoning about the regex.
+- To decide this case, observe: A payload rejected by a strict allowlist comparison is not a bypass even if a client would have parsed it differently.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.validation.identify_which_component_parsed) states the full boundary.
   - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
-- To decide this case, observe: er makes attacker-directed requests' and state the unproven parts explicitly. Escalate only with additional evidence: a reflected internal response, a distinguishable internal state change, or a second-stage result observed out of band. Otherwise the finding is real but its impact ceiling is unknown.
+- To decide this case, observe: Without a readable response you cannot show what was retrieved, so keep the finding scoped to 'server makes attacker-directed requests' and state the unproven parts explicitly.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.oast_callback_is_not_exfil) states the full boundary.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
-- To decide this case, observe: tion error, or a silent drop with no collaborator traffic is the expected outcome of working filtering. Report bypasses only when a connection to the blocked resource is demonstrated, and pair every candidate bypass with a baseline request that the filter legitimately refuses.
+- To decide this case, observe: A 4xx, a validation error, or a silent drop with no collaborator traffic is the expected outcome of working filtering.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.rejected_payload_without_egress) states the full boundary.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 
 ## Validation bar (how to prove it)
 
+- A filter that rejects a named set of internal addresses is weaker than an address-space check, because every address belongs to one of three spaces and the classification is defined by what the address means rather than by its literal value.
+  - **Disproof:** The claim does not mean a blocklist cannot be sufficient: in a deployment with a small, known internal surface, a deny-list covering every internal range plus a default-deny egress rule at the network layer is a real control, and the browser-side proposal itself is candid that it merely mitigates attacks against private web services and cannot fully solve them. It also fails as a claim of a specific finding if the untested range is not in the target's address plan - a 10.0.0.0/8 that the environment has no reason to use. The disproof has to come from an address that actually resolves and connects to something, not from a range in a table.
+  - Sources: <https://pkg.go.dev/net/http> · <https://wicg.github.io/private-network-access/>
 - A DNS lookup with no follow-up HTTP request indicates the request was blocked by network filtering, not that the SSRF is a false positive.
   - **Disproof:** If inbound HTTP requests to the same unique domain do arrive under identical egress conditions, the failure was transient and the DNS-only pattern is not explained by filtering.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
@@ -74,6 +119,12 @@
 
 ## False-positive rules (when to reject it)
 
+- An SSRF filter that restricts the scheme on the initial URL is not a control on the transfer if the client follows redirects, because the protocol allow-list applies to the follow-up request and is a separate setting from the initial one.
+  - **Disproof:** The claim is false when CURLOPT_REDIR_PROTOCOLS_STR is set to match the initial list, since the documentation is explicit that protocols denied by CURLOPT_PROTOCOLS_STR are not overridden by it, so a correctly configured pair holds for both the first request and every redirect. It is also false where the client does not follow redirects at all, or follows them with the scheme re-validated against the same allow-list by application code on each hop. And in runtimes other than libcurl the equivalent controls differ - Go's http.Client delegates redirect policy to a CheckRedirect hook that the caller must supply, so the gap here is specific to clients whose redirect scheme policy has a permissive default.
+  - Sources: <https://curl.se/libcurl/c/CURLOPT_PROTOCOLS_STR.html> · <https://pkg.go.dev/net/http>
+- A payload that a URL parser accepts with the host you intended does not prove the component that performs the fetch will use that host, because parsing and fetching are separate steps and are frequently performed by different code.
+  - **Disproof:** The claim is false when the same component performs both the parse and the fetch and there is no intervening layer - a single library that validates the parsed URL and then dials the same URL object has no differential by construction, and a payload that appears in the outbound request at the intended host is the end of the question. It also fails when the evidence is an actual callback from a server only the attacker controls: that proves the fetch happened, whatever the validator thought. And a parser that rejects the payload outright with an error the application propagates is a genuine block, which is the case the rule is warning you not to mistake for one.
+  - Sources: <https://go.dev/src/net/url/url.go> · <https://wicg.github.io/private-network-access/>
 - A confirmed blind SSRF callback proves request initiation only; it is not by itself evidence of internal data read or exfiltration.
   - **Disproof:** If you can also read internal response content or observe internal state change, the blind callback was an incomplete description of a proven data-access SSRF.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
@@ -82,16 +133,61 @@
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 - A server that validates a URL and then follows a redirect to an internal address has a different root cause from one that fetches an internal address directly, and reporting them as a single finding misstates both the cause and the fix.
   - **Disproof:** If the same internal address is reachable by supplying it directly in the parameter, redirect-following is not the mechanism and the defect belongs to the validator instead.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-13.html> · <https://portswigger.net/web-security/ssrf>
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://datatracker.ietf.org/doc/html/rfc9110> · <https://portswigger.net/web-security/ssrf>
... (truncated)
```

## 2026-10-03 02:41 — 21 diff lines
- items: 50 (supported 42), FP rules 18, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 49 items, 41 supported, 18 FP rules, 1 chains
+> evidence: 50 items, 42 supported, 18 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -155,6 +155,9 @@
 
 ## Impact framing
 
+- The severity of a server-side request forgery finding comes from the network position and trust the application lends the forged request, not from the request existing at all, so a hunter must show what the server-side fetch reaches that the client origin cannot.
+  - **Disproof:** If the server-side fetch is shown to originate from the attacker's own network position, or to reach nothing the client origin could not already reach itself, the leverage-based impact claim fails.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://oreobiscuit.gitbook.io/introduction/bug-bounty-reports-and-articles/request-forgery-csrf-and-ssrf.md>
 - Choice of URL is the exploitation lever once the fetch is reachable: the same server-side request can be aimed at cloud metadata, an internal HTTP-enabled database, or an internal service via POST, so what matters is whether the destination and the request method are attacker-selectable. _(unverified)_
   - **Disproof:** If the destination is restricted to an allowlist of external hosts and the response is never returned, none of those internal targets are reachable from the endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
```

## 2026-10-03 05:00 — 21 diff lines
- items: 50 (supported 42), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 50 items, 42 supported, 18 FP rules, 1 chains
+> evidence: 50 items, 42 supported, 19 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -239,6 +239,9 @@
 - **Absence of an out-of-band callback does not disprove SSRF unless the test host's egress reachability was independently confirmed, because a blocked outbound connection and a failed payload are indistinguishable from outside.**
   - Killed by: If the collaborating host receives callbacks for a request the application certainly makes, a silent result for the SSRF payload becomes meaningful and the negative result holds.
   - Rule: Absence of an out-of-band callback does not disprove SSRF unless the test host's egress reachability was independently confirmed, because a blocked outbound connection and a failed payload are indistinguishable from outside.
+- **The client bundle references URL-accepting parameters for import, webhook and avatar features, therefore the application is vulnerable to SSRF**
+  - Killed by: The consuming endpoints require an authenticated session. Unauthenticated the parameter was ignored entirely - application shell or 404, no server-side fetch. No outbound request occurred
+  - Rule: A URL parameter proves SSRF only when the SERVER acts on it. Probe it unauthenticated and look for a DNS or HTTP effect attributable to your input; an ignored parameter is not SSRF, and a feature that exists only behind a session you cannot obtain is untested rather than vulnerable
 
 ## Chains to
 
```

## 2026-10-04 00:43 — 306 diff lines
- items: 50 (supported 42), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -20,184 +20,169 @@
 
 ## Prerequisites (do not start without these)
 
-- A user-registrable callback URL is the precondition that turns any later server-side fetch into an SSRF pivot, so callback and webhook registration fields are the first surface to inventory for blind SSRF.
+- A user-registrable callback URL is the precondition that turns any later server-side fetch into an SSRF pivot, so callback and webhook registration fields are the first surface to inventory for blind SSRF.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a registered callback value is never fetched by the server - it only appears in outbound mail or client-side rendering, or registration is pinned to a fixed allowlisted host.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-- Exploitability of any SSRF is bounded by the vulnerable server's outbound egress: DNS, HTTP, and allowed destinations.
+- Exploitability of any SSRF is bounded by the vulnerable server's outbound egress: DNS, HTTP, and allowed destinations.  _(merged 1 duplicate row(s))_
   - **Disproof:** If even DNS resolution of your unique domain never occurs, the parameter never triggers a server-side lookup and the SSRF hypothesis is wrong.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
 
 ## Recon signals (where to look)
 
-- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead. _(unverified)_
+- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
+- A server-originated HTTP request to a unique domain you control is the definitive signal of blind SSRF.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no unique token ever appears in inbound logs and no correlated DNS resolution occurs, the field did not trigger a server-side request.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
+- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** A response that returns the fetched content, or a repeatable distinguishable error or timing difference, shows the fetch is directly observable and the endpoint is not blind.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
-- Errors that depart from the baseline of a well-formed URL - DNS failure, TLS validation error, 401 from a metadata service, scheme-parsing error - are usable as positive proof that a server-side outbound request was issued and reached internal-only destinations.
+  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
+- Errors that depart from the baseline of a well-formed URL - DNS failure, TLS validation error, 401 from a metadata service, scheme-parsing error - are usable as positive proof that a server-side outbound request was issued and reached internal-only destinations.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the same error class is returned for an empty or syntactically invalid URL that can never produce an outbound request, meaning the errors track input validation rather than a request leaving the host.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated. _(unverified)_
-  - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
-- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead.
-  - **Disproof:** A response that returns the fetched content, or a repeatable distinguishable error or timing difference, shows the fetch is directly observable and the endpoint is not blind.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
-- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.
-  - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
-  - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
-- A server-originated HTTP request to a unique domain you control is the definitive signal of blind SSRF.
-  - **Disproof:** If no unique token ever appears in inbound logs and no correlated DNS resolution occurs, the field did not trigger a server-side request.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
 
 ## Techniques (what to change)
 
-- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly".
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SSRF in LLM application development framework because the URL retriever allows connections".
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ). _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enabl".
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- A server-side request forgery is confirmed when a URL supplied by the client is fetched by the server and its response body is reflected back to the client.
+- A TLS ClientHello whose SNI carries the tester's target host steers the server-side connection, so a user-controlled SNI echoed verbatim from input is a probe for server-side request forgery.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if changing the SNI value does not change the host the server connects to - behaviour is identical for an attacker SNI, a bogus SNI and no SNI at all.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
+- A server-side request forgery is confirmed when a URL supplied by the client is fetched by the server and its response body is reflected back to the client.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the server performs the fetch but returns no attacker-observable signal (status, timing, or body difference), in which case no request forgery is provable.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/oouch-write-up.md>
-- Cloud instance metadata services are reachable at 169.254.169.254 and by vendor DNS name, unauthenticated by default, making them the primary SSRF target.
+- Allowlist validators and the back-end HTTP client parse URLs differently, so a URL the validator accepts can still resolve elsewhere.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If every one of these variants is rejected identically by both validator and fetcher, no parser differential exists on this endpoint.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://portswigger.net/web-security/ssrf>
+- Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
+  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enabl".
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
+- Cloud instance metadata services are reachable at 169.254.169.254 and by vendor DNS name, unauthenticated by default, making them the primary SSRF target.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the metadata IP and DNS name both fail to connect or the metadata service rejects unauthenticated GETs, there is no metadata exposure via SSRF.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
-- Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.
-  - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-- When a VM has several user-assigned managed identities and no system-assigned one, the metadata service errors out instead of issuing a token, so identity enumeration has to pivot to the platform configuration endpoint to learn which identities exist.
+- Enumerate the whole parameter surface with an automated sweep rather than by hand, because a single enumeration script bundles SSRF detection together with dispatcher-bypass attempts, making untrusted-origin reachability the first property to establish on the target.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the automated sweep reports no SSRF yet a manual request to the same bypassed URL with an attacker-controlled host does produce an outbound callback, which shows the tool missed a live sink.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-web/aem-adobe-experience-cloud.md>
+- Newlines smuggled through a filename field can inject extra headers into the outbound request, which is how a cloud metadata service that demands specific headers is reached from a server-side request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if a filename containing encoded newlines adds no headers to the outbound request because the request line is percent-encoded, or if the metadata endpoint answers identically regardless of the injected headers.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
+- SSRF impact is highest when the server is trusted by its own front-end controls, bypassing access control on loopback or private back-ends.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If loopback and private-range requests are refused at the network layer with no connection at all, the trust-escalation path is unavailable in this deployment.
+  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://portswigger.net/web-security/ssrf>
+- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SSRF in LLM application development framework because the URL retriever allows connections".
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
+- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
+- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly".
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
+- When a VM has several user-assigned managed identities and no system-assigned one, the metadata service errors out instead of issuing a token, so identity enumeration has to pivot to the platform configuration endpoint to learn which identities exist.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if requesting a token from the metadata endpoint without naming an identity succeeds and returns a token for the intended user-assigned identity, or if the platform configuration endpoint lists no identities at all.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md>
-- Newlines smuggled through a filename field can inject extra headers into the outbound request, which is how a cloud metadata service that demands specific headers is reached from a server-side request.
-  - **Disproof:** Refuted if a filename containing encoded newlines adds no headers to the outbound request because the request line is percent-encoded, or if the metadata endpoint answers identically regardless of the injected headers.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
-- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for. _(unverified)_
-  - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
-- A TLS ClientHello whose SNI carries the tester's target host steers the server-side connection, so a user-controlled SNI echoed verbatim from input is a probe for server-side request forgery.
-  - **Disproof:** Refuted if changing the SNI value does not change the host the server connects to - behaviour is identical for an attacker SNI, a bogus SNI and no SNI at all.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
-- Enumerate the whole parameter surface with an automated sweep rather than by hand, because a single enumeration script bundles SSRF detection together with dispatcher-bypass attempts, making untrusted-origin reachability the first property to establish on the target.
-  - **Disproof:** Refuted when the automated sweep reports no SSRF yet a manual request to the same bypassed URL with an attacker-controlled host does produce an outbound callback, which shows the tool missed a live sink.
-  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-web/aem-adobe-experience-cloud.md>
-- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.
-  - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
-  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
-- SSRF impact is highest when the server is trusted by its own front-end controls, bypassing access control on loopback or private back-ends.
-  - **Disproof:** If loopback and private-range requests are refused at the network layer with no connection at all, the trust-escalation path is unavailable in this deployment.
-  - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://portswigger.net/web-security/ssrf>
-- Allowlist validators and the back-end HTTP client parse URLs differently, so a URL the validator accepts can still resolve elsewhere.
... (truncated)
```

## 2026-10-04 00:50 — 16 diff lines
- items: 50 (supported 42), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -235,10 +235,9 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Canary first: make the server fetch a collaborator domain (interactsh / oastify) to confirm outbound egress before probing internal hosts.
+2. Try the usual bypass ladder in order: @ in the userinfo, a # fragment, a decimal or hex IP, and a DNS name that resolves to 127.0.0.1.
+3. Read response headers and body for cloud metadata (169.254.169.254) and keep the raw response; the status code alone proves nothing.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 50 (supported 42), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -248,6 +248,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/ssrf/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ssrf`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 41 diff lines
- items: 50 (supported 45), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 50 items, 42 supported, 19 FP rules, 1 chains
+> evidence: 50 items, 45 supported, 19 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -56,8 +56,8 @@
 - Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
-- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enabl".
+- Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: incorrect validation of intended decimal-based IP address format ( CWE-12”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - Cloud instance metadata services are reachable at 169.254.169.254 and by vendor DNS name, unauthenticated by default, making them the primary SSRF target.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the metadata IP and DNS name both fail to connect or the metadata service rejects unauthenticated GETs, there is no metadata exposure via SSRF.
@@ -71,14 +71,14 @@
 - SSRF impact is highest when the server is trusted by its own front-end controls, bypassing access control on loopback or private back-ends.  _(merged 1 duplicate row(s))_
   - **Disproof:** If loopback and private-range requests are refused at the network layer with no connection at all, the trust-escalation path is unavailable in this deployment.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://portswigger.net/web-security/ssrf>
-- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SSRF in LLM application development framework because the URL retriever allows connections".
+- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“SSRF in LLM application development framework because the URL retriever allows c”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
-- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly".
+- The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because i”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - When a VM has several user-assigned managed identities and no system-assigned one, the metadata service errors out instead of issuing a token, so identity enumeration has to pivot to the platform configuration endpoint to learn which identities exist.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if requesting a token from the metadata endpoint without naming an identity succeeds and returns a token for the intended user-assigned identity, or if the platform configuration endpoint lists no identities at all.
```

## 2026-10-04 21:53 — 11 diff lines
- items: 50 (supported 45), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -71,7 +71,7 @@
 - SSRF impact is highest when the server is trusted by its own front-end controls, bypassing access control on loopback or private back-ends.  _(merged 1 duplicate row(s))_
   - **Disproof:** If loopback and private-range requests are refused at the network layer with no connection at all, the trust-escalation path is unavailable in this deployment.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://portswigger.net/web-security/ssrf>
-- SSRF in LLM application development framework because the URL retriever allows connections to local addresses using a crafted Location header  _(merged 1 duplicate row(s))_
+- SSRF in LLM application development framework because the URL retriever allows connections to local addresses.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“SSRF in LLM application development framework because the URL retriever allows c”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.  _(merged 2 duplicate row(s))_ _(unverified)_
```

## 2026-10-28 14:45 — 52 diff lines
- items: 45 (supported 45), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 50 items, 45 supported, 19 FP rules, 1 chains
+> evidence: 45 items, 45 supported, 19 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -29,13 +29,13 @@
 
 ## Recon signals (where to look)
 
-- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.  _(merged 2 duplicate row(s))_ _(unverified)_
+- A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.  _(merged 1 duplicate row(s))_
   - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
 - A server-originated HTTP request to a unique domain you control is the definitive signal of blind SSRF.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no unique token ever appears in inbound logs and no correlated DNS resolution occurs, the field did not trigger a server-side request.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
-- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead.  _(merged 2 duplicate row(s))_ _(unverified)_
+- An SSRF whose response never returns the fetched content is blind, so the response body alone cannot confirm the server-side fetch and the finding has to rest on out-of-band evidence instead.  _(merged 1 duplicate row(s))_
   - **Disproof:** A response that returns the fetched content, or a repeatable distinguishable error or timing difference, shows the fetch is directly observable and the endpoint is not blind.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
 - Errors that depart from the baseline of a well-formed URL - DNS failure, TLS validation error, 401 from a metadata service, scheme-parsing error - are usable as positive proof that a server-side outbound request was issued and reached internal-only destinations.  _(merged 1 duplicate row(s))_
@@ -74,7 +74,7 @@
 - SSRF in LLM application development framework because the URL retriever allows connections to local addresses.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved Location host is the intended origin, so no request ever leaves the application. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“SSRF in LLM application development framework because the URL retriever allows c”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.  _(merged 2 duplicate row(s))_ _(unverified)_
+- The attacker action in an SSRF is supplying or modifying the URL that server-side code dereferences, which makes any parameter that changes the fetch destination the entry point to hunt for.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the destination URL is fixed or restricted to a server-side allowlist such that user input cannot change the host fetched, there is no entry point.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
 - The given PHP code is vulnerable to Server-Side Request Forgery (SSRF) because it directly accepts a user-supplied URL from the $_GET['url'] parameter and fetches its content using file_get_contents(), without any validation or restrictions.  _(merged 1 duplicate row(s))_
@@ -149,13 +149,13 @@
 - A server-side request that reaches the metadata endpoint yields tokens minted for the VM's managed identity, so the impact of that SSRF is credential takeover of every identity attached to the VM rather than plain information disclosure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the metadata request from the SSRF sink returns no token, or hands back a token naming an identity that is not attached to the target VM and is rejected when used.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md>
-- Choice of URL is the exploitation lever once the fetch is reachable: the same server-side request can be aimed at cloud metadata, an internal HTTP-enabled database, or an internal service via POST, so what matters is whether the destination and the request method are attacker-selectable.  _(merged 2 duplicate row(s))_ _(unverified)_
+- Choice of URL is the exploitation lever once the fetch is reachable: the same server-side request can be aimed at cloud metadata, an internal HTTP-enabled database, or an internal service via POST, so what matters is whether the destination and the request method are attacker-selectable.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the destination is restricted to an allowlist of external hosts and the response is never returned, none of those internal targets are reachable from the endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
 - SSRF is also an attribution and abuse-laundering primitive: requests appear to originate from the victim organization.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the server is strictly limited to a small allowlisted set of first-party hosts with redirects disabled, onward third-party abuse and attribution laundering are not reachable.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
-- Server-side fetch functionality abused through SSRF can be used to update internal resources as well as read them, so a report limited to information disclosure understates the reachable capability.  _(merged 2 duplicate row(s))_ _(unverified)_
+- Server-side fetch functionality abused through SSRF can be used to update internal resources as well as read them, so a report limited to information disclosure understates the reachable capability.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the reachable functionality only issues read-only requests and cannot alter state on the internal service, the impact stops at reading.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md>
 - The severity of a server-side request forgery finding comes from the network position and trust the application lends the forged request, not from the request existing at all, so a hunter must show what the server-side fetch reaches that the client origin cannot.  _(merged 1 duplicate row(s))_
```

## 2026-10-28 20:33 — 80 diff lines
- items: 52 (supported 46), FP rules 19, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 45 items, 45 supported, 19 FP rules, 1 chains
+> evidence: 52 items, 46 supported, 19 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -23,12 +23,18 @@
 - A user-registrable callback URL is the precondition that turns any later server-side fetch into an SSRF pivot, so callback and webhook registration fields are the first surface to inventory for blind SSRF.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a registered callback value is never fetched by the server - it only appears in outbound mail or client-side rendering, or registration is pinned to a fixed allowlisted host.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- CWE-918 defines SSRF as a weakness where a web server receives a URL from an upstream component and retrieves its contents without sufficiently ensuring the request is sent to the expected destination.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A claim that SSRF is only a theoretical flaw with no authoritative mapping is refuted by CWE's own Vulnerability Mapping Notes, which explicitly state "Vulnerability Mapping: ALLOWED" and that the Base-level entry "is a preferred level of abstraction for mapping to the root causes of vulnerabilities".
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html>
 - Exploitability of any SSRF is bounded by the vulnerable server's outbound egress: DNS, HTTP, and allowed destinations.  _(merged 1 duplicate row(s))_
   - **Disproof:** If even DNS resolution of your unique domain never occurs, the parameter never triggers a server-side lookup and the SSRF hypothesis is wrong.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
 
 ## Recon signals (where to look)
 
+- A classic SSRF signal is an application that fetches a user-supplied URL and returns its contents; attackers exploit trust relationships so that requests to localhost or internal IPs are granted access the attacker could never reach directly.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A claim that SSRF always requires the attacker to see the back-end response in the HTTP response to the client is refuted by blind SSRF, where the response is not returned to the front end, yet the server still makes the request.
+  - Sources: <https://portswigger.net/web-security/ssrf>
 - A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.  _(merged 1 duplicate row(s))_
   - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
@@ -56,6 +62,9 @@
 - Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- Blind SSRF is reliably detected using out-of-band (OAST) techniques: trigger an HTTP request to a domain the attacker controls and monitor for any inbound request from the target.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A claim that a DNS lookup for the collaborator domain is itself conclusive evidence of SSRF is refuted by PortSwigger's note: it is common to observe a DNS look-up for the supplied Collaborator domain without a subsequent HTTP request, because the HTTP request may be blocked by network-level filtering.
+  - Sources: <https://portswigger.net/web-security/ssrf/blind>
 - Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: incorrect validation of intended decimal-based IP address format ( CWE-12”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
@@ -107,6 +116,9 @@
 - A filter that rejects a named set of internal addresses is weaker than an address-space check, because every address belongs to one of three spaces and the classification is defined by what the address means rather than by its literal value.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim does not mean a blocklist cannot be sufficient: in a deployment with a small, known internal surface, a deny-list covering every internal range plus a default-deny egress rule at the network layer is a real control, and the browser-side proposal itself is candid that it merely mitigates attacks against private web services and cannot fully solve them. It also fails as a claim of a specific finding if the untested range is not in the target's address plan - a 10.0.0.0/8 that the environment has no reason to use. The disproof has to come from an address that actually resolves and connects to something, not from a range in a table.
   - Sources: <https://pkg.go.dev/net/http> · <https://wicg.github.io/private-network-access/>
+- OWASP's SSRF prevention guidance mandates allowlist-first validation, with a canonical deny-list of loopback, RFC1918 private, link-local, multicast, AWS/GCP/Azure metadata, and IPv6 unique-local ranges; it also warns that domain allowlisting alone does not stop DNS rebinding.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A claim that validating a domain against an allowlist is sufficient because the resolved IP is checked before connecting is refuted by OWASP's own statement: "Domain allowlisting alone does not prevent DNS rebinding" and the instruction to validate the resolved destination IP against permitted networks and ensure the HTTP client connects only to validated addresses, with the warning that a second unchecked DNS lookup between validation and connection can bypass these checks.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
 
 ## False-positive rules (when to reject it)
 
@@ -137,6 +149,9 @@
 - Blind SSRF is proven when a request naming a server-side URL causes an outbound connection, a DNS lookup or an HTTP request to a host the tester controls, carrying a token unique to that one request, which is the only artifact available when the response is not reflected.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when no callback arrives at the controlled host, which leaves the case unproven rather than disproven; when the callback host was unreachable for reasons unrelated to the payload; when the callback carries no token unique to the request, so it cannot be attributed; or when the application's normal background traffic reaches the same host, making the event unattributable. It is also false when the target environment has no egress path to the tester, which converts the missing callback into an untestable negative.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://httpd.apache.org/docs/2.4/mod/mod_proxy.html>
+- SSRF is a live enterprise threat vector used to reach cloud instance metadata services (AWS IMDS, GCP, Azure), harvesting temporary IAM credentials that grant unauthorized access to cloud resources, and it is mapped by MITRE to the T1190 initial-access technique.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that SSRF's only business impact is reading data from the vulnerable application (low severity) is refuted by both sources: CraftedSignal states the stolen credentials enable unauthorized access to cloud resources, data exfiltration, privilege escalation, and lateral movement, while MITRE states exploitation may lead to compromise of the underlying instance or container, including access to cloud/container APIs.
+  - Sources: <https://attack.mitre.org/techniques/T1190/> · <https://feed.craftedsignal.io/briefs/2026-07-web-server-cloud-metadata-ssrf/>
 - SSRF is proven at maximum severity when the server fetches its own instance metadata service and returns the temporary security credentials bound to the instance role, because those credentials are minted for the server and are useless to the tester from outside.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the metadata service returns no credentials - no role is attached to the instance, or the response is a document with no credential fields present, which AWS documents explicitly as the otherwise-not-present case. It is also false where the response came from a cache or a decoy rather than the live metadata service, where the endpoint is not actually the cloud metadata address but an unrelated host the tester pointed at, and where a session-oriented metadata version rejected the request outright - a token requirement is a real control, not a gap.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html>
@@ -176,6 +191,9 @@
 - An SSRF filter that resolves the hostname and checks the IP once, before connecting, is defeated by DNS rebinding, because the address the client connects to is resolved again and may differ.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the filter pins the address: a client that connects to the validated IP with a Host header set separately, or one that resolves once and hands the socket to the request, has no second resolution to attack, and the check and the connection agree by construction. It also fails where the environment re-resolves or re-validates on every connection at a layer below the application - a proxy or egress gateway that performs its own resolution and address-space check, which is the architecture the Private Network Access document is describing on the browser side. And the attack requires an attacker-controlled DNS name that alternates, which many managed environments defeat by resolving once per process or by refusing low-TTL answers from untrusted resolvers.
   - Sources: <https://go.dev/src/net/url/url.go> · <https://wicg.github.io/private-network-access/>
+- SSRF filters are routinely bypassed using alternative IP representations of loopback, URL-encoding or case variation, open-redirect chains, credential embedding, URL fragments, and fully-qualified DNS hierarchy tricks.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A claim that a correctly implemented whitelist makes SSRF impossible is refuted by PortSwigger's whitelist section, which demonstrates that ad-hoc validation using URL-parser inconsistencies (credentials, fragments, FQDN hierarchy, double-encoding) still leads to bypasses even when the filter matches at the beginning or within the input.
+  - Sources: <https://portswigger.net/web-security/ssrf>
 
 ## Chaining opportunities
 
@@ -185,6 +203,9 @@
 - An SSRF whose scheme is attacker-chained into file://, gopher://, or dict:// upgrades a read-only web fetch into local file access or arbitrary-protocol byte delivery.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the fetcher rejects every non-HTTP scheme with an error and never dereferences them, the scheme-abuse chain is unavailable.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
+- The Ivanti Connect Secure / Neurons chain demonstrates SSRF as a chain link: CVE-2023-46805 (authentication bypass) and CVE-2024-21887 (RCE) were followed by CVE-2024-21893, an SSRF vulnerability in the SAML component, which was used to bypass mitigations of the earlier two vulnerabilities by chaining with CVE-2024-21887.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** A claim that the three Ivanti CVEs are independent initial-access paths with no dependency between them is refuted by the campaign text, which states CVE-2024-21893 was "used to bypass mitigations for the initial two vulnerabilities by chaining with CVE-2024-21887", making the SSRF a functional dependency of the chain.
+  - Sources: <https://attack.mitre.org/campaigns/C0029/> · <https://ctid.mitre.org/mappings/attack/attack-16.1/domain-enterprise/techniques/T1190/>
 
 ## Rejected before you report
 
```

## 2026-10-31 06:41 — 49 diff lines
- items: 52 (supported 41), FP rules 17, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 52 items, 46 supported, 19 FP rules, 1 chains
+> evidence: 52 items, 41 supported, 17 FP rules, 1 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -95,10 +95,10 @@
 
 ## Tests
 
-- To decide this case, observe: A 4xx, a validation error, or a silent drop with no collaborator traffic is the expected outcome of working filtering.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: A 4xx, a validation error, or a silent drop with no collaborator traffic is the expected outcome of working filtering.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.rejected_payload_without_egress) states the full boundary.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
-- To decide this case, observe: A payload rejected by a strict allowlist comparison is not a bypass even if a client would have parsed it differently.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: A payload rejected by a strict allowlist comparison is not a bypass even if a client would have parsed it differently.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.validation.identify_which_component_parsed) states the full boundary.
   - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
 - To decide this case, observe: Without a readable response you cannot show what was retrieved, so keep the finding scoped to 'server makes attacker-directed requests' and state the unproven parts explicitly.  _(merged 1 duplicate row(s))_
@@ -110,7 +110,7 @@
 - A DNS lookup with no follow-up HTTP request indicates the request was blocked by network filtering, not that the SSRF is a false positive.  _(merged 1 duplicate row(s))_
   - **Disproof:** If inbound HTTP requests to the same unique domain do arrive under identical egress conditions, the failure was transient and the DNS-only pattern is not explained by filtering.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
-- A bypass is only proven when the component that actually performs the fetch resolved a different host than the validating component approved.  _(merged 1 duplicate row(s))_
+- A bypass is only proven when the component that actually performs the fetch resolved a different host than the validating component approved.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the fetch connects to the allowlisted host for every variant, the allowlist held and no bypass occurred.
   - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
 - A filter that rejects a named set of internal addresses is weaker than an address-space check, because every address belongs to one of three spaces and the classification is defined by what the address means rather than by its literal value.  _(merged 1 duplicate row(s))_
@@ -128,13 +128,13 @@
 - A payload that a URL parser accepts with the host you intended does not prove the component that performs the fetch will use that host, because parsing and fetching are separate steps and are frequently performed by different code.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the same component performs both the parse and the fetch and there is no intervening layer - a single library that validates the parsed URL and then dials the same URL object has no differential by construction, and a payload that appears in the outbound request at the intended host is the end of the question. It also fails when the evidence is an actual callback from a server only the attacker controls: that proves the fetch happened, whatever the validator thought. And a parser that rejects the payload outright with an error the application propagates is a genuine block, which is the case the rule is warning you not to mistake for one.
   - Sources: <https://go.dev/src/net/url/url.go> · <https://wicg.github.io/private-network-access/>
-- A payload that a blocklist rejects and which produces no outbound connection is a failed attempt, not a filter bypass.  _(merged 1 duplicate row(s))_
+- A payload that a blocklist rejects and which produces no outbound connection is a failed attempt, not a filter bypass.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If a blocked-value request still produces a server-originated connection or internal response, the filter did not prevent the request and a bypass exists.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 - A server that validates a URL and then follows a redirect to an internal address has a different root cause from one that fetches an internal address directly, and reporting them as a single finding misstates both the cause and the fix.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the same internal address is reachable by supplying it directly in the parameter, redirect-following is not the mechanism and the defect belongs to the validator instead.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://datatracker.ietf.org/doc/html/rfc9110> · <https://portswigger.net/web-security/ssrf>
-- Absence of an out-of-band callback does not disprove SSRF unless the test host's egress reachability was independently confirmed, because a blocked outbound connection and a failed payload are indistinguishable from outside.  _(merged 1 duplicate row(s))_
+- Absence of an out-of-band callback does not disprove SSRF unless the test host's egress reachability was independently confirmed, because a blocked outbound connection and a failed payload are indistinguishable from outside.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the collaborating host receives callbacks for a request the application certainly makes, a silent result for the SSRF payload becomes meaningful and the negative result holds.
   - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-09.html> · <https://portswigger.net/web-security/ssrf>
 - An SSRF filter that restricts the scheme on the initial URL is not a control on the transfer if the client follows redirects, because the protocol allow-list applies to the follow-up request and is a separate setting from the initial one.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 52 (supported 41), FP rules 17, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -268,7 +268,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/ssrf/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ssrf`
+Full class document: `skills/web/ssrf/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ssrf`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 52 (supported 41), FP rules 17, chains 1, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -5,7 +5,8 @@
 
 # Server-Side Request Forgery — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 03:37 — 47 diff lines
- items: 55 (supported 44), FP rules 19, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 52 items, 41 supported, 17 FP rules, 1 chains
+> evidence: 55 items, 44 supported, 19 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -87,6 +87,9 @@
 
 ## Tests
 
+- SSRF to cloud metadata is proved by supplying a metadata IP URL to a URL-fetching parameter and observing metadata service data in the response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the metadata URL request returns a 403 or timeout and a legitimate external URL still fetches normally, so internal SSRF is blocked.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery>
 - To decide this case, observe: Without a readable response you cannot show what was retrieved, so keep the finding scoped to 'server makes attacker-directed requests' and state the unproven parts explicitly.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.oast_callback_is_not_exfil) states the full boundary.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
@@ -156,6 +159,12 @@
 - Clearing one read-only callback handler does not clear the SSRF surface, because other registered backends in the same registry may still accept writes, so every registered handler has to be exercised before the feature is called safe.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if enumerating the registry returns only read-only handlers and no create/write entry point exists anywhere in the callback registration.
   - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
+- DNS rebinding SSRF is a variant where a hostname first resolves to a public IP for validation and then to an internal IP for the actual fetch.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the hostname is pinned to the validated IP for the fetch and internal IPs are rejected at fetch time.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
+- SSRF to localhost is a variant where a URL parameter pointing to localhost reaches an internal service that is not exposed externally.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when localhost URLs return an error and external URLs fetch normally, so localhost SSRF is blocked.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - Where a request parameter takes an arbitrary URL, feeding it a loopback admin address and observing the server act on the fetched content is the test that turns that parameter into an SSRF sink and the entry point for escalation to code execution.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the loopback address in that parameter is rejected outright with the same error as a malformed value and no server-side fetch of the internal address ever occurs.
   - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-web/aem-adobe-experience-cloud.md>
@@ -216,6 +225,12 @@
 - **The client bundle references URL-accepting parameters for import, webhook and avatar features, therefore the application is vulnerable to SSRF**
   - Killed by: The consuming endpoints require an authenticated session. Unauthenticated the parameter was ignored entirely - application shell or 404, no server-side fetch. No outbound request occurred
   - Rule: A URL parameter proves SSRF only when the SERVER acts on it. Probe it unauthenticated and look for a DNS or HTTP effect attributable to your input; an ignored parameter is not SSRF, and a feature that exists only behind a session you cannot obtain is untested rather than vulnerable
+- **An SSRF filter that restricts the scheme on the initial URL is not a control on the transfer if the client follows redirects, because the protocol allow-list applies to the follow-up request and is a separate setting from the initial one.**
+  - Killed by: The claim is false when CURLOPT_REDIR_PROTOCOLS_STR is set to match the initial list, since the documentation is explicit that protocols denied by CURLOPT_PROTOCOLS_STR are not overridden by it, so a correctly configured pair holds for both the first request and every redirect. It is also false where the client does not follow redirects at all, or follows them with the scheme re-validated against the same allow-list by application code on each hop. And in runtimes other than libcurl the equivalent controls differ - Go's http.Client delegates redirect policy to a CheckRedirect hook that the caller must supply, so the gap here is specific to clients whose redirect scheme policy has a permissive default.
+  - Rule: An SSRF filter that restricts the scheme on the initial URL is not a control on the transfer if the client follows redirects, because the protocol allow-list applies to the follow-up request and is a separate setting from the initial one.
+- **A payload that a URL parser accepts with the host you intended does not prove the component that performs the fetch will use that host, because parsing and fetching are separate steps and are frequently performed by different code.**
+  - Killed by: The claim is false when the same component performs both the parse and the fetch and there is no intervening layer - a single library that validates the parsed URL and then dials the same URL object has no differential by construction, and a payload that appears in the outbound request at the intended host is the end of the question. It also fails when the evidence is an actual callback from a server only the attacker controls: that proves the fetch happened, whatever the validator thought. And a parser that rejects the payload outright with an error the application propagates is a genuine block, which is the case the rule is warning you not to mistake for one.
+  - Rule: A payload that a URL parser accepts with the host you intended does not prove the component that performs the fetch will use that host, because parsing and fetching are separate steps and are frequently performed by different code.
 
 ## Chains to
 
```

## 2026-11-04 05:08 — 31 diff lines
- items: 57 (supported 46), FP rules 19, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 55 items, 44 supported, 19 FP rules, 2 chains
+> evidence: 57 items, 46 supported, 19 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -87,6 +87,9 @@
 
 ## Tests
 
+- An SSRF test is proven when a request to the admin URL from the local machine bypasses normal access controls, because the server-side request is treated as local and the admin content is returned to the attacker.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the server-side fetch returns the same denial as the direct baseline and matches the public control, so SSRF did not reach the admin URL. The distinguishing check is the fetched admin content versus the baseline denial.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 - SSRF to cloud metadata is proved by supplying a metadata IP URL to a URL-fetching parameter and observing metadata service data in the response.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the metadata URL request returns a 403 or timeout and a legitimate external URL still fetches normally, so internal SSRF is blocked.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery>
@@ -102,6 +105,9 @@
 - A filter that rejects a named set of internal addresses is weaker than an address-space check, because every address belongs to one of three spaces and the classification is defined by what the address means rather than by its literal value.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim does not mean a blocklist cannot be sufficient: in a deployment with a small, known internal surface, a deny-list covering every internal range plus a default-deny egress rule at the network layer is a real control, and the browser-side proposal itself is candid that it merely mitigates attacks against private web services and cannot fully solve them. It also fails as a claim of a specific finding if the untested range is not in the target's address plan - a 10.0.0.0/8 that the environment has no reason to use. The disproof has to come from an address that actually resolves and connects to something, not from a range in a table.
   - Sources: <https://pkg.go.dev/net/http> · <https://wicg.github.io/private-network-access/>
+- An SSRF validation is proven when the web server retrieves the contents of a supplied URL without ensuring the request goes to the expected destination, because the supplied URL is fetched server-side.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the unexpected URL is rejected and the result matches the nonexistent-URL control, so the server did not fetch it. The distinguishing check is the unexpected fetch result versus the control.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 16:26 — 11 diff lines
- items: 60 (supported 46), FP rules 19, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 57 items, 46 supported, 19 FP rules, 2 chains
+> evidence: 60 items, 46 supported, 19 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
```

## 2026-11-05 00:27 — 27 diff lines
- items: 60 (supported 49), FP rules 19, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 60 items, 46 supported, 19 FP rules, 2 chains
+> evidence: 60 items, 49 supported, 19 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -45,6 +45,15 @@
 
 ## Techniques (what to change)
 
+- ** A URL validator that only checks the string before `?` or that rejects `@` inconsistently can be bypassed with `http://expected.example@169.254.169.254/` or `http://allowed@evil/` where the allowlist check sees the wrong host while the HTTP client fetches the host after the last `@`.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If `http://allowed@169.254.169.254/` is rejected (no DNS hit for the metadata IP) and every `@`-containing URL either fails identically at validator and fetcher or resolves strictly to the left-of-`@` host that the validator approved, there is no `@` differential.
+  - Sources: <http://allowed@169.254.169.254/`> · <http://allowed@evil/`> · <http://expected.example@169.254.169.254/`>
+- ** A filter that blocks only IPv4 private ranges (`127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`) but lets `[::1]` or `[::ffff:169.254.169.254]` through is bypassable by re-pointing the SSRF URL at the IPv6 loopback or the IPv4-mapped-IPv6 form of the cloud metadata address.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If both `[::1]` and `[::ffff:169.254.169.254]` are rejected at the same layer as their IPv4 equivalents (connection never attempted, same error) and only genuinely public IPv6 literals resolve, there is no IPv6 bypass on that host.
+  - Sources: <https://github.com/sickn33/agentic-awesome-skills/blob/main/skills/hunt-ssrf/references/details.md> · <https://cybersecpentesting.com/blog/ssrf-cloud-metadata-exploitation.html>
+- ** An endpoint that renders attacker-supplied HTML/CSS in a headless browser (wkhtmltopdf, Puppeteer/Playwright, Prince, PhantomJS) allows the renderer to fetch attacker-chosen internal URLs via `<link>`, `@import`, `<img>`, or `<script src>` even when the application’s own URL fetcher would block them — classic “HTML→PDF SSRF” / LFI via `file://`.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If the same HTML embedded in a render job never triggers an outbound request to an attacker-controlled collaborator token (no DNS/HTTP hit) and `file:///etc/passwd` renders as an error and not as page content / extracted text, the renderer is sandboxed from attacker markup.
+  - Sources: <https://github.com/uphiago/recon-skills/blob/main/redteam/hunt-file-upload/SKILL.md> · <https://dev.to/ironsoftware/puppeteer-security-risks-running-headless-chrome-on-production-servers-542p> · <https://www.masaaki.tech/blog/cybersec/ethical-hacking/ssrf-attacks/>
 - A TLS ClientHello whose SNI carries the tester's target host steers the server-side connection, so a user-controlled SNI echoed verbatim from input is a probe for server-side request forgery.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if changing the SNI value does not change the host the server connects to - behaviour is identical for an attacker SNI, a bogus SNI and no SNI at all.
   - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
```

## 2026-11-05 11:09 — 89 diff lines
- items: 60 (supported 58), FP rules 21, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 60 items, 49 supported, 19 FP rules, 2 chains
+> evidence: 60 items, 58 supported, 21 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -24,12 +24,18 @@
 - A user-registrable callback URL is the precondition that turns any later server-side fetch into an SSRF pivot, so callback and webhook registration fields are the first surface to inventory for blind SSRF.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a registered callback value is never fetched by the server - it only appears in outbound mail or client-side rendering, or registration is pinned to a fixed allowlisted host.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- CWE-918 defines SSRF as a weakness where a web server receives a URL from an upstream component and retrieves its contents without sufficiently ensuring the request is sent to the expected destination.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that SSRF is only a theoretical flaw with no authoritative mapping is refuted by CWE's own Vulnerability Mapping Notes, which explicitly state "Vulnerability Mapping: ALLOWED" and that the Base-level entry "is a preferred level of abstraction for mapping to the root causes of vulnerabilities".
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 - Exploitability of any SSRF is bounded by the vulnerable server's outbound egress: DNS, HTTP, and allowed destinations.  _(merged 1 duplicate row(s))_
   - **Disproof:** If even DNS resolution of your unique domain never occurs, the parameter never triggers a server-side lookup and the SSRF hypothesis is wrong.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
 
 ## Recon signals (where to look)
 
+- A classic SSRF signal is an application that fetches a user-supplied URL and returns its contents; attackers exploit trust relationships so that requests to localhost or internal IPs are granted access the attacker could never reach directly.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that SSRF always requires the attacker to see the back-end response in the HTTP response to the client is refuted by blind SSRF, where the response is not returned to the front end, yet the server still makes the request.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 - A referrer-analysing service on the target side records the Referer URL the browser sends, so a collaborator-domain URL appearing in a referrer log confirms that outbound traffic to a URL the attacker chose was generated.  _(merged 1 duplicate row(s))_
   - **Disproof:** A target that strips the Referer on navigation, or a collaborator log showing no hit from the target's address, provides no such confirmation.
   - Sources: <https://cwe.mitre.org/data/definitions/441.html> · <https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/> · <https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md>
@@ -66,6 +72,9 @@
 - Blind SSRF escalates to exfiltration without ever seeing the raw HTTP body by pointing the URL at a benign text endpoint and then looking for that fetched text reproduced inside the downstream artifact the tester can actually read.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the final artifact is byte-identical whether the callback URL is tester-controlled or replaced with an unreachable one, or the fetched body is never stored or re-rendered anywhere visible.
   - Sources: <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md>
+- Blind SSRF is reliably detected using out-of-band (OAST) techniques: trigger an HTTP request to a domain the attacker controls and monitor for any inbound request from the target.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that a DNS lookup for the collaborator domain is itself conclusive evidence of SSRF is refuted by PortSwigger's note: it is common to observe a DNS look-up for the supplied Collaborator domain without a subsequent HTTP request, because the HTTP request may be blocked by network-level filtering.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
 - Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: incorrect validation of intended decimal-based IP address format ( CWE-12”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
@@ -102,6 +111,12 @@
 - SSRF to cloud metadata is proved by supplying a metadata IP URL to a URL-fetching parameter and observing metadata service data in the response.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the metadata URL request returns a 403 or timeout and a legitimate external URL still fetches normally, so internal SSRF is blocked.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://owasp.org/www-community/attacks/Server_Side_Request_Forgery>
+- To decide this case, observe: A 4xx, a validation error, or a silent drop with no collaborator traffic is the expected outcome of working filtering.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.rejected_payload_without_egress) states the full boundary.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
+- To decide this case, observe: A payload rejected by a strict allowlist comparison is not a bypass even if a client would have parsed it differently.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.validation.identify_which_component_parsed) states the full boundary.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
 - To decide this case, observe: Without a readable response you cannot show what was retrieved, so keep the finding scoped to 'server makes attacker-directed requests' and state the unproven parts explicitly.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ssrf.fp_rule.oast_callback_is_not_exfil) states the full boundary.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf/blind>
@@ -111,6 +126,9 @@
 - A DNS lookup with no follow-up HTTP request indicates the request was blocked by network filtering, not that the SSRF is a false positive.  _(merged 1 duplicate row(s))_
   - **Disproof:** If inbound HTTP requests to the same unique domain do arrive under identical egress conditions, the failure was transient and the DNS-only pattern is not explained by filtering.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
+- A bypass is only proven when the component that actually performs the fetch resolved a different host than the validating component approved.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the fetch connects to the allowlisted host for every variant, the allowlist held and no bypass occurred.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc3986.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
 - A filter that rejects a named set of internal addresses is weaker than an address-space check, because every address belongs to one of three spaces and the classification is defined by what the address means rather than by its literal value.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim does not mean a blocklist cannot be sufficient: in a deployment with a small, known internal surface, a deny-list covering every internal range plus a default-deny egress rule at the network layer is a real control, and the browser-side proposal itself is candid that it merely mitigates attacks against private web services and cannot fully solve them. It also fails as a claim of a specific finding if the untested range is not in the target's address plan - a 10.0.0.0/8 that the environment has no reason to use. The disproof has to come from an address that actually resolves and connects to something, not from a range in a table.
   - Sources: <https://pkg.go.dev/net/http> · <https://wicg.github.io/private-network-access/>
@@ -126,9 +144,15 @@
 - A payload that a URL parser accepts with the host you intended does not prove the component that performs the fetch will use that host, because parsing and fetching are separate steps and are frequently performed by different code.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the same component performs both the parse and the fetch and there is no intervening layer - a single library that validates the parsed URL and then dials the same URL object has no differential by construction, and a payload that appears in the outbound request at the intended host is the end of the question. It also fails when the evidence is an actual callback from a server only the attacker controls: that proves the fetch happened, whatever the validator thought. And a parser that rejects the payload outright with an error the application propagates is a genuine block, which is the case the rule is warning you not to mistake for one.
   - Sources: <https://go.dev/src/net/url/url.go> · <https://wicg.github.io/private-network-access/>
+- A payload that a blocklist rejects and which produces no outbound connection is a failed attempt, not a filter bypass.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If a blocked-value request still produces a server-originated connection or internal response, the filter did not prevent the request and a bypass exists.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 - A server that validates a URL and then follows a redirect to an internal address has a different root cause from one that fetches an internal address directly, and reporting them as a single finding misstates both the cause and the fix.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the same internal address is reachable by supplying it directly in the parameter, redirect-following is not the mechanism and the defect belongs to the validator instead.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://datatracker.ietf.org/doc/html/rfc9110> · <https://portswigger.net/web-security/ssrf>
+- Absence of an out-of-band callback does not disprove SSRF unless the test host's egress reachability was independently confirmed, because a blocked outbound connection and a failed payload are indistinguishable from outside.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the collaborating host receives callbacks for a request the application certainly makes, a silent result for the SSRF payload becomes meaningful and the negative result holds.
+  - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-09.html> · <https://portswigger.net/web-security/ssrf>
 - An SSRF filter that restricts the scheme on the initial URL is not a control on the transfer if the client follows redirects, because the protocol allow-list applies to the follow-up request and is a separate setting from the initial one.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when CURLOPT_REDIR_PROTOCOLS_STR is set to match the initial list, since the documentation is explicit that protocols denied by CURLOPT_PROTOCOLS_STR are not overridden by it, so a correctly configured pair holds for both the first request and every redirect. It is also false where the client does not follow redirects at all, or follows them with the scheme re-validated against the same allow-list by application code on each hop. And in runtimes other than libcurl the equivalent controls differ - Go's http.Client delegates redirect policy to a CheckRedirect hook that the caller must supply, so the gap here is specific to clients whose redirect scheme policy has a permissive default.
   - Sources: <https://curl.se/libcurl/c/CURLOPT_PROTOCOLS_STR.html> · <https://pkg.go.dev/net/http>
@@ -198,6 +222,9 @@
 - An SSRF whose scheme is attacker-chained into file://, gopher://, or dict:// upgrades a read-only web fetch into local file access or arbitrary-protocol byte delivery.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the fetcher rejects every non-HTTP scheme with an error and never dereferences them, the scheme-abuse chain is unavailable.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
+- The Ivanti Connect Secure / Neurons chain demonstrates SSRF as a chain link: CVE-2023-46805 (authentication bypass) and CVE-2024-21887 (RCE) were followed by CVE-2024-21893, an SSRF vulnerability in the SAML component, which was used to bypass mitigations of the earlier two vulnerabilities by chaining with CVE-2024-21887.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that the three Ivanti CVEs are independent initial-access paths with no dependency between them is refuted by the campaign text, which states CVE-2024-21893 was "used to bypass mitigations for the initial two vulnerabilities by chaining with CVE-2024-21887", making the SSRF a functional dependency of the chain.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf> · <https://attack.mitre.org/campaigns/C0029/>
 
 ## Rejected before you report
 
```

## 2026-11-05 14:14 — 31 diff lines
- items: 60 (supported 60), FP rules 21, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 60 items, 58 supported, 21 FP rules, 2 chains
+> evidence: 60 items, 60 supported, 21 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -135,6 +135,9 @@
 - An SSRF validation is proven when the web server retrieves the contents of a supplied URL without ensuring the request goes to the expected destination, because the supplied URL is fetched server-side.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the unexpected URL is rejected and the result matches the nonexistent-URL control, so the server did not fetch it. The distinguishing check is the unexpected fetch result versus the control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
+- OWASP's SSRF prevention guidance mandates allowlist-first validation, with a canonical deny-list of loopback, RFC1918 private, link-local, multicast, AWS/GCP/Azure metadata, and IPv6 unique-local ranges; it also warns that domain allowlisting alone does not stop DNS rebinding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that validating a domain against an allowlist is sufficient because the resolved IP is checked before connecting is refuted by OWASP's own statement: "Domain allowlisting alone does not prevent DNS rebinding" and the instruction to validate the resolved destination IP against permitted networks and ensure the HTTP client connects only to validated addresses, with the warning that a second unchecked DNS lookup between validation and connection can bypass these checks.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 
 ## False-positive rules (when to reject it)
 
@@ -213,6 +216,9 @@
 - An SSRF filter that resolves the hostname and checks the IP once, before connecting, is defeated by DNS rebinding, because the address the client connects to is resolved again and may differ.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the filter pins the address: a client that connects to the validated IP with a Host header set separately, or one that resolves once and hands the socket to the request, has no second resolution to attack, and the check and the connection agree by construction. It also fails where the environment re-resolves or re-validates on every connection at a layer below the application - a proxy or egress gateway that performs its own resolution and address-space check, which is the architecture the Private Network Access document is describing on the browser side. And the attack requires an attacker-controlled DNS name that alternates, which many managed environments defeat by resolving once per process or by refusing low-TTL answers from untrusted resolvers.
   - Sources: <https://go.dev/src/net/url/url.go> · <https://wicg.github.io/private-network-access/>
+- SSRF filters are routinely bypassed using alternative IP representations of loopback, URL-encoding or case variation, open-redirect chains, credential embedding, URL fragments, and fully-qualified DNS hierarchy tricks.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A claim that a correctly implemented whitelist makes SSRF impossible is refuted by PortSwigger's whitelist section, which demonstrates that ad-hoc validation using URL-parser inconsistencies (credentials, fragments, FQDN hierarchy, double-encoding) still leads to bypasses even when the filter matches at the beginning or within the input.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf>
 
 ## Chaining opportunities
 
```

## 2026-11-05 14:27 — 21 diff lines
- items: 61 (supported 61), FP rules 21, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 60 items, 60 supported, 21 FP rules, 2 chains
+> evidence: 61 items, 61 supported, 21 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -75,6 +75,9 @@
 - Blind SSRF is reliably detected using out-of-band (OAST) techniques: trigger an HTTP request to a domain the attacker controls and monitor for any inbound request from the target.  _(merged 1 duplicate row(s))_
   - **Disproof:** A claim that a DNS lookup for the collaborator domain is itself conclusive evidence of SSRF is refuted by PortSwigger's note: it is common to observe a DNS look-up for the supplied Collaborator domain without a subsequent HTTP request, because the HTTP request may be blocked by network-level filtering.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/ssrf/blind>
+- CVE-2021-21311 is a server-side request forgery in Adminer 4.0.0 through 4.7.8; the bundled single-file adminer.php can make the server request an attacker-chosen URL, and the issue is fixed in 4.7.9.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding fails when Adminer is 4.7.9 or later, the vulnerable driver is not bundled, or the request path does not let the attacker choose the outbound URL.
+  - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-21311>
 - Chain: incorrect validation of intended decimal-based IP address format ( CWE-1286 ) enables parsing of octal or hexadecimal formats ( CWE-1389 ), allowing bypass of an SSRF protection mechanism ( CWE-918 ).  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: incorrect validation of intended decimal-based IP address format ( CWE-12”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/918.html> · <https://portswigger.net/web-security/ssrf>
```

## 2026-11-05 15:22 — 21 diff lines
- items: 62 (supported 62), FP rules 21, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-918 · OWASP A10:2021
-> evidence: 61 items, 61 supported, 21 FP rules, 2 chains
+> evidence: 62 items, 62 supported, 21 FP rules, 2 chains
 > maturity: **mature**
 
 The server fetches a URL influenced by the attacker, crossing a trust boundary into networks the attacker cannot reach directly.
@@ -87,6 +87,9 @@
 - Enumerate the whole parameter surface with an automated sweep rather than by hand, because a single enumeration script bundles SSRF detection together with dispatcher-bypass attempts, making untrusted-origin reachability the first property to establish on the target.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the automated sweep reports no SSRF yet a manual request to the same bypassed URL with an attacker-controlled host does produce an outbound callback, which shows the tool missed a live sink.
   - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-web/aem-adobe-experience-cloud.md>
+- In serious cases, attackers can commit a server-side request forgery , which lets them impersonate a server on their target’s network and may enable them to execute code remotely.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when external entity declarations are disabled or rejected so the parser does not fetch the attacker-supplied URL or impersonate the server. Settle it by submitting an XXE payload that references an internal URL and checking whether the server makes the request; if no outbound request occurs and no file is returned, the SSRF via XXE does not occur.
+  - Sources: <https://www.w3.org/TR/2008/REC-xml-20081126/> · <https://snyk.io/blog/find-and-fix-xml-entity-vulnerabilities/>
 - Newlines smuggled through a filename field can inject extra headers into the outbound request, which is how a cloud metadata service that demands specific headers is reached from a server-side request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a filename containing encoded newlines adds no headers to the outbound request because the request line is percent-encoded, or if the metadata endpoint answers identically regardless of the injected headers.
   - Sources: <https://datatracker.ietf.org/doc/html/rfc9110> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/ssrf-server-side-request-forgery/README.md>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 62 (supported 62), FP rules 21, chains 2, state mature

```diff
--- ssrf@current
+++ ssrf@new
@@ -1,6 +1,8 @@
 ---
 name: ssrf-hunting
 description: Use when hunting Server-Side Request Forgery in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
