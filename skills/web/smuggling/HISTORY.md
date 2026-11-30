# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 17 (supported 17), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 17 (supported 17), FP rules 2, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -79,4 +79,4 @@
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
 
 ---
-Full class document: `domains/web/smuggling/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id smuggling`
+Full class document: `domains/web/smuggling/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id smuggling`
```

## 2026-10-02 19:37 — 74 diff lines
- items: 17 (supported 3), FP rules 2, chains 1, state researching
- still missing: supported_items

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 17 items, 17 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 17 items, 3 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: supported_items
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
 
@@ -26,46 +26,46 @@
 
 ## Techniques (what to change)
 
-- It basically enables you to hide a payload in plain sight.
+- It basically enables you to hide a payload in plain sight. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
   - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- It does not indicate successful exploitation on patched devices.
+- It does not indicate successful exploitation on patched devices. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- It does not indicate successful exploitation on patched devices.
+- It does not indicate successful exploitation on patched devices. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.
+- The grep -q guard prevents duplicate injection if the persistence mechanism is run again. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.
+- The grep -q guard prevents duplicate injection if the persistence mechanism is run again. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
   - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- It basically enables you to hide a payload in plain sight.
+- It basically enables you to hide a payload in plain sight. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
   - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.
+- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.
+- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.
+- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
   - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.
+- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.
+- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.
+- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.
+- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.
+- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
```

## 2026-10-03 01:46 — 153 diff lines
- items: 34 (supported 18), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,13 +10,19 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 17 items, 3 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 34 items, 18 supported, 3 FP rules, 1 chains
+> maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
 
 **Also called:** request smuggling, http desync, cl te, te cl
 
+
+## Prerequisites (do not start without these)
+
+- Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.
+  - **Disproof:** Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
 
 ## Recon signals (where to look)
 
@@ -28,10 +34,10 @@
 
 - It basically enables you to hide a payload in plain sight. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
-  - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - It does not indicate successful exploitation on patched devices. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - It does not indicate successful exploitation on patched devices. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
@@ -40,19 +46,19 @@
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The grep -q guard prevents duplicate injection if the persistence mechanism is run again. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
-  - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - It basically enables you to hide a payload in plain sight. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
-  - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
@@ -61,22 +67,88 @@
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+- The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.
+  - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
+  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
+- The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.
+  - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.
+  - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+- HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.
+  - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
+
+## Tests
+
+- An invalid or duplicated Content-Length with no Transfer-Encoding is an unrecoverable framing error that must yield 400, so a 400 on that probe confirms the endpoint's framing validation and closes off the CL.CL variant there.
+  - **Disproof:** It is a real finding if the tier accepts the invalid Content-Length and forwards the message with the value intact, because that is precisely the precondition for the two-Content-Length variant. Note the spec's exception: a value that parses as a comma-separated list where every element is valid and all are identical is processed as that single value, so a probe using a consistent list is not invalid framing and a 400 there means something else - retry with a genuinely conflicting list before concluding.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- RFC 9113 makes an HTTP/2 message carrying connection-specific headers such as transfer-encoding or upgrade malformed and requires Content-Length to equal the sum of DATA frame payloads, so a downgrade hop that tolerates these is where H2-to-H1 smuggling hides.
+  - **Disproof:** Refuted if the downgrade path rejects such a message at the first hop exactly as the spec prescribes, since a non-conforming tolerance is the condition being tested for.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+
+## Validation bar (how to prove it)
+
+- Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.
+  - **Disproof:** If the back-end log contains exactly one request for that connection, the connection was not desynchronised and no smuggling occurred regardless of the response the attacker received. Equally, if the marker appears because the attacker genuinely sent a second request on a fresh connection, or because a retrying client resent the original, the log evidence is not attributable to the framing conflict and the claim collapses.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
 
 ## False-positive rules (when to reject it)
 
-- Reject a smuggling finding until it is distinguished from the adjacent behaviour this class also covers. "Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal." and "It basically enables you to hide a payload in plain sight." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.
+  - **Disproof:** It IS a real finding if the front-end accepts the ambiguous request and forwards it while the back-end resolves the conflict the other way - which you demonstrate by smuggling a second request and observing a response the attacker never sent. The disproof is the successful desynchronisation, not the absence of one: a 400 is only a clean negative when the request genuinely never reached the back-end, verifiable by the fact that no second request appears in back-end logs.
+  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.
+  - **Disproof:** It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
+  - Sources: <https://nginx.org/en/docs/http/ngx_http_core_module.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- Reject a smuggling finding until it is distinguished from the adjacent behaviour this class also covers. "Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal." and "It basically enables you to hide a payload in plain sight." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible. _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "It basically enables you to hide a payload in plain sight." is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
 - A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.
   - **Disproof:** A replayed pair of requests with conflicting Content-Length and Transfer-Encoding framing makes the back-end serve the second request under the first request's connection, showing two HTTP parsers disagreeing rather than a single client-side reconstruction.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
 
+## Evidence requirements
+
... (truncated)
```

## 2026-10-04 00:43 — 197 diff lines
- items: 34 (supported 18), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -20,135 +20,126 @@
 
 ## Prerequisites (do not start without these)
 
-- Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.
+- Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
 
 ## Recon signals (where to look)
 
-- Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal.
+- Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the appliance never served that asset path, or the same requests occur steadily from stable client infrastructure with no subsequent exploitation, the traffic is ordinary client behaviour.
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
 ## Techniques (what to change)
 
-- It basically enables you to hide a payload in plain sight. _(unverified)_
+- HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
+- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.  _(merged 3 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+- It basically enables you to hide a payload in plain sight.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- It does not indicate successful exploitation on patched devices. _(unverified)_
+- It does not indicate successful exploitation on patched devices.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- It does not indicate successful exploitation on patched devices. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again. _(unverified)_
+- Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 3 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- It basically enables you to hide a payload in plain sight. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.
+- The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
-- The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.
+- The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.
-  - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
-- HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.
-  - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
+- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 2 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/>
 
 ## Tests
 
-- An invalid or duplicated Content-Length with no Transfer-Encoding is an unrecoverable framing error that must yield 400, so a 400 on that probe confirms the endpoint's framing validation and closes off the CL.CL variant there.
+- An invalid or duplicated Content-Length with no Transfer-Encoding is an unrecoverable framing error that must yield 400, so a 400 on that probe confirms the endpoint's framing validation and closes off the CL.CL variant there.  _(merged 1 duplicate row(s))_
   - **Disproof:** It is a real finding if the tier accepts the invalid Content-Length and forwards the message with the value intact, because that is precisely the precondition for the two-Content-Length variant. Note the spec's exception: a value that parses as a comma-separated list where every element is valid and all are identical is processed as that single value, so a probe using a consistent list is not invalid framing and a 400 there means something else - retry with a genuinely conflicting list before concluding.
   - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.rfc-editor.org/rfc/rfc9112.html>
-- RFC 9113 makes an HTTP/2 message carrying connection-specific headers such as transfer-encoding or upgrade malformed and requires Content-Length to equal the sum of DATA frame payloads, so a downgrade hop that tolerates these is where H2-to-H1 smuggling hides.
+- RFC 9113 makes an HTTP/2 message carrying connection-specific headers such as transfer-encoding or upgrade malformed and requires Content-Length to equal the sum of DATA frame payloads, so a downgrade hop that tolerates these is where H2-to-H1 smuggling hides.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the downgrade path rejects such a message at the first hop exactly as the spec prescribes, since a non-conforming tolerance is the condition being tested for.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
 
 ## Validation bar (how to prove it)
 
-- Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.
+- Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the back-end log contains exactly one request for that connection, the connection was not desynchronised and no smuggling occurred regardless of the response the attacker received. Equally, if the marker appears because the attacker genuinely sent a second request on a fresh connection, or because a retrying client resent the original, the log evidence is not attributable to the framing conflict and the claim collapses.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
 
 ## False-positive rules (when to reject it)
 
-- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.
+- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS a real finding if the front-end accepts the ambiguous request and forwards it while the back-end resolves the conflict the other way - which you demonstrate by smuggling a second request and observing a response the attacker never sent. The disproof is the successful desynchronisation, not the absence of one: a 400 is only a clean negative when the request genuinely never reached the back-end, verifiable by the fact that no second request appears in back-end logs.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
-- Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.
... (truncated)
```

## 2026-10-04 00:50 — 15 diff lines
- items: 34 (supported 18), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -129,10 +129,8 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Establish the front-end/back-end disagreement first: CL.TE, TE.CL, or obfuscated header -- retry each a few times before concluding anything.
+2. Poison once and observe a second, unrelated user's request being affected; a self-inflicted desync is a lab artefact, not a finding.
 
 ### What counts as proof
 
```

## 2026-10-04 13:16 — 21 diff lines
- items: 35 (supported 19), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 34 items, 18 supported, 3 FP rules, 1 chains
+> evidence: 35 items, 19 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -47,6 +47,9 @@
 - Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+- Public writeup evidence for smuggling: HTTP/2 framing WAF bypass.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://lab.ctbb.show/research/h2-WAF-Bypasses>
 - The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 3 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
```

## 2026-10-04 19:46 — 9 diff lines
- items: 35 (supported 19), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -144,6 +144,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/smuggling/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id smuggling`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 54 diff lines
- items: 35 (supported 31), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 35 items, 19 supported, 3 FP rules, 1 chains
+> evidence: 35 items, 31 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -35,11 +35,11 @@
 - HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.  _(merged 3 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
+- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.  _(merged 3 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable N”) does not occur under a test that isolates that control.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- It basically enables you to hide a payload in plain sight.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It basically enables you to hide a payload in plain sight.".
+- It basically enables you to hide a payload in plain sight.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“It basically enables you to hide a payload in plain sight.”) does not occur under a test that isolates that control.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - It does not indicate successful exploitation on patched devices.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
@@ -50,11 +50,11 @@
 - Public writeup evidence for smuggling: HTTP/2 framing WAF bypass.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://lab.ctbb.show/research/h2-WAF-Bypasses>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 3 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
+- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 3 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker sends an HTTP request to the NetScaler device with a dropper comman”) does not occur under a test that isolates that control.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
+- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The grep -q guard prevents duplicate injection if the persistence mechanism is r”) does not occur under a test that isolates that control.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
@@ -62,8 +62,8 @@
 - The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
+- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“They should be seen as general hunting guidance until more is known about the ex”) does not occur under a test that isolates that control.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/>
 
 ## Tests
```

## 2026-10-28 14:45 — 56 diff lines
- items: 26 (supported 23), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 35 items, 31 supported, 3 FP rules, 1 chains
+> evidence: 26 items, 23 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -35,25 +35,22 @@
 - HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.  _(merged 3 duplicate row(s))_
+- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable N”) does not occur under a test that isolates that control.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- It basically enables you to hide a payload in plain sight.  _(merged 2 duplicate row(s))_
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+- It basically enables you to hide a payload in plain sight.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“It basically enables you to hide a payload in plain sight.”) does not occur under a test that isolates that control.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- It does not indicate successful exploitation on patched devices.  _(merged 2 duplicate row(s))_ _(unverified)_
+- It does not indicate successful exploitation on patched devices.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
-- Public writeup evidence for smuggling: HTTP/2 framing WAF bypass.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
-  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://lab.ctbb.show/research/h2-WAF-Bypasses>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 3 duplicate row(s))_
+- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker sends an HTTP request to the NetScaler device with a dropper comman”) does not occur under a test that isolates that control.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.  _(merged 2 duplicate row(s))_
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The grep -q guard prevents duplicate injection if the persistence mechanism is r”) does not occur under a test that isolates that control.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
@@ -62,9 +59,9 @@
 - The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 2 duplicate row(s))_
+- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“They should be seen as general hunting guidance until more is known about the ex”) does not occur under a test that isolates that control.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/>
+  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
 ## Tests
 
```

## 2026-10-28 17:55 — 61 diff lines
- items: 19 (supported 18), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 26 items, 23 supported, 3 FP rules, 1 chains
+> evidence: 19 items, 18 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -35,33 +35,18 @@
 - HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable N”) does not occur under a test that isolates that control.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- It basically enables you to hide a payload in plain sight.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“It basically enables you to hide a payload in plain sight.”) does not occur under a test that isolates that control.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - It does not indicate successful exploitation on patched devices.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker sends an HTTP request to the NetScaler device with a dropper comman”) does not occur under a test that isolates that control.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The grep -q guard prevents duplicate injection if the persistence mechanism is r”) does not occur under a test that isolates that control.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
 - The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“They should be seen as general hunting guidance until more is known about the ex”) does not occur under a test that isolates that control.
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
 ## Tests
 
@@ -89,15 +74,9 @@
 - Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
   - Sources: <https://nginx.org/en/docs/http/ngx_http_core_module.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
-- Reject a smuggling finding until it is distinguished from the adjacent behaviour this class also covers. "Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal." and "It basically enables you to hide a payload in plain sight." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "It basically enables you to hide a payload in plain sight." is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: It basically enables you to hide a payload in plain sight.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
 - A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
```

## 2026-10-28 20:33 — 76 diff lines
- items: 26 (supported 25), FP rules 4, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 19 items, 18 supported, 3 FP rules, 1 chains
+> evidence: 26 items, 25 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -23,6 +23,9 @@
 - Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- HTTP request smuggling is rooted in the HTTP/1 specification providing two competing ways to declare the end of a message body (Content-Length and Transfer-Encoding); when a front-end server and a back-end server parse these headers differently, a single request can be interpreted as two requests, desyncing the connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the ambiguity is not present, e.g., an HTTP/2 end-to-end deployment where the HTTP/2 specification mandates a single request-length mechanism and there is no way for an attacker to introduce the required ambiguity.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 
 ## Recon signals (where to look)
 
@@ -47,6 +50,9 @@
 - The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- The three canonical attack orientations are CL.TE (front-end uses Content-Length, back-end uses Transfer-Encoding), TE.CL (front-end uses Transfer-Encoding, back-end uses Content-Length), and TE.TE (both support Transfer-Encoding but one is induced not to process it).  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the TE.TE orientation cannot be exploited in practice, e.g., a strict parser that rejects every obfuscated Transfer-Encoding variant before it reaches the back-end, eliminating the discrepancy.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 
 ## Tests
 
@@ -56,6 +62,9 @@
 - RFC 9113 makes an HTTP/2 message carrying connection-specific headers such as transfer-encoding or upgrade malformed and requires Content-Length to equal the sum of DATA frame payloads, so a downgrade hop that tolerates these is where H2-to-H1 smuggling hides.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the downgrade path rejects such a message at the first hop exactly as the spec prescribes, since a non-conforming tolerance is the condition being tested for.
   - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- Request smuggling is confirmed when a subsequent normal request, sent immediately after an attack request that interferes with the next request, receives a response containing the expected interference (e.g., a 404 on an invalid URL), with the attack and normal requests sent over different network connections.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the differential-response test is unreliable, e.g., when the back-end shares a single connection with other users or receives many requests simultaneously, producing false negatives that mask the vulnerability.
+  - Sources: <https://portswigger.net/web-security/request-smuggling/finding> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 
 ## Validation bar (how to prove it)
 
@@ -74,15 +83,24 @@
 - Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
   - Sources: <https://nginx.org/en/docs/http/ngx_http_core_module.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- Request smuggling is prevented by using HTTP/2 end to end and disabling HTTP downgrading if possible; making the front-end server normalize ambiguous requests and the back-end server reject any that remain, closing the TCP connection in the process; and never assuming that requests will not have a body.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that request tunnelling attacks can bypass these controls, e.g., by keeping the front-end and back-end on separate connections so that request smuggling still reaches the back-end despite HTTP/2 end-to-end and connection-reuse disabled.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 
 ## Evidence requirements
 
 - A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- CWE-444 (Inconsistent Interpretation of HTTP Requests, aka 'HTTP Request/Response Smuggling') is the canonical weakness describing how a malformed or unexpected HTTP message can be interpreted differently by the client/server than by intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, and application firewalls, letting an adversary smuggle a message to the client/server without the intermediary being aware of it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that all intermediaries in a chain use a single strict HTTP parsing procedure (e.g., a web server employing a strict HTTP parsing procedure), making interpretation consistent across every agent and preventing the adversary from smuggling a message undetected.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/research/request-smuggling> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/16-HTTP_Request_Smuggling/>
 
 ## Impact framing
 
+- Request smuggling vulnerabilities are often critical in nature, allowing an attacker to bypass security controls, gain unauthorized access to sensitive data, and directly compromise other application users.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source demonstrates that the impact is confined to the attacker's own connection, e.g., on a server that closes the TCP connection after every request so no request can be smuggled into another user's session.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 - The payoff of a successful smuggle is response control: the attacker makes the shared connection deliver a response computed for their own smuggled request to a different client, which is both the proof of the desync and the theft of the victim's response.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the smuggled request's response always returns on the connection that sent it, or if the desync only ever shows up as connection errors with no cross-client response delivery observed.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
@@ -95,6 +113,9 @@
 - A request carrying Transfer-Encoding: gzip can desynchronise a chain even with no classic CL.TE split, because one hop still honours Content-Length while another treats the message as illegally framed, making the unexpected encoding value a desync probe on its own.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if both hops reject the gzip-coded message identically with a 400 for attacker and victim alike, or if the intermediary strips the encoding and the back end sees clean framing.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
+- The TE.TE orientation can be exploited through many Transfer-Encoding header obfuscation variants that cause one server to ignore the header, including: Transfer-Encoding: xchunked, Transfer-Encoding : chunked, Transfer-Encoding: chunked Transfer-Encoding: x, Transfer-Encoding:[tab]chunked, GET / HTTP/1.1 Transfer-Encoding: chunked, X: X[newline]Transfer-Encoding: chunked, and Transfer-Encoding : chunked.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that both parsers in a chain normalize every obfuscation variant to the same form, eliminating the discrepancy that makes TE.TE exploitable.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 - When a front end and back end disagree about connection reuse rather than message framing, the defect is a connection-state or routing mismatch, so testing for CL.TE and TE.CL header ambiguity will never surface it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the desync reproduces from a single unambiguous request with consistent framing and no Transfer-Encoding, which puts the cause back in message framing.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-connection-request-smuggling.md>
```

## 2026-10-31 06:41 — 29 diff lines
- items: 26 (supported 23), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 26 items, 25 supported, 4 FP rules, 1 chains
+> evidence: 26 items, 23 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -74,7 +74,7 @@
 
 ## False-positive rules (when to reject it)
 
-- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.  _(merged 1 duplicate row(s))_
+- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** It IS a real finding if the front-end accepts the ambiguous request and forwards it while the back-end resolves the conflict the other way - which you demonstrate by smuggling a second request and observing a response the attacker never sent. The disproof is the successful desynchronisation, not the absence of one: a 400 is only a clean negative when the request genuinely never reached the back-end, verifiable by the fact that no second request appears in back-end logs.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
 - A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.  _(merged 1 duplicate row(s))_
@@ -89,7 +89,7 @@
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
   - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
 - CWE-444 (Inconsistent Interpretation of HTTP Requests, aka 'HTTP Request/Response Smuggling') is the canonical weakness describing how a malformed or unexpected HTTP message can be interpreted differently by the client/server than by intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, and application firewalls, letting an adversary smuggle a message to the client/server without the intermediary being aware of it.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 26 (supported 23), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -140,7 +140,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/smuggling/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id smuggling`
+Full class document: `skills/web/smuggling/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id smuggling`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 26 (supported 23), FP rules 3, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -5,7 +5,8 @@
 
 # Request Smuggling / HTTP Desync — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 32 diff lines
- items: 26 (supported 23), FP rules 7, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,13 +11,28 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 26 items, 23 supported, 3 FP rules, 1 chains
+> evidence: 26 items, 23 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
 
 **Also called:** request smuggling, http desync, cl te, te cl
 
+
+## Rejected before you report
+
+- **A 400 on a request with both Content-Length and Transfer-Encoding proves desync**
+  - Killed by: the clean request and the conflicting request each received their own correct response, so the front end rejected the conflict and no second request was queued
+  - Rule: a spec-mandated 400 on conflicting framing is a negative control, not desync; desync requires a later request to receive a response it did not ask for
+- **A slow response after a malformed header proves front-end/back-end disagreement**
+  - Killed by: both completed in the same time and the following response matched its own request, so the delay was ordinary latency and no queue poisoning occurred
+  - Rule: timing alone is not desync; require a response that belongs to a different request than the one that triggered it before claiming smuggling
+- **Two Transfer-Encoding headers that are both accepted prove TE.TE smuggling**
+  - Killed by: the back end executed only the first request in both cases and the second request never appeared in the access log, so no desync occurred
+  - Rule: header acceptance is not desync; TE.TE requires a second request to be parsed by one layer and not the other, which only a queued-response mismatch proves
+- **A different status code through a proxy proves the proxy and origin frame differently**
+  - Killed by: the direct and proxied responses matched and the subsequent request received its own response, so the layers framed the request identically
+  - Rule: a status difference across hops is not framing disagreement; require a queued response mismatch on a shared connection to prove different framing
 
 
 ## Hunt procedure
```

## 2026-11-04 03:43 — 138 diff lines
- items: 28 (supported 25), FP rules 10, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,13 +11,118 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 26 items, 23 supported, 7 FP rules, 1 chains
+> evidence: 28 items, 25 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
 
 **Also called:** request smuggling, http desync, cl te, te cl
 
+
+## Prerequisites (do not start without these)
+
+- Because HTTP/2 frames carry explicit lengths there is no framing ambiguity for a classic desync to exploit, so any H2 smuggling attempt has to originate at the downgrade boundary rather than in the H2 layer itself.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if a desync is reproducible entirely within HTTP/2 with no downgrade involved, which would mean frame length is not enforced end to end.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- HTTP request smuggling is rooted in the HTTP/1 specification providing two competing ways to declare the end of a message body (Content-Length and Transfer-Encoding); when a front-end server and a back-end server parse these headers differently, a single request can be interpreted as two requests, desyncing the connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the ambiguity is not present, e.g., an HTTP/2 end-to-end deployment where the HTTP/2 specification mandates a single request-length mechanism and there is no way for an attacker to introduce the required ambiguity.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+
+## Recon signals (where to look)
+
+- Requests to appliance administrative asset paths act as an early reconnaissance fingerprint for exploitation, and the repetition of an otherwise mundane static-path request from changing infrastructure is itself the signal.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the appliance never served that asset path, or the same requests occur steadily from stable client infrastructure with no subsequent exploitation, the traffic is ordinary client behaviour.
+  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+
+## Techniques (what to change)
+
+- HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
+- Modern stacks desynchronise in the response direction too, so the audit has to cover the response translation layer and look for one hop that dechunks or strips Transfer-Encoding while another still trusts Content-Length.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if every hop applies identical dechunking and honours a consistent Content-Length on responses, or if the front end rejects the mismatched response before a second hop can re-frame it.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+- The precondition for request smuggling is a front end and back end that read the same bytes under different framing rules, so the test is one request whose Content-Length and Transfer-Encoding disagree, then checking which value the back end uses to find the request boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if both hops resolve the same request boundary for the conflicting message, or if the front end strips the offending header before forwarding so the back end never sees the ambiguity.
+  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
+- The smuggling-relevant boundary at a downgrade is body-length metadata, so the tester confirms the translating hop rewrites Content-Length and Transfer-Encoding rather than copying the attacker's values into the HTTP/1.1 request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if attacker-chosen Content-Length or Transfer-Encoding values survive verbatim into the downgraded request when observed downstream.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- The three canonical attack orientations are CL.TE (front-end uses Content-Length, back-end uses Transfer-Encoding), TE.CL (front-end uses Transfer-Encoding, back-end uses Content-Length), and TE.TE (both support Transfer-Encoding but one is induced not to process it).  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the TE.TE orientation cannot be exploited in practice, e.g., a strict parser that rejects every obfuscated Transfer-Encoding variant before it reaches the back-end, eliminating the discrepancy.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+
+## Tests
+
+- An invalid or duplicated Content-Length with no Transfer-Encoding is an unrecoverable framing error that must yield 400, so a 400 on that probe confirms the endpoint's framing validation and closes off the CL.CL variant there.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It is a real finding if the tier accepts the invalid Content-Length and forwards the message with the value intact, because that is precisely the precondition for the two-Content-Length variant. Note the spec's exception: a value that parses as a comma-separated list where every element is valid and all are identical is processed as that single value, so a probe using a consistent list is not invalid framing and a 400 there means something else - retry with a genuinely conflicting list before concluding.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- HTTP request smuggling CL.TE is proved by sending a request with conflicting Content-Length and Transfer-Encoding headers and observing a second request response in the same connection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the conflicting headers are rejected with 400 and only one response is returned for the connection.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
+- RFC 9113 makes an HTTP/2 message carrying connection-specific headers such as transfer-encoding or upgrade malformed and requires Content-Length to equal the sum of DATA frame payloads, so a downgrade hop that tolerates these is where H2-to-H1 smuggling hides.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the downgrade path rejects such a message at the first hop exactly as the spec prescribes, since a non-conforming tolerance is the condition being tested for.
+  - Sources: <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md>
+- Request smuggling is confirmed when a subsequent normal request, sent immediately after an attack request that interferes with the next request, receives a response containing the expected interference (e.g., a 404 on an invalid URL), with the attack and normal requests sent over different network connections.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows the differential-response test is unreliable, e.g., when the back-end shares a single connection with other users or receives many requests simultaneously, producing false negatives that mask the vulnerability.
+  - Sources: <https://portswigger.net/web-security/request-smuggling/finding> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+
+## Validation bar (how to prove it)
+
+- Request smuggling is proven only when a request the attacker never sent appears in the back-end access log, because a timing change, an unusual status, or a connection reset is equally consistent with ordinary proxy behaviour.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the back-end log contains exactly one request for that connection, the connection was not desynchronised and no smuggling occurred regardless of the response the attacker received. Equally, if the marker appears because the attacker genuinely sent a second request on a fresh connection, or because a retrying client resent the original, the log evidence is not attributable to the framing conflict and the claim collapses.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
+
+## False-positive rules (when to reject it)
+
+- A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A replayed pair of requests with conflicting Content-Length and Transfer-Encoding framing makes the back-end serve the second request under the first request's connection, showing two HTTP parsers disagreeing rather than a single client-side reconstruction.
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
+- Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
+  - Sources: <https://nginx.org/en/docs/http/ngx_http_core_module.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+- Request smuggling is prevented by using HTTP/2 end to end and disabling HTTP downgrading if possible; making the front-end server normalize ambiguous requests and the back-end server reject any that remain, closing the TCP connection in the process; and never assuming that requests will not have a body.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that request tunnelling attacks can bypass these controls, e.g., by keeping the front-end and back-end on separate connections so that request smuggling still reaches the back-end despite HTTP/2 end-to-end and connection-reuse disabled.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+
+## Evidence requirements
+
+- CWE-444 (Inconsistent Interpretation of HTTP Requests, aka 'HTTP Request/Response Smuggling') is the canonical weakness describing how a malformed or unexpected HTTP message can be interpreted differently by the client/server than by intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, and application firewalls, letting an adversary smuggle a message to the client/server without the intermediary being aware of it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that all intermediaries in a chain use a single strict HTTP parsing procedure (e.g., a web server employing a strict HTTP parsing procedure), making interpretation consistent across every agent and preventing the adversary from smuggling a message undetected.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/research/request-smuggling> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/16-HTTP_Request_Smuggling/>
+
+## Impact framing
+
+- Request smuggling vulnerabilities are often critical in nature, allowing an attacker to bypass security controls, gain unauthorized access to sensitive data, and directly compromise other application users.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source demonstrates that the impact is confined to the attacker's own connection, e.g., on a server that closes the TCP connection after every request so no request can be smuggled into another user's session.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+- The payoff of a successful smuggle is response control: the attacker makes the shared connection deliver a response computed for their own smuggled request to a different client, which is both the proof of the desync and the theft of the victim's response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the smuggled request's response always returns on the connection that sent it, or if the desync only ever shows up as connection errors with no cross-client response delivery observed.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+
+## Variants
+
+- A chain that shows no CL.TE or TE.CL ambiguity still has sub-forms left to test - the ones that rely on connection reuse, connection state, or the client - so a clean header-desync result does not close the hunt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if no desync can be induced by any manipulation of connection reuse or by a client-side mismatch, meaning the reuse-dependent forms are absent from that chain.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-response-smuggling-desync.md>
+- A request carrying Transfer-Encoding: gzip can desynchronise a chain even with no classic CL.TE split, because one hop still honours Content-Length while another treats the message as illegally framed, making the unexpected encoding value a desync probe on its own.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if both hops reject the gzip-coded message identically with a 400 for attacker and victim alike, or if the intermediary strips the encoding and the back end sees clean framing.
+  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-request-smuggling/README.md>
+- HTTP request smuggling TE.CL is a variant where a Transfer-Encoding header that the front server ignores causes the back server to treat a body as a new request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when both servers agree on the request boundary and the next request on the connection returns its own correct response.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
+- The TE.TE orientation can be exploited through many Transfer-Encoding header obfuscation variants that cause one server to ignore the header, including: Transfer-Encoding: xchunked, Transfer-Encoding : chunked, Transfer-Encoding: chunked Transfer-Encoding: x, Transfer-Encoding:[tab]chunked, GET / HTTP/1.1 Transfer-Encoding: chunked, X: X[newline]Transfer-Encoding: chunked, and Transfer-Encoding : chunked.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if an authoritative source shows that both parsers in a chain normalize every obfuscation variant to the same form, eliminating the discrepancy that makes TE.TE exploitable.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+- When a front end and back end disagree about connection reuse rather than message framing, the defect is a connection-state or routing mismatch, so testing for CL.TE and TE.CL header ambiguity will never surface it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the desync reproduces from a single unambiguous request with consistent framing and no Transfer-Encoding, which puts the cause back in message framing.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/http-connection-request-smuggling.md>
+
+## Defence bypasses
+
+- A Transfer-Encoding whose final coding is not chunked makes the message body length underivable, so a front-end that only special-cases the literal value chunked can be pushed into framing with a different layer than the back-end uses.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It is blocked when the front-end and back-end both reject the variant, or when the front-end's parser correctly identifies the coding list and either honours the transfer encoding or rejects the message - a 400 at the edge with no forwarded request. Also note that many modern servers normalise or hard-code the strict behaviour; verify the actual version rather than assuming the classic bypass still applies, and confirm the discrepancy with the log-based proof before reporting.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
 
... (truncated)
```

## 2026-11-04 05:14 — 21 diff lines
- items: 29 (supported 26), FP rules 10, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 28 items, 25 supported, 10 FP rules, 1 chains
+> evidence: 29 items, 26 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -54,6 +54,9 @@
 
 ## Tests
 
+- A request smuggling test is proven when an intermediary does not interpret malformed HTTP requests consistently, because the front and back ends desync on the smuggled request.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the malformed request is rejected and the response matches the baseline, so no desync occurred. The distinguishing check is the malformed response versus the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/web-security/request-smuggling>
 - An invalid or duplicated Content-Length with no Transfer-Encoding is an unrecoverable framing error that must yield 400, so a 400 on that probe confirms the endpoint's framing validation and closes off the CL.CL variant there.  _(merged 1 duplicate row(s))_
   - **Disproof:** It is a real finding if the tier accepts the invalid Content-Length and forwards the message with the value intact, because that is precisely the precondition for the two-Content-Length variant. Note the spec's exception: a value that parses as a comma-separated list where every element is valid and all are identical is processed as that single value, so a probe using a consistent list is not invalid framing and a 400 there means something else - retry with a genuinely conflicting list before concluding.
   - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.rfc-editor.org/rfc/rfc9112.html>
```

## 2026-11-04 16:26 — 11 diff lines
- items: 32 (supported 26), FP rules 10, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 29 items, 26 supported, 10 FP rules, 1 chains
+> evidence: 32 items, 26 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
```

## 2026-11-05 00:27 — 27 diff lines
- items: 32 (supported 29), FP rules 10, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 32 items, 26 supported, 10 FP rules, 1 chains
+> evidence: 32 items, 29 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -36,6 +36,15 @@
 
 ## Techniques (what to change)
 
+- ** A back end that rejects obfuscated `Transfer-Encoding` headers but a front end that normalises chunk extensions (e.g. `Transfer-Encoding: chunked; x=`) differently can still be desynchronised; this survived fixes that block simple TE obfuscations like `Transfer-Encoding :`, tab/space variants, and duplicate TE headers alone.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If refusals are identical for chunk-extension probes and for the classic TE-obfuscation set (same 400, no second response on reused connection), and both hops resolve the same body boundary for chunk-extended messages, there is no chunk-extension differential.
+  - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
+- ** An intermediary that accepts an h2c Upgrade request from the client but forwards it downstream as a plain HTTP/1.1 request (stripping or mishandling `Connection`/`Upgrade`/`HTTP2-Settings`) lets an attacker smuggle a second request inside the upgrade body that a strict H2 parser would have rejected.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If every Upgrade request is either rejected or completed downstream as a real HTTP/2 upgrade (backend sees `HTTP2-Settings` / PREFACE and no smuggled body executed), and a downgraded smuggled body produces no poisoned second response on connection reuse, there is no h2c Upgrade smuggling at that hop.
+  - Sources: <https://github.com/blacklanternsecurity/red-run/blob/c8e44973851eb28fbe5ee63dfbfd58ca85a4b669/skills/web/request-smuggling/SKILL.md> · <https://github.com/yaklang/hack-skills/blob/main/skills/request-smuggling/H2_SMUGGLING_VARIANTS.md> · <https://tryhackme.com/room/http2requestsmuggling>
+- ** When a front end treats `Content-Length: 0` (or an early `100 Continue` response) as “body is empty” while the back end still reads `Content-Length` bytes (or vice versa), a 0.CL or CL.0 desync hides a smuggled request even on stacks that correctly reject conflicting `Content-Length`+`Transfer-Encoding` pairs.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If sending `Expect: 100-continue` with `Content-Length: 0` and a body always yields a clean `100`/`400` and no second response on the connection, and a 0.CL probe produces identical responses to the baseline for the same connection reuse, there is no 0.CL/CL.0 desync at that hop.
+  - Sources: <https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf> · <https://www.nccgroup.com/research/what-the-13-looks-like-a-case-study/> · <https://www.vulnsy.com/cheat-sheets/http-request-smuggling>
 - HTTP request smuggling arises where a front-end and back-end disagree on where a request ends, so a smuggled request is prepended to the next legitimate user's request.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a front end rejects ambiguous framing outright, or when both hops agree on message boundaries for the same request, leaving no request to smuggle.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://raw.githubusercontent.com/zweilosec/htb-writeups/master/linux-machines/hard/quick-write-up.md>
```

## 2026-11-05 14:14 — 37 diff lines
- items: 32 (supported 31), FP rules 11, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 32 items, 29 supported, 10 FP rules, 1 chains
+> evidence: 32 items, 31 supported, 11 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -87,18 +87,24 @@
 
 ## False-positive rules (when to reject it)
 
+- A front-end returning 400 for a request carrying both Transfer-Encoding and Content-Length is behaving exactly as HTTP/1.1 message parsing requires and must be logged as a negative control rather than as an unexploitable smuggling attempt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS a real finding if the front-end accepts the ambiguous request and forwards it while the back-end resolves the conflict the other way - which you demonstrate by smuggling a second request and observing a response the attacker never sent. The disproof is the successful desynchronisation, not the absence of one: a 400 is only a clean negative when the request genuinely never reached the back-end, verifiable by the fact that no second request appears in back-end logs.
+  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
 - A roughly 1KB HTML file that downloads an image polyglot and reconstructs an XOR-obfuscated payload in the browser is HTML smuggling, not HTTP request smuggling; smuggling requires two HTTP parsers to disagree on message boundaries.  _(merged 1 duplicate row(s))_
   - **Disproof:** A replayed pair of requests with conflicting Content-Length and Transfer-Encoding framing makes the back-end serve the second request under the first request's connection, showing two HTTP parsers disagreeing rather than a single client-side reconstruction.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2018-0577> · <https://www.helpnetsecurity.com/2024/02/29/bobthesmuggler-open-source-tool-undetectable-payload-delivery/>
 - Concluding that a front-end and back-end disagree because one accepts and one drops a malformed header is a false positive unless the request was actually forwarded, since a dropped header at the edge never reaches the tier whose behaviour you are comparing.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS a real disagreement if the header demonstrably reaches the back-end - present in the origin's received headers or honoured as a distinct parameter there - and is simultaneously ignored, dropped, or treated as a duplicate by the front-end. Capture both hops or read both logs; if the header exists in only one, the layers never disagreed, and the header-name variant of this finding should be discarded rather than reported.
-  - Sources: <https://nginx.org/en/docs/http/ngx_http_core_module.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
+  - Sources: <https://www.rfc-editor.org/rfc/rfc9112.html> · <https://nginx.org/en/docs/http/ngx_http_core_module.html>
 - Request smuggling is prevented by using HTTP/2 end to end and disabling HTTP downgrading if possible; making the front-end server normalize ambiguous requests and the back-end server reject any that remain, closing the TCP connection in the process; and never assuming that requests will not have a body.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if an authoritative source shows that request tunnelling attacks can bypass these controls, e.g., by keeping the front-end and back-end on separate connections so that request smuggling still reaches the back-end despite HTTP/2 end-to-end and connection-reuse disabled.
   - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
 
 ## Evidence requirements
 
+- A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
+  - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
 - CWE-444 (Inconsistent Interpretation of HTTP Requests, aka 'HTTP Request/Response Smuggling') is the canonical weakness describing how a malformed or unexpected HTTP message can be interpreted differently by the client/server than by intermediary HTTP agents such as load balancers, reverse proxies, web caching proxies, and application firewalls, letting an adversary smuggle a message to the client/server without the intermediary being aware of it.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if an authoritative source shows that all intermediaries in a chain use a single strict HTTP parsing procedure (e.g., a web server employing a strict HTTP parsing procedure), making interpretation consistent across every agent and preventing the adversary from smuggling a message undetected.
   - Sources: <https://cwe.mitre.org/data/definitions/444.html> · <https://portswigger.net/research/request-smuggling> · <https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/07-Injection/16-HTTP_Request_Smuggling/>
```

## 2026-11-05 15:22 — 31 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 444 · OWASP A04:2021
-> evidence: 32 items, 31 supported, 11 FP rules, 1 chains
+> evidence: 33 items, 33 supported, 11 FP rules, 1 chains
 > maturity: **mature**
 
 Front-end and back-end disagree about where one request ends, so one request becomes two.
@@ -60,6 +60,9 @@
 - The three canonical attack orientations are CL.TE (front-end uses Content-Length, back-end uses Transfer-Encoding), TE.CL (front-end uses Transfer-Encoding, back-end uses Content-Length), and TE.TE (both support Transfer-Encoding but one is induced not to process it).  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if an authoritative source shows the TE.TE orientation cannot be exploited in practice, e.g., a strict parser that rejects every obfuscated Transfer-Encoding variant before it reaches the back-end, eliminating the discrepancy.
   - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://www.w3.org/Protocols/rfc2616/rfc2616-sec4.html>
+- This component was vulnerable to this request smuggling attack, which could enable modifying request headers and/or URL sent to customer origins.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the Pingora component rejects the smuggled request or does not modify the URL and headers sent to the customer origin. Settle it by sending a smuggled request with an injected header and comparing the origin-bound request; if headers and URL arrive unchanged, the component is not vulnerable to this smuggling path.
+  - Sources: <https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora> · <https://www.crowdstrike.com/blog/http-iframe-injecting-linux-rootkit/>
 
 ## Tests
 
@@ -102,6 +105,9 @@
 
 ## Evidence requirements
 
+- A convincing observation for this class is: A server MUST generate a Content-Length field with a value of "0" if no payload body is to be sent in the response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (open_redirect.auto.t.f25977d9) states the full boundary.
+  - Sources: <https://httpwg.org/specs/rfc7231.html> · <https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection>
 - A convincing observation for this class is: The useful next question is which layer decided, not what the status code was.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smuggling.fp_rule.a_400_on_a_conflicting_te_cl_request_is_the_spec_mandated_outcome_not_a_failed_attack) states the full boundary.
   - Sources: <https://portswigger.net/web-security/request-smuggling> · <https://tomcat.apache.org/tomcat-9.0-doc/config/http.html> · <https://www.rfc-editor.org/rfc/rfc9112.html>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
--- smuggling@current
+++ smuggling@new
@@ -1,6 +1,8 @@
 ---
 name: smuggling-hunting
 description: Use when hunting Request Smuggling / HTTP Desync in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
