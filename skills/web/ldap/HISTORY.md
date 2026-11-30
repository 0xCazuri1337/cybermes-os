# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 13 (supported 13), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 13 (supported 13), FP rules 2, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -79,4 +79,4 @@
   - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
 
 ---
-Full class document: `domains/web/ldap/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ldap`
+Full class document: `domains/web/ldap/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ldap`
```

## 2026-10-02 19:37 — 101 diff lines
- items: 23 (supported 10), FP rules 5, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 13 items, 13 supported, 2 FP rules, 1 chains
+> evidence: 23 items, 10 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -26,49 +26,82 @@
 
 ## Techniques (what to change)
 
-- (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected.
+- (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "(This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.
+- A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target organization Foobar’s environment.
+- Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target organization Foobar’s environment. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.
+- Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Domain Takeover If we have two domain controllers, and at least one domain controller can ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Using the domain credentials obtained from our new computer account snowmachine2$, we can use Coercer to force the victim machine (DC02) to authenticate to the attacker host (10.10.10.200). **Side Note: In some cases, a relay attack may not require domain credentials.
+- Using the domain credentials obtained from our new computer account snowmachine2$, we can use Coercer to force the victim machine (DC02) to authenticate to the attacker host (10.10.10.200). **Side Note: In some cases, a relay attack may not require domain credentials. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Using the domain credentials obtained from our new computer account snowmachine2$, we can ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.
   - **Disproof:** Show that the application's LDAPS bind presents a channel binding token and that the target DC enforces validation, so a relayed bind is rejected at the TLS layer. Then the bind is not relayable and the post-injection step does not exist.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 
+## Tests
+
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd li _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_listening_on_loopback_is_not_network_exposure_control) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.an_empty_result_on_an_injection_string_means_no_bug_not_a_failed_attack) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is NOT a bypass when the application checks the bind DN it obtained back and rejects the empty or anonymous case, or when the directory is configured to require authentica _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.bypass.blank_password_bind_is_an_auth_bypass_only_if_the_directory_accepts_it) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating imp _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_login_bypass_needs_proved_filter_semantics_not_just_a_wildcard_response) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the crafted request returns exactly zero entries or a generic authentication error and never widens the matched set, the injection did not take effect; if the endpoint nev _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.validation.prove_filter_injection_with_a_presence_filter_returning_extra_entries) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+
 ## Validation bar (how to prove it)
 
 - An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.
   - **Disproof:** Show that the benign response's attribute set is constant regardless of the submitted value and contains no directory identifier, DN, or SID, while the server demonstrably issues an LDAP search as visible in LDAP diagnostic logging. Then the request value does not enter the filter and no injection test on that field is valid.
   - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
+- The convincing LDAP injection proof is a request/response pair where a crafted username field returns directory entries that the equivalent legitimate login must not be able to see, confirming the attacker supplied filter structure rather than a literal value.
+  - **Disproof:** If the crafted request returns exactly zero entries or a generic authentication error and never widens the matched set, the injection did not take effect; if the endpoint never passes the field into a filter at all but looks it up by a bind, then the finding is not LDAP injection regardless of the metacharacters sent.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
 
 ## False-positive rules (when to reject it)
 
 - A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.
   - **Disproof:** Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.
+  - **Disproof:** It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd listens on loopback, since interface binding and source restriction are separate mechanisms and the guide recommends a firewall for selective restriction.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.
+  - **Disproof:** It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating implementation would let the attacker supply; it is NOT injection when the library escapes the metacharacters before the query is built, or when the identical change appears for a random nonsense username too, which points at application logic rather than filter control.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.
+  - **Disproof:** It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting the request; a flat generic rejection with no structural difference gives no signal that the input reached the filter parser at all.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
 - Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "LDAP reachability is not bounded by enumeration: when the domain's CA " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc>
 
 ## Impact framing
 
-- Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.
+- Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration. _(unverified)_
   - **Disproof:** Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
 
 ## Defence bypasses
 
-- A domain controller left at the default channel binding policy accepts a bind that carries no channel binding token at all, so relay protection is off unless the policy has been explicitly raised - and only the Always setting actually blocks the bind.
+- An unauthenticated bind carrying a name but no password resolves to an anonymous authorization association, so it is an authentication bypass exactly when the application treats an anonymous-but-successful bind as an authenticated user. _(unverified)_
+  - **Disproof:** It is NOT a bypass when the application checks the bind DN it obtained back and rejects the empty or anonymous case, or when the directory is configured to require authentication; it IS a bypass when the application only inspects the bind result code and proceeds, because the connection is then authorised as anonymous.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- A domain controller left at the default channel binding policy accepts a bind that carries no channel binding token at all, so relay protection is off unless the policy has been explicitly raised - and only the Always setting actually blocks the bind. _(unverified)_
   - **Disproof:** Show the domain controllers have channel binding token requirements set to Always with logging enabled, and that a bind carrying no channel binding token is rejected by the DC rather than merely logged. Then relay protection is active and the bypass does not exist on that target.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 
```

## 2026-10-03 01:46 — 105 diff lines
- items: 30 (supported 22), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 23 items, 10 supported, 5 FP rules, 1 chains
+> evidence: 30 items, 22 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -28,38 +28,41 @@
 
 - (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "(This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This".
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+  - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target organization Foobar’s environment. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target".
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+  - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Domain Takeover If we have two domain controllers, and at least one domain controller can ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Using the domain credentials obtained from our new computer account snowmachine2$, we can use Coercer to force the victim machine (DC02) to authenticate to the attacker host (10.10.10.200). **Side Note: In some cases, a relay attack may not require domain credentials. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Using the domain credentials obtained from our new computer account snowmachine2$, we can ".
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+  - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.
   - **Disproof:** Show that the application's LDAPS bind presents a channel binding token and that the target DC enforces validation, so a relayed bind is rejected at the TLS layer. Then the bind is not relayable and the post-injection step does not exist.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 
 ## Tests
 
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd li _(unverified)_
+- When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.
+  - **Disproof:** If the connection uses anonymous or unauthenticated bind, or if the application performs the credential check in application code and then opens a separate anonymous LDAP connection to run the filter, the wildcard payload reaches the parser and can widen the result set - in which case the bind-auth reasoning does not hold and the negative control must be discarded. Showing a widened result set on such a connection is what refutes it.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_listening_on_loopback_is_not_network_exposure_control) states the full boundary.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.an_empty_result_on_an_injection_string_means_no_bug_not_a_failed_attack) states the full boundary.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is NOT a bypass when the application checks the bind DN it obtained back and rejects the empty or anonymous case, or when the directory is configured to require authentica _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.bypass.blank_password_bind_is_an_auth_bypass_only_if_the_directory_accepts_it) states the full boundary.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating imp _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_login_bypass_needs_proved_filter_semantics_not_just_a_wildcard_response) states the full boundary.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: If the crafted request returns exactly zero entries or a generic authentication error and never widens the matched set, the injection did not take effect; if the endpoint nev _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.validation.prove_filter_injection_with_a_presence_filter_returning_extra_entries) states the full boundary.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
 
@@ -71,6 +74,9 @@
 - The convincing LDAP injection proof is a request/response pair where a crafted username field returns directory entries that the equivalent legitimate login must not be able to see, confirming the attacker supplied filter structure rather than a literal value.
   - **Disproof:** If the crafted request returns exactly zero entries or a generic authentication error and never widens the matched set, the injection did not take effect; if the endpoint never passes the field into a filter at all but looks it up by a bind, then the finding is not LDAP injection regardless of the metacharacters sent.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- Injection is proven only when a wildcard-bearing filter and a byte-identical filter whose metacharacters have been escaped as \XX produce measurably different result sets against the same directory, which isolates filter structure as the only differing variable.
+  - **Disproof:** If the escaped and unescaped forms return identical result sets, the application escaped the value and there is no injection to report, however many entries the plain wildcard form returned. Equally, if the two forms are not actually byte-identical apart from the escaping - different attribute, different base DN, different HTTP method, or a different session - the comparison is void and any observed difference is unattributable.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
 
 ## False-positive rules (when to reject it)
 
@@ -88,7 +94,22 @@
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
 - Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "LDAP reachability is not bounded by enumeration: when the domain's CA " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc>
+  - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.
+  - **Disproof:** It is a real finding if the application concatenates the value into the DN rather than the filter and the DN metacharacters reach the parser unescaped, since a comma or equals sign in the value then splits or rewrites RDNs. The claim is about the shared-list reasoning being wrong, not that injection is impossible.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
+- A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.
+  - **Disproof:** It IS injection if the directory evaluated the payload as filter structure rather than as an assertion value - for example the filter parsed as a SubstringFilter with an 'any' component, or the result set differs between '(cn=x)' and '(cn=*\2a*)' in a way that reveals the * was honoured as a wildcard. Showing only that the client's HTTP parameter contained an asterisk proves nothing either way.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The falsification test: if a benign request with a known-good value returns an attribute set that does not change when you submit different values, and no directory identifier appears anywhere in the response, then the request value is not reaching a directory filter at all and there is no injection point here.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.validation.confirm-which-directory-attribute-your-input-maps-to) states the full boundary.
+  - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access...
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
 
 ## Impact framing
 
@@ -104,6 +125,9 @@
 - A domain controller left at the default channel binding policy accepts a bind that carries no channel binding token at all, so relay protection is off unless the policy has been explicitly raised - and only the Always setting actually blocks the bind. _(unverified)_
   - **Disproof:** Show the domain controllers have channel binding token requirements set to Always with logging enabled, and that a bind carrying no channel binding token is rejected by the DC rather than merely logged. Then relay protection is active and the bypass does not exist on that target.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- An escaping routine that only replaces the printable metacharacters ( * ) \ will leave non-UTF-8 octets above 0x7F unencoded, so a payload containing a stray high byte is a practical way to test whether the implementation covers the full assertion-value encoding rather than a denylist.
+  - **Disproof:** It is a false alarm if the application normalises input to valid UTF-8 before escaping, or if the differing response is the application's own input-validation layer rejecting the string before any LDAP call is made. Show that the request never produced a bind or search operation - no LDAP session in the capture or logs - and the high-byte test proved nothing about escaping.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
 
 ## Chaining opportunities
 
```

## 2026-10-04 00:43 — 192 diff lines
- items: 30 (supported 22), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -20,120 +20,129 @@
 
 ## Recon signals (where to look)
 
-- A widened or non-empty result set for a filter that should have matched nothing, carrying directory attributes the application never renders on a normal miss, is the observable signature of a request-controlled filter structure.
+- A widened or non-empty result set for a filter that should have matched nothing, carrying directory attributes the application never renders on a normal miss, is the observable signature of a request-controlled filter structure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show that the application's own empty-result path already returns a populated template, or that the attributes in the response are rendered by the frontend from data it fetched on a separate call. Then the widened response is application behaviour rather than directory-side filter evaluation.
   - Sources: <https://trustedsec.com/blog/exploring-ntds-dit-part-1-cracking-the-surface-with-dit-explorer> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
 
 ## Techniques (what to change)
 
-- (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected. _(unverified)_
+- (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "(This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This".
   - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check. _(unverified)_
+- A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target organization Foobar’s environment. _(unverified)_
+- Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Domain Takeover If we have two domain controllers, and at least one domain controller can ".
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target organization Foobar’s environment.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target".
   - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Domain Takeover If we have two domain controllers, and at least one domain controller can ".
-  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Using the domain credentials obtained from our new computer account snowmachine2$, we can use Coercer to force the victim machine (DC02) to authenticate to the attacker host (10.10.10.200). **Side Note: In some cases, a relay attack may not require domain credentials. _(unverified)_
+- Using the domain credentials obtained from our new computer account snowmachine2$, we can use Coercer to force the victim machine (DC02) to authenticate to the attacker host (10.10.10.200). **Side Note: In some cases, a relay attack may not require domain credentials.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Using the domain credentials obtained from our new computer account snowmachine2$, we can ".
   - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.
+- Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show that the application's LDAPS bind presents a channel binding token and that the target DC enforces validation, so a relayed bind is rejected at the TLS layer. Then the bind is not relayable and the post-injection step does not exist.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 
 ## Tests
 
-- When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.bypass.blank_password_bind_is_an_auth_bypass_only_if_the_directory_accepts_it) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 3 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_login_bypass_needs_proved_filter_semantics_not_just_a_wildcard_response) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.validation.prove_filter_injection_with_a_presence_filter_returning_extra_entries) states the full boundary.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the connection uses anonymous or unauthenticated bind, or if the application performs the credential check in application code and then opens a separate anonymous LDAP connection to run the filter, the wildcard payload reaches the parser and can widen the result set - in which case the bind-auth reasoning does not hold and the negative control must be discarded. Showing a widened result set on such a connection is what refutes it.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_listening_on_loopback_is_not_network_exposure_control) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.an_empty_result_on_an_injection_string_means_no_bug_not_a_failed_attack) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.bypass.blank_password_bind_is_an_auth_bypass_only_if_the_directory_accepts_it) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_login_bypass_needs_proved_filter_semantics_not_just_a_wildcard_response) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.validation.prove_filter_injection_with_a_presence_filter_returning_extra_entries) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
 
 ## Validation bar (how to prove it)
 
-- An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.
+- An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show that the benign response's attribute set is constant regardless of the submitted value and contains no directory identifier, DN, or SID, while the server demonstrably issues an LDAP search as visible in LDAP diagnostic logging. Then the request value does not enter the filter and no injection test on that field is valid.
   - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
-- The convincing LDAP injection proof is a request/response pair where a crafted username field returns directory entries that the equivalent legitimate login must not be able to see, confirming the attacker supplied filter structure rather than a literal value.
+- Injection is proven only when a wildcard-bearing filter and a byte-identical filter whose metacharacters have been escaped as \XX produce measurably different result sets against the same directory, which isolates filter structure as the only differing variable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the escaped and unescaped forms return identical result sets, the application escaped the value and there is no injection to report, however many entries the plain wildcard form returned. Equally, if the two forms are not actually byte-identical apart from the escaping - different attribute, different base DN, different HTTP method, or a different session - the comparison is void and any observed difference is unattributable.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
+- The convincing LDAP injection proof is a request/response pair where a crafted username field returns directory entries that the equivalent legitimate login must not be able to see, confirming the attacker supplied filter structure rather than a literal value.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the crafted request returns exactly zero entries or a generic authentication error and never widens the matched set, the injection did not take effect; if the endpoint never passes the field into a filter at all but looks it up by a bind, then the finding is not LDAP injection regardless of the metacharacters sent.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- Injection is proven only when a wildcard-bearing filter and a byte-identical filter whose metacharacters have been escaped as \XX produce measurably different result sets against the same directory, which isolates filter structure as the only differing variable.
-  - **Disproof:** If the escaped and unescaped forms return identical result sets, the application escaped the value and there is no injection to report, however many entries the plain wildcard form returned. Equally, if the two forms are not actually byte-identical apart from the escaping - different attribute, different base DN, different HTTP method, or a different session - the comparison is void and any observed difference is unattributable.
-  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
 
 ## False-positive rules (when to reject it)
 
-- A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.
+- A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd listens on loopback, since interface binding and source restriction are separate mechanisms and the guide recommends a firewall for selective restriction.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting the request; a flat generic rejection with no structural difference gives no signal that the input reached the filter parser at all.
+  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+- A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It IS injection if the directory evaluated the payload as filter structure rather than as an assertion value - for example the filter parsed as a SubstringFilter with an 'any' component, or the result set differs between '(cn=x)' and '(cn=*\2a*)' in a way that reveals the * was honoured as a wildcard. Showing only that the client's HTTP parameter contained an asterisk proves nothing either way.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
+- A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
-- A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.
-  - **Disproof:** It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd listens on loopback, since interface binding and source restriction are separate mechanisms and the guide recommends a firewall for selective restriction.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.
+- Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "LDAP reachability is not bounded by enumeration: when the domain's CA " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It is a real finding if the application concatenates the value into the DN rather than the filter and the DN metacharacters reach the parser unescaped, since a comma or equals sign in the value then splits or rewrites RDNs. The claim is about the shared-list reasoning being wrong, not that injection is impossible.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
+- Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating implementation would let the attacker supply; it is NOT injection when the library escapes the metacharacters before the query is built, or when the identical change appears for a random nonsense username too, which points at application logic rather than filter control.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.
-  - **Disproof:** It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting the request; a flat generic rejection with no structural difference gives no signal that the input reached the filter parser at all.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
... (truncated)
```

## 2026-10-04 00:50 — 15 diff lines
- items: 30 (supported 22), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -132,10 +132,8 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Fuzz the filter parameter with metacharacters (*, )(, |, backslash) and compare against the baseline result set size.
+2. Confirm wildcard success by retrieving entries that the baseline filter never returned, not merely by a 200.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 30 (supported 22), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -144,6 +144,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/ldap/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ldap`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 22 diff lines
- items: 30 (supported 23), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 30 items, 22 supported, 7 FP rules, 1 chains
+> evidence: 30 items, 23 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -29,8 +29,8 @@
 - (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "(This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This".
   - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass ".
+- A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerability was published in 2019 revealing a flaw that allowed an attacker ”) does not occur under a test that isolates that control.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Domain Takeover If we have two domain controllers, and at least one domain controller can ".
```

## 2026-10-28 14:45 — 27 diff lines
- items: 25 (supported 18), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 30 items, 23 supported, 7 FP rules, 1 chains
+> evidence: 25 items, 18 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -47,15 +47,6 @@
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.bypass.blank_password_bind_is_an_auth_bypass_only_if_the_directory_accepts_it) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 3 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.fp_rule.a_login_bypass_needs_proved_filter_semantics_not_just_a_wildcard_response) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (ldap.validation.prove_filter_injection_with_a_presence_filter_returning_extra_entries) states the full boundary.
-  - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
 - When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the connection uses anonymous or unauthenticated bind, or if the application performs the credential check in application code and then opens a separate anonymous LDAP connection to run the filter, the wildcard payload reaches the parser and can widen the result set - in which case the bind-auth reasoning does not hold and the negative control must be discarded. Showing a widened result set on such a connection is what refutes it.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
```

## 2026-10-28 17:55 — 33 diff lines
- items: 22 (supported 18), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 25 items, 18 supported, 7 FP rules, 1 chains
+> evidence: 22 items, 18 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -26,21 +26,12 @@
 
 ## Techniques (what to change)
 
-- (This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This behavior is expected.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "(This usually happens when relaying from SMB to LDAP).” SMB to LDAP Connection Failed This".
-  - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerability was published in 2019 revealing a flaw that allowed an attacker ”) does not occur under a test that isolates that control.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Domain Takeover If we have two domain controllers, and at least one domain controller can be coerced to authenticate to our attacker machine, we can expand upon this attack by relaying credentials from one domain controller to another and creating a computer object with delegation rights to a domain controller.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Domain Takeover If we have two domain controllers, and at least one domain controller can ".
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target organization Foobar’s environment.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Exploiting CVE-2019-1040 Once again, let’s imagine we have gained a foothold in the target".
-  - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
-- Using the domain credentials obtained from our new computer account snowmachine2$, we can use Coercer to force the victim machine (DC02) to authenticate to the attacker host (10.10.10.200). **Side Note: In some cases, a relay attack may not require domain credentials.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Using the domain credentials obtained from our new computer account snowmachine2$, we can ".
-  - Sources: <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show that the application's LDAPS bind presents a channel binding token and that the target DC enforces validation, so a relayed bind is rejected at the TLS layer. Then the bind is not relayable and the post-injection step does not exist.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
```

## 2026-10-28 21:26 — 21 diff lines
- items: 28 (supported 23), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 22 items, 18 supported, 7 FP rules, 1 chains
+> evidence: 28 items, 23 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -89,6 +89,9 @@
 
 ## Impact framing
 
+- LDAP injection (CWE-90) is an OWASP A03:2021 injection weakness that, when exploitable, undermines confidentiality, integrity, and availability of directory-backed data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** LDAP injection is not confined to reading directory content: the same filter manipulation can alter or insert objects and, in some configurations, be abused to cause denial of service through expensive or repeated searches. Treating it as a read-only data-leakage issue underestimates its impact.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html> · <https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/06-LDAP_Injection>
 - Where LDAP signing is not required and channel binding is at its default, a network position between an application and its domain controller can obtain usable bind credential material, making the impact credential theft rather than enumeration.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Show the domain controllers enforce LDAP signing and channel binding at their enforcing settings with auditing in place, so an intercepted bind is rejected at the DC rather than yielding credential material. Then the impact is bounded and the critical severity rating is wrong.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
```

## 2026-10-28 21:46 — 11 diff lines
- items: 29 (supported 24), FP rules 7, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 28 items, 23 supported, 7 FP rules, 1 chains
+> evidence: 29 items, 24 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
```

## 2026-10-31 06:41 — 51 diff lines
- items: 29 (supported 19), FP rules 6, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 29 items, 24 supported, 7 FP rules, 1 chains
+> evidence: 29 items, 19 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -44,7 +44,7 @@
 
 ## Validation bar (how to prove it)
 
-- An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.  _(merged 1 duplicate row(s))_
+- An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Show that the benign response's attribute set is constant regardless of the submitted value and contains no directory identifier, DN, or SID, while the server demonstrably issues an LDAP search as visible in LDAP diagnostic logging. Then the request value does not enter the filter and no injection test on that field is valid.
   - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
 - Injection is proven only when a wildcard-bearing filter and a byte-identical filter whose metacharacters have been escaped as \XX produce measurably different result sets against the same directory, which isolates filter structure as the only differing variable.  _(merged 1 duplicate row(s))_
@@ -68,7 +68,7 @@
 - A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
-- Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "LDAP reachability is not bounded by enumeration: when the domain's CA " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.  _(merged 1 duplicate row(s))_
@@ -80,10 +80,10 @@
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access...  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access...  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
-- A convincing observation for this class is: The falsification test: if a benign request with a known-good value returns an attribute set that does not change when you submit different values, and no directory identifier appears anywhere in the response, then the request value is not reaching a directory filter at all and there is no injection point here.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The falsification test: if a benign request with a known-good value returns an attribute set that does not change when you submit different values, and no directory identifier appears anywhere in the response, then the request value is not reaching a directory filter at all and there is no injection point here.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.validation.confirm-which-directory-attribute-your-input-maps-to) states the full boundary.
   - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
 
@@ -110,7 +110,7 @@
 
 ## Chaining opportunities
 
-- LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access into a credential path.  _(merged 1 duplicate row(s))_
+- LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access into a credential path.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Show the CA has HTTP enrollment disabled, or request disposition set to pending or manual approval, so no certificate can be issued unattended. Then LDAP reachability stops at read access and the chain does not close.
   - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
 
```

## 2026-10-31 08:23 — 11 diff lines
- items: 29 (supported 19), FP rules 6, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -82,7 +82,7 @@
 
 - A convincing observation for this class is: Adjacent behaviour that produces the same observable result: LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access...  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
 - A convincing observation for this class is: The falsification test: if a benign request with a known-good value returns an attribute set that does not change when you submit different values, and no directory identifier appears anywhere in the response, then the request value is not reaching a directory filter at all and there is no injection point here.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.validation.confirm-which-directory-attribute-your-input-maps-to) states the full boundary.
   - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
```

## 2026-11-02 23:13 — 11 diff lines
- items: 29 (supported 19), FP rules 6, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -128,7 +128,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/ldap/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ldap`
+Full class document: `skills/web/ldap/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ldap`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 29 (supported 19), FP rules 6, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -5,7 +5,8 @@
 
 # LDAP / XPath / NoSQL-Style Injection — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:46 — 33 diff lines
- items: 29 (supported 19), FP rules 10, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 29 items, 19 supported, 6 FP rules, 1 chains
+> evidence: 29 items, 19 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -82,6 +82,21 @@
   - **Disproof:** It is a false alarm if the application normalises input to valid UTF-8 before escaping, or if the differing response is the application's own input-validation layer rejecting the string before any LDAP call is made. Show that the request never produced a bind or search operation - no LDAP session in the capture or logs - and the high-byte test proved nothing about escaping.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
 
+## Rejected before you report
+
+- **A wildcard in a username field proves LDAP filter injection**
+  - Killed by: both requests returned the same single-entry result, so the wildcard reached the directory as a literal and the filter did not widen
+  - Rule: a metacharacter in input is not LDAP injection until the unescaped form widens the result set against the escaped control; compare the two result sets
+- **An LDAP bind error on every input proves filter injection**
+  - Killed by: the correct password bound successfully and the incorrect one failed, so the error path was ordinary authentication and not a filter fault
+  - Rule: a uniform bind error is authentication behaviour; injection requires a result-set differential between a metacharacter form and its escaped control
+- **A DN with a comma in it proves DN injection**
+  - Killed by: both forms resolved to the same entry, so the comma was parsed as part of the value rather than as a DN separator
+  - Rule: a comma in a DN is not injection until the unescaped form resolves a different entry than the escaped control; compare the resolved entries
+- **Directory attributes in a response prove the search filter was widened**
+  - Killed by: the no-match search returned no entries and the known-good search returned only the expected attributes, so no widening occurred
+  - Rule: directory attributes in a legitimate result are not widening; require a no-match control that returns entries only in the unescaped form
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:50 — 27 diff lines
- items: 31 (supported 21), FP rules 10, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 29 items, 19 supported, 10 FP rules, 1 chains
+> evidence: 31 items, 21 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -76,6 +76,15 @@
   - **Disproof:** LDAP injection is not confined to reading directory content: the same filter manipulation can alter or insert objects and, in some configurations, be abused to cause denial of service through expensive or repeated searches. Treating it as a read-only data-leakage issue underestimates its impact.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html> · <https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/06-LDAP_Injection>
 
+## Variants
+
+- An LDAP injection variant applies distinguished-name escaping to a search filter, so filter metacharacters such as asterisks and parentheses survive into the LDAP query and widen the directory search.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the wildcard and escaped forms return the same entries, showing the filter metacharacters were neutralized in the search context.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
+- An LDAP injection variant uses boolean logic in a search filter to widen a directory query, so a crafted parameter containing parentheses and operators returns users matching an arbitrary constraint rather than the intended single entry.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the boolean payload returns the same single entry as the benign baseline, showing the operators were treated as literal data in the filter.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
+
 ## Defence bypasses
 
 - An escaping routine that only replaces the printable metacharacters ( * ) \ will leave non-UTF-8 octets above 0x7F unencoded, so a payload containing a stray high byte is a practical way to test whether the implementation covers the full assertion-value encoding rather than a denylist.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 03:21 — 46 diff lines
- items: 31 (supported 22), FP rules 16, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 31 items, 21 supported, 10 FP rules, 1 chains
+> evidence: 31 items, 22 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -42,6 +42,9 @@
 
 ## Validation bar (how to prove it)
 
+- An LDAP injection test is only meaningful after confirming which directory attribute the request-controlled value lands in, because the returned attribute set of a benign query reveals the server-side mapping without any injection being required.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show that the benign response's attribute set is constant regardless of the submitted value and contains no directory identifier, DN, or SID, while the server demonstrably issues an LDAP search as visible in LDAP diagnostic logging. Then the request value does not enter the filter and no injection test on that field is valid.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
 - Injection is proven only when a wildcard-bearing filter and a byte-identical filter whose metacharacters have been escaped as \XX produce measurably different result sets against the same directory, which isolates filter structure as the only differing variable.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the escaped and unescaped forms return identical result sets, the application escaped the value and there is no injection to report, however many entries the plain wildcard form returned. Equally, if the two forms are not actually byte-identical apart from the escaping - different attribute, different base DN, different HTTP method, or a different session - the comparison is void and any observed difference is unattributable.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
@@ -105,6 +108,24 @@
 - **Directory attributes in a response prove the search filter was widened**
   - Killed by: the no-match search returned no entries and the known-good search returned only the expected attributes, so no widening occurred
   - Rule: directory attributes in a legitimate result are not widening; require a no-match control that returns entries only in the unescaped form
+- **A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.**
+  - Killed by: Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
+  - Rule: A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.
+- **A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.**
+  - Killed by: It IS protected when a host firewall or network ACL genuinely restricts inbound connections to that port, and the finding is void; it is NOT protected merely because slapd listens on loopback, since interface binding and source restriction are separate mechanisms and the guide recommends a firewall for selective restriction.
+  - Rule: A directory server bound only to a loopback interface is not thereby inaccessible from other hosts, because binding an address controls listening sockets rather than the sources permitted to connect, so an IP firewall is the actual control and its absence is the finding.
+- **Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.**
+  - Killed by: It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating implementation would let the attacker supply; it is NOT injection when the library escapes the metacharacters before the query is built, or when the identical change appears for a random nonsense username too, which points at application logic rather than filter control.
+  - Rule: Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.
+- **A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.**
+  - Killed by: It IS partial success if the response status, timing, or a subtly different error message reveals that the server parsed the metacharacters as filter syntax before rejecting the request; a flat generic rejection with no structural difference gives no signal that the input reached the filter parser at all.
+  - Rule: A rejected or empty-result response to an LDAP injection payload is the expected outcome of a correctly escaped implementation and must be reported as a negative test rather than as evidence of a partially working attack.
+- **Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.**
+  - Killed by: It is a real finding if the application concatenates the value into the DN rather than the filter and the DN metacharacters reach the parser unescaped, since a comma or equals sign in the value then splits or rewrites RDNs. The claim is about the shared-list reasoning being wrong, not that injection is impossible.
+  - Rule: Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.
+- **A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.**
+  - Killed by: It IS injection if the directory evaluated the payload as filter structure rather than as an assertion value - for example the filter parsed as a SubstringFilter with an 'any' component, or the result set differs between '(cn=x)' and '(cn=*\2a*)' in a way that reveals the * was honoured as a wildcard. Showing only that the client's HTTP parameter contained an asterisk proves nothing either way.
+  - Rule: A search filter in which an attacker-supplied asterisk arrives at the directory as the literal two-character-plus-hex sequence \2a rather than as a wildcard metacharacter proves the value was escaped per the filter string-representation rule, so a widened result set is not evidence of LDAP injection.
 
 
 ## Hunt procedure
```

## 2026-11-04 03:43 — 21 diff lines
- items: 32 (supported 23), FP rules 16, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 31 items, 22 supported, 16 FP rules, 1 chains
+> evidence: 32 items, 23 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -36,6 +36,9 @@
 
 ## Tests
 
+- LDAP filter injection is proved by adding LDAP filter syntax to a search parameter and observing the search return all entries instead of one.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the filter syntax is escaped and the search returns only the expected entry, identical to the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
 - When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the connection uses anonymous or unauthenticated bind, or if the application performs the credential check in application code and then opens a separate anonymous LDAP connection to run the filter, the wildcard payload reaches the parser and can widen the result set - in which case the bind-auth reasoning does not hold and the negative control must be discarded. Showing a widened result set on such a connection is what refutes it.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
```

## 2026-11-04 04:52 — 21 diff lines
- items: 33 (supported 24), FP rules 16, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 32 items, 23 supported, 16 FP rules, 1 chains
+> evidence: 33 items, 24 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -38,6 +38,9 @@
 
 - LDAP filter injection is proved by adding LDAP filter syntax to a search parameter and observing the search return all entries instead of one.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the filter syntax is escaped and the search returns only the expected entry, identical to the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
+- LDAP injection from inadequate input sanitization lets a malicious user glean restricted information, because unsanitized input becomes directory query syntax.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when metacharacter input returns only the baseline entries and matches the never-matching control, so input was treated as data. The distinguishing check is the entries with metacharacters versus the baseline.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
 - When the directory connection uses bind authentication the credential check is performed before the filter is evaluated, so a wildcard payload that returns an authentication error rather than a widened result set is the expected outcome and must be logged as a negative control, not as a blocked attack.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the connection uses anonymous or unauthenticated bind, or if the application performs the credential check in application code and then opens a separate anonymous LDAP connection to run the filter, the wildcard payload reaches the parser and can widen the result set - in which case the bind-auth reasoning does not hold and the negative control must be discarded. Showing a widened result set on such a connection is what refutes it.
```

## 2026-11-04 05:10 — 27 diff lines
- items: 35 (supported 26), FP rules 16, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 33 items, 24 supported, 16 FP rules, 1 chains
+> evidence: 35 items, 26 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -90,9 +90,15 @@
 - An LDAP injection variant applies distinguished-name escaping to a search filter, so filter metacharacters such as asterisks and parentheses survive into the LDAP query and widen the directory search.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the wildcard and escaped forms return the same entries, showing the filter metacharacters were neutralized in the search context.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
+- An LDAP injection variant exploits applications that construct LDAP statements based on user input, because the input is inserted into the statement and changes its meaning.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the injection search returns only literal matches matching the control, so user input did not modify the statement. The distinguishing check is the injection entries versus the literal control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax>
 - An LDAP injection variant uses boolean logic in a search filter to widen a directory query, so a crafted parameter containing parentheses and operators returns users matching an arbitrary constraint rather than the intended single entry.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the boolean payload returns the same single entry as the benign baseline, showing the operators were treated as literal data in the filter.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html>
+- An unsanitized input variant modifies LDAP statements when an application fails to sanitize user input, because the unsanitized characters are interpreted as query syntax.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when unsanitized input returns the same result as the escaped baseline, so it did not modify the statement. The distinguishing check is the unsanitized result versus the escaped control.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax>
 
 ## Defence bypasses
 
```

## 2026-11-04 16:26 — 11 diff lines
- items: 38 (supported 26), FP rules 16, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 35 items, 26 supported, 16 FP rules, 1 chains
+> evidence: 38 items, 26 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
```

## 2026-11-05 00:27 — 27 diff lines
- items: 38 (supported 29), FP rules 16, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 38 items, 26 supported, 16 FP rules, 1 chains
+> evidence: 38 items, 29 supported, 16 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -30,6 +30,15 @@
 - A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle position to tamper with the NTLM authentication by removing the integrity check.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“A vulnerability was published in 2019 revealing a flaw that allowed an attacker ”) does not occur under a test that isolates that control.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
+- LDAP query manipulation in Windows Active Directory Domain Services (CVE-2025-29810, CVSS 7.5) allows privilege escalation to SYSTEM, showing LDAP injection impact beyond directory read/auth bypass when the query runs with directory-service privileges.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If crafted filter metacharacters produce no widened result set and no privilege change on a patched DC, while a benign search does, the query-manipulation primitive is not present on that deployment.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md> · <https://portswigger.net/kb/issues/00100500_ldap-injection>
+- Some LDAP servers treat a bind with a DN but empty password as a successful unauthenticated bind, so an application that checks only bind success (not verified identity) authenticates an attacker supplying any username with an empty password — the pattern behind Gladinet CentreStack CVE-2024-37782, where LDAP injection via the username field combined with this logic yielded unauthorised access and RCE.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If an empty-password bind for a valid DN is rejected (or the application verifies the bound identity / requires a non-empty password before bind) while a correct password succeeds and a wrong password fails, bind confusion does not authenticate the attacker on that stack.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://github.com/dmbs335/the-map/blob/main/02-auth/authentication-bypass-and-sso.md>
+- The Mendix LDAP module (< V1.1.2, disclosed Jan 2025) allowed an unauthenticated remote attacker to bypass username verification via LDAP injection in the module's search construction — injection in a vendor authentication module, not in application-written filter strings.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If metacharacter-bearing usernames return the same no-match control as escaped forms on a patched module (>= V1.1.2) and no widened result set or bypass occurs, the module is not injectable on that version.
+  - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://cert-portal.siemens.com/productcert/html/ssa-314390.html>
 - Where a web-facing application performs an LDAP bind over TLS to a domain controller, the reachable post-injection step is relay of that bind to the DC's LDAPS listener, whose precondition is an absent or strippable client-side message-integrity check.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show that the application's LDAPS bind presents a channel binding token and that the target DC enforces validation, so a relayed bind is rejected at the TLS layer. Then the bind is not relayable and the post-injection step does not exist.
   - Sources: <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
```

## 2026-11-05 14:14 — 49 diff lines
- items: 38 (supported 33), FP rules 17, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 38 items, 29 supported, 16 FP rules, 1 chains
+> evidence: 38 items, 33 supported, 17 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
@@ -81,12 +81,24 @@
 - A search filter that errors or returns an identical failure for EVERY input, including well-formed values the application has matched before, is an application type-confusion or bind-failure bug and not LDAP injection.  _(merged 1 duplicate row(s))_
   - **Disproof:** Show a known-good value and a random non-matching value produce the SAME error, status, and timing as a metacharacter-bearing value, with no differential in any response field. Then there is no filter-structure control and the injection claim is unsupported.
   - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review> · <https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing>
+- Reject a ldap finding until it is distinguished from the adjacent behaviour this class also covers. "A vulnerability was published in 2019 revealing a flaw that allowed an attacker to bypass the NTLM Message Integrity Check (MIC). 4 This issue is known as the “drop the MIC” vulnerability and allows an attacker machine-in-the-middle..." and "LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "LDAP reachability is not bounded by enumeration: when the domain's CA " is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/bypass-ntlm-message-integrity-check-drop-the-mic>
 - Reporting one shared list of 'LDAP special characters' as the injection surface is a false positive by construction, because the DN metacharacter set and the search-filter metacharacter set do not overlap in the characters they require escaped.  _(merged 1 duplicate row(s))_
   - **Disproof:** It is a real finding if the application concatenates the value into the DN rather than the filter and the DN metacharacters reach the parser unescaped, since a comma or equals sign in the value then splits or rewrites RDNs. The claim is about the shared-list reasoning being wrong, not that injection is impossible.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html> · <https://www.php.net/manual/en/function.ldap-escape.php>
 - Sending an LDAP filter metacharacter in a username field only proves injection when the response changes in a way the filter grammar explains, such as an attribute-presence filter returning every entry; a response that merely differs in length or error text is not proof.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS injection when the crafted value alters which entries match, because the filter grammar contains boolean combinators and a presence test that a string-concatenating implementation would let the attacker supply; it is NOT injection when the library escapes the metacharacters before the query is built, or when the identical change appears for a random nonsense username too, which points at application logic rather than filter control.
   - Sources: <https://www.openldap.org/doc/admin24/security.html> · <https://www.rfc-editor.org/rfc/rfc4511.txt>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access...  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances> · <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
+- A convincing observation for this class is: The falsification test: if a benign request with a known-good value returns an attribute set that does not change when you submit different values, and no directory identifier appears anywhere in the response, then the request value is not reaching a directory filter at all and there is no injection point here.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (ldap.validation.confirm-which-directory-attribute-your-input-maps-to) states the full boundary.
+  - Sources: <https://trustedsec.com/blog/kerberos-with-titanis> · <https://www.blackhillsinfosec.com/one-active-directory-account-can-be-your-best-early-warning>
 
 ## Impact framing
 
@@ -114,6 +126,12 @@
 - An escaping routine that only replaces the printable metacharacters ( * ) \ will leave non-UTF-8 octets above 0x7F unencoded, so a payload containing a stray high byte is a practical way to test whether the implementation covers the full assertion-value encoding rather than a denylist.  _(merged 1 duplicate row(s))_
   - **Disproof:** It is a false alarm if the application normalises input to valid UTF-8 before escaping, or if the differing response is the application's own input-validation layer rejecting the string before any LDAP call is made. Show that the request never produced a bind or search operation - no LDAP session in the capture or logs - and the high-byte test proved nothing about escaping.
   - Sources: <https://cwe.mitre.org/data/definitions/90.html> · <https://www.rfc-editor.org/rfc/rfc4515.html>
+
+## Chaining opportunities
+
+- LDAP reachability is not bounded by enumeration: when the domain's CA has HTTP enrollment enabled with request disposition Issue, the same reachability converts into certificate issuance for an authenticated identity, turning read access into a credential path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Show the CA has HTTP enrollment disabled, or request disposition set to pending or manual approval, so no certificate can be issued unattended. Then LDAP reachability stops at read access and the chain does not close.
+  - Sources: <https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc> · <https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-3>
 
 ## Rejected before you report
 
```

## 2026-11-05 15:22 — 11 diff lines
- items: 33 (supported 33), FP rules 17, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 90 · OWASP A03:2021
-> evidence: 38 items, 33 supported, 17 FP rules, 1 chains
+> evidence: 33 items, 33 supported, 17 FP rules, 1 chains
 > maturity: **mature**
 
 A filter or path expression is built from attacker input, changing the query structure.
```

## 2026-11-29 04:15 — 11 diff lines
- items: 33 (supported 33), FP rules 17, chains 1, state mature

```diff
--- ldap@current
+++ ldap@new
@@ -1,6 +1,8 @@
 ---
 name: ldap-hunting
 description: Use when hunting LDAP / XPath / NoSQL-Style Injection in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
