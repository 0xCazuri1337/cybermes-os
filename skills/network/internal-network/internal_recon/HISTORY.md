# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 12 (supported 12), FP rules 2, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -79,4 +79,4 @@
 - `ad_enumeration` (1 shared chain(s))
 
 ---
-Full class document: `domains/network/internal-network/internal_recon/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
+Full class document: `domains/network/internal-network/internal_recon/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
```

## 2026-10-02 19:37 — 57 diff lines
- items: 6 (supported 4), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 12 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 6 items, 4 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: items, fp_rules
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -20,38 +20,20 @@
 
 ## Techniques (what to change)
 
-- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.
+- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If you need to know which tenant an event came from, this is how. */\n| WHERE user.name ==".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Apache does not class allowlist bypasses like this one as product vulnerabilities, because Log4j does not deserialize data during normal logging.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Apache does not class allowlist bypasses like this one as product vulnerabilities, because".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).
+- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`). _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We are not claiming complete detection of every custom deserializer.\n\n## How this Java d".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Chained together, they let an attacker-controlled object graph deserialize with no filter applied.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chained together, they let an attacker-controlled object graph deserialize with no filter ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- The receiver can still look healthy and fall back to `SimpleMessage(messageString)`.\n\n`MarshalledObject.get()` deserializes `objBytes` on an inner `ObjectInputStream` that is not a `FilteredObjectInputStream`.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The receiver can still look healthy and fall back to `SimpleMessage(messageString)`.\n\n`M".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredObjectInputStream` both ship in core, so a stock deployment using the built-in socket server is exposed without any leftover or custom receiver. #4255 bypasses the CVE-2017-5645 fix inside the same release that introduced it.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredObjectInput".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-api); we confirmed command execution on 2.8.2 and on 2.11.0–2.26.1. Versions 2.9.1 and 2.10.0 carry the field, but no FOIS, so the specific allowlist bypass does not apply there.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-ap".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that JVM.\n\n## Setting up detection for Java deserialization attacks\n1.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that J".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
-## False-positive rules (when to reject it)
+## Tests
 
-- A single instance of a native enumeration command (net user, whoami /all, dsacls, nltest /domain_trusts) from a workstation is a dual-use tool and not a finding on its own; the signal is a CLUSTER of these commands inside a short window from one process tree, because each individual command is a documented day-one administration action.
-  - **Disproof:** The same commands appear multiple times in a tight window from one parent process, or the requesting host is a server or a jump box with no legitimate administrative role, or the commands target a domain admin group rather than the operator's own account - a pattern no administration workflow produces.
+- To decide this case, observe: erate domain controllers and trust status; the adversary reuses the binary rather than shipping a tool. The signal that distinguishes reconnaissance from administration is not the command but the temporal cluster: several of these commands inside a short window from a single process tree, a shape no administration workflow produces because an administrator queries one thing at
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (internal_recon.fp_rule.admin_enumeration_command_is_dual_use) states the full boundary.
   - Sources: <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>
 
 ## Defence bypasses
```

## 2026-10-03 01:46 — 35 diff lines
- items: 5 (supported 2), FP rules 1, chains 1, state researching
- still missing: items, supported_items, fp_rules

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 6 items, 4 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: items, fp_rules
+> evidence: 5 items, 2 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -22,19 +22,11 @@
 
 - If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If you need to know which tenant an event came from, this is how. */\n| WHERE user.name ==".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`). _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We are not claiming complete detection of every custom deserializer.\n\n## How this Java d".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.
+- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry. _(unverified)_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
-
-## Tests
-
-- To decide this case, observe: erate domain controllers and trust status; the adversary reuses the binary rather than shipping a tool. The signal that distinguishes reconnaissance from administration is not the command but the temporal cluster: several of these commands inside a short window from a single process tree, a shape no administration workflow produces because an administrator queries one thing at
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (internal_recon.fp_rule.admin_enumeration_command_is_dual_use) states the full boundary.
-  - Sources: <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## Defence bypasses
 
```

## 2026-10-03 05:00 — 26 diff lines
- items: 6 (supported 3), FP rules 2, chains 1, state researching
- still missing: items, supported_items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 5 items, 2 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules
+> evidence: 6 items, 3 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items, supported_items
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -27,6 +27,12 @@
 - Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry. _(unverified)_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
+
+## False-positive rules (when to reject it)
+
+- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Defence bypasses
 
```

## 2026-10-04 00:43 — 60 diff lines
- items: 6 (supported 3), FP rules 2, chains 1, state researching
- still missing: items, supported_items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -20,29 +20,29 @@
 
 ## Techniques (what to change)
 
-- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic. _(unverified)_
+- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If you need to know which tenant an event came from, this is how. */\n| WHERE user.name ==".
-- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`). _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We are not claiming complete detection of every custom deserializer.\n\n## How this Java d".
-- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry. _(unverified)_
+- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
+- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We are not claiming complete detection of every custom deserializer.\n\n## How this Java d".
 
 ## False-positive rules (when to reject it)
 
-- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Defence bypasses
 
-- Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing.
+- Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing.  _(merged 1 duplicate row(s))_
   - **Disproof:** If Sysmon or EDR process telemetry still captures the full rpcclient argument string when invoked through a socks proxy, the claim would be refuted.
   - Sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>
 
 ## Chaining opportunities
 
-- A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never touched.
+- A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never touched.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the directory does not expose servicePrincipalName values to the enumerating principal, or if every SPN-bearing account has a password that offline cracking did not recover within the assessment window; without a recovered service-account secret the chain stops at enumeration.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 
@@ -58,5 +58,20 @@
 - `info_disclosure` (1 shared chain(s))
 - `ad_enumeration` (1 shared chain(s))
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/internal_recon/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 6 (supported 3), FP rules 2, chains 1, state researching
- still missing: items, supported_items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -61,10 +61,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Stay inside the authorized scope; enumerate hosts and services from the single authorized foothold and record what you can reach, not what you breach.
 
 ### What counts as proof
 
```

## 2026-10-04 02:42 — 16 diff lines
- items: 6 (supported 3), FP rules 2, chains 1, state researching
- still missing: items, supported_items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -22,11 +22,13 @@
 
 - If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If you need to know which tenant an event came from, this is how. */\n| WHERE user.name ==".
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
 - We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We are not claiming complete detection of every custom deserializer.\n\n## How this Java d".
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 6 (supported 3), FP rules 2, chains 1, state researching
- still missing: items, supported_items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -74,6 +74,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/internal_recon/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 32 diff lines
- items: 6 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 6 items, 3 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items, supported_items
+> evidence: 6 items, 5 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -20,14 +20,14 @@
 
 ## Techniques (what to change)
 
-- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If you need to know which tenant an event came from, this is how. */\n| WHERE user.name ==".
+- If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
-- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We are not claiming complete detection of every custom deserializer.\n\n## How this Java d".
+- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We are not claiming complete detection of every custom deserializer.\n\n## How t”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 
 ## False-positive rules (when to reject it)
```

## 2026-10-28 17:55 — 26 diff lines
- items: 5 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 6 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 5 items, 5 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -23,12 +23,9 @@
 - If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_ _(unverified)_
+- Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
-- We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We are not claiming complete detection of every custom deserializer.\n\n## How t”) does not occur under a test that isolates that control.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+  - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-29 14:28 — 30 diff lines
- items: 8 (supported 8), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 5 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 8 items, 8 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -23,9 +23,18 @@
 - If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+- Internal host discovery begins with a ping sweep or ARP scan to enumerate live hosts on adjacent subnets before port scanning.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No live hosts respond to ARP/ICMP, or host discovery is blocked by network segmentation and VLAN ACLs.
+  - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://nmap.org/book/man-briefoptions.html>
 - Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Service enumeration with nmap -sV and -sC identifies running services and their versions on discovered internal hosts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** All ports are filtered or closed, or service detection returns no version information.
+  - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://nmap.org/book/man-briefoptions.html>
+- When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No egress path exists from the compromised host, or proxying is blocked by egress filtering.
+  - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-31 06:41 — 22 diff lines
- items: 8 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 8 items, 8 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 8 items, 7 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: items, fp_rules
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -38,7 +38,7 @@
 
 ## False-positive rules (when to reject it)
 
-- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 8 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -79,7 +79,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/internal-network/internal_recon/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
+Full class document: `skills/network/internal-network/internal_recon/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id internal_recon`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 8 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -5,7 +5,8 @@
 
 # Internal Network Reconnaissance — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 56 diff lines
- items: 12 (supported 11), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,31 +11,49 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 8 items, 7 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: items, fp_rules
+> evidence: 12 items, 11 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
 **Also called:** internal recon, internal reconnaissance, internal enumeration, host discovery, network mapping, subnet discovery, service enumeration, port scan
 
 
+## Recon signals (where to look)
+
+- An internal reconnaissance signal is a subnet response that marks the internal network range, verified by comparing the route against the baseline private range.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a subnet signal from an internet-facing address.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+
 ## Techniques (what to change)
 
+- An internal pivot reconnaissance technique verifies pivoting by comparing reachability to an internal host through the pivot against a direct baseline that fails.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates pivot capability from actual internal network reachability.
+  - Sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
+- An internal service enumeration technique compares internal service responses against a baseline closed port to verify internal reconnaissance.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates port scanning activity from actual internal service enumeration.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - Internal host discovery begins with a ping sweep or ARP scan to enumerate live hosts on adjacent subnets before port scanning.  _(merged 1 duplicate row(s))_
   - **Disproof:** No live hosts respond to ARP/ICMP, or host discovery is blocked by network segmentation and VLAN ACLs.
-  - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://nmap.org/book/man-briefoptions.html>
+  - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
 - Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.
   - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - Service enumeration with nmap -sV and -sC identifies running services and their versions on discovered internal hosts.  _(merged 1 duplicate row(s))_
   - **Disproof:** All ports are filtered or closed, or service detection returns no version information.
-  - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://nmap.org/book/man-briefoptions.html>
+  - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
 - When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.  _(merged 1 duplicate row(s))_
   - **Disproof:** No egress path exists from the compromised host, or proxying is blocked by egress filtering.
   - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
+
+## Tests
+
+- An internal network reconnaissance test verifies host discovery by comparing subnet probe responses against a baseline where no internal hosts respond.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a scanned subnet from actual internal host discovery.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 
 ## Defence bypasses
 
```

## 2026-11-04 00:46 — 26 diff lines
- items: 12 (supported 11), FP rules 3, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 11 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 12 items, 11 supported, 3 FP rules, 1 chains
+> maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
 
@@ -72,6 +72,12 @@
 - **A single native enumeration command observed on a host is evidence of attacker reconnaissance of the internal network.**
   - Killed by: The identical command is part of the documented administrative routine and appears on managed hosts under their own credentials; no enumerated name is referenced by any subsequent authentication event, so nothing downstream consumed the output.
   - Rule: One enumeration command is dual use. Before reporting reconnaissance, show the same command in the admin baseline and show a downstream consumer - an authentication event, a connection, or a file access - that references an enumerated name. Absent the consumer you have an unproven telemetry signal.
+- **Hosts responding to ping prove the internal network is mapped**
+  - Killed by: only the hosts' public services responded and their internal services were unreachable, so ping did not map the internal network
+  - Rule: ping reachability is not network mapping; require internal services to actually be reachable before claiming internal reconnaissance
+- **A list of internal host names proves internal reconnaissance succeeded**
+  - Killed by: none of the names resolved and the hosts did not respond, so the list alone did not map the internal network
+  - Rule: a host name list is not reconnaissance until the hosts actually respond; verify live responses, not just names
 
 ## Chains to
 
```

## 2026-11-04 01:57 — 49 diff lines
- items: 19 (supported 16), FP rules 4, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 11 supported, 3 FP rules, 1 chains
+> evidence: 19 items, 16 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -27,6 +27,9 @@
 
 ## Techniques (what to change)
 
+- Adversaries list other systems by address or hostname to prepare lateral movement, because the listing reveals which hosts are worth targeting next.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the listing returns no other systems or every listed system is unreachable; then no movement target was discovered.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - An internal pivot reconnaissance technique verifies pivoting by comparing reachability to an internal host through the pivot against a direct baseline that fails.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates pivot capability from actual internal network reachability.
   - Sources: <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
@@ -54,6 +57,27 @@
 - An internal network reconnaissance test verifies host discovery by comparing subnet probe responses against a baseline where no internal hosts respond.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a scanned subnet from actual internal host discovery.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+- An internal reconnaissance test compares discovered hosts against hosts that actually respond, because a name that never resolves proves no reconnaissance succeeded.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if none of the discovered names resolve or respond; then the list alone mapped nothing and the test fails.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+
+## Validation bar (how to prove it)
+
+- A mapping validation requires internal services to actually be reachable, because host reachability alone does not map the internal network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if internal services are unreachable on every mapped host; then the validation fails and no internal mapping is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+
+## False-positive rules (when to reject it)
+
+- A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+
+## Variants
+
+- The interface introspection variant maps a network through device commands such as show cdp neighbors and show arp, because interface tables list every connected host.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the device tables list only documented infrastructure connections; then no undocumented host was mapped through this variant.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## Defence bypasses
 
```

## 2026-11-04 01:58 — 29 diff lines
- items: 19 (supported 18), FP rules 4, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 19 items, 16 supported, 4 FP rules, 1 chains
+> evidence: 19 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -19,8 +19,17 @@
 **Also called:** internal recon, internal reconnaissance, internal enumeration, host discovery, network mapping, subnet discovery, service enumeration, port scan
 
 
+## Prerequisites (do not start without these)
+
+- Hosts responding to ping do not prove the internal network is mapped, because mapping requires the hosts' services to be reachable, not merely the hosts themselves.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if only public services respond and internal services are unreachable; then ping mapped hosts but not the internal network.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+
 ## Recon signals (where to look)
 
+- A burst of network enumeration utilities in short succession is the signal of internal reconnaissance, because legitimate administration rarely chains discovery tools.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every enumeration command belongs to a documented administrator's session; then the burst is administration, not reconnaissance.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - An internal reconnaissance signal is a subnet response that marks the internal network range, verified by comparing the route against the baseline private range.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a subnet signal from an internet-facing address.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
```

## 2026-11-04 03:48 — 31 diff lines
- items: 20 (supported 19), FP rules 5, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 19 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 20 items, 19 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -69,6 +69,9 @@
 - An internal reconnaissance test compares discovered hosts against hosts that actually respond, because a name that never resolves proves no reconnaissance succeeded.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if none of the discovered names resolve or respond; then the list alone mapped nothing and the test fails.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Internal reconnaissance via ping sweep is proved by sweeping an internal subnet with ICMP requests and receiving replies from live hosts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the ping sweep returns no replies and the subnet hosts do not respond to ICMP, so no internal hosts are enumerated.
+  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## Validation bar (how to prove it)
 
@@ -111,6 +114,9 @@
 - **A list of internal host names proves internal reconnaissance succeeded**
   - Killed by: none of the names resolved and the hosts did not respond, so the list alone did not map the internal network
   - Rule: a host name list is not reconnaissance until the hosts actually respond; verify live responses, not just names
+- **A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.**
+  - Killed by: Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
+  - Rule: A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.
 
 ## Chains to
 
```

## 2026-11-04 04:48 — 21 diff lines
- items: 21 (supported 20), FP rules 5, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 20 items, 19 supported, 5 FP rules, 1 chains
+> evidence: 21 items, 20 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -63,6 +63,9 @@
 
 ## Tests
 
+- Active reconnaissance scanning that gathers targeting information proves internal reconnaissance when scans from inside return internal hosts.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an inside scan returns no additional hosts beyond the outside baseline, so no internal reconnaissance occurred. The distinguishing check is the inside scan hosts versus the baseline.
+  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.thehacker.recipes/infra/pivoting/port-forwarding>
 - An internal network reconnaissance test verifies host discovery by comparing subnet probe responses against a baseline where no internal hosts respond.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a scanned subnet from actual internal host discovery.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
```

## 2026-11-04 04:52 — 30 diff lines
- items: 22 (supported 21), FP rules 5, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 21 items, 20 supported, 5 FP rules, 1 chains
+> evidence: 22 items, 21 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -59,7 +59,7 @@
   - Sources: <https://nmap.org/book/man-briefoptions.html> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
 - When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.  _(merged 1 duplicate row(s))_
   - **Disproof:** No egress path exists from the compromised host, or proxying is blocked by egress filtering.
-  - Sources: <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
+  - Sources: <https://hackersmanifest.com/internal-pentest/02-reconnaissance> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
 
 ## Tests
 
@@ -72,6 +72,9 @@
 - An internal reconnaissance test compares discovered hosts against hosts that actually respond, because a name that never resolves proves no reconnaissance succeeded.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if none of the discovered names resolve or respond; then the list alone mapped nothing and the test fails.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Internal reconnaissance that enumerates SMB, LDAP and Kerberos proves internal mapping when the enumeration returns internal services from inside.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when inside enumeration returns no services beyond the outside baseline, so no reconnaissance occurred. The distinguishing check is the inside enumeration versus the baseline.
+  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
 - Internal reconnaissance via ping sweep is proved by sweeping an internal subnet with ICMP requests and receiving replies from live hosts.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the ping sweep returns no replies and the subnet hosts do not respond to ICMP, so no internal hosts are enumerated.
   - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
```

## 2026-11-04 05:03 — 27 diff lines
- items: 25 (supported 24), FP rules 5, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 22 items, 21 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 24 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -93,6 +93,15 @@
 
 ## Variants
 
+- A network device CLI variant of internal reconnaissance uses Network Device CLI commands to gather detailed information about systems within a network, because device interfaces expose configuration and host data.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when low-privilege CLI commands return no system details while the administrator baseline succeeds, so the CLI did not disclose network information. The distinguishing check is the low-privilege CLI output versus the administrator baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
+- A passive reconnaissance variant uses ARP discovery and DHCP monitoring to map internal hosts without sending scan probes, because passive traffic analysis reveals host addresses from existing network traffic.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when passive ARP and DHCP monitoring yields no host addresses beyond the baseline capture, so passive discovery did not map hosts. The distinguishing check is the passive host list versus the sweep baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
+- An active scanning variant of internal reconnaissance probes victim infrastructure via network traffic, because the scanner sends direct network probes to gather targeting information instead of passive observation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when an active scan produces no probe traffic and no banners beyond the passive baseline, so no direct interaction occurred. The distinguishing check is the scan traffic versus the passive baseline.
+  - Sources: <https://attack.mitre.org/tactics/TA0043/> · <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
 - The interface introspection variant maps a network through device commands such as show cdp neighbors and show arp, because interface tables list every connected host.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the device tables list only documented infrastructure connections; then no undocumented host was mapped through this variant.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
```

## 2026-11-05 10:22 — 21 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 25 items, 24 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 25 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.
@@ -90,6 +90,9 @@
 - A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>
 
 ## Variants
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- internal_recon@current
+++ internal_recon@new
@@ -1,6 +1,8 @@
 ---
 name: internal_recon-hunting
 description: Use when hunting Internal Network Reconnaissance in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
