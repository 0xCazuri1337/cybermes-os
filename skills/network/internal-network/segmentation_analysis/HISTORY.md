# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 20 (supported 20), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 20 (supported 20), FP rules 2, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -88,4 +88,4 @@
   - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ---
-Full class document: `domains/network/internal-network/segmentation_analysis/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
+Full class document: `domains/network/internal-network/segmentation_analysis/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
```

## 2026-10-02 19:37 — 67 diff lines
- items: 7 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 20 items, 20 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 7 items, 5 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
 
@@ -26,51 +26,12 @@
 
 ## Techniques (what to change)
 
-- While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them to cyberattacks .
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While accessing and managing systems such as programmable logic controllers (PLCs) and hum".
-  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.
+- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them to cyberattacks .
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While accessing and managing systems such as programmable logic controllers (PLCs) and hum".
-  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.
+- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- We will cover how to identify, exploit, and prevent each of them through various methods.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- We will discuss how to identify, exploit, and prevent TLS attacks.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- If improperly configured or implemented, common web security vulnerabilities such as Information Disclosure, SQL Injection, and Insecure Direct Object Reference (IDOR) may arise.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If improperly configured or implemented, common web security vulnerabilities such as Infor".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Binary exploitation is a core tenet of penetration testing, but learning it can be daunting.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Binary exploitation is a core tenet of penetration testing, but learning it can be dauntin".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Most often, if we can exploit a vulnerability and gain a foothold on a host, it will be running some version of Windows or Linux.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Most often, if we can exploit a vulnerability and gain a foothold on a host, it will be ru".
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
```

## 2026-10-03 01:46 — 49 diff lines
- items: 8 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 7 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 8 items, 5 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -28,25 +28,31 @@
 
 - As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
-  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 - As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
-  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
+  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.
+- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents. _(unverified)_
   - **Disproof:** If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## False-positive rules (when to reject it)
 
 - Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://academy.hackthebox.com/catalogue/paths>
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 - A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.
   - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
-  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+  - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ---
 Full class document: `domains/network/internal-network/segmentation_analysis/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
```

## 2026-10-04 00:43 — 66 diff lines
- items: 8 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -20,39 +20,51 @@
 
 ## Recon signals (where to look)
 
-- Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.
+- Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.
   - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Techniques (what to change)
 
-- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. _(unverified)_
+- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
-- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
-  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
-- In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.
+- In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents. _(unverified)_
+- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## False-positive rules (when to reject it)
 
-- Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
+  - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
+- Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-- A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.
-  - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
-  - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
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
 Full class document: `domains/network/internal-network/segmentation_analysis/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 8 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -68,6 +68,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/segmentation_analysis/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-28 14:45 — 20 diff lines
- items: 7 (supported 5), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 8 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 7 items, 5 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -26,7 +26,7 @@
 
 ## Techniques (what to change)
 
-- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.  _(merged 2 duplicate row(s))_ _(unverified)_
+- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
```

## 2026-10-28 17:55 — 29 diff lines
- items: 6 (supported 6), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 7 items, 5 supported, 2 FP rules, 1 chains
+> evidence: 6 items, 6 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -26,15 +26,12 @@
 
 ## Techniques (what to change)
 
-- As the methods of attackers continue to evolve and become more persistent, network segmentation is a critical strategy for keeping key assets out of harm’s way—even if it can come with some challenges.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As the methods of attackers continue to evolve and become more persistent, network segment".
-  - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
-- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.  _(merged 1 duplicate row(s))_ _(unverified)_
+- Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.  _(merged 1 duplicate row(s))_
   - **Disproof:** If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html>
+  - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-29 14:37 — 30 diff lines
- items: 9 (supported 9), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 6 items, 6 supported, 2 FP rules, 1 chains
+> evidence: 9 items, 9 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -26,12 +26,18 @@
 
 ## Techniques (what to change)
 
+- Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No route exists between segments and firewall rules deny cross-segment traffic by default.
+  - Sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.  _(merged 1 duplicate row(s))_
   - **Disproof:** If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
   - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.  _(merged 1 duplicate row(s))_
+  - **Disproof:** DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.
+  - Sources: <https://a7.de/en/services/penetration-testing/network/> · <https://primethreat.com/network-security/>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-31 06:41 — 29 diff lines
- items: 9 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 9 items, 9 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 9 items, 7 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: items, fp_rules
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
 
@@ -44,13 +44,13 @@
 - A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
   - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
-- Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+- Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
```

## 2026-10-31 08:23 — 11 diff lines
- items: 9 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -52,7 +52,7 @@
 
 - A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 
 ## Hunt procedure
```

## 2026-11-02 23:13 — 11 diff lines
- items: 9 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -70,7 +70,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/internal-network/segmentation_analysis/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
+Full class document: `skills/network/internal-network/segmentation_analysis/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id segmentation_analysis`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 9 (supported 7), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -5,7 +5,8 @@
 
 # Network Segmentation Analysis — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 45 diff lines
- items: 12 (supported 10), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 9 items, 7 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: items, fp_rules
+> evidence: 12 items, 10 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
 
@@ -21,12 +21,18 @@
 
 ## Recon signals (where to look)
 
+- A segmentation signal is private addressing that marks the boundary between segments, verified by comparing the subnet route against the baseline private range.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates private addressing as a boundary marker from public addressing that is already internet-routed.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.
   - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Techniques (what to change)
 
+- A VLAN segmentation technique probes adjacent segments by comparing tag responses against the baseline VLAN assignment to verify route isolation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates VLAN tagging from actual network boundary enforcement.
+  - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.  _(merged 1 duplicate row(s))_
   - **Disproof:** No route exists between segments and firewall rules deny cross-segment traffic by default.
   - Sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
@@ -39,6 +45,12 @@
 - VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.  _(merged 1 duplicate row(s))_
   - **Disproof:** DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.
   - Sources: <https://a7.de/en/services/penetration-testing/network/> · <https://primethreat.com/network-security/>
+
+## Tests
+
+- A segmentation test verifies network segmentation by comparing a cross-boundary probe response against a same-segment baseline where the route is denied by the firewall ACL.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a segmented network from one where segmentation does not actually block east-west traffic.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 00:46 — 29 diff lines
- items: 12 (supported 10), FP rules 3, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 12 items, 10 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 12 items, 10 supported, 3 FP rules, 1 chains
+> maturity: **mature**
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
 
@@ -58,6 +58,15 @@
   - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
   - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 
+## Rejected before you report
+
+- **Two hosts that can ping each other prove no segmentation exists**
+  - Killed by: the restricted service was unreachable and only the public service responded, so ping reachability did not imply segment access
+  - Rule: ICMP reachability is not network access; require the restricted service itself to be reachable before claiming segmentation failure
+- **A firewall rule that mentions a subnet proves the subnet is exposed**
+  - Killed by: the probe from the subnet could not reach the restricted port despite the rule mentioning the subnet, so the rule did not expose it
+  - Rule: a firewall rule's text is not exposure; require a probe from the claimed subnet to actually reach the restricted service
+
 
 ## Hunt procedure
 
```

## 2026-11-04 01:55 — 84 diff lines
- items: 20 (supported 18), FP rules 4, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 12 items, 10 supported, 3 FP rules, 1 chains
+> evidence: 20 items, 18 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -19,11 +19,20 @@
 **Also called:** segmentation, network segmentation, segmentation analysis, trust boundary, firewall analysis, security boundary, vlan segmentation
 
 
+## Prerequisites (do not start without these)
+
+- No boundary claim is valid until the enterprise address plan assigns each segment its ranges, because a rule mentioning a subnet proves nothing about which hosts the subnet contains.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe host's segment membership cannot be established from the address plan; then the probe's origin is unknown and the boundary verdict is uninterpretable.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1122.html>
+
 ## Recon signals (where to look)
 
 - A segmentation signal is private addressing that marks the boundary between segments, verified by comparing the subnet route against the baseline private range.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates private addressing as a boundary marker from public addressing that is already internet-routed.
   - Sources: <https://attack.mitre.org/techniques/T1090/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- Remote system discovery traffic between segments is the signal of a segmentation failure, because discovery utilities enumerate hosts the boundary was supposed to hide.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every discovery command targets hosts inside the originating segment or originates from a documented monitoring host; then the traffic is in-segment inventory, not cross-segment discovery.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the claim wrong would be a segmentation detection that generalises across estates without per-environment input -- a rule that fires on a real re-routed RDP session in an environment where it was never tuned and suppresses nothing else; or documentation showing the underlying protocol itself yields a fixed indicator that identifies the attack without baseline comparison.
   - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
@@ -36,27 +45,51 @@
 - Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.  _(merged 1 duplicate row(s))_
   - **Disproof:** No route exists between segments and firewall rules deny cross-segment traffic by default.
   - Sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
+- Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
 - Private address space defines the internal boundary as a routing property — private addresses must not be propagated across inter-enterprise links — so segmentation claims are testable against forwarding behaviour rather than against policy documents.  _(merged 1 duplicate row(s))_
   - **Disproof:** If forwarding between segments is verifiably blocked at the routing layer and no dual-homed host bridges the boundary, then the segmentation control holds for the paths tested and the claim of a segmentation gap is not supported.
   - Sources: <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- RFC 1918 private address blocks define the segments a segmentation analysis must treat as internal, because hosts inside those blocks are reachable only through the enterprise network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the restricted service is not inside any private block or is reachable from a public address; then the segment boundary under test is not the private-range boundary and the analysis is mis-scoped.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - VLAN hopping via switch spoofing or double-tagging lets an attacker escape a restricted VLAN and reach other segments.  _(merged 1 duplicate row(s))_
   - **Disproof:** DTP is disabled and ports are hardcoded as access, or VLAN hopping attempts are detected and blocked.
   - Sources: <https://a7.de/en/services/penetration-testing/network/> · <https://primethreat.com/network-security/>
 
 ## Tests
 
+- A segmentation test probes the restricted service from each segment and compares reachability, because only the restricted service's answer proves the boundary holds or fails.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if both probes receive identical responses or the restricted probe is refused at the boundary; then the boundary held for the tested path and no segmentation failure is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - A segmentation test verifies network segmentation by comparing a cross-boundary probe response against a same-segment baseline where the route is denied by the firewall ACL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a segmented network from one where segmentation does not actually block east-west traffic.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
+
+## Validation bar (how to prove it)
+
+- A segmentation validation compares what a firewall rule allows against what a probe from the claimed subnet actually reaches, because rule text mentioning a subnet does not expose it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the probe from the subnet is refused despite the rule mentioning the subnet; then the rule does not expose the service and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1122.html>
 
 ## False-positive rules (when to reject it)
 
 - A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
   - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
+- Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1122.html> · <https://nmap.org/docs.html>
+
+## Variants
+
+- The ARP cache discovery variant maps a segment without sending any probe, because the local ARP cache lists every host the segment's hosts have recently addressed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the ARP cache is empty or lists only the gateway; then the cache discloses no segment hosts and the variant yields nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## Rejected before you report
 
```

## 2026-11-04 03:34 — 63 diff lines
- items: 24 (supported 20), FP rules 6, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 20 items, 18 supported, 4 FP rules, 1 chains
+> evidence: 24 items, 20 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -45,9 +45,6 @@
 - Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.  _(merged 1 duplicate row(s))_
   - **Disproof:** No route exists between segments and firewall rules deny cross-segment traffic by default.
   - Sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
-- Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
@@ -69,6 +66,9 @@
 - A segmentation test verifies network segmentation by comparing a cross-boundary probe response against a same-segment baseline where the route is denied by the firewall ACL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a segmented network from one where segmentation does not actually block east-west traffic.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
+- ACL shadow rule is proved by matching a packet against an earlier ACL rule that shadows a later deny rule for the same network boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the packet matches the deny rule before any permit and is dropped, so no shadow rule permits the traffic.
+  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
 
 ## Validation bar (how to prove it)
 
@@ -87,9 +87,15 @@
 
 ## Variants
 
-- The ARP cache discovery variant maps a segment without sending any probe, because the local ARP cache lists every host the segment's hosts have recently addressed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Wrong if the ARP cache is empty or lists only the gateway; then the cache discloses no segment hosts and the variant yields nothing.
-  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
+- East-west route leak is a segmentation variant where a route learned in one segment is advertised into another, breaking network isolation between segments.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the internal route is not advertised into the other segment and a traceroute from that segment cannot reach the internal network.
+  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
+- Firewall ACL bypass is a segmentation variant where an ACL rule for one port or route permits traffic that should be blocked by the network boundary.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when probes from the restricted segment to the protected port are dropped by the ACL and the deny is logged, matching the baseline deny.
+  - Sources: <https://attack.mitre.org/tactics/TA0005/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
+- VLAN hopping is a segmentation variant where double-tagged frames or trunk negotiation cross a VLAN network boundary into another segment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when double-tagged frames are dropped and trunk negotiation from an access port is refused, with no frames appearing in the neighbouring VLAN.
+  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
 
 ## Rejected before you report
 
@@ -99,6 +105,12 @@
 - **A firewall rule that mentions a subnet proves the subnet is exposed**
   - Killed by: the probe from the subnet could not reach the restricted port despite the rule mentioning the subnet, so the rule did not expose it
   - Rule: a firewall rule's text is not exposure; require a probe from the claimed subnet to actually reach the restricted service
+- **A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.**
+  - Killed by: Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
+  - Rule: A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.
+- **Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.**
+  - Killed by: Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
+  - Rule: Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.
 
 
 ## Hunt procedure
```

## 2026-11-04 04:48 — 21 diff lines
- items: 25 (supported 21), FP rules 6, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 24 items, 20 supported, 6 FP rules, 1 chains
+> evidence: 25 items, 21 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -69,6 +69,9 @@
 - ACL shadow rule is proved by matching a packet against an earlier ACL rule that shadows a later deny rule for the same network boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the packet matches the deny rule before any permit and is dropped, so no shadow rule permits the traffic.
   - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
+- Security controls that block east-west movement prove segmentation when a probe across the boundary is denied while a probe inside is allowed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a cross-boundary probe is allowed the same as an internal one and the response matches the baseline, so no segmentation boundary was enforced. The distinguishing check is the cross-boundary response versus the internal baseline.
+  - Sources: <https://attack.mitre.org/tactics/TA0005/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
 
 ## Validation bar (how to prove it)
 
```

## 2026-11-04 05:04 — 34 diff lines
- items: 28 (supported 24), FP rules 6, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 25 items, 21 supported, 6 FP rules, 1 chains
+> evidence: 28 items, 24 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -69,6 +69,9 @@
 - ACL shadow rule is proved by matching a packet against an earlier ACL rule that shadows a later deny rule for the same network boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the packet matches the deny rule before any permit and is dropped, so no shadow rule permits the traffic.
   - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
+- An internal network with no direct Internet access is proven when external probes reach only the gateway and cannot establish a direct connection to internal hosts, because segmentation forces traffic through the gateway.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a direct external connection to the internal host succeeds with the same result as the public baseline, so the internal network was directly reachable. The distinguishing check is the direct external connection versus the public baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://a7.de/en/services/penetration-testing/network/>
 - Security controls that block east-west movement prove segmentation when a probe across the boundary is denied while a probe inside is allowed.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when a cross-boundary probe is allowed the same as an internal one and the response matches the baseline, so no segmentation boundary was enforced. The distinguishing check is the cross-boundary response versus the internal baseline.
   - Sources: <https://attack.mitre.org/tactics/TA0005/> · <https://www.rfc-editor.org/rfc/rfc1918.html>
@@ -90,6 +93,12 @@
 
 ## Variants
 
+- A private host variant in segmentation analysis communicates with all other hosts inside the enterprise, both public and private, while having no external connectivity, because private addressing is routable internally but not externally.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the private host communicates externally with the same success as internal communication and matches the public control, so it was not segmented. The distinguishing check is external communication versus internal baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://a7.de/en/services/penetration-testing/network/>
+- An application layer gateway variant of segmentation connects the internal network to the Internet only through mediating gateways, because direct IP connectivity is withheld and traffic must pass the gateway.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a direct IP connection succeeds with the same result as the gateway baseline, so the gateway did not mediate access. The distinguishing check is the direct connection versus the gateway baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://a7.de/en/services/penetration-testing/network/>
 - East-west route leak is a segmentation variant where a route learned in one segment is advertised into another, breaking network isolation between segments.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the internal route is not advertised into the other segment and a traceroute from that segment cannot reach the internal network.
   - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
```

## 2026-11-05 12:34 — 50 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-1188 · OWASP —
-> evidence: 28 items, 24 supported, 6 FP rules, 1 chains
+> evidence: 28 items, 28 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 Segmentation is a claim about which pairs of hosts may communicate; the claim is only as good as the paths actually available.
@@ -45,6 +45,9 @@
 - Attackers chain pivots through compromised hosts to reach segments that are not directly accessible from the initial foothold.  _(merged 1 duplicate row(s))_
   - **Disproof:** No route exists between segments and firewall rules deny cross-segment traffic by default.
   - Sources: <https://alexsusanu.com/kb/pentesting/pentest_network_pivoting_guide/> · <https://hive.blog/hive-196387/@scipio/learn-ethical-hacking-34-pivoting-and-lateral-movement-spreading-through-networks>
+- Enumerating domain computers crosses segment boundaries, because directory queries return hosts from every segment regardless of network segmentation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the directory returns only hosts inside the originating segment or the query is refused; then enumeration does not cross the boundary and no segmentation gap is shown.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://www.atomicredteam.io/docs/atomics/T1018>
 - In an inadequately segmented network, compromising a single interlinked device is sufficient to reach lateral movement across connected devices, so segmentation analysis must test whether one foothold actually crosses a barrier.  _(merged 1 duplicate row(s))_
   - **Disproof:** Pivot attempts from a single compromised asset that are blocked at every zone boundary would refute the claim for that network.
   - Sources: <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security> · <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
@@ -87,9 +90,18 @@
 - A segmentation finding is a false positive unless the known-infrastructure inventory behind it -- domain controllers, DNS servers, time ranges, critical segments -- was actually populated for that environment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the rule wrong would be an environment where a properly populated inventory still produces a finding on a peer that is in fact sanctioned, showing the inventory was incomplete rather than the rule too strict; or evidence that the rule flagged a peer absent from the inventory but authorised by an out-of-band process, which would mean the inventory itself must be reconciled before any of its findings are trusted.
   - Sources: <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
+- Reject a segmentation_analysis finding until it is distinguished from the adjacent behaviour this class also covers. "While accessing and managing systems such as programmable logic controllers (PLCs) and human-machine interfaces (HMIs) on the internet might mean added convenience, such as real-time monitoring and in-depth analysis, it also exposes them..." and "Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Remote-session segmentation analysis has no single universal indicator" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/> · <https://www.claroty.com/blog/why-network-segmentation-matters-for-ot-security>
 - Two hosts that can ping each other do not prove segmentation failure, because ICMP reachability does not imply access to the restricted service behind the boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the restricted service itself answers the probe from the restricted segment; then the boundary fails on the service path regardless of ping.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1122.html> · <https://nmap.org/docs.html>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Remote-session segmentation analysis has no single universal indicator set; each detection must be tailored to the protocol, the host's typical behaviour and its deviation from that baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (segmentation_analysis.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://academy.hackthebox.com/catalogue/paths> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Variants
 
@@ -105,6 +117,9 @@
 - Firewall ACL bypass is a segmentation variant where an ACL rule for one port or route permits traffic that should be blocked by the network boundary.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when probes from the restricted segment to the protected port are dropped by the ACL and the deny is logged, matching the baseline deny.
   - Sources: <https://attack.mitre.org/tactics/TA0005/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
+- The ARP cache discovery variant maps a segment without sending any probe, because the local ARP cache lists every host the segment's hosts have recently addressed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the ARP cache is empty or lists only the gateway; then the cache discloses no segment hosts and the variant yields nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1018/> · <https://www.rfc-editor.org/rfc/rfc1918.html> · <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/arp>
 - VLAN hopping is a segmentation variant where double-tagged frames or trunk negotiation cross a VLAN network boundary into another segment.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when double-tagged frames are dropped and trunk negotiation from an access port is refused, with no frames appearing in the neighbouring VLAN.
   - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md> · <https://www.sans.org/white-papers/1052>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 28 (supported 28), FP rules 7, chains 1, state mature

```diff
--- segmentation_analysis@current
+++ segmentation_analysis@new
@@ -1,6 +1,8 @@
 ---
 name: segmentation_analysis-hunting
 description: Use when hunting Network Segmentation Analysis in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
