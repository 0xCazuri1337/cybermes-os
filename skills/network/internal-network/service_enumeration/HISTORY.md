# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 14 (supported 14), FP rules 2, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -70,4 +70,4 @@
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ---
-Full class document: `domains/network/internal-network/service_enumeration/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
+Full class document: `domains/network/internal-network/service_enumeration/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
```

## 2026-10-02 19:37 — 50 diff lines
- items: 4 (supported 4), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 14 items, 14 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 4 items, 4 supported, 2 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
@@ -20,36 +20,6 @@
 
 ## Techniques (what to change)
 
-- As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Utilizing this method alone has caused often-already overburdened personnel responsible for managing OT vulnerabilities to waste resources prioritizing those that are not exploitable or will not ever be exploited.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Utilizing this method alone has caused often-already overburdened personnel responsible fo".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Comprehensive device discovery will allow them to fully understand the attack surface and any exploitable entry points.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Comprehensive device discovery will allow them to fully understand the attack surface and ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Threat Validation and Stress Testing:   During the validation stage, organizations should ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If an exploit is not published, organizations may need to investigate via other means incl".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- As a result, it is imperative that organizations implement exposure management, which is the proactive cybersecurity approach of identifying, assessing, and addressing potential vulnerabilities and risks before they can be exploited.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "As a result, it is imperative that organizations implement exposure management, which is t".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Comprehensive device discovery will allow them to fully understand the attack surface and any exploitable entry points.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Comprehensive device discovery will allow them to fully understand the attack surface and ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Threat Validation and Stress Testing:   During the validation stage, organizations should validate the ways a potential attacker could exploit an identified exposure, and how monitoring and control systems may react.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Threat Validation and Stress Testing:   During the validation stage, organizations should ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- If an exploit is not published, organizations may need to investigate via other means including software bills of materials (SBOMs) or vulnerability exploitability eXchange (VEX) files.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If an exploit is not published, organizations may need to investigate via other means incl".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- Utilizing this method alone has caused often-already overburdened personnel responsible for managing OT vulnerabilities to waste resources prioritizing those that are not exploitable or will not ever be exploited.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Utilizing this method alone has caused often-already overburdened personnel responsible fo".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.
   - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
```

## 2026-10-03 01:46 — 35 diff lines
- items: 6 (supported 6), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 4 items, 4 supported, 2 FP rules, 1 chains
+> evidence: 6 items, 6 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -22,7 +22,10 @@
 
 - Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.
   - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.
+  - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
 
 ## Validation bar (how to prove it)
 
@@ -39,5 +42,11 @@
   - **Disproof:** Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
+
 ---
 Full class document: `domains/network/internal-network/service_enumeration/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
```

## 2026-10-04 00:43 — 59 diff lines
- items: 6 (supported 6), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -20,33 +20,48 @@
 
 ## Techniques (what to change)
 
-- Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.
+- Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
+- Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://www.rfc-editor.org/rfc/rfc6335.html>
-- Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.
-  - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
 
 ## Validation bar (how to prove it)
 
-- An RDP session is confirmed malicious only when the account's enumeration-derived RDP access rights and the origin of its credential both support the session; rights alone or a successful session alone are insufficient.
+- An RDP session is confirmed malicious only when the account's enumeration-derived RDP access rights and the origin of its credential both support the session; rights alone or a successful session alone are insufficient.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the claim wrong would be a session where the account holds no enumerated RDP right to the destination yet the session succeeded, or one where the credential was legitimately issued to the operator but the session still carried a non-standard channel and created a forward -- in either case rights and credential origin would not have discriminated the finding, and channel plus process evidence would have to be the deciding signal.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 
 ## False-positive rules (when to reject it)
 
-- An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.
+- An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.  _(merged 1 duplicate row(s))_
   - **Disproof:** The service listening on the port accepts unauthenticated requests, ships a default or well-known credential, or runs a version with a known exploitable CVE - in which case the open port is the delivery path for a real, demonstrable weakness and belongs in the report as such.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
-- RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.
+- RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.
+- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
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
 Full class document: `domains/network/internal-network/service_enumeration/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
```

## 2026-10-04 19:46 — 9 diff lines
- items: 6 (supported 6), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -65,6 +65,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/internal-network/service_enumeration/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-29 14:37 — 30 diff lines
- items: 9 (supported 8), FP rules 2, chains 1, state researching
- still missing: items

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 6 items, 6 supported, 2 FP rules, 1 chains
+> evidence: 9 items, 8 supported, 2 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -20,9 +20,18 @@
 
 ## Techniques (what to change)
 
+- A full port scan with nmap -p- -sV identifies all 65535 ports and the services running on each, providing complete attack surface visibility.  _(merged 1 duplicate row(s))_
+  - **Disproof:** All 65535 ports are filtered by a firewall, or scan time constraints prevent full coverage.
+  - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
+- Banner grabbing connects to a service and reads its initial response, revealing service name, version, and OS hints.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** The service sends no banner, or banners are stripped by a reverse proxy or load balancer.
+  - Sources: <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
 - Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
+- Nmap service version detection with -sV probes open ports to identify the running service and its version.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Ports are filtered or closed, or version detection returns no match for any service.
+  - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md>
 - Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://www.rfc-editor.org/rfc/rfc6335.html>
```

## 2026-10-31 06:41 — 31 diff lines
- items: 9 (supported 6), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 9 items, 8 supported, 2 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 9 items, 6 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: items, fp_rules
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
@@ -44,7 +44,7 @@
 
 ## False-positive rules (when to reject it)
 
-- An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.  _(merged 1 duplicate row(s))_
+- An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The service listening on the port accepts unauthenticated requests, ships a default or well-known credential, or runs a version with a known exploitable CVE - in which case the open port is the delivery path for a real, demonstrable weakness and belongs in the report as such.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.  _(merged 1 duplicate row(s))_
@@ -53,7 +53,7 @@
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 9 (supported 6), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -73,7 +73,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/internal-network/service_enumeration/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
+Full class document: `skills/network/internal-network/service_enumeration/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id service_enumeration`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 9 (supported 6), FP rules 1, chains 1, state researching
- still missing: items, fp_rules

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -5,7 +5,8 @@
 
 # Service Enumeration and Fingerprinting — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 36 diff lines
- items: 12 (supported 9), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,19 +11,31 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 9 items, 6 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: items, fp_rules
+> evidence: 12 items, 9 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
 **Also called:** service enumeration, banner grabbing, service fingerprinting, version detection, fingerprinting
 
 
+## Recon signals (where to look)
+
+- A service enumeration signal is a banner grab response that identifies the service fingerprint, verified by comparing it against a baseline with no banner.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a banner signal from a service that is merely listening.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
+
 ## Techniques (what to change)
 
 - A full port scan with nmap -p- -sV identifies all 65535 ports and the services running on each, providing complete attack surface visibility.  _(merged 1 duplicate row(s))_
   - **Disproof:** All 65535 ports are filtered by a firewall, or scan time constraints prevent full coverage.
   - Sources: <https://dev.to/alvinseyidov/networking-for-cybersecurity-part-5-scanning-enumeration-fingerprinting-344p> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
+- A service enumeration sweep verifies masscan-style discovery by comparing the open service listing against a baseline sweep where no ports respond.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a network sweep from an actual service listing.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
+- A service enumeration technique verifies service discovery by comparing port scan banner responses against a closed-port baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a port scan from actual service enumeration with fingerprinting.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/book/man-briefoptions.html>
 - Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
```

## 2026-11-04 00:46 — 29 diff lines
- items: 12 (supported 9), FP rules 3, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 9 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 12 items, 9 supported, 3 FP rules, 1 chains
+> maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
 
@@ -58,6 +58,15 @@
   - **Disproof:** Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
+## Rejected before you report
+
+- **A banner that names a service proves the service is vulnerable**
+  - Killed by: the banner version was not listed in the advisory and no affected behaviour was observed, so the banner alone proved no vulnerability
+  - Rule: a service banner is not a vulnerability; require the named version to match an advisory and the affected behaviour to be observed
+- **An open port proves the service behind it is exploitable**
+  - Killed by: the service responded normally to the benign request and showed no anomalous behaviour, so the open port alone proved no exploitability
+  - Rule: an open port is not exploitability; require anomalous behaviour or a matched advisory before reporting an exploitable service
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:50 — 61 diff lines
- items: 18 (supported 15), FP rules 3, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 12 items, 9 supported, 3 FP rules, 1 chains
+> evidence: 18 items, 15 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -36,6 +36,9 @@
 - A service enumeration technique verifies service discovery by comparing port scan banner responses against a closed-port baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a port scan from actual service enumeration with fingerprinting.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/book/man-briefoptions.html>
+- Common methods to acquire a listing of services include port, vulnerability, and wordlist scans, so a wordlist scan is a legitimate service discovery step before any exploit attempt.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the wordlist probes return no service identifications beyond the baseline banners and match the random-probe control, so the wordlist does not discover services The distinguishing check is the service identifications from the wordlist probes versus the identifications from the random non-dictionary probes If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
 - Full TCP port scanning with service version detection is the entry step that establishes which attack surface exists before any technique is attempted.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the target is unreachable or filters the scan so that no port state is observable, in which case the scan yields no attack surface at all.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://cwe.mitre.org/data/definitions/200.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10.%20Network%20Enumeration%20with%20Nmap/Network%20Enumeration%20with%20Nmap.md>
@@ -45,18 +48,39 @@
 - Port and service scanning is used to acquire the list of open services and their banners, and that list is what determines which technique is even applicable to a host.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the scan is run inside an authorized scope and the banners collected match the documented services for every host in that scope, then no unexpected service surface was found and there is nothing to report.
   - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://www.rfc-editor.org/rfc/rfc6335.html>
+- Third-party SMB servers may disable or not support SMB signing, so enumerating signing support across hosts identifies the unsigned population where session tampering is feasible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when all hosts in the set report signing required and the unsigned host list matches the non-SMB control, so no unsigned SMB population was identified The distinguishing check is the unsigned host list from the signing queries versus the host list from the non-SMB control probe If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+
+## Tests
+
+- SMB signing verifies data integrity of the session, so a test that modifies a message in transit and observes whether the session rejects it proves whether signing operates.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the tampered message is accepted and the session completes identically to the baseline, so signing did not detect the modification The distinguishing check is the session rejection response for the tampered message versus the session completion response for the unmodified baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
 
 ## Validation bar (how to prove it)
 
 - An RDP session is confirmed malicious only when the account's enumeration-derived RDP access rights and the origin of its credential both support the session; rights alone or a successful session alone are insufficient.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the claim wrong would be a session where the account holds no enumerated RDP right to the destination yet the session succeeded, or one where the credential was legitimately issued to the operator but the session still carried a non-standard channel and created a forward -- in either case rights and credential origin would not have discriminated the finding, and channel plus process evidence would have to be the deciding signal.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- Where policy requires both outbound and inbound signing, a host that accepts unsigned sessions fails validation, so each host must be checked against the required direction combination.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when unsigned sessions are rejected in both directions on every host and match the fully signed baseline, so no host accepts unsigned traffic The distinguishing check is the session result for unsigned outbound and unsigned inbound probes versus the fully signed baseline session result If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
 
 ## False-positive rules (when to reject it)
 
 - RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+## Variants
+
+- The Bonjour mDNSResponder daemon advertises a host registered services on the network, so an mDNS query is a passive service discovery that needs no port scan at all.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the mDNS query returns no service announcements and the list matches an empty baseline, so no services were advertised on the network The distinguishing check is the advertised service list from the mDNS query versus the service list from the direct port scan baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+- Within cloud environments adversaries attempt to discover services running on other cloud hosts, so service enumeration inside a cloud network must sweep peer hosts rather than only the local machine.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when peer hosts return no additional services beyond the local listing and match the isolated-host scan control, so no services were discovered on other cloud hosts The distinguishing check is the peer host service listing versus the isolated host service listing for the same probe set If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
 
 ## Rejected before you report
 
```

## 2026-11-04 01:03 — 24 diff lines
- items: 20 (supported 17), FP rules 3, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 18 items, 15 supported, 3 FP rules, 1 chains
+> evidence: 20 items, 17 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -75,6 +75,12 @@
 
 ## Variants
 
+- A service enumeration variant discovers services through multicast DNS, so a Bonjour mDNSResponder daemon that advertises a host's registered services lets an attacker enumerate them without scanning ports.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mDNS query returns no services and matches the empty baseline, showing no services are advertised.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- A service enumeration variant lists services running on remote hosts through port and vulnerability scans, so a scan reveals which services are running and which may be vulnerable to remote exploitation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the scan lists no services on the target and matches the empty baseline, showing service enumeration does not reveal the services.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
 - The Bonjour mDNSResponder daemon advertises a host registered services on the network, so an mDNS query is a passive service discovery that needs no port scan at all.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the mDNS query returns no service announcements and the list matches an empty baseline, so no services were advertised on the network The distinguishing check is the advertised service list from the mDNS query versus the service list from the direct port scan baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
```

## 2026-11-04 02:51 — 24 diff lines
- items: 20 (supported 17), FP rules 5, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 20 items, 17 supported, 3 FP rules, 1 chains
+> evidence: 20 items, 17 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -96,6 +96,12 @@
 - **An open port proves the service behind it is exploitable**
   - Killed by: the service responded normally to the benign request and showed no anomalous behaviour, so the open port alone proved no exploitability
   - Rule: an open port is not exploitability; require anomalous behaviour or a matched advisory before reporting an exploitable service
+- **RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.**
+  - Killed by: Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
+  - Rule: RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.
+- **NetBIOS null-session listing of shares proves SMB share enumeration**
+  - Killed by: the anonymous open was denied and only the authenticated open succeeded, so enumeration listed but did not expose the share
+  - Rule: a share list is not share access; require anonymous access to actually open the share content before reporting enumeration
 
 
 ## Hunt procedure
```

## 2026-11-04 03:40 — 46 diff lines
- items: 24 (supported 20), FP rules 5, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 20 items, 17 supported, 5 FP rules, 1 chains
+> evidence: 24 items, 20 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -57,6 +57,12 @@
 - SMB signing verifies data integrity of the session, so a test that modifies a message in transit and observes whether the session rejects it proves whether signing operates.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the tampered message is accepted and the session completes identically to the baseline, so signing did not detect the modification The distinguishing check is the session rejection response for the tampered message versus the session completion response for the unmodified baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+- Service enumeration via port scan is proved by scanning ports and receiving open ports with service names in the scan output.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the port scan shows all ports closed or filtered and no service names are returned.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/>
+- Service version detection is proved by a version scan that returns the product and version for each open service port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the version scan returns only the port number with no product or version for any service.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 
 ## Validation bar (how to prove it)
 
@@ -75,15 +81,18 @@
 
 ## Variants
 
-- A service enumeration variant discovers services through multicast DNS, so a Bonjour mDNSResponder daemon that advertises a host's registered services lets an attacker enumerate them without scanning ports.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mDNS query returns no services and matches the empty baseline, showing no services are advertised.
-  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
 - A service enumeration variant lists services running on remote hosts through port and vulnerability scans, so a scan reveals which services are running and which may be vulnerable to remote exploitation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the scan lists no services on the target and matches the empty baseline, showing service enumeration does not reveal the services.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
+- Service banner enumeration is a variant where connecting to each open port and reading its banner enumerates the service and version on that port.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when open ports return no banner and the service on each port cannot be identified from the response.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 - The Bonjour mDNSResponder daemon advertises a host registered services on the network, so an mDNS query is a passive service discovery that needs no port scan at all.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the mDNS query returns no service announcements and the list matches an empty baseline, so no services were advertised on the network The distinguishing check is the advertised service list from the mDNS query versus the service list from the direct port scan baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
+- UDP service enumeration is a variant where UDP port scanning probes UDP services that do not respond to TCP scans.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when UDP probes to all ports return ICMP port unreachable and no UDP service responds.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 - Within cloud environments adversaries attempt to discover services running on other cloud hosts, so service enumeration inside a cloud network must sweep peer hosts rather than only the local machine.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when peer hosts return no additional services beyond the local listing and match the isolated-host scan control, so no services were discovered on other cloud hosts The distinguishing check is the peer host service listing versus the isolated host service listing for the same probe set If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
```

## 2026-11-04 05:12 — 21 diff lines
- items: 25 (supported 21), FP rules 5, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 24 items, 20 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 21 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -54,6 +54,9 @@
 
 ## Tests
 
+- A service enumeration test is proven when scanning identifies open ports on the victim, because each open port response proves a listening service.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the scan identifies no open ports and matches the closed-host control, so enumeration did not identify ports. The distinguishing check is the identified ports versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-network/README.md>
 - SMB signing verifies data integrity of the session, so a test that modifies a message in transit and observes whether the session rejects it proves whether signing operates.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the tampered message is accepted and the session completes identically to the baseline, so signing did not detect the modification The distinguishing check is the session rejection response for the tampered message versus the session completion response for the unmodified baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
```

## 2026-11-05 11:09 — 40 diff lines
- items: 25 (supported 24), FP rules 6, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 25 items, 21 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 24 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -36,6 +36,9 @@
 - A service enumeration technique verifies service discovery by comparing port scan banner responses against a closed-port baseline.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a port scan from actual service enumeration with fingerprinting.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/book/man-briefoptions.html>
+- Banner grabbing connects to a service and reads its initial response, revealing service name, version, and OS hints.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The service sends no banner, or banners are stripped by a reverse proxy or load balancer.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://github.com/jesse12-21/nmap-network-recon/blob/main/README.md> · <https://sammyha.github.io/notes/CPTS/Nmap/Service%20Enumeration/>
 - Common methods to acquire a listing of services include port, vulnerability, and wordlist scans, so a wordlist scan is a legitimate service discovery step before any exploit attempt.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the wordlist probes return no service identifications beyond the baseline banners and match the random-probe control, so the wordlist does not discover services The distinguishing check is the service identifications from the wordlist probes versus the identifications from the random non-dictionary probes If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
@@ -78,9 +81,18 @@
 
 ## False-positive rules (when to reject it)
 
+- An open TCP port on an internet-facing host is a baseline observation, not a finding; do not file a port as a vulnerability unless a specific weakness is reachable on that port - an unauthenticated service, a default credential, or a known-vulnerable version - because every listening service is by definition exposed to the network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The service listening on the port accepts unauthenticated requests, ships a default or well-known credential, or runs a version with a known exploitable CVE - in which case the open port is the delivery path for a real, demonstrable weakness and belongs in the report as such.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 - RDP sessions arriving from a known administrator workstation, a sanctioned jump host, or a training lab endpoint are expected and must not be reported as exposed-service misuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Proof the rule wrong would be a session from a sanctioned jump host that is demonstrably not sanctioned operator work -- carrying a non-standard virtual channel, running bulk transfer, or creating a port-forwarding rule on the destination -- which would mean the exemption must be conditioned on channel and process evidence rather than on source host alone.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The observable that triggers this false positive is a port scan result listing open TCP ports on an internet-facing host, filed directly as a vulnerability.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (service_enumeration.fp_rule.open_port_alone_is_not_a_finding) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/300.html> · <https://claroty.com/blog/a-comprehensive-guide-to-exposure-management-for-cyber-physical-systems>
 
 ## Variants
 
```

## 2026-11-05 12:34 — 21 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 25 items, 24 supported, 6 FP rules, 1 chains
+> evidence: 25 items, 25 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.
@@ -96,6 +96,9 @@
 
 ## Variants
 
+- A service enumeration variant discovers services through multicast DNS, so a Bonjour mDNSResponder daemon that advertises a host's registered services lets an attacker enumerate them without scanning ports.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the mDNS query returns no services and matches the empty baseline, showing no services are advertised.
+  - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html> · <https://www.rfc-editor.org/rfc/rfc6763.html>
 - A service enumeration variant lists services running on remote hosts through port and vulnerability scans, so a scan reveals which services are running and which may be vulnerable to remote exploitation.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the scan lists no services on the target and matches the empty baseline, showing service enumeration does not reveal the services.
   - Sources: <https://attack.mitre.org/techniques/T1046/> · <https://nmap.org/docs.html>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 25 (supported 25), FP rules 6, chains 1, state mature

```diff
--- service_enumeration@current
+++ service_enumeration@new
@@ -1,6 +1,8 @@
 ---
 name: service_enumeration-hunting
 description: Use when hunting Service Enumeration and Fingerprinting in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
