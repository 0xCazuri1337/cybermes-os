# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 21 (supported 21), FP rules 7, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 97 diff lines
- items: 21 (supported 21), FP rules 7, chains 1, state mature

```diff
--- pass_the_hash@current
+++ pass_the_hash@new
@@ -2,7 +2,7 @@
 id: "pass_the_hash-hunting"
 name: "Pass-the-Hash and Ticket Replay"
 class_id: "pass_the_hash"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Pass-the-Hash and Ticket Replay in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -144,3 +144,85 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/pass_the_hash/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id pass_the_hash`
+
+
+## Purpose & Scope
+
+Hunting skill for **Pass-the-Hash and Ticket Replay** (class `pass_the_hash`, surface `ad`, CWE CWE-294, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 21 curated items (21 supported), 7 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+Target access, scope confirmation and credentials as required by the engagement. Record every input in the evidence bundle before testing.
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- NTLM and Kerberos protocols accept a key as the credential rather than a secret the user holds, so a captured NTLM hash or service ticket is itself a replayable authentication artifact and needs no password recovery.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the hash or ticket is rejected by the target because channel binding, signing, or an authentication level requirement is enforced, then replay does not authenticate and the finding collapses to a failed logon.
+  - Sources: <https://attack.mitre.org/techniques/T1550/003/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
+- Pass-the-hash authenticates with a recovered NTLM hash directly as the password, so no plaintext is needed to open a session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the account is disabled, expired, or restricted so that NTLM authentication is refused, which stops the hash from being usable as a credential.
+  - Sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://cwe.mitre.org/data/definitions/294.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
+- The KRBTGT object’s hash allows arbitrary TGTs to be forged.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Forged-TGT checks fail in practice when the KRBTGT password has been rotated since the hash was taken, when the KDC rejects the forged ticket on lifetime, encryption-type or PAC validation, or when network observation shows the service ticket was never issued. A claim that the hash alone yields arbitrary TGTs is refuted by evidence that a ticket constructed with that hash is refused by the KDC.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-powerview> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: The observable that triggers this false positive is a pass-the-hash attempt returning access denied for a local account that is not RID 500, written up as a partial authentication bypass or a weakened hash policy.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (pass_the_hash.fp_rule.rid_not_500_hash_denied_is_correct_protection) states the full boundary.
+  - Sources: <https://redcanary.com/threat-detection-report/techniques/os-credential-dumping/> · <https://www.ired.team/offensive-security/privilege-escalation/pass-the-hash-privilege-escalation-with-invoke-wmiexec.md>
+
+
+## Validation & False-Positive Rejection
+
+- A pass the hash validation verifies hash authentication by comparing a successful authentication response using only the NTLM hash against a cleartext-needed baseline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a recovered hash from a hash that actually authenticates as the user.
+  - Sources: <https://attack.mitre.org/techniques/T1550/002/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-mitigating-pass-the-hash-attacks-in-active-directory/>
+- A pass-the-hash finding requires a successful authentication made with the obtained hash, and recovering the hash alone - by replication or by capture - is not pass-the-hash.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If every attempt to authenticate with the recovered NT hash against any target service fails and the target logs no NTLM authentication for that account from the operator's host, then no hash was used and the pass-the-hash claim is false even though credential recovery is real.
+  - Sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/pass-the-hash-with-machine-accounts.md>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A hash in memory proves pass-the-hash will succeed** — killed by: the authentication attempt with the hash was rejected and the account's protocol did not accept it, so the hash was not usable
+- **LSA access by an administrator proves credential dumping occurred** — killed by: no credential material was extracted and the dump attempt was blocked, so administrator access alone did not dump credentials
+- **Recovering an NT hash from NTDS.dit or LSA secrets is credential access, not pass-the-hash; reuse on another host must be demonstrated.** — killed by: Would be wrong where the extracted hash set is domain-wide and immediately usable against every service, making the dump alone equivalent to full access.
+- **Presence of a dumping tool binary on the host proves pass-the-hash abuse** — killed by: no hash was recovered from memory and the authentication attempt without a password failed, so the tool alone proved no reuse
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-294
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```
