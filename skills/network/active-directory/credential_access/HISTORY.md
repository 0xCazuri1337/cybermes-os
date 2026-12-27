# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 28 (supported 28), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 121 diff lines
- items: 28 (supported 28), FP rules 6, chains 1, state mature

```diff
--- credential_access@current
+++ credential_access@new
@@ -2,7 +2,7 @@
 id: "credential_access-hunting"
 name: "Windows Credential Access"
 class_id: "credential_access"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting Windows Credential Access in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -165,3 +165,109 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/active-directory/credential_access/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id credential_access`
+
+
+## Purpose & Scope
+
+Hunting skill for **Windows Credential Access** (class `credential_access`, surface `ad`, CWE CWE-522, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 28 curated items (28 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+- Access to DPAPI and other credential stores by non-standard processes is the signal of credential access, because ordinary applications rarely read those stores.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every credential store access belongs to a documented application with a normal pattern; then the signal is ordinary use, not credential access.
+  - Sources: <https://attack.mitre.org/techniques/T1555/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
+- An inbound NetNTLMv2 hash arriving shortly after files were written to a network share is an early observable for coerced authentication, not proof that the hash was relayed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no authentication event follows the capture that uses the captured hash as NTLM credentials against any target service, and the captured user is shown browsing the share normally, then no credential access occurred and the capture remains an unenacted collection artefact.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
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
+- After logon the system stores credential materials in LSASS process memory, so dumping LSASS memory recovers those credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if LSASS memory contains no credential material for any logged-on user, for example with Credential Guard in place; then dumping LSASS recovers nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
+- Also modern versions of Windows Server will try to block this attack by forcing the use of AES keys which are derived from the service user's password over RC4 even if the attacker only requested RC4 support.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Also modern versions of Windows Server will try to block this attack by forcing ”) does not occur under a test that isolates that control.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+- Cached domain credentials in MSCache can be dumped to recover domain account hashes from a workstation that has logged the user on.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the workstation was never domain-joined or holds no cached domain credentials; then MSCache dumping recovers nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1003/005/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
+- Enumerating the SAM database requires SYSTEM level access, so SAM credential dumping is gated by that privilege.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if SAM enumeration succeeds without SYSTEM access or SYSTEM access still yields no SAM contents; then the stated gate does not govern the dump.
+  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
+- LSA secrets in the SECURITY registry policy keys hold machine and service account secrets, so dumping those registry keys recovers credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the SECURITY policy keys are empty or unreadable even with SYSTEM access; then no LSA secrets are recoverable from them.
+  - Sources: <https://attack.mitre.org/techniques/T1003/004/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
+- Password stores including LSASS, DPAPI and Windows Credential Manager are monitored for suspicious access, because credential access targets those stores.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if none of the password stores hold saved credentials on the host; then store access alone recovers nothing and no credential access is proven.
+  - Sources: <https://attack.mitre.org/techniques/T1555/> · <https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/>
+- The NTDS file containing Active Directory password hashes sits at a known path on domain controllers, so locating it is the first step of NTDS credential dumping.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if no NTDS file or backup containing directory hashes exists on the reachable hosts; then there is no NTDS database to dump.
+  - Sources: <https://attack.mitre.org/techniques/T1003/003/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
+- The current version (v5) was described in RFC1510 back in 1993, although it was updated in RFC4120 in 2005. As Kerberos' core security concept is using encryption to prove knowledge of a user's credentials the design allows for negotiating the encryption and checksum algorithms that the client and server will use.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The current version (v5) was described in RFC1510 back in 1993, although it was ”) does not occur under a test that isolates that control.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
+- The directory replication request right (DCSync) lets a principal pull password hashes including KRBTGT from a domain controller without ever touching the NTDS.dit file, so a single misconfigured principal yields the whole domain's credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no non-Domain-Admin principal holds the three replication rights, and a replication request from a standard account is denied, then no DCSync path exists and the finding is a false positive.
+  - Sources: <https://attack.mitre.org/techniques/T1003/006/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+- This prevents an attacker using Kerberos as an encryption oracle and reusing existing encrypted data in unrelated parts of the protocol.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This prevents an attacker using Kerberos as an encryption oracle and reusing exi”) does not occur under a test that isolates that control.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://googleprojectzero.blogspot.com/2022/10/>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+Capture request/response pairs, payloads, timestamps and response hashes for every probe. Store them as evidence rows linked to the finding; an unrecorded observation is not evidence.
+
+
+## Validation & False-Positive Rejection
+
+- A SAM validation requires SYSTEM level access to be demonstrated before SAM dumping is claimed, because enumeration without it is not a credential dump.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if a non-SYSTEM caller enumerates SAM equally well; then SYSTEM is not the gate and the validation premise is false.
+  - Sources: <https://attack.mitre.org/techniques/T1003/002/> · <https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>
+- An LSASS validation confirms whether LSASS runs as a protected process before a dumping claim, because protected LSASS changes what memory access can recover.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if LSASS does not run as a protected process and the probe recovers the same material as on the unprotected baseline; then protection made no difference and the validation adds nothing.
+  - Sources: <https://attack.mitre.org/techniques/T1003/001/> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **Access to LSASS by an administrator proves credentials were dumped** — killed by: no credential material was extracted and the attempt was blocked, so administrator access alone did not dump credentials
+- **A credential file on disk proves credential theft** — killed by: the file contained expired and revoked credentials that no longer authenticated, so no usable credential was present
+- **Security log showing LSA access by a monitoring agent proves credential dumping** — killed by: the accessing process was the signed monitoring agent and no credential material was extracted, so access alone did not dump credentials
+- **DPAPI unprotect succeeding on the host that owns the keys proves credential theft** — killed by: unprotect failed with the foreign machine key and succeeded only with the owning host key, so cross-host theft did not occur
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
+- CWE: CWE-522
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
... (truncated)
```
