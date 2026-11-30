# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 13 (supported 13), FP rules 4, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 13 (supported 13), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -76,4 +76,4 @@
   - Rule: a Kerberoasting threshold that counts system SPNs or raw response packets is invalid; require a per-client count of unique non-system sname values before calling the fan-out an attack
 
 ---
-Full class document: `domains/network/active-directory/ad_kerberos/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
+Full class document: `domains/network/active-directory/ad_kerberos/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
```

## 2026-10-02 19:37 — 38 diff lines
- items: 14 (supported 11), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 13 items, 13 supported, 4 FP rules, 1 chains
+> evidence: 14 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -26,13 +26,13 @@
 
 ## Techniques (what to change)
 
-- This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions.
+- This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice.
+- This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This will make us more effective as attackers and equip us to give sound recommendations t".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.
+- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 - A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.
@@ -65,6 +65,9 @@
 - An account flagged Do not require Kerberos preauthentication can be turned into a password hash by any domain user, because the AS-REP returned in place of a pre-authentication exchange is encrypted with that user's NTLM hash.
   - **Disproof:** Refuted if preauthentication is enforced for every user in the domain, or if all qualifying accounts hold passwords of high enough entropy that offline cracking fails; the roast still succeeds but yields nothing.
   - Sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
+- Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack them offline without triggering account lockout.
+  - **Disproof:** If the domain enforces AES-only encryption with no RC4 fallback for the service tickets, or every service account has a long random password of full entropy, then the disclosed account list yields no crackable material and the chain terminates.
+  - Sources: <https://capec.mitre.org/data/definitions/191.html> · <https://capec.mitre.org/data/definitions/497.html> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md>
 - Kerberoasting is available to any domain user because the service ticket returned for a service principal name carries a portion encrypted with the service account's NTLM hash, which the attacker cracks offline without ever touching that account's password.
   - **Disproof:** Refuted if every service principal name is mapped to an account whose password is a random value of high entropy, or if the domain has disabled RC4 so tickets are AES-encrypted and offline cracking is impractical.
   - Sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
```

## 2026-10-03 01:46 — 38 diff lines
- items: 15 (supported 12), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 14 items, 11 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -28,19 +28,22 @@
 
 - This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 - This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This will make us more effective as attackers and equip us to give sound recommendations t".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 - SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 - A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.
   - **Disproof:** If enumeration returns no accounts with preauthentication disabled, or an AS-REQ without an encrypted timestamp is rejected with KDC_ERR_PREAUTH_REQUIRED for every account tested, then no AS-REP material exists and the attack has no precondition.
   - Sources: <https://attack.mitre.org/techniques/T1558/004/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
 - A Kerberos service ticket whose SPN is issued to an account with no interactive login (a service principal) is an offline password-cracking oracle when the KDC still protects it with RC4, because the ticket's encrypted part is keyed on the account password hash.
   - **Disproof:** If the KDC refuses to issue service tickets to requesting users' RC4 (etype 23 is globally disabled), or every crackable ticket offline fails to recover the account password, then this class is not exploitable in this environment and the finding is a false positive.
-  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://cwe.mitre.org/data/definitions/294.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
+- Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.
+  - **Disproof:** Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
 - Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.
   - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
   - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
```

## 2026-10-04 00:43 — 111 diff lines
- items: 15 (supported 12), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -20,58 +20,58 @@
 
 ## Recon signals (where to look)
 
-- A single host receiving TGS-REP responses for numerous unique SPNs inside a short window is an early observable for Kerberoasting but is identical to legitimate service-ticket traffic.
+- A single host receiving TGS-REP responses for numerous unique SPNs inside a short window is an early observable for Kerberoasting but is identical to legitimate service-ticket traffic.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the unique SPNs in the window resolve to a single known management or monitoring principal that is documented to service that SPN set on a schedule, then the fan-out is the agent's normal behaviour and the Kerberoasting hypothesis for that host is invalidated.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 
 ## Techniques (what to change)
 
-- This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions. _(unverified)_
+- A Kerberos service ticket whose SPN is issued to an account with no interactive login (a service principal) is an offline password-cracking oracle when the KDC still protects it with RC4, because the ticket's encrypted part is keyed on the account password hash.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the KDC refuses to issue service tickets to requesting users' RC4 (etype 23 is globally disabled), or every crackable ticket offline fails to recover the account password, then this class is not exploitable in this environment and the finding is a false positive.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
+- A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If enumeration returns no accounts with preauthentication disabled, or an AS-REQ without an encrypted timestamp is rejected with KDC_ERR_PREAUTH_REQUIRED for every account tested, then no AS-REP material exists and the attack has no precondition.
+  - Sources: <https://attack.mitre.org/techniques/T1558/004/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- An AD account with a service principal name set is requestable by any authenticated domain principal, and the returned ticket is encrypted with the account's own long-term key, so the SPN inventory is the precondition that makes offline key recovery a single request away.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the domain enforces AES-only service tickets and the SPNs are all AES with long keys, or if no low-privilege principal holds a TGT at all, the request fails or the returned ticket is not crackable with the assumed key material, and the technique has no entry point.
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
+- Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
+- Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
+  - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
+- This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations".
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice. _(unverified)_
+- This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This will make us more effective as attackers and equip us to give sound recommendations t".
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- A domain account configured with 'do not require Kerberos preauthentication' will return an AS-REP containing ticket-granting data to an unauthenticated AS-REQ, turning the authentication service into an offline password-cracking oracle for that account.
-  - **Disproof:** If enumeration returns no accounts with preauthentication disabled, or an AS-REQ without an encrypted timestamp is rejected with KDC_ERR_PREAUTH_REQUIRED for every account tested, then no AS-REP material exists and the attack has no precondition.
-  - Sources: <https://attack.mitre.org/techniques/T1558/004/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- A Kerberos service ticket whose SPN is issued to an account with no interactive login (a service principal) is an offline password-cracking oracle when the KDC still protects it with RC4, because the ticket's encrypted part is keyed on the account password hash.
-  - **Disproof:** If the KDC refuses to issue service tickets to requesting users' RC4 (etype 23 is globally disabled), or every crackable ticket offline fails to recover the account password, then this class is not exploitable in this environment and the finding is a false positive.
-  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
-- Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.
-  - **Disproof:** Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
-- Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.
-  - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
-  - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- An AD account with a service principal name set is requestable by any authenticated domain principal, and the returned ticket is encrypted with the account's own long-term key, so the SPN inventory is the precondition that makes offline key recovery a single request away.
-  - **Disproof:** If the domain enforces AES-only service tickets and the SPNs are all AES with long keys, or if no low-privilege principal holds a TGT at all, the request fails or the returned ticket is not crackable with the assumed key material, and the technique has no entry point.
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
 
 ## False-positive rules (when to reject it)
 
-- Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.
+- A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
+- Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.  _(merged 1 duplicate row(s))_
   - **Disproof:** If a per-client unique-SPN count computed with system SPNs excluded stays below threshold across the estate's normal traffic for a full business cycle, then the threshold was being inflated by system SPNs and the flagged alerts were false positives.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
-- A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.
-  - **Disproof:** Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
-- The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.
+- The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
 
 ## Chaining opportunities
 
-- An account flagged Do not require Kerberos preauthentication can be turned into a password hash by any domain user, because the AS-REP returned in place of a pre-authentication exchange is encrypted with that user's NTLM hash.
+- An account flagged Do not require Kerberos preauthentication can be turned into a password hash by any domain user, because the AS-REP returned in place of a pre-authentication exchange is encrypted with that user's NTLM hash.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if preauthentication is enforced for every user in the domain, or if all qualifying accounts hold passwords of high enough entropy that offline cracking fails; the roast still succeeds but yields nothing.
   - Sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
-- Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack them offline without triggering account lockout.
+- Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack them offline without triggering account lockout.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain enforces AES-only encryption with no RC4 fallback for the service tickets, or every service account has a long random password of full entropy, then the disclosed account list yields no crackable material and the chain terminates.
   - Sources: <https://capec.mitre.org/data/definitions/191.html> · <https://capec.mitre.org/data/definitions/497.html> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md>
-- Kerberoasting is available to any domain user because the service ticket returned for a service principal name carries a portion encrypted with the service account's NTLM hash, which the attacker cracks offline without ever touching that account's password.
+- Kerberoasting is available to any domain user because the service ticket returned for a service principal name carries a portion encrypted with the service account's NTLM hash, which the attacker cracks offline without ever touching that account's password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if every service principal name is mapped to an account whose password is a random value of high entropy, or if the domain has disabled RC4 so tickets are AES-encrypted and offline cracking is impractical.
   - Sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
 
@@ -81,5 +81,20 @@
   - Killed by: the excess was entirely system SPNs, which exist in nearly every corporate environment regardless of adversary activity; the corrected unique non-system SPN count sat below threshold across a full business cycle
   - Rule: a Kerberoasting threshold that counts system SPNs or raw response packets is invalid; require a per-client count of unique non-system sname values before calling the fan-out an attack
 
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
 Full class document: `domains/network/active-directory/ad_kerberos/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
```

## 2026-10-04 00:50 — 14 diff lines
- items: 15 (supported 12), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -84,10 +84,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Request a ticket for the target SPN and compare the encryption type and roasting viability against the domain baseline.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 15 (supported 12), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -95,6 +95,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/ad_kerberos/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-28 14:45 — 24 diff lines
- items: 13 (supported 12), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 15 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 13 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -44,12 +44,6 @@
 - SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
   - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations of services and permissions.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This exposes enterprises to vulnerabilities and exploitation from simple misconfigurations".
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
-- This will make us more effective as attackers and equip us to give sound recommendations to our clients on the major issues within their environment, as well as clear and actionable remediation advice.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This will make us more effective as attackers and equip us to give sound recommendations t".
-  - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-28 17:55 — 21 diff lines
- items: 12 (supported 12), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 13 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 12 items, 12 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -41,9 +41,6 @@
 - Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.  _(merged 1 duplicate row(s))_
   - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
   - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-28 18:01 — 27 diff lines
- items: 14 (supported 14), FP rules 4, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 12 items, 12 supported, 4 FP rules, 1 chains
+> evidence: 14 items, 14 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -41,6 +41,15 @@
 - Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.  _(merged 1 duplicate row(s))_
   - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
   - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+## Tests
+
+- AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the account requires preauthentication, the KDC does not return a crackable AS-REP blob, so a failed AS-REQ is not evidence. An AS-REP is not a cracked password until the key is recovered.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat>
+- Kerberoasting requires an authenticated domain account to request a service ticket and a target service account with a registered SPN; the returned ticket is encrypted with the service account's key and can be cracked offline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the target account has no SPN, or the ticket uses an encryption type that is not crackable within the engagement's budget, the request is not evidence of a recoverable credential. A service ticket is not a cracked password until the key is recovered.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-31 06:41 — 33 diff lines
- items: 14 (supported 11), FP rules 3, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 14 items, 14 supported, 4 FP rules, 1 chains
+> evidence: 14 items, 11 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -44,10 +44,10 @@
 
 ## Tests
 
-- AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.  _(merged 1 duplicate row(s))_
+- AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the account requires preauthentication, the KDC does not return a crackable AS-REP blob, so a failed AS-REQ is not evidence. An AS-REP is not a cracked password until the key is recovered.
   - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat>
-- Kerberoasting requires an authenticated domain account to request a service ticket and a target service account with a registered SPN; the returned ticket is encrypted with the service account's key and can be cracked offline.  _(merged 1 duplicate row(s))_
+- Kerberoasting requires an authenticated domain account to request a service ticket and a target service account with a registered SPN; the returned ticket is encrypted with the service account's key and can be cracked offline.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the target account has no SPN, or the ticket uses an encryption type that is not crackable within the engagement's budget, the request is not evidence of a recoverable credential. A service ticket is not a cracked password until the key is recovered.
   - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
 
@@ -56,7 +56,7 @@
 - A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
-- Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.  _(merged 1 duplicate row(s))_
+- Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If a per-client unique-SPN count computed with system SPNs excluded stays below threshold across the estate's normal traffic for a full business cycle, then the threshold was being inflated by system SPNs and the flagged alerts were false positives.
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 - The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 11 diff lines
- items: 14 (supported 11), FP rules 3, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -94,7 +94,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/ad_kerberos/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
+Full class document: `skills/network/active-directory/ad_kerberos/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_kerberos`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 14 (supported 11), FP rules 3, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -5,7 +5,8 @@
 
 # Kerberos Authentication Weaknesses — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 24 diff lines
- items: 15 (supported 12), FP rules 3, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 14 items, 11 supported, 3 FP rules, 1 chains
+> evidence: 15 items, 12 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -42,6 +42,12 @@
 - Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.  _(merged 1 duplicate row(s))_
   - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
   - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
+## Tests
+
+- A Kerberos test verifies kerberoasting by comparing a TGS service ticket response for an SPN against a baseline SPN with no service account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates SPN enumeration from an actually crackable Kerberos service ticket.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 00:46 — 24 diff lines
- items: 15 (supported 12), FP rules 5, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 15 items, 12 supported, 3 FP rules, 1 chains
+> evidence: 15 items, 12 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -75,6 +75,12 @@
 - **Host is Kerberoasting: one client requested TGS tickets for many SPNs in a short window**
   - Killed by: the excess was entirely system SPNs, which exist in nearly every corporate environment regardless of adversary activity; the corrected unique non-system SPN count sat below threshold across a full business cycle
   - Rule: a Kerberoasting threshold that counts system SPNs or raw response packets is invalid; require a per-client count of unique non-system sname values before calling the fan-out an attack
+- **Kerberos tickets on the network prove Kerberos relay is possible**
+  - Killed by: the target rejected relayed tickets and required fresh authentication, so the presence of tickets did not make relay possible
+  - Rule: Kerberos traffic is not relayability; require a target that actually accepts relayed tickets before reporting Kerberos relay
+- **A service with a SPN proves Kerberoasting will succeed**
+  - Killed by: the service ticket was rejected for offline cracking policy and the account used a long random password, so no usable ticket was obtained
+  - Rule: a service principal name is not a crackable ticket; require a ticket to actually be obtained and shown crackable before reporting Kerberoasting
 
 
 ## Hunt procedure
```

## 2026-11-04 01:03 — 27 diff lines
- items: 17 (supported 14), FP rules 5, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 15 items, 12 supported, 5 FP rules, 1 chains
+> evidence: 17 items, 14 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -58,6 +58,15 @@
   - **Disproof:** Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
 
+## Variants
+
+- A Kerberos variant forges a golden ticket from the krbtgt account, so a forged Kerberos ticket grants access as any user in the realm without the user's password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the forged ticket is rejected and only the KDC-issued baseline is accepted, showing forged tickets do not verify.
+  - Sources: <https://attack.mitre.org/techniques/T1558/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- A Kerberos variant requests service tickets for accounts with service principal names, so a Kerberos ticket for a service account can be cracked offline to recover its password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no service ticket is issued for the SPN account or the ticket cannot be cracked, matching the baseline, showing Kerberoasting does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1558/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+
 ## Chaining opportunities
 
 - An account flagged Do not require Kerberos preauthentication can be turned into a password hash by any domain user, because the AS-REP returned in place of a pre-authentication exchange is encrypted with that user's NTLM hash.  _(merged 1 duplicate row(s))_
```

## 2026-11-04 02:57 — 68 diff lines
- items: 25 (supported 22), FP rules 7, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 17 items, 14 supported, 5 FP rules, 1 chains
+> evidence: 25 items, 22 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -45,9 +45,24 @@
 
 ## Tests
 
+- A Kerberos test verifies SPN host uniqueness by comparing service ticket responses across running instances against a baseline of a single registered instance.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same service principal name uniqueness per host and per instance and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
+- A Kerberos test verifies SPN registration on a service account by comparing a service ticket request against a baseline service that was never registered.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same SPN registration on the sign-in account and ticket composition and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names>
+- A Kerberos test verifies a TGS service ticket request for an SPN by comparing the ticket response against a baseline account with no service principal name.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same TGS ticket issuance depends on SPN registration and ticket caching and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
 - A Kerberos test verifies kerberoasting by comparing a TGS service ticket response for an SPN against a baseline SPN with no service account.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates SPN enumeration from an actually crackable Kerberos service ticket.
   - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview>
+- A Kerberos test verifies offline cracking of an encrypted TGS ticket by comparing a cracked service ticket against a baseline ticket issued for a strong password account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same encryption of the service ticket with the service password hash and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
+- A Kerberos test verifies ticket cache reuse by comparing a service ticket request made with a cached ticket granting ticket against a baseline without the ticket.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request shows the same ticket granting ticket caching and ticket expiry behavior and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
 
 ## False-positive rules (when to reject it)
 
@@ -63,9 +78,18 @@
 - A Kerberos variant forges a golden ticket from the krbtgt account, so a forged Kerberos ticket grants access as any user in the realm without the user's password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the forged ticket is rejected and only the KDC-issued baseline is accepted, showing forged tickets do not verify.
   - Sources: <https://attack.mitre.org/techniques/T1558/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- A Kerberos variant forges a ticket granting ticket from the KRBTGT hash and presents the forged ticket to obtain service tickets without the password.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
+- A Kerberos variant requests a service ticket for an SPN it does not own and uses the encrypted ticket to recover the service password offline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
 - A Kerberos variant requests service tickets for accounts with service principal names, so a Kerberos ticket for a service account can be cracked offline to recover its password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so no service ticket is issued for the SPN account or the ticket cannot be cracked, matching the baseline, showing Kerberoasting does not apply.
   - Sources: <https://attack.mitre.org/techniques/T1558/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
+- A Kerberos variant roasts AS-REP without preauthentication by requesting a ticket granting ticket for an account with preauthentication disabled and cracking the response offline.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline request for an account without the target service principal name produces the same ticket outcome as the target request, leaving nothing to compare between accounts. That separates a real Kerberos ticket weakness from ordinary service ticket issuance.
+  - Sources: <https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
 
 ## Chaining opportunities
 
@@ -90,6 +114,12 @@
 - **A service with a SPN proves Kerberoasting will succeed**
   - Killed by: the service ticket was rejected for offline cracking policy and the account used a long random password, so no usable ticket was obtained
   - Rule: a service principal name is not a crackable ticket; require a ticket to actually be obtained and shown crackable before reporting Kerberoasting
+- **A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.**
+  - Killed by: Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
+  - Rule: A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.
+- **The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.**
+  - Killed by: Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
+  - Rule: The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.
 
 
 ## Hunt procedure
```

## 2026-11-05 02:06 — 11 diff lines
- items: 23 (supported 22), FP rules 7, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 25 items, 22 supported, 7 FP rules, 1 chains
+> evidence: 23 items, 22 supported, 7 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
```

## 2026-11-05 14:14 — 21 diff lines
- items: 23 (supported 23), FP rules 8, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 23 items, 22 supported, 7 FP rules, 1 chains
+> evidence: 23 items, 23 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -69,6 +69,9 @@
 - A single Kerberos 4769 service-ticket event is not evidence of Kerberoasting unless it also shows RC4 request, a user account and a burst pattern.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong if a domain is hardened so that every 4769 originates from machine accounts using AES, since then the account-name signal alone carries no information.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
+- Counting system SPNs toward a unique-SPN Kerberoasting threshold produces a false positive, because system SPNs exist in nearly every corporate environment and are irrelevant to the attack.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If a per-client unique-SPN count computed with system SPNs excluded stays below threshold across the estate's normal traffic for a full business cycle, then the threshold was being inflated by system SPNs and the flagged alerts were false positives.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
 - The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
```

## 2026-11-05 15:22 — 60 diff lines
- items: 28 (supported 28), FP rules 8, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-287 · OWASP —
-> evidence: 23 items, 23 supported, 8 FP rules, 1 chains
+> evidence: 28 items, 28 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 Kerberos issues tickets that can be requested offline and cracked, or forged outright when the relevant key material is reachable.
@@ -36,9 +36,15 @@
 - An AD account with a service principal name set is requestable by any authenticated domain principal, and the returned ticket is encrypted with the account's own long-term key, so the SPN inventory is the precondition that makes offline key recovery a single request away.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the domain enforces AES-only service tickets and the SPNs are all AES with long keys, or if no low-privilege principal holds a TGT at all, the request fails or the returned ticket is not crackable with the assumed key material, and the technique has no entry point.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview> · <https://www.tenable.com/blog/service-accounts-in-active-directory-these-og-nhis-could-be-your-weakest-link>
+- In June 2022 I found an interesting issue number 2310 with the handling of RC4 encryption that allowed you to authenticate as another user if you could either interpose on the Kerberos network traffic to and from the KDC or directly if the user was configured to disable typical pre-authentication requirements.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the KDC negotiates AES instead of RC4 and rejects the downgraded encryption type, or when network capture shows the AS-REQ/REP exchange completes with AES keys only. Settle it by capturing Kerberos traffic and checking the encryption types on the TKT; if no RC4 downgrade occurs and authentication as another user fails despite interposition, the RC4 issue is not present.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
 - Kerberoasting targets service tickets for accounts with a pre-authentication setting that permits it, and the returned ticket is cracked offline for the account password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when no account has a non-empty SPN or the accounts that do are configured not to require pre-authentication, in which case no roastable ticket is obtainable.
   - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/13.%20Active%20Directory%20Enumeration%20%26%20Attacks.md>
+- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when Kerberos messages are shown not to authenticate users or provide service access, for example when the KDC does not issue TGT/TGS tickets and services do not accept Kerberos credentials. Settle it by observing a Kerberos AS-REQ/TGS-REQ exchange and the service ticket presentation; if no ticket is issued or accepted, the described behaviour does not occur.
+  - Sources: <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/> · <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/> · <https://hackertarget.com/ssh-examples-tunnels/>
 - Possession of the KRBTGT account password hash is sufficient to forge arbitrary Kerberos ticket-granting tickets for any principal in the forest, because KRBTGT is the key that signs and encrypts every TGT in that domain.  _(merged 1 duplicate row(s))_
   - **Disproof:** If KRBTGT cannot be dumped (credential protection intact, PAW/Protected Users enforced) or a ticket minted from the hash is rejected by a domain controller, then no forged TGT is usable and the class does not apply here.
   - Sources: <https://attack.mitre.org/techniques/T1558/001/> · <https://www.rfc-editor.org/rfc/rfc4120.html>
@@ -63,6 +69,9 @@
 - A Kerberos test verifies ticket cache reuse by comparing a service ticket request made with a cached ticket granting ticket against a baseline without the ticket.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline request shows the same ticket granting ticket caching and ticket expiry behavior and the probe response carries no ticket material to compare, or the comparison is identical across accounts. That separates a genuine Kerberos ticket weakness from ordinary service ticket issuance.
   - Sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/>
+- AS-REP roasting requires a target account that does not require Kerberos preauthentication; the KDC returns data encrypted with the user's key before verifying the client knows that key, allowing offline cracking without an account on the KDC.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the account requires preauthentication, the KDC does not return a crackable AS-REP blob, so a failed AS-REQ is not evidence. An AS-REP is not a cracked password until the key is recovered.
+  - Sources: <https://googleprojectzero.blogspot.com/2022/10/> · <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/as-rep-roasting-using-rubeus-and-hashcat>
 
 ## False-positive rules (when to reject it)
 
@@ -75,6 +84,12 @@
 - The number of accounts with an SPN is not itself a Kerberoasting finding; the finding needs a cracked or reusable ticket to survive.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong for a domain whose service accounts all carry short dictionary passwords, where ticket extraction alone is already sufficient for compromise.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-combating-kerberoasting-in-active-directory/> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: Disclosed SPN-bearing account names from directory enumeration are the direct input to kerberoasting, because it allows any domain user to request TGS tickets encrypted with the NTLM hash of those accounts' plaintext passwords and crack...  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (info_disclosure.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://capec.mitre.org/data/definitions/118.html> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast> · <https://checkmarx.com/blog/api-security-exposed-api-endpoint-leaks-over-11-million-telco-customers-data/>
 
 ## Variants
 
@@ -105,6 +120,9 @@
 - Kerberoasting is available to any domain user because the service ticket returned for a service principal name carries a portion encrypted with the service account's NTLM hash, which the attacker cracks offline without ever touching that account's password.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if every service principal name is mapped to an account whose password is a random value of high entropy, or if the domain has disabled RC4 so tickets are AES-encrypted and offline cracking is impractical.
   - Sources: <https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting.md> · <https://www.zscaler.com/blogs/product-insights/active-directory-kerberoasting-deception-detection>
+- When a write-capable principal can set msDS-AllowedToDelegateTo on a host or service account, the attacker can request a service ticket for any principal to the listed SPN and present it to that resource, so the delegated hop ends in code execution as SYSTEM on the resource server rather than as the original low-privilege identity.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A KDC that refuses the s4u TGS-REQ for a target outside the delegating account's own SPN list, or a resource service that rejects a ticket without EPA/channel binding, breaks this segment; so does a directory where no principal other than domain admins can write msDS-AllowedToDelegateTo.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4120.html> · <https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview> · <https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/>
 
 ## Rejected before you report
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 28 (supported 28), FP rules 8, chains 1, state mature

```diff
--- ad_kerberos@current
+++ ad_kerberos@new
@@ -1,6 +1,8 @@
 ---
 name: ad_kerberos-hunting
 description: Use when hunting Kerberos Authentication Weaknesses in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
