# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 20 (supported 20), FP rules 4, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 20 (supported 20), FP rules 4, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -91,4 +91,4 @@
   - Rule: an ACL edge is a capability finding, not an exploitation finding; report incident language only for a hop with independent execution evidence, and otherwise severity-track it as a latent misconfiguration
 
 ---
-Full class document: `domains/network/active-directory/ad_acl_abuse/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_acl_abuse`
+Full class document: `domains/network/active-directory/ad_acl_abuse/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_acl_abuse`
```

## 2026-10-02 19:37 — 80 diff lines
- items: 20 (supported 4), FP rules 4, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 20 items, 20 supported, 4 FP rules, 1 chains
+> evidence: 20 items, 4 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -20,52 +20,52 @@
 
 ## Techniques (what to change)
 
-- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.
+- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Attackers and defenders commonly have difficulty discovering or auditing all the accesses ".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
-- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.
+- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Attackers and defenders commonly have difficulty discovering or auditing all the accesses ".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
-- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.
+- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.
+- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities.
+- While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and dat".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
-- We will cover how to identify, exploit, and prevent each of them through various methods.
+- We will cover how to identify, exploit, and prevent each of them through various methods. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects.
+- This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.
+- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
-- We will cover how to identify, exploit, and prevent each of these injection attacks.
+- We will cover how to identify, exploit, and prevent each of these injection attacks. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these injection attacks.".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.
+- Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
-- We will discuss how to identify, exploit, and prevent each vulnerability.
+- We will discuss how to identify, exploit, and prevent each vulnerability. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent each vulnerability.".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- We will discuss how to identify, exploit, and prevent TLS attacks.
+- We will discuss how to identify, exploit, and prevent TLS attacks. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- We will cover how to identify, exploit, and prevent each of these vulnerabilities.
+- We will cover how to identify, exploit, and prevent each of these vulnerabilities. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
-- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.
+- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.
+- An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
-- Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.
+- Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".
   - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 - An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.
```

## 2026-10-03 01:46 — 86 diff lines
- items: 20 (supported 3), FP rules 3, chains 1, state researching
- still missing: supported_items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 20 items, 4 supported, 4 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 20 items, 3 supported, 3 FP rules, 1 chains
+> maturity: **researching** — missing: supported_items
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
 
@@ -25,58 +25,55 @@
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
 - Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Attackers and defenders commonly have difficulty discovering or auditing all the accesses ".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
 - SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
 - While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and dat".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 - We will cover how to identify, exploit, and prevent each of them through various methods. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
 - We will cover how to identify, exploit, and prevent each of these injection attacks. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these injection attacks.".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/>
 - We will discuss how to identify, exploit, and prevent each vulnerability. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent each vulnerability.".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
 - We will discuss how to identify, exploit, and prevent TLS attacks. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
 - We will cover how to identify, exploit, and prevent each of these vulnerabilities. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/>
 - Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 - An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.
   - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
 
 ## False-positive rules (when to reject it)
 
-- A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.
+- A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed. _(unverified)_
   - **Disproof:** If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.
-  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 - Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.
   - **Disproof:** Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
```

## 2026-10-04 00:43 — 130 diff lines
- items: 20 (supported 3), FP rules 3, chains 1, state researching
- still missing: supported_items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -20,66 +20,63 @@
 
 ## Techniques (what to change)
 
-- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Attackers and defenders commonly have difficulty discovering or auditing all the accesses ".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound>
-- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist. _(unverified)_
+- An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".
+  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
+- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 2 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Attackers and defenders commonly have difficulty discovering or auditing all the accesses ".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols. _(unverified)_
+- Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/>
+- Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".
+- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and dat".
-- We will cover how to identify, exploit, and prevent each of them through various methods. _(unverified)_
+- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
+- This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".
+  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- We will cover how to identify, exploit, and prevent each of them through various methods.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".
   - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".
-  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
-- We will cover how to identify, exploit, and prevent each of these injection attacks. _(unverified)_
+- We will cover how to identify, exploit, and prevent each of these injection attacks.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these injection attacks.".
   - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
+- We will cover how to identify, exploit, and prevent each of these vulnerabilities.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".
   - Sources: <https://attack.mitre.org/techniques/T1222/001/>
-- We will discuss how to identify, exploit, and prevent each vulnerability. _(unverified)_
+- We will discuss how to identify, exploit, and prevent TLS attacks.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
+- We will discuss how to identify, exploit, and prevent each vulnerability.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent each vulnerability.".
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- We will discuss how to identify, exploit, and prevent TLS attacks. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- We will cover how to identify, exploit, and prevent each of these vulnerabilities. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/>
-- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".
-  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".
-- An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.
-  - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
+- While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and dat".
 
 ## False-positive rules (when to reject it)
 
-- A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed. _(unverified)_
+- A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.
-- Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.
+- A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
+  - Sources: <https://www.thehacker.recipes/ad/movement/dacl/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
-- A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.
-  - **Disproof:** Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
-  - Sources: <https://www.thehacker.recipes/ad/movement/dacl/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 
 ## Rejected before you report
 
@@ -87,5 +84,20 @@
   - Killed by: no execution evidence existed for any hop; the edges record what the ACL permits, and in the real incident the route taken was left unresolved because the needed telemetry was never collected
   - Rule: an ACL edge is a capability finding, not an exploitation finding; report incident language only for a hop with independent execution evidence, and otherwise severity-track it as a latent misconfiguration
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
... (truncated)
```

## 2026-10-04 00:50 — 14 diff lines
- items: 20 (supported 3), FP rules 3, chains 1, state researching
- still missing: supported_items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -87,10 +87,7 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Enumerate the ACL on the target object and test only the specific write principal it grants.
 
 ### What counts as proof
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 20 (supported 3), FP rules 3, chains 1, state researching
- still missing: supported_items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -98,6 +98,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/network/active-directory/ad_acl_abuse/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_acl_abuse`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 21:29 — 35 diff lines
- items: 20 (supported 6), FP rules 3, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 20 items, 3 supported, 3 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 20 items, 6 supported, 3 FP rules, 1 chains
+> maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
 
@@ -26,8 +26,8 @@
 - An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
-- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Attackers and defenders commonly have difficulty discovering or auditing all the accesses ".
+- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
@@ -43,8 +43,8 @@
 - The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "These flaws enable attackers to upload malicious files, execute arbitrary commands on the ".
+- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“These flaws enable attackers to upload malicious files, execute arbitrary comman”) does not occur under a test that isolates that control.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
 - This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".
```

## 2026-10-28 14:45 — 67 diff lines
- items: 5 (supported 4), FP rules 3, chains 1, state researching
- still missing: items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 20 items, 6 supported, 3 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 5 items, 4 supported, 3 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
 
@@ -20,52 +20,12 @@
 
 ## Techniques (what to change)
 
-- An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the target's browser and result in complete web application compromise if chained together with other vulnerabilities.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "An XSS vulnerability may allow an attacker to execute arbitrary JavaScript code within the".
-  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
 - An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
-- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 2 duplicate row(s))_
+- Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- Buffer overflows are common vulnerabilities in software applications that can be exploited to achieve remote code execution (RCE) or perform a Denial-of-Service (DoS) attack.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Buffer overflows are common vulnerabilities in software applications that can be exploited".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/>
-- Command injection vulnerabilities can be leveraged to compromise a hosting server and its entire network.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Command injection vulnerabilities can be leveraged to compromise a hosting server and its ".
-- Kerberos is an authentication protocol that allows users to authenticate and access services on a potentially insecure network.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Kerberos is an authentication protocol that allows users to authenticate and access servic".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- SQL injection is a code injection technique used to take advantage of coding vulnerabilities and inject SQL queries via an application to bypass authentication, retrieve data from the back-end database, or achieve code execution on the underlying server.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "SQL injection is a code injection technique used to take advantage of coding vulnerabiliti".
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enumeration, attacks, and post-exploitation that can be leveraged against most any domain using multiple network protocols.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The CrackMapExec tool, known as a "Swiss Army Knife" for testing networks, facilitates enu".
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- These flaws enable attackers to upload malicious files, execute arbitrary commands on the back-end server, and even take control over the entire server and all web applications hosted on it and potentially gain access to sensitive data or cause a service disruption.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“These flaws enable attackers to upload malicious files, execute arbitrary comman”) does not occur under a test that isolates that control.
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
-- This module covers the most common attacks and vulnerabilities that can affect web application sessions, such as Session Hijacking, Session Fixation, Cross-Site Request Forgery, Cross-Site Scripting, and Open Redirects.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This module covers the most common attacks and vulnerabilities that can affect web applica".
-  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- We will cover how to identify, exploit, and prevent each of them through various methods.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of them through various methods.".
-  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- We will cover how to identify, exploit, and prevent each of these injection attacks.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these injection attacks.".
-  - Sources: <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
-- We will cover how to identify, exploit, and prevent each of these vulnerabilities.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will cover how to identify, exploit, and prevent each of these vulnerabilities.".
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/>
-- We will discuss how to identify, exploit, and prevent TLS attacks.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent TLS attacks.".
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- We will discuss how to identify, exploit, and prevent each vulnerability.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "We will discuss how to identify, exploit, and prevent each vulnerability.".
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/>
-- While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and data exfiltration, HTML injection in PDF generation libraries can lead to Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), and other common web vulnerabilities.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "While XPath and LDAP injection vulnerabilities can lead to authentication bypasses and dat".
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-29 14:12 — 11 diff lines
- items: 5 (supported 4), FP rules 3, chains 1, state researching
- still missing: items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -25,7 +25,7 @@
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
 - Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.
-  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-10-29 14:28 — 39 diff lines
- items: 10 (supported 5), FP rules 3, chains 1, state researching
- still missing: items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 5 items, 4 supported, 3 FP rules, 1 chains
+> evidence: 10 items, 5 supported, 3 FP rules, 1 chains
 > maturity: **researching** — missing: items
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -20,12 +20,27 @@
 
 ## Techniques (what to change)
 
+- A principal holding both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain object can perform DCSync to dump all domain hashes including krbtgt.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** Either replication right is missing, or the principal is not in a position to invoke DRS replication against a DC.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
 - An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
 - Attackers and defenders commonly have difficulty discovering or auditing all the accesses of a user or how these accesses are interconnected to give privileges to a user that are not supposed to exist.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers and defenders commonly have difficulty discovering or auditing all the”) does not occur under a test that isolates that control.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
+- GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- GenericAll over a user object lets an attacker reset the password, set an SPN for targeted Kerberoasting, or write msDS-KeyCredentialLink for shadow credentials, gaining control of that account.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** No write access exists on the user object, or the target is a protected admin (AdminSDHolder resets the ACL every 60 minutes).
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- WriteOwner on an object lets an attacker take ownership of it, then grant themselves WriteDACL and finally GenericAll, achieving full control.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** WriteOwner is absent, or the object's owner cannot be changed by the attacker's principal.
+  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 10 (supported 5), FP rules 3, chains 1, state researching
- still missing: items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -72,7 +72,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/network/active-directory/ad_acl_abuse/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_acl_abuse`
+Full class document: `skills/network/active-directory/ad_acl_abuse/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id ad_acl_abuse`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 10 (supported 5), FP rules 3, chains 1, state researching
- still missing: items

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -5,7 +5,8 @@
 
 # Active Directory ACL Abuse — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:40 — 36 diff lines
- items: 12 (supported 7), FP rules 3, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,8 +11,8 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 10 items, 5 supported, 3 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 12 items, 7 supported, 3 FP rules, 1 chains
+> maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
 
@@ -21,6 +21,9 @@
 
 ## Techniques (what to change)
 
+- An ACL inheritance technique verifies WriteDacl abuse by comparing the ACE inheritance response against a baseline container with no writable DACL.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an ACE definition from actual ACL abuse through inheritance.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
 - An object whose DACL grants a low-privilege principal WRITE_DAC, WRITE_OWNER or a generic write right lets that principal rewrite the permissions on the object, converting read access into control of whatever the object governs.  _(merged 1 duplicate row(s))_
   - **Disproof:** If no principal in the low-privilege set holds WRITE_DAC, WRITE_OWNER, GenericWrite, or an equivalent that permits rewriting the DACL, and the object is not writable by anyone outside its administrators, then no ACL path to control exists.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control>
@@ -30,6 +33,12 @@
 - GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.  _(merged 1 duplicate row(s))_
   - **Disproof:** No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
   - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+
+## Tests
+
+- An ACL abuse test verifies GenericAll DACL abuse by comparing the ACE granting GenericAll against a baseline object with no writable DACL.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable ACL from a writable DACL that grants actual control.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 00:46 — 24 diff lines
- items: 12 (supported 7), FP rules 5, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 12 items, 7 supported, 3 FP rules, 1 chains
+> evidence: 12 items, 7 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -54,6 +54,12 @@
 - **ACL abuse occurred: BloodHound shows a path from the compromised principal to Domain Admins**
   - Killed by: no execution evidence existed for any hop; the edges record what the ACL permits, and in the real incident the route taken was left unresolved because the needed telemetry was never collected
   - Rule: an ACL edge is a capability finding, not an exploitation finding; report incident language only for a hop with independent execution evidence, and otherwise severity-track it as a latent misconfiguration
+- **A user with GenericAll on an object proves account takeover**
+  - Killed by: the attempt to use the permission was denied by a second control, so GenericAll alone did not yield takeover
+  - Rule: a powerful ACL entry is not takeover until it can actually be exercised; test the permission, not just its presence
+- **An ACL that lists many principals proves the object is over-exposed**
+  - Killed by: only one listed principal could act and the rest were denied by effective permissions, so the listing overstated the exposure
+  - Rule: an ACL listing is not effective exposure; require a listed principal to actually act before reporting ACL abuse
 
 
 ## Hunt procedure
```

## 2026-11-04 01:56 — 77 diff lines
- items: 20 (supported 15), FP rules 6, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,13 +11,25 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 12 items, 7 supported, 5 FP rules, 1 chains
+> evidence: 20 items, 15 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
 
 **Also called:** acl abuse, genericwrite, genericall, writedacl, writeowner, dcsync, dcsync rights, object access abuse, privilege escalation rights, acl misconfiguration
 
+
+## Prerequisites (do not start without these)
+
+- No ACL abuse claim is valid until effective permissions are checked, because a listed entry can be overridden by a later deny or a second control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the effective permission computation shows the test account is denied despite a listed entry; then the ACL does not grant the claimed access.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
+
+## Recon signals (where to look)
+
+- DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
 
 ## Techniques (what to change)
 
@@ -32,22 +44,46 @@
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://academy.hackthebox.com/course/preview/active-directory-bloodhound> · <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
 - GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.  _(merged 1 duplicate row(s))_
   - **Disproof:** No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
-  - Sources: <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+  - Sources: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
 
 ## Tests
 
+- An ACL abuse test exercises the granted right and compares it against a control attempt, because a right that cannot be exercised is not abuse.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the holder's attempt is denied with the same status as the control; then the ACL entry does not yield the claimed capability.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
 - An ACL abuse test verifies GenericAll DACL abuse by comparing the ACE granting GenericAll against a baseline object with no writable DACL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable ACL from a writable DACL that grants actual control.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
+
+## Validation bar (how to prove it)
+
+- A validation checks that more restrictive file and directory permissions prevent DACL modification, because an unmodified DACL after the attempt proves the control holds.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the DACL changes after the attempt; then the restriction did not prevent modification and the validation fails.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
 
 ## False-positive rules (when to reject it)
 
 - A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
   - Sources: <https://www.thehacker.recipes/ad/movement/dacl/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
+- A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
 - Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
+
+## Variants
+
+- The takeown variant abuses ACLs by taking ownership first, because ownership lets the taker rewrite the DACL and grant themselves any right.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if takeown is refused for the test account or the owner does not change; then ownership cannot be seized and the variant fails.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
 
 ## Rejected before you report
 
```

## 2026-11-04 03:29 — 56 diff lines
- items: 24 (supported 19), FP rules 9, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 20 items, 15 supported, 6 FP rules, 1 chains
+> evidence: 24 items, 19 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -54,6 +54,9 @@
 
 ## Tests
 
+- AD DACL query is proved by querying the DACL of an AD object and showing a non-admin principal with GenericAll, WriteDACL or GenericWrite rights.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the DACL query shows only administrators and the object owner with those rights, and no other principal appears in the ACL.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
 - An ACL abuse test exercises the granted right and compares it against a control attempt, because a right that cannot be exercised is not abuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the holder's attempt is denied with the same status as the control; then the ACL entry does not yield the claimed capability.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
@@ -81,9 +84,18 @@
 
 ## Variants
 
+- GenericAll ACL abuse is a variant where GenericAll permission on an AD object allows the holder to perform every operation on that object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the ACL query shows the principal has no GenericAll right on the object and an attempted write is denied by the directory.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
+- GenericWrite ACL abuse is a variant where GenericWrite permission allows modifying attributes of an AD object such as group membership or SPN.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the attribute write is denied and the object attributes are unchanged after the probe.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
 - The takeown variant abuses ACLs by taking ownership first, because ownership lets the taker rewrite the DACL and grant themselves any right.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if takeown is refused for the test account or the owner does not change; then ownership cannot be seized and the variant fails.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
+- WriteDACL ACL abuse is a variant where WriteDACL permission allows rewriting the discretionary ACL of an AD object to grant full control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the principal cannot write the DACL and the ACL remains unchanged after the attempted modification.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
 
 ## Rejected before you report
 
@@ -96,6 +108,15 @@
 - **An ACL that lists many principals proves the object is over-exposed**
   - Killed by: only one listed principal could act and the rest were denied by effective permissions, so the listing overstated the exposure
   - Rule: an ACL listing is not effective exposure; require a listed principal to actually act before reporting ACL abuse
+- **A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.**
+  - Killed by: Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
+  - Rule: A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.
+- **Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.**
+  - Killed by: Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
+  - Rule: Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.
+- **A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.**
+  - Killed by: Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
+  - Rule: A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.
 
 
 ## Hunt procedure
```

## 2026-11-04 04:44 — 21 diff lines
- items: 25 (supported 20), FP rules 9, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 24 items, 19 supported, 9 FP rules, 1 chains
+> evidence: 25 items, 20 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -69,6 +69,9 @@
 - A validation checks that more restrictive file and directory permissions prevent DACL modification, because an unmodified DACL after the attempt proves the control holds.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the DACL changes after the attempt; then the restriction did not prevent modification and the validation fails.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- An access control entry that describes allowed and denied permissions for a principal against a securable object proves the ACL when removing the entry removes the principal action, because the entry is the permission grant.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when removing the describing entry does not change whether the principal can act and the result matches the baseline, so the entry was not the grant. The distinguishing check is the principal action with the entry versus without it.
+  - Sources: <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md> · <https://www.thehacker.recipes/ad/movement/dacl/>
 
 ## False-positive rules (when to reject it)
 
```

## 2026-11-04 05:04 — 31 diff lines
- items: 27 (supported 22), FP rules 9, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 25 items, 20 supported, 9 FP rules, 1 chains
+> evidence: 27 items, 22 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -63,6 +63,9 @@
 - An ACL abuse test verifies GenericAll DACL abuse by comparing the ACE granting GenericAll against a baseline object with no writable DACL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable ACL from a writable DACL that grants actual control.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
+- An Active Directory object whose DACL features an ACE granting a right to another object is proven controllable when the controlling object can exercise that right over the target object, because the ACE designates the caller for the action.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the controlled object cannot exercise the ACE right and the result matches the no-ACE baseline, so the DACL did not grant control. The distinguishing check is the controlled-object action versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
 
 ## Validation bar (how to prove it)
 
@@ -87,6 +90,9 @@
 
 ## Variants
 
+- A GenericAll variant of ACL abuse is a combination of almost all other rights over an object, because GenericAll grants the full set of write and control rights in a single ACE.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a GenericAll caller cannot perform write actions that the specific-right baseline allows, so GenericAll did not combine the rights. The distinguishing check is the GenericAll action set versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
 - GenericAll ACL abuse is a variant where GenericAll permission on an AD object allows the holder to perform every operation on that object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the ACL query shows the principal has no GenericAll right on the object and an attempted write is denied by the directory.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/active-directory-methodology/acl-persistence-abuse/README.md>
```

## 2026-11-05 11:09 — 33 diff lines
- items: 27 (supported 25), FP rules 9, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 27 items, 22 supported, 9 FP rules, 1 chains
+> evidence: 27 items, 25 supported, 9 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -45,12 +45,21 @@
 - GenericAll or AddMember on a group lets an attacker add themselves to that group, escalating privileges if the group is privileged.  _(merged 1 duplicate row(s))_
   - **Disproof:** No AddMember or GenericAll ACE exists on the group, or group membership changes are blocked by Protected Users / managed service accounts.
   - Sources: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- GenericAll over a user object lets an attacker reset the password, set an SPN for targeted Kerberoasting, or write msDS-KeyCredentialLink for shadow credentials, gaining control of that account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** No write access exists on the user object, or the target is a protected admin (AdminSDHolder resets the ACL every 60 minutes).
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
 - Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
 - Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
+- WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
+- WriteOwner on an object lets an attacker take ownership of it, then grant themselves WriteDACL and finally GenericAll, achieving full control.  _(merged 1 duplicate row(s))_
+  - **Disproof:** WriteOwner is absent, or the object's owner cannot be changed by the attacker's principal.
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
 
 ## Tests
 
```

## 2026-11-05 12:34 — 21 diff lines
- items: 27 (supported 26), FP rules 10, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 27 items, 25 supported, 9 FP rules, 1 chains
+> evidence: 27 items, 26 supported, 10 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -87,6 +87,9 @@
 
 ## False-positive rules (when to reject it)
 
+- A BloodHound attack path or AdminTo-style edge is a capability finding and not an exploitation finding, because the graph records what is permitted rather than what was performed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the privileged route was never executed - no ticket request matching the edge, no DCSync replication event, no hash-authenticated logon on the downstream host - then the edge remains a latent misconfiguration and the exploitation claim built on it is unsupported.
+  - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://bloodhound.specterops.io/resources/edges/generic-all> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0>
 - A GenericWrite or GenericAll ACE on an object is not a takeover until the tester controls the principal named in that ACE.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong where the same principal is low-privilege and reachable, or where the ACE grants the right to a group the tester already belongs to.
   - Sources: <https://www.thehacker.recipes/ad/movement/dacl/> · <https://specterops.io/blog/2019/02/28/a-case-study-in-wagging-the-dog-computer-takeover/>
```

## 2026-11-05 15:22 — 62 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `ad` · CWE CWE-269 · OWASP —
-> evidence: 27 items, 26 supported, 10 FP rules, 1 chains
+> evidence: 33 items, 33 supported, 11 FP rules, 1 chains
 > maturity: **mature**
 
 A principal holds a permission on an object that permits changing what that object grants, so read access becomes control of the domain.
@@ -27,12 +27,18 @@
 
 ## Recon signals (where to look)
 
+- A CI runner able to reach arbitrary network destinations will hand its inherited credentials to whatever a build step contacts, so build-time egress restriction is an access-control boundary rather than a hardening nicety.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the runner holds no credentials in its environment, or already denies all non-essential egress, reachability does not translate into credential exposure.
+  - Sources: <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>
 - DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
 
 ## Techniques (what to change)
 
+- ACL-based protection mechanism treats negative access rights as if they are positive, allowing bypass of intended restrictions.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the system evaluates a negative access right as an explicit denial and the principal is refused the action despite the positive grant. Settle it by assigning a principal both a positive and negative right on the same object and attempting the action; if access is denied while the negative right is present, the mis-evaluation does not occur.
+  - Sources: <https://cwe.mitre.org/data/definitions/862.html> · <https://portswigger.net/web-security/access-control>
 - An ACL inheritance technique verifies WriteDacl abuse by comparing the ACE inheritance response against a baseline container with no writable DACL.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates an ACE definition from actual ACL abuse through inheritance.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://www.thehacker.recipes/ad/movement/dacl/>
@@ -51,9 +57,21 @@
 - Membership in a security group holding a writedacl permission grants every member that permission, so group rights function as access control lists on the securable object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the test account is not a member of any group holding the right, or the operation is denied for members; then group rights do not grant the claimed access.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when files stored in the web document root or in the same directory are protected by access controls that already prevent direct requests, negating the need for separate storage. Settle it by directly requesting the file under the current layout; if direct access is already denied by the web server controls, the recommended separation is not required for protection.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- Predictable object identifiers are what make an access-control flaw reachable at scale, so enumeration of the id space is part of the test rather than an optimisation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when identifiers are non-sequential, non-guessable, and still authorised server-side: an unauthorised 200 that returns another user's object is the only evidence, not a low entropy id.
+  - Sources: <https://portswigger.net/web-security/access-control> · <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
+- The configuration known as ESC1 combines four conditions: enrolment rights open to user objects, an extended key usage, EKU (21), that enables client authentication, the ability for the requester to supply their own subject alternative name, SAN (22), and the absence of certificate manager approval.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when any one of the four ESC1 conditions is absent - enrolment is restricted to privileged objects, the EKU does not enable client authentication, the requester cannot supply a SAN, or manager approval is required. Settle it by inspecting the template flags and attempting an enrollment as a low-privileged user; if the request is denied when the four conditions are not all met, the ESC1 abuse does not hold.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> · <https://blog.marcfredericgomez.com/active-directory-the-2026-revision-of-the-cisa-guide/>
 - Windows DACLs identify the accounts allowed or denied access to a securable object, so a permissive DACL entry names exactly who can act on the object.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every DACL entry grants only read rights to the test account or the exercised right is denied; then the DACL names no usable abuse path.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
+- With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when StrongCertificateBindingEnforcement is set to a non-zero value, or when a GenericWrite holder cannot modify the target account's UPN or request a certificate as it. Settle it by checking the registry value on the domain controller and attempting the GenericWrite write plus certificate request; if the value enforces strong mapping and the write or request is denied, the compromise does not occur.
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
 - WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.  _(merged 1 duplicate row(s))_
   - **Disproof:** The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
   - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
@@ -96,6 +114,9 @@
 - A user holding a powerful ACL entry such as GenericAll does not prove account takeover, because the permission must actually be exercised before it yields control.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if the attempt to use the permission succeeds and yields control of the object; then the ACL entry is a takeover path and the rule does not apply.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
+- Finding a privileged account with an active session on a host you can reach is a lookalike: the session is normally the account owner's own, not evidence of movement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the privileged session's ticket was issued to the account at its normal logon station and logon time with no extraction, theft, or replay from another host, then the session reflects the owner operating their own account and the lateral-movement finding is invalidated.
+  - Sources: <https://academy.hackthebox.com/course/preview/active-directory-enumeration--attacks> · <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
 - Replication or delegation ACEs held by Domain Admins, Enterprise Admins, Administrators and Domain Controllers are the Active Directory default, not an ACL-abuse finding.  _(merged 1 duplicate row(s))_
   - **Disproof:** Would be wrong in a tenant where a group's membership was added silently, because the default right-holder list then hides a real privilege grant.
   - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/> · <https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync>
```

## 2026-11-05 16:26 — 20 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -29,7 +29,7 @@
 
 - A CI runner able to reach arbitrary network destinations will hand its inherited credentials to whatever a build step contacts, so build-time egress restriction is an access-control boundary rather than a hardening nicety.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the runner holds no credentials in its environment, or already denies all non-essential egress, reachability does not translate into credential exposure.
-  - Sources: <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>
+  - Sources: <https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions> · <https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/> · <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>
 - DACL modification commands such as icacls, cacls and takeown are the signal of ACL abuse, because granting higher permissions on files and folders precedes the abuse.  _(merged 1 duplicate row(s))_
   - **Disproof:** Wrong if every DACL modification is performed by a documented administrator during a change window; then the activity is administration, not abuse.
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups>
@@ -71,7 +71,7 @@
   - Sources: <https://attack.mitre.org/techniques/T1222/001/> · <https://learn.microsoft.com/en-us/windows-server/win32/secauthz/access-control>
 - With StrongCertificateBindingEnforcement configured as 0, an account with GenericWrite permissions can be exploited to compromise any other account.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when StrongCertificateBindingEnforcement is set to a non-zero value, or when a GenericWrite holder cannot modify the target account's UPN or request a certificate as it. Settle it by checking the registry value on the domain controller and attempting the GenericWrite write plus certificate request; if the value enforces strong mapping and the write or request is denied, the compromise does not occur.
-  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>
+  - Sources: <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/> · <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates> · <https://www.thehacker.recipes/ad/movement/kerberos/kerberoast>
 - WriteDACL on any object lets an attacker grant themselves GenericAll on that object, then abuse it as if they already held full control.  _(merged 1 duplicate row(s))_
   - **Disproof:** The attacker lacks WriteDACL, or the object is protected by AdminSDHolder/privileged container ACL inheritance.
   - Sources: <https://bloodhound.readthedocs.io/en/latest/data-analysis/edges.html> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=net-8.0> · <https://github.com/yaklang/hack-skills/blob/main/skills/active-directory-acl-abuse/SKILL.md>
```

## 2026-11-29 04:15 — 11 diff lines
- items: 33 (supported 33), FP rules 11, chains 1, state mature

```diff
--- ad_acl_abuse@current
+++ ad_acl_abuse@new
@@ -1,6 +1,8 @@
 ---
 name: ad_acl_abuse-hunting
 description: Use when hunting Active Directory ACL Abuse in a ad target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
