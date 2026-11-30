# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 33 (supported 33), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 33 (supported 33), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -133,4 +133,4 @@
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013>
 
 ---
-Full class document: `domains/web/path_traversal/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
+Full class document: `domains/web/path_traversal/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
```

## 2026-10-02 19:37 — 153 diff lines
- items: 36 (supported 7), FP rules 1, chains 1, state researching
- still missing: fp_rules

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 33 items, 33 supported, 2 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 36 items, 7 supported, 1 FP rules, 1 chains
+> maturity: **researching** — missing: fp_rules
 
 A filename or path built from user input escapes its intended directory.
 
@@ -26,90 +26,102 @@
 
 ## Techniques (what to change)
 
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.
+- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In the context of path traversal, error messages which disclose path information can help ".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- This could allow an attacker to upload any executable file or other file with malicious code.
+- This could allow an attacker to upload any executable file or other file with malicious code. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This could allow an attacker to upload any executable file or other file with malicious co".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The path is checked against an expected directory (/home/cwe/documents); otherwise, an attacker could provide relative path sequences like ".." to cause normpath() to generate paths that are outside the intended directory ( CWE-23 ).
+- The path is checked against an expected directory (/home/cwe/documents); otherwise, an attacker could provide relative path sequences like ".." to cause normpath() to generate paths that are outside the intended directory ( CWE-23 ). _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The path is checked against an expected directory (/home/cwe/documents); otherwise, an att".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The effectiveness of this mitigation depends on the prevention capabilities of the specific sandbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed.
+- The effectiveness of this mitigation depends on the prevention capabilities of the specific sandbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The effectiveness of this mitigation depends on the prevention capabilities of the specifi".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory.
+- Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Since the code does not check the filename that is provided in the header, an attacker can".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Chain: library file sends a redirect if it is directly requested but continues to execute, allowing remote file inclusion and path traversal.
+- Chain: library file sends a redirect if it is directly requested but continues to execute, allowing remote file inclusion and path traversal. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: library file sends a redirect if it is directly requested but continues to execute,".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided.
+- Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Notice how this code also contains an error message information leak ( CWE-209 ) if the us".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism.
+- If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If the targeted file is used for a security mechanism, then the attacker may be able to by".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.
+- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If errors must be captured in some detail, record them in log messages, but consider what ".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.
+- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In the context of path traversal, error messages which disclose path information can help ".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The attacker may be able read the contents of unexpected files and expose sensitive data.
+- The attacker may be able read the contents of unexpected files and expose sensitive data. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker may be able read the contents of unexpected files and expose sensitive data.".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- Ideally, the file path should be validated and restricted to a specific directory to prevent unauthorized file access.
+- Ideally, the file path should be validated and restricted to a specific directory to prevent unauthorized file access. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, the file path should be validated and restricted to a specific directory to preve".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file ( CWE-306 ), then uses .. path traversal sequences ( CWE-23 ) in the file to access unexpected files, as exploited in the wild per CISA KEV.
+- Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file ( CWE-306 ), then uses .. path traversal sequences ( CWE-23 ) in the file to access unexpected files, as exploited in the wild per CISA KEV. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: Cloud computing virtualization platform does not require authentication for upload ".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files.
+- In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In many programming languages, the injection of a null byte (the 0 or NUL) may allow an at".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: external control of values for user's desired language and theme enables path traversal.
+- Chain: external control of values for user's desired language and theme enables path traversal. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: external control of values for user's desired language and theme enables path trave".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object.
+- However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, the path is not validated or modified to prevent it from containing relative or a".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- With this version of the script, if the current working directory is /home/cwe/documents, and the user inputs /etc/passwd, the resulting path will be /home/cwe/documents/etc/passwd.
+- With this version of the script, if the current working directory is /home/cwe/documents, and the user inputs /etc/passwd, the resulting path will be /home/cwe/documents/etc/passwd. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "With this version of the script, if the current working directory is /home/cwe/documents, ".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system.
+- By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "By using special elements such as ".." and "/" separators, attackers can escape outside of".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided.
+- However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, if the user supplies an absolute path, the os.path.join() function will discard t".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Bulletin board allows attackers to determine the existence of files using the avatar.
+- Bulletin board allows attackers to determine the existence of files using the avatar. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Bulletin board allows attackers to determine the existence of files using the avatar.".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- This may prevent the product from working at all and in the case of protection mechanisms such as authentication, it has the potential to lock out product users.
+- This may prevent the product from working at all and in the case of protection mechanisms such as authentication, it has the potential to lock out product users. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This may prevent the product from working at all and in the case of protection mechanisms ".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.
+- Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Otherwise, store them in a separate directory and use the web server's access control capa".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute path.
+- For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute path. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, if the current working directory is /home/user/documents, but the user inputs".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- This can give attackers enough room to bypass the intended validation.
+- This can give attackers enough room to bypass the intended validation. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This can give attackers enough room to bypass the intended validation.".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- For example, if an attacker provides ../../../../etc/passwd as input, the script will fetch and display the contents of the system's password file.
+- For example, if an attacker provides ../../../../etc/passwd as input, the script will fetch and display the contents of the system's password file. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, if an attacker provides ../../../../etc/passwd as input, the script will fetc".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, appending a new account at the end of a password file may allow an attacker to bypass authentication.
+- For example, appending a new account at the end of a password file may allow an attacker to bypass authentication. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, appending a new account at the end of a password file may allow an attacker t".
... (truncated)
```

## 2026-10-03 01:46 — 132 diff lines
- items: 56 (supported 25), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 36 items, 7 supported, 1 FP rules, 1 chains
-> maturity: **researching** — missing: fp_rules
+> evidence: 56 items, 25 supported, 2 FP rules, 1 chains
+> maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
 
@@ -20,9 +20,27 @@
 
 ## Prerequisites (do not start without these)
 
+- The chain is gated on three conditions that must hold together: the nested remote fetch needs allow_url_fopen=On, the LFI sink must be permitted to include from the writable temp directory, and a path-disclosure primitive must reveal the live temp file name.
+  - **Disproof:** Refuted if the chain still reaches execution on a host with allow_url_fopen=Off, or on a host with no path-disclosure primitive, or where the sink refuses paths inside the temp directory.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
+- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.
+  - **Disproof:** Refuted if /proc/<pid>/cmdline reads come back empty or error out through an LFI sink that successfully returns other known local files, showing the file inclusion cannot enumerate process metadata.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
+- Whether remote inclusion is even possible on a PHP target is decided by ini switches with different defaults, so every candidate LFI sink must be classified by which of allow_url_include and allow_url_fopen is actually on before it is called exploitable.
+  - **Disproof:** Refuted if a target whose ini shows allow_url_include=On rejects a remote URL supplied to the include parameter, or if a target with allow_url_include=Off happily includes one.
+  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
 - Traversal requires a request-controlled string concatenated into a filesystem path with no canonicalisation or prefix check; a vulnerable version alone is not enough.
   - **Disproof:** If the response is identical for a traversal payload and for a nonexistent file, or the value is canonicalised and stripped of parent segments before the open, there is no traversal sink.
   - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
+
+## Recon signals (where to look)
+
+- On Java targets a path traversal request aimed at a directory frequently comes back as a directory listing, so a suspected traversal must be confirmed by whether the LFI response enumerates entries rather than returns file content.
+  - **Disproof:** Refuted if the listing appears for a path that contains no traversal payload at all, or if the response for a non-existent path is identical to the response for the traversal path.
+  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
+- The LFI race is lost when the temp file has already been unlinked by the time the inclusion request runs, so the two observables that decide it are whether the path still resolves and whether the path disclosure actually reached the tester through output buffering.
+  - **Disproof:** Refuted if the file inclusion succeeds repeatedly while the temp directory is non-writable and open_basedir is active, or if the disclosure output is clearly buffered yet the path still arrives at the tester.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
 
 ## Techniques (what to change)
 
@@ -110,27 +128,60 @@
 - That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment. _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "That way, a successful attack will not immediately give the attacker access to the rest of".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- A directory listing from a traversal probe is only a map, not a result - the real file surface is reached by pushing the discovered folder name through the LFI sink and seeing whether it resolves to server-side files.
+  - **Disproof:** Refuted if the discovered folder name through the LFI sink errors out while other known local files resolve fine, or if the listing is a static client-side index that does not correspond to any server-side path.
+  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
+- The in-flight request body is reachable through the process file-descriptor table, so once /proc walking yields fd paths, feeding those paths straight into the LFI parameter includes the buffered request bytes directly.
+  - **Disproof:** Refuted if the discovered fd paths return empty or non-executable content through the sink, or return whatever file the descriptor points at rather than the buffered request body.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
+- Because the tester cannot predict the temporary filename, the practical approach is to hold an LFI request open indefinitely and brute-force candidate names inside that window, converting connection lifetime into a search budget.
+  - **Disproof:** Refuted if the server or an intermediary aborts the long-lived request well before the candidate space is covered, or if the request terminates on the first miss instead of continuing through the list.
+  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
+- Once the held-open behaviour is confirmed in the lab or on the target version, scattering thousands of timed-out uploads raises the odds that one of those candidates is caught by the LFI, using fewer long-lived connections than brute force would.
+  - **Disproof:** Refuted if the same held-open behaviour cannot be reproduced on the target version, or if repeated uploads leave nothing retrievable because cleanup deletes every candidate before the include lands.
+  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
+- When an LFI sink targets the temporary backing file by its own local pathname, the file inclusion consumes the raw request body as written before the decompression wrapper runs, so a payload that only becomes valid after decompression will not execute.
+  - **Disproof:** Refuted if the same file inclusion executes a payload that is only well-formed after the decompression step, which would show the LFI consumed the decoded stream rather than the stored raw bytes.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
+- When a single temp file does not live long enough to be caught by the LFI, saturating the workers with concurrent requests widens the window so at least one buffered body file survives for the file inclusion to reach.
+  - **Disproof:** Refuted if raising concurrency changes nothing about how often the fd-path file inclusion catches a temp file, or if the added load recycles workers so file lifetime shrinks rather than grows.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
+- Including an attacker-influenced path lets an absolute path such as /etc/passwd or the Windows hosts file be read without any traversal sequence at all.
+  - **Disproof:** Refuted when the application validates the path against an allow-list of permitted directories rather than rejecting traversal sequences, in which case an absolute path outside the allow-list is refused.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
+- php://filter with a base64-encode conversion stream reads a PHP source file as base64, turning a file read into source disclosure that reveals credentials inside the code.
+  - **Disproof:** Refuted when the wrapper scheme is disabled or the allow-list excludes any path containing a stream wrapper, in which case the request returns no source text.
+  - Sources: <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
 
 ## Tests
 
-- To decide this case, observe: ropped on a custom 404 page, because none of those read a file outside the intended root. The finding survives when the response body contains data from the targeted file and that content differs from anything served by the same route with a legitimate name.
+- To decide this case, observe: Discard the report when the only artefact is your own filename echoed back in an error message, a stack trace, a directory listing of the web root, or a session cookie dropped on a custom 404 page, because none of those read a file outside the intended root. _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
-- To decide this case, observe: load twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory. The bypass is proven when the encoded form returns a file body the literal form is rejected from, because characters other than the reserved set are equivalent
+- To decide this case, observe: Step: send the identical traversal payload twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.bypass.percent_encoding_normalization_defeats_allowlist) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013>
-- To decide this case, observe: when it is not. Replace the calibration probe with a path that exists only on the filesystem, and confirm it reads back only when the disk branch is live. Prefer a harmless marker file over a credential or key so the validation leaves no secret in the scan log, and re-run the identical request to show the effect is reproducible.
+- To decide this case, observe: A bundled asset such as a properties template returns 200 through a classpath fallback even when the filesystem branch is unreachable, which is exactly the false positive that makes a controller look exploitable when it is not.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.validation.disk_only_file_probe) states the full boundary.
   - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://projectdiscovery.io/blog/how-to-research-web-vulnerabilities>
 
 ## Validation bar (how to prove it)
 
+- Behaviour on a static-file prefix says nothing about a parameterised download handler, and the reverse holds too - each endpoint needs its own probe because the two are served by different code entirely.
+  - **Disproof:** The claim is false when both surfaces are served by the same confined component - a single static-file handler in front of every asset class, or a CDN or object-store gateway that applies one prefix rule to all buckets - in which case the static route's behaviour is genuinely informative about the download route. It also fails when the static surface is served by the web server itself from a document root, since the server's own path handling is a separate implementation and equally consistent across every alias it serves. And a specific finding on either endpoint still stands on its own evidence; this rule is only about the transfer of conclusions between endpoints.
+  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://werkzeug.palletsprojects.com/en/stable/utils/>
 - Confirm an arbitrary file read by fetching a file that exists only on disk, not a resource bundled in the application's classpath or JAR.
   - **Disproof:** If a file that exists only on disk returns 404 or an error while the bundled asset returns 200, the read comes from the classpath and the finding is not actionable on that host.
   - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://projectdiscovery.io/blog/how-to-research-web-vulnerabilities>
 
 ## False-positive rules (when to reject it)
 
+- A response whose echoed path has ./ and ../ components stripped is consistent with normalisation by the client, the server, the framework, or the terminal - it does not by itself evidence an input filter, and it is not proof the traversal failed either.
+  - **Disproof:** The claim is false when the normalisation is provably server-side and effective - you can show the request as received by the origin, for example through a request log or a reflected value that only the server could have computed, and the traversal payload in that same form still fails, which is a genuine control. It is also false where the client is not in the picture at all: a request made from a script with a raw socket, a binary body carrying the path, or a file upload field bypasses any browser canonicalisation, so evidence from that channel is not subject to this ambiguity. And a genuinely successful read is a finding regardless of how many stages normalised the string on the way in, because the read happened.
+  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
+- A file-serving helper whose first argument is documented as a trusted path is not a traversal candidate, because nothing in that signature claims the caller controls it - the bug is at the call site, not in the helper. _(unverified)_
+  - **Disproof:** The claim is false when the helper is nonetheless reached with attacker-controlled data - a handler that does new = send_file(request.args['name']) has the vulnerability regardless of what the documentation says, and the report is correct even though the blame is shared. It is also false when the path is trusted but the file it points to is not, which is a distinct and very productive finding: an attacker who can create a symlink or an archive entry inside a trusted directory escapes the directory without any traversal string at all, so no amount of argument validation would have helped. And the rule does not apply to the confined function: send_from_directory's safe_join behaviour and its 404 for a path that does not point to an existing regular file are the control, and an endpoint using it is not a traversal candidate on the argument alone.
+  - Sources: <https://werkzeug.palletsprojects.com/en/stable/utils/> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
 - A filename you supplied appearing in a traversal error page or a session cookie is not a file read; the finding needs file CONTENT returned as the response body. _(unverified)_
   - **Disproof:** If the same route serves a fixed placeholder body for every nonexistent path including your traversal form, the identical-response rule applies and the report is a false positive; if any one form returns real file bytes, the finding is real regardless of what the other forms did.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
@@ -138,8 +189,26 @@
   - **Disproof:** If the identical response is because a CDN or reverse proxy caches by URL prefix and ignores your dot segments, then a cache-busting query parameter that still returns the outside-directory file means the traversal is real and the cache was the only thing hiding it.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 
+## Evidence requirements
+
+- A convincing observation for this class is: The finding survives when the response body contains data from the targeted file and that content differs from anything served by the same route with a legitimate name.
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
+
+## Impact framing
+
+- An LFI sink is an execution primitive rather than a read primitive, so the moment it can be pointed at a file the tester controls the included content runs with the web server's privileges.
+  - **Disproof:** Refuted if the sink returns the uploaded file's content as inert data without executing, for example because the include is downgraded to a read or the file's extension is never interpreted.
+  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
... (truncated)
```

## 2026-10-04 00:43 — 346 diff lines
- items: 56 (supported 25), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -20,198 +20,210 @@
 
 ## Prerequisites (do not start without these)
 
-- The chain is gated on three conditions that must hold together: the nested remote fetch needs allow_url_fopen=On, the LFI sink must be permitted to include from the writable temp directory, and a path-disclosure primitive must reveal the live temp file name.
+- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if /proc/<pid>/cmdline reads come back empty or error out through an LFI sink that successfully returns other known local files, showing the file inclusion cannot enumerate process metadata.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
+- The chain is gated on three conditions that must hold together: the nested remote fetch needs allow_url_fopen=On, the LFI sink must be permitted to include from the writable temp directory, and a path-disclosure primitive must reveal the live temp file name.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the chain still reaches execution on a host with allow_url_fopen=Off, or on a host with no path-disclosure primitive, or where the sink refuses paths inside the temp directory.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
-- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.
-  - **Disproof:** Refuted if /proc/<pid>/cmdline reads come back empty or error out through an LFI sink that successfully returns other known local files, showing the file inclusion cannot enumerate process metadata.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
-- Whether remote inclusion is even possible on a PHP target is decided by ini switches with different defaults, so every candidate LFI sink must be classified by which of allow_url_include and allow_url_fopen is actually on before it is called exploitable.
+- Traversal requires a request-controlled string concatenated into a filesystem path with no canonicalisation or prefix check; a vulnerable version alone is not enough.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the response is identical for a traversal payload and for a nonexistent file, or the value is canonicalised and stripped of parent segments before the open, there is no traversal sink.
+  - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
+- Whether remote inclusion is even possible on a PHP target is decided by ini switches with different defaults, so every candidate LFI sink must be classified by which of allow_url_include and allow_url_fopen is actually on before it is called exploitable.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if a target whose ini shows allow_url_include=On rejects a remote URL supplied to the include parameter, or if a target with allow_url_include=Off happily includes one.
   - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
-- Traversal requires a request-controlled string concatenated into a filesystem path with no canonicalisation or prefix check; a vulnerable version alone is not enough.
-  - **Disproof:** If the response is identical for a traversal payload and for a nonexistent file, or the value is canonicalised and stripped of parent segments before the open, there is no traversal sink.
-  - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
 
 ## Recon signals (where to look)
 
-- On Java targets a path traversal request aimed at a directory frequently comes back as a directory listing, so a suspected traversal must be confirmed by whether the LFI response enumerates entries rather than returns file content.
+- On Java targets a path traversal request aimed at a directory frequently comes back as a directory listing, so a suspected traversal must be confirmed by whether the LFI response enumerates entries rather than returns file content.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the listing appears for a path that contains no traversal payload at all, or if the response for a non-existent path is identical to the response for the traversal path.
   - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
-- The LFI race is lost when the temp file has already been unlinked by the time the inclusion request runs, so the two observables that decide it are whether the path still resolves and whether the path disclosure actually reached the tester through output buffering.
+- The LFI race is lost when the temp file has already been unlinked by the time the inclusion request runs, so the two observables that decide it are whether the path still resolves and whether the path disclosure actually reached the tester through output buffering.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the file inclusion succeeds repeatedly while the temp directory is non-writable and open_basedir is active, or if the disclosure output is clearly buffered yet the path still arrives at the tester.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
 
 ## Techniques (what to change)
 
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In the context of path traversal, error messages which disclose path information can help ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- This could allow an attacker to upload any executable file or other file with malicious code. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This could allow an attacker to upload any executable file or other file with malicious co".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The path is checked against an expected directory (/home/cwe/documents); otherwise, an attacker could provide relative path sequences like ".." to cause normpath() to generate paths that are outside the intended directory ( CWE-23 ). _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The path is checked against an expected directory (/home/cwe/documents); otherwise, an att".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The effectiveness of this mitigation depends on the prevention capabilities of the specific sandbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The effectiveness of this mitigation depends on the prevention capabilities of the specifi".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Since the code does not check the filename that is provided in the header, an attacker can".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Chain: library file sends a redirect if it is directly requested but continues to execute, allowing remote file inclusion and path traversal. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: library file sends a redirect if it is directly requested but continues to execute,".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Notice how this code also contains an error message information leak ( CWE-209 ) if the user parameter does not produce a file that exists: the full pathname is provided. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Notice how this code also contains an error message information leak ( CWE-209 ) if the us".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If the targeted file is used for a security mechanism, then the attacker may be able to by".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If errors must be captured in some detail, record them in log messages, but consider what ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In the context of path traversal, error messages which disclose path information can help ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The attacker may be able read the contents of unexpected files and expose sensitive data. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker may be able read the contents of unexpected files and expose sensitive data.".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- Ideally, the file path should be validated and restricted to a specific directory to prevent unauthorized file access. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, the file path should be validated and restricted to a specific directory to preve".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file ( CWE-306 ), then uses .. path traversal sequences ( CWE-23 ) in the file to access unexpected files, as exploited in the wild per CISA KEV. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: Cloud computing virtualization platform does not require authentication for upload ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In many programming languages, the injection of a null byte (the 0 or NUL) may allow an at".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: external control of values for user's desired language and theme enables path traversal. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: external control of values for user's desired language and theme enables path trave".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, the path is not validated or modified to prevent it from containing relative or a".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- With this version of the script, if the current working directory is /home/cwe/documents, and the user inputs /etc/passwd, the resulting path will be /home/cwe/documents/etc/passwd. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "With this version of the script, if the current working directory is /home/cwe/documents, ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "By using special elements such as ".." and "/" separators, attackers can escape outside of".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, if the user supplies an absolute path, the os.path.join() function will discard t".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Bulletin board allows attackers to determine the existence of files using the avatar. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Bulletin board allows attackers to determine the existence of files using the avatar.".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- This may prevent the product from working at all and in the case of protection mechanisms such as authentication, it has the potential to lock out product users. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This may prevent the product from working at all and in the case of protection mechanisms ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Otherwise, store them in a separate directory and use the web server's access control capa".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute path. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, if the current working directory is /home/user/documents, but the user inputs".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- This can give attackers enough room to bypass the intended validation. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "This can give attackers enough room to bypass the intended validation.".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- For example, if an attacker provides ../../../../etc/passwd as input, the script will fetch and display the contents of the system's password file. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, if an attacker provides ../../../../etc/passwd as input, the script will fetc".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, appending a new account at the end of a password file may allow an attacker to bypass authentication. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, appending a new account at the end of a password file may allow an attacker t".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Ideally, the path should be resolved relative to some kind of application or user home directory. _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, the path should be resolved relative to some kind of application or user home dir".
... (truncated)
```

## 2026-10-04 00:50 — 16 diff lines
- items: 56 (supported 25), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -213,10 +213,9 @@
 
 ## Hunt procedure
 
-1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
-2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
-3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
-4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+1. Fuzz the parameter with ../ sequences and an absolute /etc/passwd or a Windows win.ini, comparing body length against the baseline.
+2. Then try double-encoding (%252e%252e%252f) and ....//// to reach a filter that decodes once.
+3. Confirm the response contains file CONTENT, not a 200 status page.
 
 ### What counts as proof
 
```

## 2026-10-04 17:05 — 30 diff lines
- items: 58 (supported 27), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 56 items, 25 supported, 2 FP rules, 1 chains
+> evidence: 58 items, 27 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -179,12 +179,18 @@
 - A filename you supplied appearing in a traversal error page or a session cookie is not a file read; the finding needs file CONTENT returned as the response body.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the same route serves a fixed placeholder body for every nonexistent path including your traversal form, the identical-response rule applies and the report is a false positive; if any one form returns real file bytes, the finding is real regardless of what the other forms did.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
+- A filename=../../../etc/passwd payload sent in a URL path segment or a multipart/form-data filename that the front-end web server removes before the application sees it is not path traversal, because the ../ sequence that would escape the base directory is neutralised upstream of the filesystem call and the read resolves inside the intended directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule stops being true when a context exists in which the sequence is not stripped — a query-string or JSON body parameter, a header such as X-Forwarded-Prefix, a filename that arrives base64- or multipart-encoded and is decoded by application code, or a second proxy hop that does not normalise — because then ../ does reach the pathname constructor and the resolved path leaves the restricted directory, which is exactly the CWE-22 condition.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - A response whose echoed path has ./ and ../ components stripped is consistent with normalisation by the client, the server, the framework, or the terminal - it does not by itself evidence an input filter, and it is not proof the traversal failed either.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the normalisation is provably server-side and effective - you can show the request as received by the origin, for example through a request log or a reflected value that only the server could have computed, and the traversal payload in that same form still fails, which is a genuine control. It is also false where the client is not in the picture at all: a request made from a script with a raw socket, a binary body carrying the path, or a file upload field bypasses any browser canonicalisation, so evidence from that channel is not subject to this ambiguity. And a genuinely successful read is a finding regardless of how many stages normalised the string on the way in, because the read happened.
   - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
 - A traversal payload that returns the same content as the baseline request is not a traversal; the path was normalized or rejected before the file layer.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the identical response is because a CDN or reverse proxy caches by URL prefix and ignores your dot segments, then a cache-busting query parameter that still returns the outside-directory file means the traversal is real and the cache was the only thing hiding it.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
+- A user-supplied filename joined to a base directory and then canonicalised with a platform API (realpath, Path.getCanonicalPath, GetFullPath, abs_path) whose result still begins with the expected base directory is not path traversal, because canonicalisation resolves the .. segments and symlinks and the read stays inside the restricted directory the check named.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong when canonicalisation happens before validation rather than after (encoding introduced after the check), when the prefix test is a bare string compare so that /var/www/images_evil passes a check against /var/www/images, when the canonical base itself is attacker-influenced (a symlinked upload directory or a user-supplied base), when a TOCTOU swap replaces the validated path component before the open, or when the sink is not the filesystem but a shell, an include statement or an archive extractor that re-interprets the un-canonicalised string.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 
 ## Evidence requirements
 
```

## 2026-10-04 19:46 — 12 diff lines
- items: 58 (supported 27), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -232,9 +232,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/path_traversal/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
-
----
-Refuted and unverified claims for this class: [`topics/refuted-claims.md`](../topics/refuted-claims.md) — read before proposing a technique; three plausible claims here were examined and rejected, with the reasoning.
```

## 2026-10-04 19:47 — 9 diff lines
- items: 58 (supported 27), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -232,6 +232,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/path_traversal/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-04 19:50 — 10 diff lines
- items: 58 (supported 27), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -232,3 +232,7 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/path_traversal/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
+
+---
+Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
+Refuted/unverified claims: [`refuted-claims.md`](../knowledge/refuted-claims.md) — read before proposing a technique; claims here were examined and rejected, with the reasoning.
```

## 2026-10-04 21:29 — 174 diff lines
- items: 58 (supported 52), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 58 items, 27 supported, 4 FP rules, 1 chains
+> evidence: 58 items, 52 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -50,53 +50,53 @@
 - Because the tester cannot predict the temporary filename, the practical approach is to hold an LFI request open indefinitely and brute-force candidate names inside that window, converting connection lifetime into a search budget.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the server or an intermediary aborts the long-lived request well before the candidate space is covered, or if the request terminates on the first miss instead of continuing through the list.
   - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
-- Bulletin board allows attackers to determine the existence of files using the avatar.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Bulletin board allows attackers to determine the existence of files using the avatar.".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "By using special elements such as ".." and "/" separators, attackers can escape outside of".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file ( CWE-306 ), then uses .. path traversal sequences ( CWE-23 ) in the file to access unexpected files, as exploited in the wild per CISA KEV.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: Cloud computing virtualization platform does not require authentication for upload ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: external control of values for user's desired language and theme enables path traversal.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: external control of values for user's desired language and theme enables path trave".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: library file sends a redirect if it is directly requested but continues to execute, allowing remote file inclusion and path traversal.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chain: library file sends a redirect if it is directly requested but continues to execute,".
+- Bulletin board allows attackers to determine the existence of files using the avatar.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Bulletin board allows attackers to determine the existence of files using the av”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“By using special elements such as ".." and "/" separators, attackers can escape ”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
+- Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file ( CWE-306 ), then uses .. path traversal sequences ( CWE-23 ) in the file to access unexpected files, as exploited in the wild per CISA KEV.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: Cloud computing virtualization platform does not require authentication f”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- Chain: external control of values for user's desired language and theme enables path traversal.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: external control of values for user's desired language and theme enables ”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- Chain: library file sends a redirect if it is directly requested but continues to execute, allowing remote file inclusion and path traversal.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: library file sends a redirect if it is directly requested but continues t”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - For example, appending a new account at the end of a password file may allow an attacker to bypass authentication.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, appending a new account at the end of a password file may allow an attacker t".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, if an attacker provides ../../../../etc/passwd as input, the script will fetch and display the contents of the system's password file.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, if an attacker provides ../../../../etc/passwd as input, the script will fetc".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute path.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "For example, if the current working directory is /home/user/documents, but the user inputs".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, if the user supplies an absolute path, the os.path.join() function will discard t".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "However, the path is not validated or modified to prevent it from containing relative or a".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Ideally, the file path should be validated and restricted to a specific directory to prevent unauthorized file access.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, the file path should be validated and restricted to a specific directory to preve".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Ideally, the path should be resolved relative to some kind of application or user home directory.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Ideally, the path should be resolved relative to some kind of application or user home dir".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If errors must be captured in some detail, record them in log messages, but consider what ".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If the targeted file is used for a security mechanism, then the attacker may be able to by".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In many programming languages, the injection of a null byte (the 0 or NUL) may allow an at".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.  _(merged 2 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In the context of path traversal, error messages which disclose path information can help ".
+- For example, if an attacker provides ../../../../etc/passwd as input, the script will fetch and display the contents of the system's password file.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, if an attacker provides ../../../../etc/passwd as input, the script”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute path.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, if the current working directory is /home/user/documents, but the u”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, if the user supplies an absolute path, the os.path.join() function will”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, the path is not validated or modified to prevent it from containing rel”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- Ideally, the file path should be validated and restricted to a specific directory to prevent unauthorized file access.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, the file path should be validated and restricted to a specific director”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- Ideally, the path should be resolved relative to some kind of application or user home directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, the path should be resolved relative to some kind of application or use”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If errors must be captured in some detail, record them in log messages, but cons”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If the targeted file is used for a security mechanism, then the attacker may be ”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
+- In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In many programming languages, the injection of a null byte (the 0 or NUL) may a”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.  _(merged 2 duplicate row(s))_
+  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In the context of path traversal, error messages which disclose path information”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
 - Including an attacker-influenced path lets an absolute path such as /etc/passwd or the Windows hosts file be read without any traversal sequence at all.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the application validates the path against an allow-list of permitted directories rather than rejecting traversal sequences, in which case an absolute path outside the allow-list is refused.
@@ -110,32 +110,32 @@
 - Otherwise, store them in a separate directory and use the web server's access control capabilities to prevent attackers from directly requesting them.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Otherwise, store them in a separate directory and use the web server's access control capa".
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Since the code does not check the filename that is provided in the header, an attacker can".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "That way, a successful attack will not immediately give the attacker access to the rest of".
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The attacker may be able read the contents of unexpected files and expose sensitive data.  _(merged 1 duplicate row(s))_ _(unverified)_
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker may be able read the contents of unexpected files and expose sensitive data.".
... (truncated)
```

## 2026-10-28 14:45 — 33 diff lines
- items: 56 (supported 50), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 58 items, 52 supported, 4 FP rules, 1 chains
+> evidence: 56 items, 50 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -95,9 +95,9 @@
 - In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In many programming languages, the injection of a null byte (the 0 or NUL) may a”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.  _(merged 2 duplicate row(s))_
+- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In the context of path traversal, error messages which disclose path information”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - Including an attacker-influenced path lets an absolute path such as /etc/passwd or the Windows hosts file be read without any traversal sequence at all.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the application validates the path against an allow-list of permitted directories rather than rejecting traversal sequences, in which case an absolute path outside the allow-list is refused.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
@@ -119,9 +119,6 @@
 - The attacker may be able read the contents of unexpected files and expose sensitive data.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker may be able read the contents of unexpected files and expose sensit”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- The effectiveness of this mitigation depends on the prevention capabilities of the specific sandbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The effectiveness of this mitigation depends on the prevention capabilities of t”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - The in-flight request body is reachable through the process file-descriptor table, so once /proc walking yields fd paths, feeding those paths straight into the LFI parameter includes the buffered request bytes directly.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the discovered fd paths return empty or non-executable content through the sink, or return whatever file the descriptor points at rather than the buffered request body.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
```

## 2026-10-28 21:18 — 37 diff lines
- items: 62 (supported 56), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 56 items, 50 supported, 4 FP rules, 1 chains
+> evidence: 62 items, 56 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -200,6 +200,15 @@
 - An LFI sink is an execution primitive rather than a read primitive, so the moment it can be pointed at a file the tester controls the included content runs with the web server's privileges.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the sink returns the uploaded file's content as inert data without executing, for example because the include is downgraded to a read or the file's extension is never interpreted.
   - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
+- Path traversal enables reading arbitrary files (confidentiality breach), and where the vulnerable input flows into a file include/execute primitive (PHP include, LFI, JSP/SQL), it enables code execution via log poisoning, wrapper protocols, or upload of a webshell.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Run the serving process with the minimum filesystem permissions needed so even a successful traversal reaches only files the process account can read; serve files through an allowlist; replace raw paths with server-side identifiers.
+  - Sources: <https://community.owasp.org/attacks/Path_Traversal> · <https://cwe.mitre.org/data/published/cwe_latest.pdf> · <https://safeguard.sh/resources/blog/what-is-path-traversal>
+
+## Variants
+
+- Path traversal has distinct CWE variants: CWE-23 relative path traversal (parent-directory sequences), CWE-36 absolute path traversal (direct absolute paths bypass base directories entirely), and CWE-59 improper link resolution (symlink following).  _(merged 1 duplicate row(s))_
+  - **Disproof:** Reject absolute path prefixes ('/', 'C:\') as a defense-in-depth layer; prefer opaque identifiers mapped server-side; verify every archive entry name before extraction; follow the canonical path chain and resolve symlinks explicitly before asserting containment.
+  - Sources: <https://cwe.mitre.org/data/definitions/22> · <https://cwe.mitre.org/data/published/cwe_v4.16.pdf> · <https://eligof.github.io/Web-App-Pentesting-Playbook/vulns/path-traversal.html>
 
 ## Defence bypasses
 
@@ -212,6 +221,9 @@
 - Confining the resolved path under a base directory by string prefix does not contain a symbolic link, because resolving the link replaces the component and discards all preceding parts of the path when the link body is absolute.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the open itself is confined below the base rather than merely checked - resolving with an openat-style call relative to a directory file descriptor for the base directory, so the kernel performs component resolution with that directory as the root and cannot escape it by any path, because a '..' or an absolute link body cannot climb above the descriptor. It is also false where the service runs with a chroot, a container mount namespace, or a filesystem sandbox that makes the out-of-tree target unreadable, in which case the symlink exists but reaches nothing. And the finding needs the write: an attacker-controlled directory that is not writable gives no place to plant the link, so a report without a demonstrated link creation is a hypothesis.
   - Sources: <https://werkzeug.palletsprojects.com/en/stable/utils/> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
+- Path traversal payloads are typically obfuscated to defeat simple filters: URL encoding (%2e%2e%2f), double URL encoding (%252e%252e%252f), partial encoding (..%2f), null-byte termination (%00 on legacy PHP < 5.3.4), and filter bypasses such as '....//' that survive non-recursive replacement.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Canonicalize the path with realpath/getCanonicalPath/Path.resolve to an absolute path that collapses all encoding variants, then assert containment with a separator-aware comparison; reject null bytes, backslashes, and absolute-path markers as a defense-in-depth layer.
+  - Sources: <https://desecurity.github.io/hacktricks/pentesting-web/file-inclusion/> · <https://eligof.github.io/Web-App-Pentesting-Playbook/vulns/path-traversal.html> · <https://enriquefolte.com/manual/03_Exploitation/Web_Exploitation/LFI_Path_Traversal_Bypasses>
 
 
 ## Hunt procedure
```

## 2026-10-31 06:41 — 110 diff lines
- items: 62 (supported 44), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 62 items, 56 supported, 4 FP rules, 1 chains
+> evidence: 62 items, 44 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -20,7 +20,7 @@
 
 ## Prerequisites (do not start without these)
 
-- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.  _(merged 1 duplicate row(s))_
+- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted if /proc/<pid>/cmdline reads come back empty or error out through an LFI sink that successfully returns other known local files, showing the file inclusion cannot enumerate process metadata.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
 - The chain is gated on three conditions that must hold together: the nested remote fetch needs allow_url_fopen=On, the LFI sink must be permitted to include from the writable temp directory, and a path-disclosure primitive must reveal the live temp file name.  _(merged 1 duplicate row(s))_
@@ -86,7 +86,7 @@
 - Ideally, the path should be resolved relative to some kind of application or user home directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, the path should be resolved relative to some kind of application or use”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.  _(merged 1 duplicate row(s))_
+- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If errors must be captured in some detail, record them in log messages, but cons”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism.  _(merged 1 duplicate row(s))_
@@ -113,7 +113,7 @@
 - Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Since the code does not check the filename that is provided in the header, an at”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment.  _(merged 1 duplicate row(s))_
+- That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“That way, a successful attack will not immediately give the attacker access to t”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - The attacker may be able read the contents of unexpected files and expose sensitive data.  _(merged 1 duplicate row(s))_
@@ -125,13 +125,13 @@
 - The path is checked against an expected directory (/home/cwe/documents); otherwise, an attacker could provide relative path sequences like ".." to cause normpath() to generate paths that are outside the intended directory ( CWE-23 ).  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The path is checked against an expected directory (/home/cwe/documents); otherwi”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- This can give attackers enough room to bypass the intended validation.  _(merged 1 duplicate row(s))_
+- This can give attackers enough room to bypass the intended validation.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This can give attackers enough room to bypass the intended validation.”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - This could allow an attacker to upload any executable file or other file with malicious code.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This could allow an attacker to upload any executable file or other file with ma”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- This may prevent the product from working at all and in the case of protection mechanisms such as authentication, it has the potential to lock out product users.  _(merged 1 duplicate row(s))_
+- This may prevent the product from working at all and in the case of protection mechanisms such as authentication, it has the potential to lock out product users.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This may prevent the product from working at all and in the case of protection m”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - When a single temp file does not live long enough to be caught by the LFI, saturating the workers with concurrent requests widens the window so at least one buffered body file survives for the file inclusion to reach.  _(merged 1 duplicate row(s))_
@@ -149,13 +149,13 @@
 
 ## Tests
 
-- To decide this case, observe: A bundled asset such as a properties template returns 200 through a classpath fallback even when the filesystem branch is unreachable, which is exactly the false positive that makes a controller look exploitable when it is not.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: A bundled asset such as a properties template returns 200 through a classpath fallback even when the filesystem branch is unreachable, which is exactly the false positive that makes a controller look exploitable when it is not.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.validation.disk_only_file_probe) states the full boundary.
   - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://projectdiscovery.io/blog/how-to-research-web-vulnerabilities>
 - To decide this case, observe: Discard the report when the only artefact is your own filename echoed back in an error message, a stack trace, a directory listing of the web root, or a session cookie dropped on a custom 404 page, because none of those read a file outside the intended root.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
-- To decide this case, observe: Step: send the identical traversal payload twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory.  _(merged 1 duplicate row(s))_
+- To decide this case, observe: Step: send the identical traversal payload twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.bypass.percent_encoding_normalization_defeats_allowlist) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013>
 
@@ -164,7 +164,7 @@
 - Behaviour on a static-file prefix says nothing about a parameterised download handler, and the reverse holds too - each endpoint needs its own probe because the two are served by different code entirely.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when both surfaces are served by the same confined component - a single static-file handler in front of every asset class, or a CDN or object-store gateway that applies one prefix rule to all buckets - in which case the static route's behaviour is genuinely informative about the download route. It also fails when the static surface is served by the web server itself from a document root, since the server's own path handling is a separate implementation and equally consistent across every alias it serves. And a specific finding on either endpoint still stands on its own evidence; this rule is only about the transfer of conclusions between endpoints.
   - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://werkzeug.palletsprojects.com/en/stable/utils/>
-- Confirm an arbitrary file read by fetching a file that exists only on disk, not a resource bundled in the application's classpath or JAR.  _(merged 1 duplicate row(s))_
+- Confirm an arbitrary file read by fetching a file that exists only on disk, not a resource bundled in the application's classpath or JAR.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If a file that exists only on disk returns 404 or an error while the bundled asset returns 200, the read comes from the classpath and the finding is not actionable on that host.
   - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://projectdiscovery.io/blog/how-to-research-web-vulnerabilities>
 
@@ -179,10 +179,10 @@
 - A filename=../../../etc/passwd payload sent in a URL path segment or a multipart/form-data filename that the front-end web server removes before the application sees it is not path traversal, because the ../ sequence that would escape the base directory is neutralised upstream of the filesystem call and the read resolves inside the intended directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** The rule stops being true when a context exists in which the sequence is not stripped — a query-string or JSON body parameter, a header such as X-Forwarded-Prefix, a filename that arrives base64- or multipart-encoded and is decoded by application code, or a second proxy hop that does not normalise — because then ../ does reach the pathname constructor and the resolved path leaves the restricted directory, which is exactly the CWE-22 condition.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- A response whose echoed path has ./ and ../ components stripped is consistent with normalisation by the client, the server, the framework, or the terminal - it does not by itself evidence an input filter, and it is not proof the traversal failed either.  _(merged 1 duplicate row(s))_
+- A response whose echoed path has ./ and ../ components stripped is consistent with normalisation by the client, the server, the framework, or the terminal - it does not by itself evidence an input filter, and it is not proof the traversal failed either.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The claim is false when the normalisation is provably server-side and effective - you can show the request as received by the origin, for example through a request log or a reflected value that only the server could have computed, and the traversal payload in that same form still fails, which is a genuine control. It is also false where the client is not in the picture at all: a request made from a script with a raw socket, a binary body carrying the path, or a file upload field bypasses any browser canonicalisation, so evidence from that channel is not subject to this ambiguity. And a genuinely successful read is a finding regardless of how many stages normalised the string on the way in, because the read happened.
   - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
-- A traversal payload that returns the same content as the baseline request is not a traversal; the path was normalized or rejected before the file layer.  _(merged 1 duplicate row(s))_
+- A traversal payload that returns the same content as the baseline request is not a traversal; the path was normalized or rejected before the file layer.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the identical response is because a CDN or reverse proxy caches by URL prefix and ignores your dot segments, then a cache-busting query parameter that still returns the outside-directory file means the traversal is real and the cache was the only thing hiding it.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 - A user-supplied filename joined to a base directory and then canonicalised with a platform API (realpath, Path.getCanonicalPath, GetFullPath, abs_path) whose result still begins with the expected base directory is not path traversal, because canonicalisation resolves the .. segments and symlinks and the read stays inside the restricted directory the check named.  _(merged 1 duplicate row(s))_
@@ -191,7 +191,7 @@
 
 ## Evidence requirements
 
-- A convincing observation for this class is: The finding survives when the response body contains data from the targeted file and that content differs from anything served by the same route with a legitimate name.  _(merged 1 duplicate row(s))_
+- A convincing observation for this class is: The finding survives when the response body contains data from the targeted file and that content differs from anything served by the same route with a legitimate name.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 
@@ -215,7 +215,7 @@
 - A local file inclusion filter that strips '../' is bypassed by re-encoding the traversal (%2e%2e%2f), because the filter matches the decoded form the request never carries.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the server percent-decodes the parameter before filtering, in which case the encoded sequence is normalised to ../ and rejected; the bypass only exists where filtering happens on the raw, undecoded request value.
   - Sources: <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
-- A traversal allowlist is bypassed when the filter compares the raw request path but the backend normalizes percent-encoded octets before resolving the file.  _(merged 1 duplicate row(s))_
+- A traversal allowlist is bypassed when the filter compares the raw request path but the backend normalizes percent-encoded octets before resolving the file.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the percent-encoded form is rejected identically to the literal form, or if the backend serves neither variant outside the intended directory, no allowlist bypass exists and the payload is simply blocked.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013>
 - Confining the resolved path under a base directory by string prefix does not contain a symbolic link, because resolving the link replaces the component and discards all preceding parts of the path when the link body is absolute.  _(merged 1 duplicate row(s))_
```

## 2026-11-02 23:13 — 12 diff lines
- items: 62 (supported 44), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -240,8 +240,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/path_traversal/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
+Full class document: `skills/web/path_traversal/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id path_traversal`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
-Refuted/unverified claims: [`refuted-claims.md`](../knowledge/refuted-claims.md) — read before proposing a technique; claims here were examined and rejected, with the reasoning.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 62 (supported 44), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -5,7 +5,8 @@
 
 # Path Traversal / File Inclusion — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:36 — 42 diff lines
- items: 66 (supported 48), FP rules 2, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 62 items, 44 supported, 2 FP rules, 1 chains
+> evidence: 66 items, 48 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -124,8 +124,20 @@
   - **Disproof:** Refuted when the wrapper scheme is disabled or the allow-list excludes any path containing a stream wrapper, in which case the request returns no source text.
   - Sources: <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
 
+## Tests
+
+- A path traversal flaw is proven when a parameter containing dot-dot-slash sequences reads a file outside the intended web root, such as the system password file.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the traversal request returns the same not-found response as the non-existent filename control, so the file lookup is confined to the web root The distinguishing check is the response body for the traversal filename versus the response body for the non-existent filename control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
+- A path traversal variant is proven when an absolute pathname in a parameter reads a file outside the intended directory, without any dot-dot sequences.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the absolute pathname request is rejected or returns the not-found control response, so the parameter is not used as an unrestricted filesystem path The distinguishing check is the response body for the absolute pathname versus the response body for the non-existent absolute pathname control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+
 ## Validation bar (how to prove it)
 
+- A path traversal attempt is supported when error messages disclose filesystem path information, which helps an attacker craft the correct traversal strings for the target hierarchy.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when error responses contain no filesystem path information and are identical for the invalid and traversal requests, so the errors do not assist traversal The distinguishing check is the error response text for the traversal request versus the error response text for the invalid filename baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - Behaviour on a static-file prefix says nothing about a parameterised download handler, and the reverse holds too - each endpoint needs its own probe because the two are served by different code entirely.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when both surfaces are served by the same confined component - a single static-file handler in front of every asset class, or a CDN or object-store gateway that applies one prefix rule to all buckets - in which case the static route's behaviour is genuinely informative about the download route. It also fails when the static surface is served by the web server itself from a document root, since the server's own path handling is a separate implementation and equally consistent across every alias it serves. And a specific finding on either endpoint still stands on its own evidence; this rule is only about the transfer of conclusions between endpoints.
   - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://werkzeug.palletsprojects.com/en/stable/utils/>
@@ -150,6 +162,9 @@
 
 ## Variants
 
+- A path traversal variant uses double-encoded dot-dot sequences to bypass a filter that only decodes the parameter once before checking for traversal patterns.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the double-encoded sequence is treated as a literal filename and returns the not-found control response, so decoding happens before or after filtering consistently The distinguishing check is the response body for the double-encoded traversal versus the response body for the double-encoded non-existent filename If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
 - Path traversal has distinct CWE variants: CWE-23 relative path traversal (parent-directory sequences), CWE-36 absolute path traversal (direct absolute paths bypass base directories entirely), and CWE-59 improper link resolution (symlink following).  _(merged 1 duplicate row(s))_
   - **Disproof:** Reject absolute path prefixes ('/', 'C:\') as a defense-in-depth layer; prefer opaque identifiers mapped server-side; verify every archive entry name before extraction; follow the canonical path chain and resolve symlinks explicitly before asserting containment.
   - Sources: <https://cwe.mitre.org/data/definitions/22> · <https://cwe.mitre.org/data/published/cwe_v4.16.pdf> · <https://eligof.github.io/Web-App-Pentesting-Playbook/vulns/path-traversal.html>
```

## 2026-11-04 00:37 — 24 diff lines
- items: 66 (supported 48), FP rules 3, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 66 items, 48 supported, 2 FP rules, 1 chains
+> evidence: 66 items, 48 supported, 3 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -181,6 +181,12 @@
   - **Disproof:** Canonicalize the path with realpath/getCanonicalPath/Path.resolve to an absolute path that collapses all encoding variants, then assert containment with a separator-aware comparison; reject null bytes, backslashes, and absolute-path markers as a defense-in-depth layer.
   - Sources: <https://desecurity.github.io/hacktricks/pentesting-web/file-inclusion/> · <https://eligof.github.io/Web-App-Pentesting-Playbook/vulns/path-traversal.html> · <https://enriquefolte.com/manual/03_Exploitation/Web_Exploitation/LFI_Path_Traversal_Bypasses>
 
+## Rejected before you report
+
+- **A filename parameter containing dot-dot sequences returned a different error, so traversal is possible**
+  - Killed by: both returned the identical 400 with a generic invalid-filename message, so the traversal was rejected as a malformed filename
+  - Rule: a different error on traversal input is not a finding until the traversal request returns file content the control does not
+
 
 ## Hunt procedure
 
```

## 2026-11-04 00:37 — 21 diff lines
- items: 66 (supported 48), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 66 items, 48 supported, 3 FP rules, 1 chains
+> evidence: 66 items, 48 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -186,6 +186,9 @@
 - **A filename parameter containing dot-dot sequences returned a different error, so traversal is possible**
   - Killed by: both returned the identical 400 with a generic invalid-filename message, so the traversal was rejected as a malformed filename
   - Rule: a different error on traversal input is not a finding until the traversal request returns file content the control does not
+- **Reading a file with an absolute path returned the file, so absolute path traversal works**
+  - Killed by: the anonymous request was denied and the file was a public asset also served at its normal URL, so no private file was read outside the web root
+  - Rule: an absolute-path 200 is not a finding until the content is shown to be private and unreachable by its normal public path
 
 
 ## Hunt procedure
```

## 2026-11-04 00:46 — 21 diff lines
- items: 66 (supported 47), FP rules 4, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 66 items, 48 supported, 4 FP rules, 1 chains
+> evidence: 66 items, 47 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -126,9 +126,6 @@
 
 ## Tests
 
-- A path traversal flaw is proven when a parameter containing dot-dot-slash sequences reads a file outside the intended web root, such as the system password file.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the traversal request returns the same not-found response as the non-existent filename control, so the file lookup is confined to the web root The distinguishing check is the response body for the traversal filename versus the response body for the non-existent filename control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
-  - Sources: <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
 - A path traversal variant is proven when an absolute pathname in a parameter reads a file outside the intended directory, without any dot-dot sequences.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the absolute pathname request is rejected or returns the not-found control response, so the parameter is not used as an unrestricted filesystem path The distinguishing check is the response body for the absolute pathname versus the response body for the non-existent absolute pathname control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
```

## 2026-11-04 03:21 — 40 diff lines
- items: 66 (supported 49), FP rules 6, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 66 items, 47 supported, 4 FP rules, 1 chains
+> evidence: 66 items, 49 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -126,9 +126,15 @@
 
 ## Tests
 
+- A path traversal flaw is proven when a parameter containing dot-dot-slash sequences reads a file outside the intended web root, such as the system password file.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the traversal request returns the same not-found response as the non-existent filename control, so the file lookup is confined to the web root The distinguishing check is the response body for the traversal filename versus the response body for the non-existent filename control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
 - A path traversal variant is proven when an absolute pathname in a parameter reads a file outside the intended directory, without any dot-dot sequences.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the absolute pathname request is rejected or returns the not-found control response, so the parameter is not used as an unrestricted filesystem path The distinguishing check is the response body for the absolute pathname versus the response body for the non-existent absolute pathname control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- To decide this case, observe: Step: send the identical traversal payload twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.bypass.percent_encoding_normalization_defeats_allowlist) states the full boundary.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://owasp.org/www-community/attacks/Path_Traversal>
 
 ## Validation bar (how to prove it)
 
@@ -186,6 +192,12 @@
 - **Reading a file with an absolute path returned the file, so absolute path traversal works**
   - Killed by: the anonymous request was denied and the file was a public asset also served at its normal URL, so no private file was read outside the web root
   - Rule: an absolute-path 200 is not a finding until the content is shown to be private and unreachable by its normal public path
+- **A user-supplied filename joined to a base directory and then canonicalised with a platform API (realpath, Path.getCanonicalPath, GetFullPath, abs_path) whose result still begins with the expected base directory is not path traversal, because canonicalisation resolves the .. segments and symlinks and the read stays inside the restricted directory the check named.**
+  - Killed by: The rule is wrong when canonicalisation happens before validation rather than after (encoding introduced after the check), when the prefix test is a bare string compare so that /var/www/images_evil passes a check against /var/www/images, when the canonical base itself is attacker-influenced (a symlinked upload directory or a user-supplied base), when a TOCTOU swap replaces the validated path component before the open, or when the sink is not the filesystem but a shell, an include statement or an archive extractor that re-interprets the un-canonicalised string.
+  - Rule: A user-supplied filename joined to a base directory and then canonicalised with a platform API (realpath, Path.getCanonicalPath, GetFullPath, abs_path) whose result still begins with the expected base directory is not path traversal, because canonicalisation resolves the .. segments and symlinks and the read stays inside the restricted directory the check named.
+- **A filename=../../../etc/passwd payload sent in a URL path segment or a multipart/form-data filename that the front-end web server removes before the application sees it is not path traversal, because the ../ sequence that would escape the base directory is neutralised upstream of the filesystem call and the read resolves inside the intended directory.**
+  - Killed by: The rule stops being true when a context exists in which the sequence is not stripped — a query-string or JSON body parameter, a header such as X-Forwarded-Prefix, a filename that arrives base64- or multipart-encoded and is decoded by application code, or a second proxy hop that does not normalise — because then ../ does reach the pathname constructor and the resolved path leaves the restricted directory, which is exactly the CWE-22 condition.
+  - Rule: A filename=../../../etc/passwd payload sent in a URL path segment or a multipart/form-data filename that the front-end web server removes before the application sees it is not path traversal, because the ../ sequence that would escape the base directory is neutralised upstream of the filesystem call and the read resolves inside the intended directory.
 
 
 ## Hunt procedure
```

## 2026-11-04 03:45 — 21 diff lines
- items: 67 (supported 50), FP rules 6, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 66 items, 49 supported, 6 FP rules, 1 chains
+> evidence: 67 items, 50 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -168,6 +168,9 @@
 - A path traversal variant uses double-encoded dot-dot sequences to bypass a filter that only decodes the parameter once before checking for traversal patterns.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the double-encoded sequence is treated as a literal filename and returns the not-found control response, so decoding happens before or after filtering consistently The distinguishing check is the response body for the double-encoded traversal versus the response body for the double-encoded non-existent filename If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
+- Path traversal double encoding is a variant where doubly URL-encoded dot segments bypass a filter and reach a parent directory file.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when doubly encoded traversal is decoded twice by the filter and rejected, with no parent directory file returned.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - Path traversal has distinct CWE variants: CWE-23 relative path traversal (parent-directory sequences), CWE-36 absolute path traversal (direct absolute paths bypass base directories entirely), and CWE-59 improper link resolution (symlink following).  _(merged 1 duplicate row(s))_
   - **Disproof:** Reject absolute path prefixes ('/', 'C:\') as a defense-in-depth layer; prefer opaque identifiers mapped server-side; verify every archive entry name before extraction; follow the canonical path chain and resolve symlinks explicitly before asserting containment.
   - Sources: <https://cwe.mitre.org/data/definitions/22> · <https://cwe.mitre.org/data/published/cwe_v4.16.pdf> · <https://eligof.github.io/Web-App-Pentesting-Playbook/vulns/path-traversal.html>
```

## 2026-11-04 05:14 — 21 diff lines
- items: 68 (supported 51), FP rules 6, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 67 items, 50 supported, 6 FP rules, 1 chains
+> evidence: 68 items, 51 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -129,6 +129,9 @@
 - A path traversal flaw is proven when a parameter containing dot-dot-slash sequences reads a file outside the intended web root, such as the system password file.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the traversal request returns the same not-found response as the non-existent filename control, so the file lookup is confined to the web root The distinguishing check is the response body for the traversal filename versus the response body for the non-existent filename control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
+- A path traversal test is proven when relative path traversal reads files outside the intended directory, because the traversal sequence moves the file path upward.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the traversal path returns no file content and matches the nonexistent-file control, so no outside file was read. The distinguishing check is the traversal content versus the baseline.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - A path traversal variant is proven when an absolute pathname in a parameter reads a file outside the intended directory, without any dot-dot sequences.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the absolute pathname request is rejected or returns the not-found control response, so the parameter is not used as an unrestricted filesystem path The distinguishing check is the response body for the absolute pathname versus the response body for the non-existent absolute pathname control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
```

## 2026-11-04 16:26 — 11 diff lines
- items: 71 (supported 51), FP rules 6, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 68 items, 51 supported, 6 FP rules, 1 chains
+> evidence: 71 items, 51 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
```

## 2026-11-05 00:27 — 37 diff lines
- items: 71 (supported 54), FP rules 6, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 71 items, 51 supported, 6 FP rules, 1 chains
+> evidence: 71 items, 54 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -42,6 +42,9 @@
 
 ## Techniques (what to change)
 
+- A canonicalisation-then-prefix check that does not resolve symlinks/junctions can be escaped by a symlink inside the allowed base directory pointing outside it, because resolving the link replaces the path component — so the prefix assertion passes while the open lands on an unintended file.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If a symlink inside the base directory pointing to an outside file is rejected or resolved to its target and then fails the prefix check (or opens are done with `O_NOFOLLOW`/equivalent), link following is not exploitable on that implementation.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/59.html> · <https://portswigger.net/web-security/path-traversal>
 - A directory listing from a traversal probe is only a map, not a result - the real file surface is reached by pushing the discovered folder name through the LFI sink and seeing whether it resolves to server-side files.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the discovered folder name through the LFI sink errors out while other known local files resolve fine, or if the listing is a static client-side index that does not correspond to any server-side path.
   - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
@@ -96,9 +99,15 @@
 - Once the held-open behaviour is confirmed in the lab or on the target version, scattering thousands of timed-out uploads raises the odds that one of those candidates is caught by the LFI, using fewer long-lived connections than brute force would.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the same held-open behaviour cannot be reproduced on the target version, or if repeated uploads leave nothing retrievable because cleanup deletes every candidate before the include lands.
   - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
+- Samsung MagicINFO 9's CVE-2024-7399 patch checked paths without normalising them, so CVE-2025-4632 bypasses it with double URL-encoding (`%252e%252e/`), Windows backslash separators (`..\` where only `/` was checked), and null-byte extension tricks — a pattern for any patch that validates before normalisation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If double-encoded and backslash-mixed payloads return the same blocked/404 control as plain `../` on a patched build (>= 21.1052), the validator normalises before checking and the bypass does not apply.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/path-traversal> · <https://lyrie.ai/research/research/samsung-magicinfo-cve-2024-7399-mirai-digital-signage-rce>
 - Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Since the code does not check the filename that is provided in the header, an at”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- Stackfield (CVE-2026-28373) derives output locations during decryption of an organisation data export from attacker-controlled `filePath`/`fileGuid` values without validation, letting a low-privileged attacker write arbitrary files outside the export directory and reach RCE — traversal via archive/export metadata, not a URL filename parameter.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** If a crafted export with traversing `filePath`/`fileGuid` values writes only inside the export directory (or is rejected) on a patched build, the metadata fields are validated/contained and the traversal does not exist.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/path-traversal> · <https://www.rcesecurity.com/categories/exploit/>
 - The attacker may be able read the contents of unexpected files and expose sensitive data.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker may be able read the contents of unexpected files and expose sensit”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
```

## 2026-11-05 14:14 — 107 diff lines
- items: 71 (supported 65), FP rules 8, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 71 items, 54 supported, 6 FP rules, 1 chains
+> evidence: 71 items, 65 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -21,6 +21,9 @@
 
 ## Prerequisites (do not start without these)
 
+- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if /proc/<pid>/cmdline reads come back empty or error out through an LFI sink that successfully returns other known local files, showing the file inclusion cannot enumerate process metadata.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
 - The chain is gated on three conditions that must hold together: the nested remote fetch needs allow_url_fopen=On, the LFI sink must be permitted to include from the writable temp directory, and a path-disclosure primitive must reveal the live temp file name.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if the chain still reaches execution on a host with allow_url_fopen=Off, or on a host with no path-disclosure primitive, or where the sink refuses paths inside the temp directory.
   - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
@@ -84,6 +87,9 @@
 - Ideally, the path should be resolved relative to some kind of application or user home directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, the path should be resolved relative to some kind of application or use”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If errors must be captured in some detail, record them in log messages, but cons”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If the targeted file is used for a security mechanism, then the attacker may be ”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
@@ -108,6 +114,9 @@
 - Stackfield (CVE-2026-28373) derives output locations during decryption of an organisation data export from attacker-controlled `filePath`/`fileGuid` values without validation, letting a low-privileged attacker write arbitrary files outside the export directory and reach RCE — traversal via archive/export metadata, not a URL filename parameter.  _(merged 1 duplicate row(s))_
   - **Disproof:** ** If a crafted export with traversing `filePath`/`fileGuid` values writes only inside the export directory (or is rejected) on a patched build, the metadata fields are validated/contained and the traversal does not exist.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/path-traversal> · <https://www.rcesecurity.com/categories/exploit/>
+- That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“That way, a successful attack will not immediately give the attacker access to t”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - The attacker may be able read the contents of unexpected files and expose sensitive data.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker may be able read the contents of unexpected files and expose sensit”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
@@ -117,8 +126,14 @@
 - The path is checked against an expected directory (/home/cwe/documents); otherwise, an attacker could provide relative path sequences like ".." to cause normpath() to generate paths that are outside the intended directory ( CWE-23 ).  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The path is checked against an expected directory (/home/cwe/documents); otherwi”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- This can give attackers enough room to bypass the intended validation.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This can give attackers enough room to bypass the intended validation.”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
 - This could allow an attacker to upload any executable file or other file with malicious code.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This could allow an attacker to upload any executable file or other file with ma”) does not occur under a test that isolates that control.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- This may prevent the product from working at all and in the case of protection mechanisms such as authentication, it has the potential to lock out product users.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This may prevent the product from working at all and in the case of protection m”) does not occur under a test that isolates that control.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
 - When a single temp file does not live long enough to be caught by the LFI, saturating the workers with concurrent requests widens the window so at least one buffered body file survives for the file inclusion to reach.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted if raising concurrency changes nothing about how often the fd-path file inclusion catches a temp file, or if the added load recycles workers so file lifetime shrinks rather than grows.
@@ -144,6 +159,9 @@
 - A path traversal variant is proven when an absolute pathname in a parameter reads a file outside the intended directory, without any dot-dot sequences.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the absolute pathname request is rejected or returns the not-found control response, so the parameter is not used as an unrestricted filesystem path The distinguishing check is the response body for the absolute pathname versus the response body for the non-existent absolute pathname control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- To decide this case, observe: A bundled asset such as a properties template returns 200 through a classpath fallback even when the filesystem branch is unreachable, which is exactly the false positive that makes a controller look exploitable when it is not.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.validation.disk_only_file_probe) states the full boundary.
+  - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://projectdiscovery.io/blog/how-to-research-web-vulnerabilities>
 - To decide this case, observe: Step: send the identical traversal payload twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.bypass.percent_encoding_normalization_defeats_allowlist) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://owasp.org/www-community/attacks/Path_Traversal>
@@ -156,15 +174,30 @@
 - Behaviour on a static-file prefix says nothing about a parameterised download handler, and the reverse holds too - each endpoint needs its own probe because the two are served by different code entirely.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when both surfaces are served by the same confined component - a single static-file handler in front of every asset class, or a CDN or object-store gateway that applies one prefix rule to all buckets - in which case the static route's behaviour is genuinely informative about the download route. It also fails when the static surface is served by the web server itself from a document root, since the server's own path handling is a separate implementation and equally consistent across every alias it serves. And a specific finding on either endpoint still stands on its own evidence; this rule is only about the transfer of conclusions between endpoints.
   - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://werkzeug.palletsprojects.com/en/stable/utils/>
+- Confirm an arbitrary file read by fetching a file that exists only on disk, not a resource bundled in the application's classpath or JAR.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If a file that exists only on disk returns 404 or an error while the bundled asset returns 200, the read comes from the classpath and the finding is not actionable on that host.
+  - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://projectdiscovery.io/blog/how-to-research-web-vulnerabilities>
 
 ## False-positive rules (when to reject it)
 
 - A filename=../../../etc/passwd payload sent in a URL path segment or a multipart/form-data filename that the front-end web server removes before the application sees it is not path traversal, because the ../ sequence that would escape the base directory is neutralised upstream of the filesystem call and the read resolves inside the intended directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** The rule stops being true when a context exists in which the sequence is not stripped — a query-string or JSON body parameter, a header such as X-Forwarded-Prefix, a filename that arrives base64- or multipart-encoded and is decoded by application code, or a second proxy hop that does not normalise — because then ../ does reach the pathname constructor and the resolved path leaves the restricted directory, which is exactly the CWE-22 condition.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+- A response whose echoed path has ./ and ../ components stripped is consistent with normalisation by the client, the server, the framework, or the terminal - it does not by itself evidence an input filter, and it is not proof the traversal failed either.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is false when the normalisation is provably server-side and effective - you can show the request as received by the origin, for example through a request log or a reflected value that only the server could have computed, and the traversal payload in that same form still fails, which is a genuine control. It is also false where the client is not in the picture at all: a request made from a script with a raw socket, a binary body carrying the path, or a file upload field bypasses any browser canonicalisation, so evidence from that channel is not subject to this ambiguity. And a genuinely successful read is a finding regardless of how many stages normalised the string on the way in, because the read happened.
+  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
+- A traversal payload that returns the same content as the baseline request is not a traversal; the path was normalized or rejected before the file layer.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the identical response is because a CDN or reverse proxy caches by URL prefix and ignores your dot segments, then a cache-busting query parameter that still returns the outside-directory file means the traversal is real and the cache was the only thing hiding it.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 - A user-supplied filename joined to a base directory and then canonicalised with a platform API (realpath, Path.getCanonicalPath, GetFullPath, abs_path) whose result still begins with the expected base directory is not path traversal, because canonicalisation resolves the .. segments and symlinks and the read stays inside the restricted directory the check named.  _(merged 1 duplicate row(s))_
   - **Disproof:** The rule is wrong when canonicalisation happens before validation rather than after (encoding introduced after the check), when the prefix test is a bare string compare so that /var/www/images_evil passes a check against /var/www/images, when the canonical base itself is attacker-influenced (a symlinked upload directory or a user-supplied base), when a TOCTOU swap replaces the validated path component before the open, or when the sink is not the filesystem but a shell, an include statement or an archive extractor that re-interprets the un-canonicalised string.
   - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
+
+## Evidence requirements
+
+- A convincing observation for this class is: The finding survives when the response body contains data from the targeted file and that content differs from anything served by the same route with a legitimate name.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (path_traversal.fprule.error_page_echo_is_not_a_file_read) states the full boundary.
+  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://projectdiscovery.io/blog/nuclei-templates-april-2026>
 
 ## Impact framing
 
@@ -192,6 +225,9 @@
 - A local file inclusion filter that strips '../' is bypassed by re-encoding the traversal (%2e%2e%2f), because the filter matches the decoded form the request never carries.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the server percent-decodes the parameter before filtering, in which case the encoded sequence is normalised to ../ and rejected; the bypass only exists where filtering happens on the raw, undecoded request value.
   - Sources: <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
+- A traversal allowlist is bypassed when the filter compares the raw request path but the backend normalizes percent-encoded octets before resolving the file.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the percent-encoded form is rejected identically to the literal form, or if the backend serves neither variant outside the intended directory, no allowlist bypass exists and the payload is simply blocked.
+  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013>
 - Confining the resolved path under a base directory by string prefix does not contain a symbolic link, because resolving the link replaces the component and discards all preceding parts of the path when the link body is absolute.  _(merged 1 duplicate row(s))_
   - **Disproof:** The claim is false when the open itself is confined below the base rather than merely checked - resolving with an openat-style call relative to a directory file descriptor for the base directory, so the kernel performs component resolution with that directory as the root and cannot escape it by any path, because a '..' or an absolute link body cannot climb above the descriptor. It is also false where the service runs with a chroot, a container mount namespace, or a filesystem sandbox that makes the out-of-tree target unreadable, in which case the symlink exists but reaches nothing. And the finding needs the write: an attacker-controlled directory that is not writable gives no place to plant the link, so a report without a demonstrated link creation is a hypothesis.
   - Sources: <https://werkzeug.palletsprojects.com/en/stable/utils/> · <https://www.kernel.org/doc/html/latest/filesystems/path-lookup.html>
```

## 2026-11-05 15:22 — 34 diff lines
- items: 68 (supported 68), FP rules 8, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 71 items, 65 supported, 8 FP rules, 1 chains
+> evidence: 68 items, 68 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A filename or path built from user input escapes its intended directory.
@@ -165,6 +165,9 @@
 - To decide this case, observe: Step: send the identical traversal payload twice, once with literal ../ sequences and once with percent-encoded octets for the dot and slash, and compare the response body and status against a baseline request for the same file outside the served directory.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (path_traversal.bypass.percent_encoding_normalization_defeats_allowlist) states the full boundary.
   - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://owasp.org/www-community/attacks/Path_Traversal>
+- Zip-Slip extraction test: submitting a crafted archive with ../ entries and checking whether any file lands outside the extraction directory proves path traversal on unpack.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when no file appears outside the extraction directory in any of 3 trials with distinct ../ payloads.
+  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://community.owasp.org/attacks/Path_Traversal>
 
 ## Validation bar (how to prove it)
 
@@ -234,6 +237,12 @@
 - Path traversal payloads are typically obfuscated to defeat simple filters: URL encoding (%2e%2e%2f), double URL encoding (%252e%252e%252f), partial encoding (..%2f), null-byte termination (%00 on legacy PHP < 5.3.4), and filter bypasses such as '....//' that survive non-recursive replacement.  _(merged 1 duplicate row(s))_
   - **Disproof:** Canonicalize the path with realpath/getCanonicalPath/Path.resolve to an absolute path that collapses all encoding variants, then assert containment with a separator-aware comparison; reject null bytes, backslashes, and absolute-path markers as a defense-in-depth layer.
   - Sources: <https://desecurity.github.io/hacktricks/pentesting-web/file-inclusion/> · <https://eligof.github.io/Web-App-Pentesting-Playbook/vulns/path-traversal.html> · <https://enriquefolte.com/manual/03_Exploitation/Web_Exploitation/LFI_Path_Traversal_Bypasses>
+- The application blocks dangerous extensions with a blacklist, but the check is bypassable via parsing discrepancies: null-byte truncation (.php%00.jpg), double extensions (.php.jpg), case manipulation (.pHp), trailing characters (.php.), URL-encoded dots (%2Ephp), semicolons before the extension (.asp;.jpg), multibyte unicode dots, and non-recursive stripping of the prohibited string (exploit.p.phphp).  _(merged 1 duplicate row(s))_
+  - **Disproof:** If extension resolution happens after full percent-decoding and Unicode normalization on both sides (no decoding discrepancy), if null-byte handling is identical across validation and execution, if the filter applies the blacklisting recursively (p.phphp -> phphp -> stripped), and if both sides treat extension names case-sensitively, the payload is inert.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://portswigger.net/web-security/file-upload> · <https://zetsu.ninja/book/portswigger/file-upload/>
+- Validator filters that check only the scheme or a fixed denylist are bypassable using protocol-relative URLs (//evil.com), userinfo tricks (https://***@evil.com), backslashes (/\evil.com), URL-encoding, null-byte truncation, and tab/newline injection.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the application resolves the target through a strict allowlist, if it URL-decodes and canonicalizes the host before comparison, or if it validates against the fully resolved final URL, the bypass fails.
+  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://www.vulnsy.com/cheat-sheets/open-redirect> · <https://community.owasp.org/attacks/Path_Traversal>
 
 ## Rejected before you report
 
```

## 2026-11-05 16:26 — 11 diff lines
- items: 68 (supported 68), FP rules 8, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -242,7 +242,7 @@
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://portswigger.net/web-security/file-upload> · <https://zetsu.ninja/book/portswigger/file-upload/>
 - Validator filters that check only the scheme or a fixed denylist are bypassable using protocol-relative URLs (//evil.com), userinfo tricks (https://***@evil.com), backslashes (/\evil.com), URL-encoding, null-byte truncation, and tab/newline injection.  _(merged 1 duplicate row(s))_
   - **Disproof:** If the application resolves the target through a strict allowlist, if it URL-decodes and canonicalizes the host before comparison, or if it validates against the fully resolved final URL, the bypass fails.
-  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://www.vulnsy.com/cheat-sheets/open-redirect> · <https://community.owasp.org/attacks/Path_Traversal>
+  - Sources: <https://cwe.mitre.org/data/definitions/601.html> · <https://community.owasp.org/attacks/Path_Traversal> · <https://www.vulnsy.com/cheat-sheets/open-redirect>
 
 ## Rejected before you report
 
```

## 2026-11-29 04:15 — 11 diff lines
- items: 68 (supported 68), FP rules 8, chains 1, state mature

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -1,6 +1,8 @@
 ---
 name: path_traversal-hunting
 description: Use when hunting Path Traversal / File Inclusion in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
