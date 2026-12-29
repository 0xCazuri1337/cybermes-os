# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 70 (supported 68), FP rules 8, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 04:11 — 283 diff lines
- items: 7 (supported 7), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -14,254 +14,38 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `web` · CWE CWE-22 · OWASP A01:2021
-> evidence: 70 items, 68 supported, 8 FP rules, 1 chains
-> maturity: **mature**
+> surface `web` · CWE 22 · OWASP A01:2021
+> evidence: 7 items, 7 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
-A filename or path built from user input escapes its intended directory.
+A caller-supplied name resolves outside the intended directory.
 
-**Also called:** path traversal, directory traversal, lfi, rfi, file inclusion
+**Also called:** lfi, rfi, path traversal, directory traversal, file inclusion
 
-
-## Prerequisites (do not start without these)
-
-- Before any temp-path brute force through an LFI sink, the tester must confirm the traversal reaches /proc at all, by walking /proc/<pid>/cmdline through the inclusion until worker-process strings show up.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if /proc/<pid>/cmdline reads come back empty or error out through an LFI sink that successfully returns other known local files, showing the file inclusion cannot enumerate process metadata.
-  - Sources: <https://httpwg.org/specs/rfc9110.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md>
-- The chain is gated on three conditions that must hold together: the nested remote fetch needs allow_url_fopen=On, the LFI sink must be permitted to include from the writable temp directory, and a path-disclosure primitive must reveal the live temp file name.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the chain still reaches execution on a host with allow_url_fopen=Off, or on a host with no path-disclosure primitive, or where the sink refuses paths inside the temp directory.
-  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
-- Traversal requires a request-controlled string concatenated into a filesystem path with no canonicalisation or prefix check; a vulnerable version alone is not enough.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the response is identical for a traversal payload and for a nonexistent file, or the value is canonicalised and stripped of parent segments before the open, there is no traversal sink.
-  - Sources: <https://bishopfox.com/blog/looting-unifi-controllers-detecting-and-weaponizing-cve-2026-22557> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
-- Whether remote inclusion is even possible on a PHP target is decided by ini switches with different defaults, so every candidate LFI sink must be classified by which of allow_url_include and allow_url_fopen is actually on before it is called exploitable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if a target whose ini shows allow_url_include=On rejects a remote URL supplied to the include parameter, or if a target with allow_url_include=Off happily includes one.
-  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
-
-## Recon signals (where to look)
-
-- On Java targets a path traversal request aimed at a directory frequently comes back as a directory listing, so a suspected traversal must be confirmed by whether the LFI response enumerates entries rather than returns file content.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the listing appears for a path that contains no traversal payload at all, or if the response for a non-existent path is identical to the response for the traversal path.
-  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
-- The LFI race is lost when the temp file has already been unlinked by the time the inclusion request runs, so the two observables that decide it are whether the path still resolves and whether the path disclosure actually reached the tester through output buffering.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the file inclusion succeeds repeatedly while the temp directory is non-writable and open_basedir is active, or if the disclosure output is clearly buffered yet the path still arrives at the tester.
-  - Sources: <https://blog.qualys.com/vulnerabilities-threat-research/2021/10/27/apache-http-server-path-traversal-remote-code-execution-cve-2021-41773-cve-2021-42013> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md>
 
 ## Techniques (what to change)
 
-- A canonicalisation-then-prefix check that does not resolve symlinks/junctions can be escaped by a symlink inside the allowed base directory pointing outside it, because resolving the link replaces the path component — so the prefix assertion passes while the open lands on an unintended file.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If a symlink inside the base directory pointing to an outside file is rejected or resolved to its target and then fails the prefix check (or opens are done with `O_NOFOLLOW`/equivalent), link following is not exploitable on that implementation.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://cwe.mitre.org/data/definitions/59.html> · <https://portswigger.net/web-security/path-traversal>
-- A directory listing from a traversal probe is only a map, not a result - the real file surface is reached by pushing the discovered folder name through the LFI sink and seeing whether it resolves to server-side files.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the discovered folder name through the LFI sink errors out while other known local files resolve fine, or if the listing is a static client-side index that does not correspond to any server-side path.
-  - Sources: <https://docs.djangoproject.com/en/5.0/howto/static-files/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/README.md>
-- Because the tester cannot predict the temporary filename, the practical approach is to hold an LFI request open indefinitely and brute-force candidate names inside that window, converting connection lifetime into a search budget.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the server or an intermediary aborts the long-lived request well before the candidate space is covered, or if the request terminates on the first miss instead of continuing through the list.
-  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
-- Bulletin board allows attackers to determine the existence of files using the avatar.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Bulletin board allows attackers to determine the existence of files using the av”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- By using special elements such as ".." and "/" separators, attackers can escape outside of the restricted location to access files or directories that are elsewhere on the system.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“By using special elements such as ".." and "/" separators, attackers can escape ”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: Cloud computing virtualization platform does not require authentication for upload of a tar format file ( CWE-306 ), then uses .. path traversal sequences ( CWE-23 ) in the file to access unexpected files, as exploited in the wild per CISA KEV.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: Cloud computing virtualization platform does not require authentication f”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: external control of values for user's desired language and theme enables path traversal.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: external control of values for user's desired language and theme enables ”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Chain: library file sends a redirect if it is directly requested but continues to execute, allowing remote file inclusion and path traversal.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Chain: library file sends a redirect if it is directly requested but continues t”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- For example, if an attacker provides ../../../../etc/passwd as input, the script will fetch and display the contents of the system's password file.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, if an attacker provides ../../../../etc/passwd as input, the script”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- For example, if the current working directory is /home/user/documents, but the user inputs /etc/passwd, os.path.join() will use only /etc/passwd, as it is considered an absolute path.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, if the current working directory is /home/user/documents, but the u”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- However, if the user supplies an absolute path, the os.path.join() function will discard the path to the current working directory and use only the absolute path provided.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, if the user supplies an absolute path, the os.path.join() function will”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- However, the path is not validated or modified to prevent it from containing relative or absolute path sequences before creating the File object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“However, the path is not validated or modified to prevent it from containing rel”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- Ideally, the file path should be validated and restricted to a specific directory to prevent unauthorized file access.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, the file path should be validated and restricted to a specific director”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Ideally, the path should be resolved relative to some kind of application or user home directory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, the path should be resolved relative to some kind of application or use”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If errors must be captured in some detail, record them in log messages, but consider what could occur if the log messages can be viewed by attackers.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If errors must be captured in some detail, record them in log messages, but cons”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- If the targeted file is used for a security mechanism, then the attacker may be able to bypass that mechanism.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If the targeted file is used for a security mechanism, then the attacker may be ”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal> · <https://portswigger.net/web-security/file-path-traversal>
-- In many programming languages, the injection of a null byte (the 0 or NUL) may allow an attacker to truncate a generated filename to apply to a wider range of files.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In many programming languages, the injection of a null byte (the 0 or NUL) may a”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- In the context of path traversal, error messages which disclose path information can help attackers craft the appropriate attack strings to move through the file system hierarchy.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“In the context of path traversal, error messages which disclose path information”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Including an attacker-influenced path lets an absolute path such as /etc/passwd or the Windows hosts file be read without any traversal sequence at all.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the application validates the path against an allow-list of permitted directories rather than rejecting traversal sequences, in which case an absolute path outside the allow-list is refused.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/28.%20File%20Inclusion/File%20Inclusion.md>
-- Once the held-open behaviour is confirmed in the lab or on the target version, scattering thousands of timed-out uploads raises the odds that one of those candidates is caught by the LFI, using fewer long-lived connections than brute force would.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the same held-open behaviour cannot be reproduced on the target version, or if repeated uploads leave nothing retrievable because cleanup deletes every candidate before the include lands.
-  - Sources: <https://man7.org/linux/man-pages/man2/open.2.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md>
-- Samsung MagicINFO 9's CVE-2024-7399 patch checked paths without normalising them, so CVE-2025-4632 bypasses it with double URL-encoding (`%252e%252e/`), Windows backslash separators (`..\` where only `/` was checked), and null-byte extension tricks — a pattern for any patch that validates before normalisation.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If double-encoded and backslash-mixed payloads return the same blocked/404 control as plain `../` on a patched build (>= 21.1052), the validator normalises before checking and the bypass does not apply.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/path-traversal> · <https://lyrie.ai/research/research/samsung-magicinfo-cve-2024-7399-mirai-digital-signage-rce>
-- Since the code does not check the filename that is provided in the header, an attacker can use "../" sequences to write to files outside of the intended directory.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Since the code does not check the filename that is provided in the header, an at”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://owasp.org/www-community/attacks/Path_Traversal>
-- Stackfield (CVE-2026-28373) derives output locations during decryption of an organisation data export from attacker-controlled `filePath`/`fileGuid` values without validation, letting a low-privileged attacker write arbitrary files outside the export directory and reach RCE — traversal via archive/export metadata, not a URL filename parameter.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If a crafted export with traversing `filePath`/`fileGuid` values writes only inside the export directory (or is rejected) on a patched build, the metadata fields are validated/contained and the traversal does not exist.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/path-traversal> · <https://www.rcesecurity.com/categories/exploit/>
-- That way, a successful attack will not immediately give the attacker access to the rest of the software or its environment.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“That way, a successful attack will not immediately give the attacker access to t”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/22.html> · <https://portswigger.net/web-security/file-path-traversal>
-- The attacker may be able read the contents of unexpected files and expose sensitive data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The attacker may be able read the contents of unexpected files and expose sensit”) does not occur under a test that isolates that control.
... (truncated)
```

## 2026-12-06 05:18 — 52 diff lines
- items: 13 (supported 13), FP rules 0, chains 0, state researching
- still missing: fp_rules, chain, skill

```diff
--- path_traversal@current
+++ path_traversal@new
@@ -14,13 +14,13 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `web` · CWE 22 · OWASP A01:2021
-> evidence: 7 items, 7 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, fp_rules, chain, skill
+> surface `web` · CWE CWE-22 · OWASP A01:2021
+> evidence: 13 items, 13 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: fp_rules, chain, skill
 
-A caller-supplied name resolves outside the intended directory.
+A filename or path built from user input escapes its intended directory.
 
-**Also called:** lfi, rfi, path traversal, directory traversal, file inclusion
+**Also called:** path traversal, directory traversal, lfi, rfi, file inclusion
 
 
 ## Techniques (what to change)
@@ -34,12 +34,30 @@
 - Basic directory traversal via ../ sequences in file parameters, path parameters, and API endpoints  _(merged 1 duplicate row(s))_
   - **Disproof:** Path normalization with canonical resolution, validate resolved path starts with base directory, chroot/jail, allowlist permitted files
   - Sources: <local://cwe-22> · <local://mitre-t1083> · <local://owasp-path-traversal>
+- CDN RFI: include malicious files via compromised or misconfigured CDN endpoints  _(merged 1 duplicate row(s))_
+  - **Disproof:** allow_url_include=Off, CSP connect-src, validate CNAME targets, rotate signed URLs, monitor CDN configs
+  - Sources: <local://cdn-cache-poisoning> · <local://cdn-subdomain-takeover> · <local://cloudflare-workers>
 - Encoding bypasses for path traversal: URL encoding, double encoding, Unicode normalization, and mixed encoding  _(merged 1 duplicate row(s))_
   - **Disproof:** Recursive decode before validation, Unicode normalization (NFC/NFKC), reject null bytes, validate after full decoding
   - Sources: <local://cwe-176> · <local://null-byte-injection> · <local://owasp-encoding-bypass>
+- JavaScript RFI: dynamic import/require of remote modules in Node.js, browser, and JS runtime environments  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP script-src 'self', trusted-types, disable dynamic imports, validate module paths, import maps allowlist
+  - Sources: <local://csp-script-src> · <local://deno-remote-import> · <local://es-modules-browser>
+- PHP Wrapper Exploitation: leverage PHP stream wrappers (php://filter, php://input, data://, expect://) for LFI to RCE escalation  _(merged 1 duplicate row(s))_
+  - **Disproof:** allow_url_fopen=Off, allow_url_include=Off, disable_functions=expect, phar.readonly=On, validate against allowlist
+  - Sources: <local://cwe-98> · <local://phar-deserialization> · <local://php-filter>
 - Path traversal chaining to RCE: log poisoning, template injection, config file overwrite, and archive extraction  _(merged 1 duplicate row(s))_
   - **Disproof:** Separate read/write dirs, no execute on upload dirs, validate content, immutable configs, signed templates
   - Sources: <local://config-overwrite-rce> · <local://log-poisoning-rce> · <local://session-file-rce>
+- Remote File Inclusion (RFI): application includes remote files via user-controlled input in include/require statements  _(merged 1 duplicate row(s))_
+  - **Disproof:** allow_url_include=Off, validate include paths against allowlist, no user input in include statements, disable dangerous wrappers
+  - Sources: <local://cwe-98> · <local://owasp-rfi> · <local://php-allow-url-include>
+- S3 Bucket RFI: include remote files from misconfigured public S3 buckets via HTTP include  _(merged 1 duplicate row(s))_
+  - **Disproof:** allow_url_include=Off, CSP connect-src 'self', restrict outbound, bucket policies deny public write
+  - Sources: <local://aws-s3-security> · <local://bucket-takeover> · <local://cloud-enum-s3>
+- Template Engine RFI: remote template inclusion in Jinja2, Twig, Freemarker, Velocity, and other engines  _(merged 1 duplicate row(s))_
+  - **Disproof:** Disable remote template loading, use sandbox, validate paths against allowlist, restrict template directories
+  - Sources: <local://cwe-1336> · <local://freemarker-include> · <local://jinja2-include>
 - Template/file inclusion path traversal: LFI/RFI via template engines and include mechanisms  _(merged 1 duplicate row(s))_
   - **Disproof:** Disable RFI, validate template paths against allowlist, no user input in include paths, disable dangerous wrappers
   - Sources: <local://log-poisoning> · <local://owasp-lfi> · <local://owasp-rfi>
```
