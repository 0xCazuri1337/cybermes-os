# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 36 (supported 36), FP rules 9, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 04:19 — 167 diff lines
- items: 1 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- file_upload@current
+++ file_upload@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 434 · OWASP A04:2021
-> evidence: 36 items, 36 supported, 9 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 1 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 The server accepts an upload without constraining type, name, location or interpretation.
 
@@ -25,150 +25,9 @@
 
 ## Techniques (what to change)
 
-- ** An endpoint that unpacks a zip/tar upload without validating entry names lets `../../x.php` or absolute-path entries write outside the intended extraction directory, planting an executable even though the outer file extension itself is validated.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If an archive containing `../../evil.php` is rejected or extracts to a canonical path strictly inside the temp directory (no file appears outside it) and only sanitised entry names land on disk, there is no Zip-Slip.
-  - Sources: <https://community.owasp.org/vulnerabilities/Unrestricted_File_Upload> · <https://secra.es/en/blog/file-upload-vulnerability-webshell-rce> · <https://safeguard.sh/resources/blog/unrestricted-file-upload-vulnerabilities-risks-and-fixes>
-- ** An uploader that validates/scan a temp file and then moves it to a web-servable directory in a second step can be raced: the attacker swaps or appends to the temp file between check and move, so the stored/served file differs from the scanned bytes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** If the move is atomic on the same inode (rename, not copy) and concurrent modification during the window never changes what is served (served bytes still match the scanned bytes, verified by content), there is no TOFU race.
-  - Sources: <https://aardwolfsecurity.com/understanding-file-upload-vulnerabilities/> · <https://safeguard.sh/resources/blog/unrestricted-file-upload-vulnerabilities-risks-and-fixes> · <https://zeriflow.com/blog/race-condition-web-security-guide>
-- A multipart filename field containing parent-directory segments escapes the upload directory when the server concatenates the client filename onto a base path.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the server strips parent segments from the filename, generates its own name, or resolves the write strictly inside the canonicalised upload directory, the traversal is not present.
-  - Sources: <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
-- An upload endpoint that stores an attacker-supplied .php under a temporary name is only exploitable when a second primitive reaches it; the same request pair also shows why declared MIME must be compared against the detected file signature.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The uploaded temporary file can be included and executed without any further condition, showing the upload endpoint alone yields code execution and no second primitive is required.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2023-1885> · <https://portswigger.net/web-security/file-upload> · <https://www.helpnetsecurity.com/2026/02/02/pompelmi-open-source-secure-file-upload-scanning-node-js/>
-- Files are scanned in memory at upload time, allowing applications to make accept or reject decisions early in the request flow.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Files are scanned in memory at upload time, allowing applications to make accept”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://www.helpnetsecurity.com/2026/02/02/pompelmi-open-source-secure-file-upload-scanning-node-js/>
-- For example, java.io.FilePermission in the Java SecurityManager allows the software to specify restrictions on file operations.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“For example, java.io.FilePermission in the Java SecurityManager allows the softw”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/>
-- Platform or gateway authorization keyed on method and content-type can be sidestepped with a verb change, X-HTTP-Method-Override, or a x-www-form-urlencoded replay.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Unapproved verbs and overridden methods return 405 Method Not Allowed, and the form-encoded replay is rejected with 415 Unsupported Media Type.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html>
-- The effectiveness of this mitigation depends on the prevention capabilities of the specific sandbox or jail being used and might only help to reduce the scope of an attack, such as restricting the attacker to certain system calls or limiting the portion of the file system that can be accessed.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The effectiveness of this mitigation depends on the prevention capabilities of t”) does not occur under a test that isolates that control.
-  - Sources: <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/> · <https://www.helpnetsecurity.com/2026/02/02/pompelmi-open-source-secure-file-upload-scanning-node-js/>
-- The product allows the upload or transfer of dangerous file types that are automatically processed within its environment.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the resolved path stays inside the permitted base directory after the platform canonicalises it. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The product allows the upload or transfer of dangerous file types that are autom”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/>
-- This may effectively restrict which files can be accessed in a particular directory or which commands can be executed by the software.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the value is bound as a parameter or written through the framework's own encoder, so the interpreter never sees attacker text as syntax. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This may effectively restrict which files can be accessed in a particular direct”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/>
-- Uploading a file whose extension passes a naive extension check but whose content is executable (or is given executable handling) yields remote code execution through the web server.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the upload is stored outside any served or executable path, or the content is rewritten to an inert type, so no interpreter ever executes the uploaded bytes.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://portswigger.net/web-security/file-upload> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/31c.%20File%20Upload%20Attacks/File%20Upload%20Attacks.md>
-
-## Tests
-
-- A file upload test is proven when a web server allows upload without validating name, type, contents or size, because the uploaded file is stored as supplied.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the dangerous file is rejected and the result matches the rejected control, so validation blocked it. The distinguishing check is the dangerous upload result versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://portswigger.net/web-security/file-upload>
-- To decide this case, observe: If the server appends a timestamp or normalises the extension, a dropped web-shell name never gets that name, so the finding caps at arbitrary file write with the server account's privileges.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (file_upload.fp_rule.extension_not_controlled) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/file-upload> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
-- To decide this case, observe: Mechanism: The convincing upload evidence is a request/response pair showing the uploaded content served back over HTTP from the stored location, which is what distinguishes a stored upload from a file that merely landed on disk.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (file_upload.validation.prove_retrieval_of_the_stored_file_over_http) states the full boundary.
-  - Sources: <https://portswigger.net/web-security/file-upload> · <https://docs.python.org/3/library/tempfile.html> · <https://nginx.org/en/docs/http/ngx_http_core_module.html>
-- To decide this case, observe: Step two, classify the response: note the status, the Content-Type, and whether the body comes back as raw bytes or as interpreted output.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (file_upload.validation.fetch_stored_object_as_interpreter_would) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html>
-
-## Validation bar (how to prove it)
-
-- An unrestricted file upload is confirmed only when the stored object is retrievable at a path an interpreter claims, demonstrated by executing or parsing it as code rather than by observing a successful upload response.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a direct request to the stored path returns 404 or the uninterpreted bytes with a non-executable content type and no interpreter ever evaluates the object; a successful upload response without interpreter-confirmed retrieval is acceptance, not execution.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html>
-- The convincing upload evidence is a request/response pair showing the uploaded content served back over HTTP from the stored location, which is what distinguishes a stored upload from a file that merely landed on disk.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If no HTTP GET returns the stored bytes, the upload may still be a real defect when the content is later parsed as an archive, deserialised, or served from a different application sharing the disk; but when the file is never served and never opened by a parser, the absence of retrieval evidence means the report must state an unproven execution path rather than claiming RCE.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://docs.python.org/3/library/tempfile.html> · <https://nginx.org/en/docs/http/ngx_http_core_module.html>
-
-## False-positive rules (when to reject it)
-
-- An upload endpoint that accepts an arbitrary file but stores it outside the webroot behind a download handler is not an unrestricted file upload vulnerability, because the missing control is interpreter reachability rather than acceptance of the type.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when a direct request to the stored path returns 404 or the raw bytes with a non-executable content type, and the only retrieval path is an application handler that serves the object without invoking an interpreter; CWE-434's execution precondition is then unmet regardless of which extension was accepted.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html>
-- The mere presence of an upload endpoint that accepts and stores a file is not a finding; what makes it reportable is a missing control on one specific dimension, such as execution on retrieval, unlimited size, or attacker-chosen storage name.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS reportable when any of those dimensions is missing and demonstrated; it is NOT a finding when the upload is size-limited, stored under a server-generated name outside the web root, and never passed to an interpreter, since a stored file with no reachable handler is expected application behaviour.
-  - Sources: <https://portswigger.net/web-security/file-upload> · <https://docs.python.org/3/library/tempfile.html> · <https://nginx.org/en/docs/http/ngx_http_core_module.html>
-- Trusting the MIME value supplied with the upload request as proof of file type is a false negative, because that value is chosen by the client and can be set to anything regardless of the actual bytes.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS adequate when the type is determined from the file content by the server rather than taken from the request; it is NOT adequate when the decision reads the client-declared value, since the attacker controls that field directly and the same request can be replayed with any declared type.
-  - Sources: <https://docs.python.org/3/library/tempfile.html> · <https://www.php.net/manual/en/features.file-upload.php>
-- Uploading a file with an executable extension is only remote code execution when the stored file is reachable through the web server and executed in a context the server interprets, so storage outside the document root defeats the finding regardless of the extension.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS RCE when the stored file sits under a served path and a request to it returns the body with an execution-interpreted content type, or when an include or deserialisation step reaches it; it is NOT RCE when retrieval requires a filesystem path the web server does not expose, which is exactly the case a report must prove rather than assume.
-  - Sources: <https://docs.python.org/3/library/tempfile.html> · <https://www.php.net/manual/en/features.file-upload.php>
-- When the server appends its own timestamp or extension, the uploaded file cannot execute code; report arbitrary file write, not RCE.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a probe file with a server-appended name and extension lands in a web-served directory and is rendered or executed, the extension IS controllable and the RCE claim holds.
-  - Sources: <https://portswigger.net/web-security/file-upload> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/> · <https://snyk.io/blog/exploring-3-types-of-directory-traversal-vulnerabilities-in-c-c/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: The winning observation is executable - the response body contains the output of your payload, an error from the interpreter naming the file, or the file is served with an interpreter-mapped content type.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (file_upload.validation.fetch_stored_object_as_interpreter_would) states the full boundary.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html>
-
-## Impact framing
-
-- Because a bypassed upload check can land a file whose contents the server then executes, an upload bypass finding is only complete once the stored file is shown executing on the server.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The accepted file is renamed, stored outside any executable path and served back as inert content with no execution on the server.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/> · <https://kathan19.gitbook.io/howtohunt/file-upload-bypass/file_upload.md>
-- End-user upload capability is a high-value target on its own, because a single accepted file can host a phishing page on the site's own origin or expose internal web server data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Uploads are quarantined in a non-public, non-executable location and no uploaded content is served from the site's origin or reveals server-side data.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://www.nccgroup.com/research/technical-advisory-sonicwall-sma-100-series-unauthenticated-file-upload-path-traversal-cve-2021-20040/> · <https://kathan19.gitbook.io/howtohunt/file-upload-bypass/file_upload.md>
-- The application accepts and publicly serves an uploaded SVG image that contains inline scriptable content (e.g., <script>alert(1)</script>, <image xlink:href=\"javascript:alert(1)\">, <iframe srcdoc>, or a data URI); because the file is served from the same origin as the upload endpoint, any user who renders the SVG executes the script in the application's origin - stored XSS with session theft, CSRF, or defacement as the impact.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the upload endpoint strips/escapes <script> and event handlers, or stores only sanitized SVG (no script-capable elements), or if the file is served with Content-Disposition: attachment / X-Content-Type-Options: nosniff (preventing MIME sniffing and script execution), or if it is hosted on a separate origin (e.g., a CDN on a different domain), the script never executes.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://portswigger.net/web-security/file-upload> · <https://secra.es/en/blog/file-upload-vulnerability-webshell-rce>
-- The application trusts the client-supplied filename field and does not validate the save path; an attacker uses '../' sequences in the filename (CWE-23 relative path traversal) to write outside the intended upload directory - overwriting an existing, high-value file such as .htaccess, a web server config, a library the application loads, or a script in the webroot - thereby changing server behavior or achieving code execution from a previously innocuous file.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the filename is sanitized server-side (basename extraction, UUID rename, path construction with a fixed upload root), if the save is jailed in a chroot or directory sandbox, or if the OS sandbox (open_basedir, container seccomp, permissions) prevents writes outside the target directory, the traversal is blocked.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html> · <https://portswigger.net/web-security/file-upload>
-
-## Variants
-
-- A filename restriction variant limits filenames to alphanumeric characters to prevent unintended extensions, because the restriction strips extension characters from user filenames.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the script extension is preserved in the stored filename and matches the unrestricted control, so no restriction applied. The distinguishing check is the stored filename versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/434.html> · <https://portswigger.net/web-security/file-upload>
-- File upload double extension is a variant where a file with a double extension such as .php.jpg is stored and executed as a script by the server.  _(merged 1 duplicate row(s))_
... (truncated)
```
