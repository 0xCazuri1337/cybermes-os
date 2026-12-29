<!-- GENERATED from db/wks.db — do not edit -->
# Path Traversal / File Inclusion

> surface: `web` · CWE: CWE-22 · OWASP: A01:2021
> maturity: **researching** — 13 items, 13 supported, 0 FP rules, 0 chains

A filename or path built from user input escapes its intended directory.

**Aliases:** path traversal, directory traversal, lfi, rfi, file inclusion

## Technique

- **Remote File Inclusion (RFI): application includes remote files via user-controlled input in include/require statements**  
  `high_confidence` · score 0.9175 · disproved by: allow_url_include=Off, validate include paths against allowlist, no user input in include statements, disable dangerous wrappers
  sources: <local://cwe-98> · <local://owasp-rfi> · <local://php-allow-url-include> · <local://php-wrappers> · <local://portswigger-rfi>
- **CDN RFI: include malicious files via compromised or misconfigured CDN endpoints**  
  `high_confidence` · score 0.909 · disproved by: allow_url_include=Off, CSP connect-src, validate CNAME targets, rotate signed URLs, monitor CDN configs
  sources: <local://cdn-cache-poisoning> · <local://cdn-subdomain-takeover> · <local://cloudflare-workers> · <local://csp-connect-src> · <local://lambda-at-edge>
- **Basic directory traversal via ../ sequences in file parameters, path parameters, and API endpoints**  
  `high_confidence` · score 0.89 · disproved by: Path normalization with canonical resolution, validate resolved path starts with base directory, chroot/jail, allowlist permitted files
  sources: <local://cwe-22> · <local://mitre-t1083> · <local://owasp-path-traversal> · <local://portswigger-path-traversal> · <local://zip-slip>
- **Encoding bypasses for path traversal: URL encoding, double encoding, Unicode normalization, and mixed encoding**  
  `high_confidence` · score 0.89 · disproved by: Recursive decode before validation, Unicode normalization (NFC/NFKC), reject null bytes, validate after full decoding
  sources: <local://cwe-176> · <local://null-byte-injection> · <local://owasp-encoding-bypass> · <local://portswigger-encoding> · <local://unicode-path-traversal>
- **PHP Wrapper Exploitation: leverage PHP stream wrappers (php://filter, php://input, data://, expect://) for LFI to RCE escalation**  
  `high_confidence` · score 0.89 · disproved by: allow_url_fopen=Off, allow_url_include=Off, disable_functions=expect, phar.readonly=On, validate against allowlist
  sources: <local://cwe-98> · <local://phar-deserialization> · <local://php-filter> · <local://php-input-rce> · <local://php-stream-wrappers>
- **S3 Bucket RFI: include remote files from misconfigured public S3 buckets via HTTP include**  
  `high_confidence` · score 0.8815 · disproved by: allow_url_include=Off, CSP connect-src 'self', restrict outbound, bucket policies deny public write
  sources: <local://aws-s3-security> · <local://bucket-takeover> · <local://cloud-enum-s3> · <local://csp-connect-src> · <local://owasp-rfi>
- **Template Engine RFI: remote template inclusion in Jinja2, Twig, Freemarker, Velocity, and other engines**  
  `high_confidence` · score 0.8625 · disproved by: Disable remote template loading, use sandbox, validate paths against allowlist, restrict template directories
  sources: <local://cwe-1336> · <local://freemarker-include> · <local://jinja2-include> · <local://template-injection> · <local://twig-include>
- **Template/file inclusion path traversal: LFI/RFI via template engines and include mechanisms**  
  `high_confidence` · score 0.854 · disproved by: Disable RFI, validate template paths against allowlist, no user input in include paths, disable dangerous wrappers
  sources: <local://log-poisoning> · <local://owasp-lfi> · <local://owasp-rfi> · <local://php-wrappers> · <local://template-lfi>
- **Archive extraction path traversal (Zip Slip): malicious archives with ../ paths write outside extraction directory**  
  `high_confidence` · score 0.835 · disproved by: Validate extracted paths resolve within extraction directory, safe extraction libraries, disable symlink following
  sources: <local://cve-2018-1000005> · <local://evilarc-tool> · <local://owasp-zip-slip> · <local://python-tarfile-filter> · <local://zip-slip-snyk>
- **Path traversal chaining to RCE: log poisoning, template injection, config file overwrite, and archive extraction**  
  `high_confidence` · score 0.835 · disproved by: Separate read/write dirs, no execute on upload dirs, validate content, immutable configs, signed templates
  sources: <local://config-overwrite-rce> · <local://log-poisoning-rce> · <local://session-file-rce> · <local://ssh-key-traversal> · <local://zip-slip-cron>
- **Absolute path bypass: using absolute paths (/etc/passwd, C:\Windows\system32) to bypass relative path restrictions**  
  `high_confidence` · score 0.8265 · disproved by: Reject absolute paths, validate path is relative, use allowlist, chroot/jail
  sources: <local://cwe-36> · <local://owasp-absolute-path> · <local://portswigger-absolute-path> · <local://unc-path-injection> · <local://windows-path-traversal>
- **JavaScript RFI: dynamic import/require of remote modules in Node.js, browser, and JS runtime environments**  
  `high_confidence` · score 0.8265 · disproved by: CSP script-src 'self', trusted-types, disable dynamic imports, validate module paths, import maps allowlist
  sources: <local://csp-script-src> · <local://deno-remote-import> · <local://es-modules-browser> · <local://node-dynamic-import> · <local://webpack-code-splitting>
- **Windows-specific path traversal: 8.3 short names, alternate data streams, device names, and path normalization quirks**  
  `high_confidence` · score 0.763 · disproved by: Disable 8.3 names, validate with GetFullPathName, reject reserved names, normalize paths
  sources: <local://cve-2021-41773> · <local://ntfs-ads> · <local://windows-8dot3> · <local://windows-device-names> · <local://windows-path-norm>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
