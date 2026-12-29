<!-- GENERATED from db/wks.db — do not edit -->
# CORS Misconfiguration

> surface: `web` · CWE: 942 · OWASP: A05:2021
> maturity: **researching** — 9 items, 9 supported, 2 FP rules, 0 chains

The cross-origin policy grants a foreign origin more access than intended.

**Aliases:** cors, cross origin resource sharing, cors misconfiguration

## Signal

- **Detection methodology: scan all endpoints for ACAO reflection, ACAC: true, null origin trust, wildcard subdomains; test credentialed cross-origin access**  
  `high_confidence` · score 0.8815 · disproved by: False positives: ACAO reflection without ACAC: true, ACAO: * without ACAC: true, endpoints returning no sensitive data. Must verify credentialed access and data sensitivity.
  sources: <local://cors-scanner> · <local://cors-testing-methodology> · <local://nuclei-cors>

## Technique

- **CORS misconfiguration reflecting arbitrary Origin header with Access-Control-Allow-Credentials: true enables cross-origin data theft**  
  `high_confidence` · score 0.945 · disproved by: ACAO: * with ACAC: true is invalid (browsers reject). ACAO: specific origin without ACAC: true prevents credentialed access. Proper allowlist of trusted origins. Vary: Origin header prevents cache issues.
  sources: <local://mdn-cors-credentials> · <local://owasp-cors-testing> · <local://portswigger-cors>
- **CORS policy trusting 'null' Origin allows exploitation via sandboxed iframes or local files**  
  `high_confidence` · score 0.909 · disproved by: Modern browsers restrict null origin in many contexts. Server should not include null in allowlist. ACAC: false prevents credentialed access even with null allow.
  sources: <local://cors-null-origin-vuln> · <local://mdn-origin-header> · <local://null-origin-cors>
- **Overpermissive subdomain wildcard (e.g., *.example.com) allows compromise via subdomain takeover**  
  `high_confidence` · score 0.89 · disproved by: Explicit allowlist of specific subdomains only. No wildcard for credentialed endpoints. Regular subdomain enumeration and monitoring.
  sources: <local://cors-subdomain-wildcard> · <local://subdomain-cors-chain> · <local://subdomain-takeover-api>
- **Preflight response caching (Access-Control-Max-Age) can be poisoned to allow future malicious origins**  
  `high_confidence` · score 0.873 · disproved by: OPTIONS responses typically not cached by browsers for cross-origin. Cache-Control: no-store on OPTIONS. Short Max-Age. Cache key includes Origin.
  sources: <local://cors-preflight-cache> · <local://options-caching> · <local://preflight-cache-security>

## Fp Rule

- **False positive: ACAO reflects Origin but Access-Control-Allow-Credentials is false or absent**  
  `high_confidence` · score 0.782 · disproved by: N/A - false positive rule.
  sources: <local://acac-false-positive> · <local://cors-cred-req> · <local://cors-without-credentials>
- **False positive: Public API intentionally allows cross-origin access (ACAO: *, ACAC: false)**  
  `high_confidence` · score 0.7545 · disproved by: N/A - false positive rule.
  sources: <local://intentional-cors-permissive> · <local://public-api-cors> · <local://public-api-security>

## Chain Link

- **CORS misconfiguration chains with CSRF when credentialed requests allowed but state-changing endpoints lack CSRF tokens**  
  `high_confidence` · score 0.9175 · disproved by: CSRF tokens on all state-changing endpoints break chain. SameSite cookies (Lax/Strict) prevent cross-site request sending. CORS misconfiguration alone doesn't create CSRF.
  sources: <local://cors-csrf-chain> · <local://cors-enabled-csrf> · <local://csrf-token-extraction-cors>
- **CORS misconfiguration chains with XSS when attacker can read responses containing XSS payloads or inject via allowed headers**  
  `high_confidence` · score 0.909 · disproved by: CSP blocking inline scripts prevents XSS execution. Sanitization breaks XSS. Proper CORS breaks read capability.
  sources: <local://cors-xss-chain> · <local://cors-xss-exfil> · <local://xss-cors-header>

## Known gaps

Not yet satisfied: `items`, `chain`, `skill`
