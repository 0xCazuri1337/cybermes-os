<!-- GENERATED from db/wks.db — do not edit -->
# Clickjacking / UI Redressing

> surface: `client` · CWE: 1021 · OWASP: A05:2021
> maturity: **researching** — 22 items, 22 supported, 4 FP rules, 0 chains

A foreign page can frame and overlay the target so the user's click means something they did not intend.

**Aliases:** clickjacking, ui redress, frame embedding

## Signal

- **Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click**  
  `high_confidence` · score 0.8815 · disproved by: False positives: pages with headers but misconfigured (SAMEORIGIN on cross-origin target), pages requiring multi-factor confirmation, pages with CSRF tokens. Must verify actual exploitability.
  sources: <local://clickbandit> · <local://clickjacking-methodology> · <local://clickjacking-testing>
- **Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click**  
  `high_confidence` · score 0.8815 · disproved by: False positives: pages with headers but misconfigured (SAMEORIGIN on cross-origin target), pages requiring multi-factor confirmation, pages with CSRF tokens. Must verify actual exploitability.
  sources: <local://clickbandit> · <local://clickjacking-methodology> · <local://clickjacking-testing>

## Technique

- **Clickjacking on OAuth authorization pages grants attacker access to victim's account**  
  `high_confidence` · score 0.89 · disproved by: OAuth providers use X-Frame-Options: DENY on /authorize. State parameter prevents CSRF but not clickjacking if page framable. Short authorization code TTL limits utility. User must be logged in.
  sources: <local://oauth-authz-security> · <local://oauth-clickjacking> · <local://oauth-clickjacking-attack>
- **Clickjacking on OAuth authorization pages grants attacker access to victim's account**  
  `high_confidence` · score 0.89 · disproved by: OAuth providers use X-Frame-Options: DENY on /authorize. State parameter prevents CSRF but not clickjacking if page framable. Short authorization code TTL limits utility. User must be logged in.
  sources: <local://oauth-authz-security> · <local://oauth-clickjacking> · <local://oauth-clickjacking-attack>
- **Filejacking tricks users into uploading files via hidden file input overlay**  
  `high_confidence` · score 0.854 · disproved by: CSRF tokens on upload endpoints prevent. CORS blocking cross-origin uploads prevents. SameSite cookies prevent authenticated uploads. User must explicitly select file - cannot be fully automated.
  sources: <local://file-upload-clickjacking> · <local://filejacking> · <local://html5-file-api-security>
- **Filejacking tricks users into uploading files via hidden file input overlay**  
  `high_confidence` · score 0.854 · disproved by: CSRF tokens on upload endpoints prevent. CORS blocking cross-origin uploads prevents. SameSite cookies prevent authenticated uploads. User must explicitly select file - cannot be fully automated.
  sources: <local://file-upload-clickjacking> · <local://filejacking> · <local://html5-file-api-security>
- **Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements**  
  `high_confidence` · score 0.8265 · disproved by: X-Frame-Options: DENY or SAMEORIGIN prevents framing. CSP frame-ancestors 'none' or restricted origins prevents. CSRF tokens on sensitive actions require attacker to know token. Multi-step confirmations (modal dialogs) break single-click assumption.
  sources: <local://clickjacking-defense> · <local://owasp-clickjacking> · <local://portswigger-clickjacking>
- **Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements**  
  `high_confidence` · score 0.8265 · disproved by: X-Frame-Options: DENY or SAMEORIGIN prevents framing. CSP frame-ancestors 'none' or restricted origins prevents. CSRF tokens on sensitive actions require attacker to know token. Multi-step confirmations (modal dialogs) break single-click assumption.
  sources: <local://clickjacking-defense> · <local://owasp-clickjacking> · <local://portswigger-clickjacking>
- **Likejacking forces users to like/share content on social platforms via hidden iframe**  
  `high_confidence` · score 0.7905 · disproved by: Social platforms use X-Frame-Options on widget endpoints. OAuth confirm dialogs require explicit user consent. SameSite cookies prevent cross-site widget interaction.
  sources: <local://fb-likejacking-protection> · <local://likejacking> · <local://social-clickjacking>
- **Likejacking forces users to like/share content on social platforms via hidden iframe**  
  `high_confidence` · score 0.7905 · disproved by: Social platforms use X-Frame-Options on widget endpoints. OAuth confirm dialogs require explicit user consent. SameSite cookies prevent cross-site widget interaction.
  sources: <local://fb-likejacking-protection> · <local://likejacking> · <local://social-clickjacking>
- **Cursorjacking offsets cursor visual from actual position to misdirect clicks**  
  `high_confidence` · score 0.763 · disproved by: Browsers restrict custom cursor hotspots and sizes. Modern browsers show real cursor alongside custom. Requires user to load attacker page with custom cursor.
  sources: <local://browser-cursor-restrictions> · <local://css-cursor-security> · <local://cursorjacking>
- **Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone**  
  `high_confidence` · score 0.763 · disproved by: X-Frame-Options/CSP prevents framing. Draggable sensitive elements rare. User must perform drag action intentionally.
  sources: <local://data-extraction-dragdrop> · <local://dragdrop-jacking> · <local://html5-dragdrop-security>
- **Cursorjacking offsets cursor visual from actual position to misdirect clicks**  
  `high_confidence` · score 0.763 · disproved by: Browsers restrict custom cursor hotspots and sizes. Modern browsers show real cursor alongside custom. Requires user to load attacker page with custom cursor.
  sources: <local://browser-cursor-restrictions> · <local://css-cursor-security> · <local://cursorjacking>
- **Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone**  
  `high_confidence` · score 0.763 · disproved by: X-Frame-Options/CSP prevents framing. Draggable sensitive elements rare. User must perform drag action intentionally.
  sources: <local://data-extraction-dragdrop> · <local://dragdrop-jacking> · <local://html5-dragdrop-security>

## Fp Rule

- **False positive: page allows framing but contains no sensitive single-click actions**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://action-sensitivity> · <local://clickjacking-fp-classification> · <local://clickjacking-impact>
- **False positive: page allows framing but contains no sensitive single-click actions**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://action-sensitivity> · <local://clickjacking-fp-classification> · <local://clickjacking-impact>
- **False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://sameorigin-protection> · <local://scanner-fp-xfo> · <local://xfo-spec>
- **False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked**  
  `high_confidence` · score 0.727 · disproved by: N/A - false positive rule.
  sources: <local://sameorigin-protection> · <local://scanner-fp-xfo> · <local://xfo-spec>

## Chain Link

- **Clickjacking chains with XSS when framed page contains XSS payload triggered by click**  
  `high_confidence` · score 0.8625 · disproved by: CSP blocking inline scripts prevents XSS execution. X-Frame-Options prevents framing. XSS requiring complex interaction (not single click) breaks chain.
  sources: <local://click-triggered-xss-framing> · <local://clickjacking-xss-chain> · <local://xss-clickjacking-delivery>
- **Clickjacking chains with XSS when framed page contains XSS payload triggered by click**  
  `high_confidence` · score 0.8625 · disproved by: CSP blocking inline scripts prevents XSS execution. X-Frame-Options prevents framing. XSS requiring complex interaction (not single click) breaks chain.
  sources: <local://click-triggered-xss-framing> · <local://clickjacking-xss-chain> · <local://xss-clickjacking-delivery>
- **Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session**  
  `high_confidence` · score 0.8265 · disproved by: CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both defenses needed for full protection.
  sources: <local://clickjacking-csrf> · <local://combined-csrf-clickjacking> · <local://csrf-clickjacking-overlap>
- **Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session**  
  `high_confidence` · score 0.8265 · disproved by: CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both defenses needed for full protection.
  sources: <local://clickjacking-csrf> · <local://combined-csrf-clickjacking> · <local://csrf-clickjacking-overlap>

## Known gaps

Not yet satisfied: `chain`, `skill`
