# Methodology — Clickjacking / UI Redressing

> Derived from 22 verified items. Regenerate with `python -m wks.methodgen --class clickjacking --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A foreign page can frame and overlay the target so the user's click means something they did not intend.

**References.** CWE-1021 · A05:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click**

Systematic clickjacking detection: 1) Identify sensitive actions (delete account, change password, authorize OAuth, transfer funds, change email). 2) For each action page, check response headers: X-Frame-Options (DENY, SAMEORIGIN), CSP frame-ancestors ('none', 'self', specific origins). 3) If headers missing or permissive, test framing: create test page embedding target in iframe, verify page loads. 4) Test if sensitive action executes via single click (no confirmation modal, no CSRF token, no re-auth). 5) Assess impact: what action can be forced? Tools: automated header scanning, clickjacking test page generator, Burp Clickbandit.

- *Disproof:* False positives: pages with headers but misconfigured (SAMEORIGIN on cross-origin target), pages requiring multi-factor confirmation, pages with CSRF tokens. Must verify actual exploitability.
- *Evidence:* high_confidence — [clickbandit](local://clickbandit); [clickjacking-methodology](local://clickjacking-methodology); [clickjacking-testing](local://clickjacking-testing)

**Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click**

Systematic clickjacking detection: 1) Identify sensitive actions (delete account, change password, authorize OAuth, transfer funds, change email). 2) For each action page, check response headers: X-Frame-Options (DENY, SAMEORIGIN), CSP frame-ancestors ('none', 'self', specific origins). 3) If headers missing or permissive, test framing: create test page embedding target in iframe, verify page loads. 4) Test if sensitive action executes via single click (no confirmation modal, no CSRF token, no re-auth). 5) Assess impact: what action can be forced? Tools: automated header scanning, clickjacking test page generator, Burp Clickbandit.

- *Disproof:* False positives: pages with headers but misconfigured (SAMEORIGIN on cross-origin target), pages requiring multi-factor confirmation, pages with CSRF tokens. Must verify actual exploitability.
- *Evidence:* high_confidence — [clickbandit](local://clickbandit); [clickjacking-methodology](local://clickjacking-methodology); [clickjacking-testing](local://clickjacking-testing)

## 2. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Clickjacking on OAuth authorization pages grants attacker access to victim's account**

OAuth clickjacking: attacker frames provider's authorization page (/authorize?client_id=...&redirect_uri=...&scope=...), positions transparent 'Allow' button over visible 'Play Game' button. User clicks, grants attacker's application access to their account. Impact: Full account access via OAuth token. Requirements: authorization page allows framing, no CSRF protection on authorization (state parameter), user already logged into provider. Testing: frame authorization page, align Allow button, verify token issued to attacker's redirect_uri.

- *Disproof:* OAuth providers use X-Frame-Options: DENY on /authorize. State parameter prevents CSRF but not clickjacking if page framable. Short authorization code TTL limits utility. User must be logged in.
- *Evidence:* high_confidence — [oauth-authz-security](local://oauth-authz-security); [oauth-clickjacking](local://oauth-clickjacking); [oauth-clickjacking-attack](local://oauth-clickjacking-attack)

**Clickjacking on OAuth authorization pages grants attacker access to victim's account**

OAuth clickjacking: attacker frames provider's authorization page (/authorize?client_id=...&redirect_uri=...&scope=...), positions transparent 'Allow' button over visible 'Play Game' button. User clicks, grants attacker's application access to their account. Impact: Full account access via OAuth token. Requirements: authorization page allows framing, no CSRF protection on authorization (state parameter), user already logged into provider. Testing: frame authorization page, align Allow button, verify token issued to attacker's redirect_uri.

- *Disproof:* OAuth providers use X-Frame-Options: DENY on /authorize. State parameter prevents CSRF but not clickjacking if page framable. Short authorization code TTL limits utility. User must be logged in.
- *Evidence:* high_confidence — [oauth-authz-security](local://oauth-authz-security); [oauth-clickjacking](local://oauth-clickjacking); [oauth-clickjacking-attack](local://oauth-clickjacking-attack)

**Filejacking tricks users into uploading files via hidden file input overlay**

Filejacking: attacker overlays transparent <input type=file> over visible button. User clicks 'Upload Resume' button, actually triggers file picker, selects file, file uploaded to attacker's endpoint. Requires: target has file upload endpoint accepting cross-origin posts (no CSRF token, CORS allows), user interaction with file picker. Modern browsers restrict programmatic file input value access but user-initiated selection works. Testing: create transparent file input over button, verify file uploads to attacker endpoint.

- *Disproof:* CSRF tokens on upload endpoints prevent. CORS blocking cross-origin uploads prevents. SameSite cookies prevent authenticated uploads. User must explicitly select file - cannot be fully automated.
- *Evidence:* high_confidence — [file-upload-clickjacking](local://file-upload-clickjacking); [filejacking](local://filejacking); [html5-file-api-security](local://html5-file-api-security)

**Filejacking tricks users into uploading files via hidden file input overlay**

Filejacking: attacker overlays transparent <input type=file> over visible button. User clicks 'Upload Resume' button, actually triggers file picker, selects file, file uploaded to attacker's endpoint. Requires: target has file upload endpoint accepting cross-origin posts (no CSRF token, CORS allows), user interaction with file picker. Modern browsers restrict programmatic file input value access but user-initiated selection works. Testing: create transparent file input over button, verify file uploads to attacker endpoint.

- *Disproof:* CSRF tokens on upload endpoints prevent. CORS blocking cross-origin uploads prevents. SameSite cookies prevent authenticated uploads. User must explicitly select file - cannot be fully automated.
- *Evidence:* high_confidence — [file-upload-clickjacking](local://file-upload-clickjacking); [filejacking](local://filejacking); [html5-file-api-security](local://html5-file-api-security)

**Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements**

Classic clickjacking: attacker embeds target page in transparent iframe (opacity: 0), positions it over attacker-controlled UI (button, link, game). User clicks visible attacker element but actually clicks hidden target element (delete account, authorize OAuth, change password, like button). Requirements: target page allows framing (no X-Frame-Options, no CSP frame-ancestors), sensitive action triggered by single click, no CSRF token requiring separate knowledge. Testing: create page with transparent iframe to target, align click target, verify action executes. Tools: clickjacking test pages, Burp Clickbandit.

- *Disproof:* X-Frame-Options: DENY or SAMEORIGIN prevents framing. CSP frame-ancestors 'none' or restricted origins prevents. CSRF tokens on sensitive actions require attacker to know token. Multi-step confirmations (modal dialogs) break single-click assumption.
- *Evidence:* high_confidence — [clickjacking-defense](local://clickjacking-defense); [owasp-clickjacking](local://owasp-clickjacking); [portswigger-clickjacking](local://portswigger-clickjacking)

**Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements**

Classic clickjacking: attacker embeds target page in transparent iframe (opacity: 0), positions it over attacker-controlled UI (button, link, game). User clicks visible attacker element but actually clicks hidden target element (delete account, authorize OAuth, change password, like button). Requirements: target page allows framing (no X-Frame-Options, no CSP frame-ancestors), sensitive action triggered by single click, no CSRF token requiring separate knowledge. Testing: create page with transparent iframe to target, align click target, verify action executes. Tools: clickjacking test pages, Burp Clickbandit.

- *Disproof:* X-Frame-Options: DENY or SAMEORIGIN prevents framing. CSP frame-ancestors 'none' or restricted origins prevents. CSRF tokens on sensitive actions require attacker to know token. Multi-step confirmations (modal dialogs) break single-click assumption.
- *Evidence:* high_confidence — [clickjacking-defense](local://clickjacking-defense); [owasp-clickjacking](local://owasp-clickjacking); [portswigger-clickjacking](local://portswigger-clickjacking)

**Likejacking forces users to like/share content on social platforms via hidden iframe**

Likejacking targets social media widgets (Facebook Like, Twitter Follow, LinkedIn Share) embedded in iframes. Attacker positions transparent social widget over enticing content (fake play button, survey next button). User clicks, performs social action unknowingly. Amplifies attacker's content reach. Testing: embed social widget in transparent iframe, position over clickbait, verify like/share executes. Platform defenses: Facebook/X-Frame-Options on widgets, OAuth confirm dialogs for sensitive actions.

- *Disproof:* Social platforms use X-Frame-Options on widget endpoints. OAuth confirm dialogs require explicit user consent. SameSite cookies prevent cross-site widget interaction.
- *Evidence:* high_confidence — [fb-likejacking-protection](local://fb-likejacking-protection); [likejacking](local://likejacking); [social-clickjacking](local://social-clickjacking)

**Likejacking forces users to like/share content on social platforms via hidden iframe**

Likejacking targets social media widgets (Facebook Like, Twitter Follow, LinkedIn Share) embedded in iframes. Attacker positions transparent social widget over enticing content (fake play button, survey next button). User clicks, performs social action unknowingly. Amplifies attacker's content reach. Testing: embed social widget in transparent iframe, position over clickbait, verify like/share executes. Platform defenses: Facebook/X-Frame-Options on widgets, OAuth confirm dialogs for sensitive actions.

- *Disproof:* Social platforms use X-Frame-Options on widget endpoints. OAuth confirm dialogs require explicit user consent. SameSite cookies prevent cross-site widget interaction.
- *Evidence:* high_confidence — [fb-likejacking-protection](local://fb-likejacking-protection); [likejacking](local://likejacking); [social-clickjacking](local://social-clickjacking)

**Cursorjacking offsets cursor visual from actual position to misdirect clicks**

Cursorjacking uses custom cursor CSS (cursor: url() with hotspot offset) to display cursor at different position than actual mouse coordinates. Attacker hides real cursor, shows fake cursor offset by N pixels. User aims fake cursor at visible button, real cursor clicks hidden target element. Requires: target page allows custom CSS cursor (rare), or attacker controls page with iframe to target. More theoretical than practical due to browser cursor restrictions.

- *Disproof:* Browsers restrict custom cursor hotspots and sizes. Modern browsers show real cursor alongside custom. Requires user to load attacker page with custom cursor.
- *Evidence:* high_confidence — [browser-cursor-restrictions](local://browser-cursor-restrictions); [css-cursor-security](local://css-cursor-security); [cursorjacking](local://cursorjacking)

**Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone**

Drag-and-drop jacking: attacker creates game-like interface where user drags objects. Hidden iframe with target page positioned so that draggable sensitive element (CSRF token, personal data, file) aligns with drop zone. User drags visible game piece, actually drags hidden sensitive element into attacker's drop zone. Requires: target page has draggable sensitive elements, allows framing, HTML5 drag-drop API. Rare in practice.

- *Disproof:* X-Frame-Options/CSP prevents framing. Draggable sensitive elements rare. User must perform drag action intentionally.
- *Evidence:* high_confidence — [data-extraction-dragdrop](local://data-extraction-dragdrop); [dragdrop-jacking](local://dragdrop-jacking); [html5-dragdrop-security](local://html5-dragdrop-security)

**Cursorjacking offsets cursor visual from actual position to misdirect clicks**

Cursorjacking uses custom cursor CSS (cursor: url() with hotspot offset) to display cursor at different position than actual mouse coordinates. Attacker hides real cursor, shows fake cursor offset by N pixels. User aims fake cursor at visible button, real cursor clicks hidden target element. Requires: target page allows custom CSS cursor (rare), or attacker controls page with iframe to target. More theoretical than practical due to browser cursor restrictions.

- *Disproof:* Browsers restrict custom cursor hotspots and sizes. Modern browsers show real cursor alongside custom. Requires user to load attacker page with custom cursor.
- *Evidence:* high_confidence — [browser-cursor-restrictions](local://browser-cursor-restrictions); [css-cursor-security](local://css-cursor-security); [cursorjacking](local://cursorjacking)

**Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone**

Drag-and-drop jacking: attacker creates game-like interface where user drags objects. Hidden iframe with target page positioned so that draggable sensitive element (CSRF token, personal data, file) aligns with drop zone. User drags visible game piece, actually drags hidden sensitive element into attacker's drop zone. Requires: target page has draggable sensitive elements, allows framing, HTML5 drag-drop API. Rare in practice.

- *Disproof:* X-Frame-Options/CSP prevents framing. Draggable sensitive elements rare. User must perform drag action intentionally.
- *Evidence:* high_confidence — [data-extraction-dragdrop](local://data-extraction-dragdrop); [dragdrop-jacking](local://dragdrop-jacking); [html5-dragdrop-security](local://html5-dragdrop-security)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 3. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**False positive: page allows framing but contains no sensitive single-click actions**

Pages that allow framing (no X-Frame-Options, permissive CSP) but only contain informational content or actions requiring multi-step confirmation are not clickjacking vulnerabilities. Verification: enumerate all clickable elements on page; check if any trigger state-changing action without confirmation dialog, re-authentication, or CSRF token. If all actions require additional user interaction beyond single click, framing is not a vulnerability.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [action-sensitivity](local://action-sensitivity); [clickjacking-fp-classification](local://clickjacking-fp-classification); [clickjacking-impact](local://clickjacking-impact)

**False positive: page allows framing but contains no sensitive single-click actions**

Pages that allow framing (no X-Frame-Options, permissive CSP) but only contain informational content or actions requiring multi-step confirmation are not clickjacking vulnerabilities. Verification: enumerate all clickable elements on page; check if any trigger state-changing action without confirmation dialog, re-authentication, or CSRF token. If all actions require additional user interaction beyond single click, framing is not a vulnerability.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [action-sensitivity](local://action-sensitivity); [clickjacking-fp-classification](local://clickjacking-fp-classification); [clickjacking-impact](local://clickjacking-impact)

**False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked**

X-Frame-Options: SAMEORIGIN allows framing only by same-origin pages. If attacker's page is different origin (always true for external attack), framing is blocked. Automated scanners sometimes flag SAMEORIGIN as 'missing protection' - it is protection against cross-origin framing. Verification: check if X-Frame-Options is SAMEORIGIN and attacker origin != target origin. If so, framing blocked, not vulnerable.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [sameorigin-protection](local://sameorigin-protection); [scanner-fp-xfo](local://scanner-fp-xfo); [xfo-spec](local://xfo-spec)

**False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked**

X-Frame-Options: SAMEORIGIN allows framing only by same-origin pages. If attacker's page is different origin (always true for external attack), framing is blocked. Automated scanners sometimes flag SAMEORIGIN as 'missing protection' - it is protection against cross-origin framing. Verification: check if X-Frame-Options is SAMEORIGIN and attacker origin != target origin. If so, framing blocked, not vulnerable.

- *Disproof:* N/A - false positive rule.
- *Evidence:* high_confidence — [sameorigin-protection](local://sameorigin-protection); [scanner-fp-xfo](local://scanner-fp-xfo); [xfo-spec](local://xfo-spec)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 4. Chaining

_How this class escalates when combined with others. Each step is anchored to a promoted item._

**Clickjacking chains with XSS when framed page contains XSS payload triggered by click**

Clickjacking + XSS chain: attacker frames page with stored/reflected XSS that executes on click (onclick handler, javascript: link). Clickjacking makes victim click the XSS trigger. XSS executes in victim's context on target domain. Chain: 1) Find XSS requiring click (button, link). 2) Confirm page framable. 3) Frame page, align click target over XSS trigger. 4) Victim clicks, XSS executes. Impact: XSS via clickjacking bypasses need for victim to visit attacker link directly. Requires: click-triggered XSS + framable page.

- *Disproof:* CSP blocking inline scripts prevents XSS execution. X-Frame-Options prevents framing. XSS requiring complex interaction (not single click) breaks chain.
- *Evidence:* high_confidence — [click-triggered-xss-framing](local://click-triggered-xss-framing); [clickjacking-xss-chain](local://clickjacking-xss-chain); [xss-clickjacking-delivery](local://xss-clickjacking-delivery)

**Clickjacking chains with XSS when framed page contains XSS payload triggered by click**

Clickjacking + XSS chain: attacker frames page with stored/reflected XSS that executes on click (onclick handler, javascript: link). Clickjacking makes victim click the XSS trigger. XSS executes in victim's context on target domain. Chain: 1) Find XSS requiring click (button, link). 2) Confirm page framable. 3) Frame page, align click target over XSS trigger. 4) Victim clicks, XSS executes. Impact: XSS via clickjacking bypasses need for victim to visit attacker link directly. Requires: click-triggered XSS + framable page.

- *Disproof:* CSP blocking inline scripts prevents XSS execution. X-Frame-Options prevents framing. XSS requiring complex interaction (not single click) breaks chain.
- *Evidence:* high_confidence — [click-triggered-xss-framing](local://click-triggered-xss-framing); [clickjacking-xss-chain](local://clickjacking-xss-chain); [xss-clickjacking-delivery](local://xss-clickjacking-delivery)

**Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session**

Clickjacking + CSRF chain: target page has no CSRF token (vulnerable to CSRF) AND allows framing (vulnerable to clickjacking). Attacker can either: a) Use clickjacking to make victim click (requires framing), or b) Use CSRF to forge request directly (no framing needed). Clickjacking provides visual deception; CSRF provides request forgery. Combined: attacker frames page, victim clicks, request forged with victim's cookies. If page has CSRF token but allows framing, clickjacking still works (token included in victim's request). If page has no CSRF token but blocks framing, CSRF works. Both missing = maximum exploitability.

- *Disproof:* CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both defenses needed for full protection.
- *Evidence:* high_confidence — [clickjacking-csrf](local://clickjacking-csrf); [combined-csrf-clickjacking](local://combined-csrf-clickjacking); [csrf-clickjacking-overlap](local://csrf-clickjacking-overlap)

**Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session**

Clickjacking + CSRF chain: target page has no CSRF token (vulnerable to CSRF) AND allows framing (vulnerable to clickjacking). Attacker can either: a) Use clickjacking to make victim click (requires framing), or b) Use CSRF to forge request directly (no framing needed). Clickjacking provides visual deception; CSRF provides request forgery. Combined: attacker frames page, victim clicks, request forged with victim's cookies. If page has CSRF token but allows framing, clickjacking still works (token included in victim's request). If page has no CSRF token but blocks framing, CSRF works. Both missing = maximum exploitability.

- *Disproof:* CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both defenses needed for full protection.
- *Evidence:* high_confidence — [clickjacking-csrf](local://clickjacking-csrf); [combined-csrf-clickjacking](local://combined-csrf-clickjacking); [csrf-clickjacking-overlap](local://csrf-clickjacking-overlap)

## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Validation, Known bypasses, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
