# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 23 (supported 22), FP rules 10, chains 1, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 15:08 — 132 diff lines
- items: 11 (supported 1), FP rules 0, chains 0, state researching
- still missing: items, supported_items, fp_rules, chain, skill

```diff
--- clickjacking@current
+++ clickjacking@new
@@ -15,124 +15,19 @@
      python -m wks.skillgen -->
 
 > surface `client` · CWE 1021 · OWASP A05:2021
-> evidence: 23 items, 22 supported, 10 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 11 items, 1 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
 
 A foreign page can frame and overlay the target so the user's click means something they did not intend.
 
 **Also called:** clickjacking, ui redress, frame embedding
 
 
-## Prerequisites (do not start without these)
-
-- A web endpoint is clickjacking-exposed only when its responses carry neither an X-Frame-Options header nor a CSP frame-ancestors directive on every state-changing route.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If ANY response on the state-changing route returns a valid `X-Frame-Options: DENY`/`SAMEORIGIN` or a `Content-Security-Policy` containing `frame-ancestors`, the endpoint is not frameable and this claim is false for it. A 200 with either header present, observed on a raw request with no browser involved, disproves it.
-  - Sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://github.blog/engineering/platform-security/githubs-csp-journey/>
-
-## Recon signals (where to look)
-
-- A response carrying X-Frame-Options but no CSP frame-ancestors is a weak-mitigation signal, not a finding: legacy X-Frame-Options cannot express per-path allowlists and is ignored when frame-ancestors is present.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If a raw request to the endpoint returns a `Content-Security-Policy` header whose directives include `frame-ancestors` (any value), the response is already in bucket C and the 'legacy-only' signal does not apply. Equally, if a cross-origin iframe load of the endpoint is refused by a current browser, the practical exposure is nil regardless of which headers are present, and the signal is a false lead.
-  - Sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://github.blog/engineering/platform-security/githubs-csp-journey/>
-
 ## Techniques (what to change)
 
-- A click-redress that does not need a full overlay works by leaving an HTML tag unclosed, so the victim's click on the visible control is parsed as a submit of an attacker-controlled form.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the returned HTML has the injected attribute and tag balanced by the application's own sanitiser, so that no injected element becomes an ancestor of the page's real form, the technique does not work. Concretely: replay the payload and confirm the attacker `action` is not an ancestor-form target and that clicking the visible control submits to the application's own endpoint, with no request to the attacker's host.
-  - Sources: <https://security.googleblog.com/2011/05/website-security-for-webmasters.html> · <https://github.blog/engineering/platform-security/githubs-csp-journey/>
-- Framing a login, password-reset or payment-confirmation page is the clickjacking case that causes loss, because the frame-buster, frame-ancestors and SameSite defences are built for embedded-page redress and the real impact comes from the user's action completing inside the active session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong, and the framing is not a clickjacking finding, if the framed page performs no state change on click (a pure read or search page); the sensitive action requires re-authentication or a second factor that cannot be satisfied by the single overlaid click; the response denies framing outright through X-Frame-Options or a frame-ancestors directive that excludes the testing origin, which makes the overlay impossible; or the frame is same-origin with the attacker page, which is a scripting bug, not UI redress. Name the state change in the report or the item is a hardening note.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html> · <https://securelist.com/vulnerabilities-and-exploits-in-q2-2026/121091/>
-- SVG filters can leak pixels across origins in violation of SOP. Using `feBlend`/`feComposite` as logic gates, an attacker iframe can process underlying page pixels (e.g., Google Docs text exfiltration PoC, $3,133.70 bounty) and drive a clickjacking chain even on pages that *allow* framing, or on non-frame targets via HTML injection where CSS is the only scriptless primitive. DIGEST has no SVG/filter or pixel-leak variant.  _(merged 1 duplicate row(s))_
-  - **Disproof:** ** Place the SVG-filter PoC over the target. If the filter cannot read underlying pixels (no exfiltrated text / no logic-gate output) in current browsers, or `Intersection Observer v2` detection / framing headers block the overlay, the SVG variant does not reproduce.
-  - Sources: <https://clickjacktest.com/blog/double-clickjacking> · <https://www.theregister.com/security/2025/12/05/novel-clickjacking-attack-relies-on-css-and-svg/2243317>
-
-## Tests
-
-- A clickjacking test is proven when an invisible actionable page in an iframe is overlaid on a decoy page, because the user's click lands on the hidden target action.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the overlay click does not trigger the action and matches the frame-blocked control, so framing was blocked. The distinguishing check is the overlay action result versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/1021.html> · <https://portswigger.net/web-security/clickjacking>
-- A web application that does not restrict frame objects lets an attacker embed the page in an iframe for clickjacking, because the response lacks X-Frame-Options and frame-ancestors controls.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the page is blocked from framing and the response matches the baseline with a deny header, so clickjacking was prevented. The distinguishing check is the iframe rendering result versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/1021.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html>
-- Clickjacking via missing X-Frame-Options is proved by framing the target page in an iframe from a cross-origin page and observing the page renders.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the page returns X-Frame-Options: DENY or SAMEORIGIN and cross-origin framing is blocked in the browser.
-  - Sources: <https://cwe.mitre.org/data/definitions/1021.html> · <https://portswigger.net/web-security/clickjacking>
-
-## Validation bar (how to prove it)
-
-- A clickjacking finding is only validated when two independent observations agree: the raw header block lacks both frame protections, and a real cross-origin iframe load of the page is refused rather than rendered.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Disproof is any one of: a raw response on the target route that carries `X-Frame-Options` or a `Content-Security-Policy` containing `frame-ancestors`; or a cross-origin iframe load that is refused by a current browser; or a frame that renders but exposes no state-changing control, in which case there is nothing to redress and the finding does not stand.
-  - Sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://github.blog/engineering/platform-security/githubs-csp-journey/>
-- A clickjacking finding is validated only by a differential browser render showing a cross-origin frame actually loaded and a decoy click landing on a framed state-changing control, not by the absence of a frame-protective header.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The validation fails, and there is no clickjacking finding, if the framed document never paints in the cross-origin parent; the parent receives a frame-busting navigation and the framed content is replaced; the click at the decoy coordinates is dispatched to the parent page rather than the frame (an overlay that is not actually over the control); the state change requires a second factor or a re-authentication step the attacker cannot supply; or replaying the framed request without a real click produces the same state change, which means the outcome was a CSRF, not UI redress. Record the click dispatch target, not just the missing header.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html> · <https://portswigger.net/web-security/clickjacking/>
-- The convincing clickjacking evidence is a PoC page that frames the target in an attacker-controlled document and demonstrates that a user interaction intended for the attacker's content lands on the framed target, which proves the UI is being redressed rather than merely that a header is absent.  _(merged 1 duplicate row(s))_
-  - **Disproof:** If the framed resource refuses to load in the nested context because the ancestor check aborts the load, or the target requires a fresh interaction the attacker cannot borrow, the redressing claim collapses and only a missing-header hardening note remains; a bare 200 response to a HEAD or OPTIONS probe proves nothing about framing.
-  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/filter.html> · <https://www.w3.org/TR/CSP2/>
-
-## False-positive rules (when to reject it)
-
-- A Content-Security-Policy that defines default-src 'none' but omits frame-ancestors does not prevent framing, because frame-ancestors does not fall back to the default sources, so a hunter cannot treat a strict-looking policy as clickjacking protection.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS protection when frame-ancestors or an equivalent X-Frame-Options value is actually present and non-permissive; it is NOT when the policy relies on default-src or frame-src alone, since the spec states explicitly that an absent frame-ancestors leaves the resource framable from anywhere.
-  - Sources: <https://tomcat.apache.org/tomcat-9.0-doc/config/filter.html> · <https://www.w3.org/TR/CSP2/>
-- A frame-ancestors directive that appears in a meta element rather than a response header is not a defence, because the directive must be ignored in a policy defined via meta, so a scanner that parses the HTML and finds it has found nothing enforced.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS enforced when the same directive is also present in a real Content-Security-Policy response header, which takes precedence; it is NOT enforced when the meta-tag form is the only place it appears, in which case the page remains framable from any origin and the finding stands. The related server-side gap is that a protection header added only on success responses is missing from error and redirect responses.
-  - Sources: <https://httpd.apache.org/docs/2.4/mod/mod_headers.html> · <https://www.w3.org/TR/CSP2/>
-- An embeddable page is only a reportable clickjacking finding when the framed page exposes a state-changing or authenticating interaction an attacker would want to borrow; a framed page with no actionable controls is at most a low-severity hardening note.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It IS reportable when the framed page renders a delete, transfer, approval, or settings control reachable by the forced click; it is NOT when the framed resource is a public read-only view with no interactive elements, since nothing of value can be redressed and the missing control header carries no exploitation path.
-  - Sources: <https://nginx.org/en/docs/http/ngx_http_headers_module.html> · <https://www.w3.org/TR/CSP2/>
-- Reject a clickjacking finding until it is distinguished from the adjacent behaviour this class also covers. "Framing a login, password-reset or payment-confirmation page is the clickjacking case that causes loss, because the frame-buster, frame-ancestors and SameSite defences are built for embedded-page redress and the real impact comes from the..." and "A clickjacking finding is validated only by a differential browser render showing a cross-origin frame actually loaded and a decoy click landing on a framed state-changing control, not by the absence of a frame-protective header." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A clickjacking finding is validated only by a differential browser ren" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html>
-- This LOOKS like clickjacking (an iframe embeds an authenticated page) but is actually a benign same-origin embed, separated by the frame's document being same-origin with the embedding page.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Disproof of the FP verdict: the framed document's origin differs from the embedder's (different host, or different scheme/port), or the framed document can reach into the parent document. Either observation makes the embed cross-origin and the finding real, so this is not a same-origin benign embed. Conversely, a strictly same-origin frame with no parent-DOM reach is confirmed benign.
-  - Sources: <https://github.blog/engineering/platform-security/githubs-csp-journey/> · <https://www.crowdstrike.com/blog/kovter-killer-how-to-remediate-the-apt-of-clickjacking/>
-
-## Evidence requirements
-
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A clickjacking finding is validated only by a differential browser render showing a cross-origin frame actually loaded and a decoy click landing on a framed state-changing control, not by the absence of a frame-protective header.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (clickjacking.fp_rule.auto.derived) states the full boundary.
-  - Sources: <https://blog.cloudflare.com/custom-headers-for-pages/> · <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html>
-
-## Variants
-
-- A clickjacking variant bypasses frame-busting scripts through the HTML5 iframe sandbox attribute, which inhibits the frame buster's behaviour while allowing functionality within the framed page.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the sandboxed iframe is still navigated away by the frame buster and matches the unsandboxed baseline, showing the sandbox did not inhibit the protection.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html> · <https://portswigger.net/web-security/clickjacking>
-- A clickjacking variant overlays a transparent iframe on a decoy page, so the victim's click lands on the hidden framed application while the visible page shows unrelated content.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the framed page refuses to load in the overlay or returns a framing denial, showing the overlay cannot capture the click.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html> · <https://portswigger.net/web-security/clickjacking>
-- Clickjacking via missing CSP frame-ancestors is a variant where no frame-ancestors directive allows any site to frame the page for clickjacking.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the CSP frame-ancestors directive lists only self and cross-origin framing is blocked by the browser.
-  - Sources: <https://cwe.mitre.org/data/definitions/1021.html> · <https://portswigger.net/web-security/clickjacking>
-- UI redress clickjacking is a variant where a transparent iframe overlays the target page so a click intended for the malicious site hits the framed target.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the target page cannot be framed cross-origin and the overlay page shows no framed content.
-  - Sources: <https://cwe.mitre.org/data/definitions/1021.html> · <https://portswigger.net/web-security/clickjacking>
-
-## Defence bypasses
-
-- X-Frame-Options SAMEORIGIN is defeated by an intermediate same-origin frame nested inside an attacker page, because it matches only the top-level document's location, whereas a per-ancestor check inspects every ancestor in the chain.  _(merged 1 duplicate row(s))_
-  - **Disproof:** It is not defeated when the top-level document itself is the attacker origin, because the match then fails at the first ancestor; it IS defeated when the target can be embedded by one of its own pages that in turn can be framed cross-origin, since every-ancestor checking is what closes that gap.
-  - Sources: <https://nginx.org/en/docs/http/ngx_http_headers_module.html> · <https://www.w3.org/TR/CSP2/>
-
-## Rejected before you report
-
-- **The response sets X-Frame-Options but no CSP frame-ancestors, therefore framing protection is incomplete**
-  - Killed by: The legacy header cannot express a per-path allowlist and is the intended control where frame-ancestors is absent; the frame was refused. The pairing of both headers is the normal defensive configuration, not a missing one
-  - Rule: X-Frame-Options without frame-ancestors is the COMMON hardened configuration - frame-ancestors has patchy support, so operators set both. Treat it as a finding only when the framed document actually renders cross-origin
-- **This LOOKS like clickjacking (an iframe embeds an authenticated page) but is actually a benign same-origin embed, separated by the frame's document being same-origin with the embedding page.**
-  - Killed by: Disproof of the FP verdict: the framed document's origin differs from the embedder's (different host, or different scheme/port), or the framed document can reach into the parent document. Either observation makes the embed cross-origin and the finding real, so this is not a same-origin benign embed. Conversely, a strictly same-origin frame with no parent-DOM reach is confirmed benign.
-  - Rule: This LOOKS like clickjacking (an iframe embeds an authenticated page) but is actually a benign same-origin embed, separated by the frame's document being same-origin with the embedding page.
-- **A frame-ancestors directive that appears in a meta element rather than a response header is not a defence, because the directive must be ignored in a policy defined via meta, so a scanner that parses the HTML and finds it has found nothing enforced.**
-  - Killed by: It IS enforced when the same directive is also present in a real Content-Security-Policy response header, which takes precedence; it is NOT enforced when the meta-tag form is the only place it appears, in which case the page remains framable from any origin and the finding stands. The related server-side gap is that a protection header added only on success responses is missing from error and redirect responses.
-  - Rule: A frame-ancestors directive that appears in a meta element rather than a response header is not a defence, because the directive must be ignored in a policy defined via meta, so a scanner that parses the HTML and finds it has found nothing enforced.
... (truncated)
```

## 2026-12-06 16:09 — 64 diff lines
- items: 11 (supported 11), FP rules 2, chains 0, state researching
- still missing: items, chain, skill

```diff
--- clickjacking@current
+++ clickjacking@new
@@ -15,19 +15,58 @@
      python -m wks.skillgen -->
 
 > surface `client` · CWE 1021 · OWASP A05:2021
-> evidence: 11 items, 1 supported, 0 FP rules, 0 chains
-> maturity: **researching** — missing: items, supported_items, fp_rules, chain, skill
+> evidence: 11 items, 11 supported, 2 FP rules, 0 chains
+> maturity: **researching** — missing: items, chain, skill
 
 A foreign page can frame and overlay the target so the user's click means something they did not intend.
 
 **Also called:** clickjacking, ui redress, frame embedding
 
 
+## Recon signals (where to look)
+
+- Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click  _(merged 1 duplicate row(s))_
+  - **Disproof:** False positives: pages with headers but misconfigured (SAMEORIGIN on cross-origin target), pages requiring multi-factor confirmation, pages with CSRF tokens. Must verify actual exploitability.
+  - Sources: <local://clickbandit> · <local://clickjacking-methodology> · <local://clickjacking-testing>
+
 ## Techniques (what to change)
 
 - Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements  _(merged 1 duplicate row(s))_
   - **Disproof:** X-Frame-Options: DENY or SAMEORIGIN prevents framing. CSP frame-ancestors 'none' or restricted origins prevents. CSRF tokens on sensitive actions require attacker to know token. Multi-step confirmations (modal dialogs) break single-click assumption.
-  - Sources: <local://owasp-clickjacking> · <local://portswigger-clickjacking>
+  - Sources: <local://clickjacking-defense> · <local://owasp-clickjacking> · <local://portswigger-clickjacking>
+- Clickjacking on OAuth authorization pages grants attacker access to victim's account  _(merged 1 duplicate row(s))_
+  - **Disproof:** OAuth providers use X-Frame-Options: DENY on /authorize. State parameter prevents CSRF but not clickjacking if page framable. Short authorization code TTL limits utility. User must be logged in.
+  - Sources: <local://oauth-authz-security> · <local://oauth-clickjacking> · <local://oauth-clickjacking-attack>
+- Cursorjacking offsets cursor visual from actual position to misdirect clicks  _(merged 1 duplicate row(s))_
+  - **Disproof:** Browsers restrict custom cursor hotspots and sizes. Modern browsers show real cursor alongside custom. Requires user to load attacker page with custom cursor.
+  - Sources: <local://browser-cursor-restrictions> · <local://css-cursor-security> · <local://cursorjacking>
+- Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone  _(merged 1 duplicate row(s))_
+  - **Disproof:** X-Frame-Options/CSP prevents framing. Draggable sensitive elements rare. User must perform drag action intentionally.
+  - Sources: <local://data-extraction-dragdrop> · <local://dragdrop-jacking> · <local://html5-dragdrop-security>
+- Filejacking tricks users into uploading files via hidden file input overlay  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSRF tokens on upload endpoints prevent. CORS blocking cross-origin uploads prevents. SameSite cookies prevent authenticated uploads. User must explicitly select file - cannot be fully automated.
+  - Sources: <local://file-upload-clickjacking> · <local://filejacking> · <local://html5-file-api-security>
+- Likejacking forces users to like/share content on social platforms via hidden iframe  _(merged 1 duplicate row(s))_
+  - **Disproof:** Social platforms use X-Frame-Options on widget endpoints. OAuth confirm dialogs require explicit user consent. SameSite cookies prevent cross-site widget interaction.
+  - Sources: <local://fb-likejacking-protection> · <local://likejacking> · <local://social-clickjacking>
+
+## False-positive rules (when to reject it)
+
+- False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://sameorigin-protection> · <local://scanner-fp-xfo> · <local://xfo-spec>
+- False positive: page allows framing but contains no sensitive single-click actions  _(merged 1 duplicate row(s))_
+  - **Disproof:** N/A - false positive rule.
+  - Sources: <local://action-sensitivity> · <local://clickjacking-fp-classification> · <local://clickjacking-impact>
+
+## Chaining opportunities
+
+- Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both defenses needed for full protection.
+  - Sources: <local://clickjacking-csrf> · <local://combined-csrf-clickjacking> · <local://csrf-clickjacking-overlap>
+- Clickjacking chains with XSS when framed page contains XSS payload triggered by click  _(merged 1 duplicate row(s))_
+  - **Disproof:** CSP blocking inline scripts prevents XSS execution. X-Frame-Options prevents framing. XSS requiring complex interaction (not single click) breaks chain.
+  - Sources: <local://click-triggered-xss-framing> · <local://clickjacking-xss-chain> · <local://xss-clickjacking-delivery>
 
 
 ## Hunt procedure
```

## 2026-12-06 17:41 — 71 diff lines
- items: 22 (supported 22), FP rules 4, chains 0, state researching
- still missing: chain, skill

```diff
--- clickjacking@current
+++ clickjacking@new
@@ -15,8 +15,8 @@
      python -m wks.skillgen -->
 
 > surface `client` · CWE 1021 · OWASP A05:2021
-> evidence: 11 items, 11 supported, 2 FP rules, 0 chains
-> maturity: **researching** — missing: items, chain, skill
+> evidence: 22 items, 22 supported, 4 FP rules, 0 chains
+> maturity: **researching** — missing: chain, skill
 
 A foreign page can frame and overlay the target so the user's click means something they did not intend.
 
@@ -25,46 +25,46 @@
 
 ## Recon signals (where to look)
 
-- Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click  _(merged 1 duplicate row(s))_
+- Detection methodology: check X-Frame-Options and CSP frame-ancestors headers on sensitive pages, test framing in iframe, verify sensitive actions executable via single click  _(merged 2 duplicate row(s))_
   - **Disproof:** False positives: pages with headers but misconfigured (SAMEORIGIN on cross-origin target), pages requiring multi-factor confirmation, pages with CSRF tokens. Must verify actual exploitability.
   - Sources: <local://clickbandit> · <local://clickjacking-methodology> · <local://clickjacking-testing>
 
 ## Techniques (what to change)
 
-- Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements  _(merged 1 duplicate row(s))_
+- Basic clickjacking via transparent iframe overlay tricks users into clicking hidden elements  _(merged 2 duplicate row(s))_
   - **Disproof:** X-Frame-Options: DENY or SAMEORIGIN prevents framing. CSP frame-ancestors 'none' or restricted origins prevents. CSRF tokens on sensitive actions require attacker to know token. Multi-step confirmations (modal dialogs) break single-click assumption.
   - Sources: <local://clickjacking-defense> · <local://owasp-clickjacking> · <local://portswigger-clickjacking>
-- Clickjacking on OAuth authorization pages grants attacker access to victim's account  _(merged 1 duplicate row(s))_
+- Clickjacking on OAuth authorization pages grants attacker access to victim's account  _(merged 2 duplicate row(s))_
   - **Disproof:** OAuth providers use X-Frame-Options: DENY on /authorize. State parameter prevents CSRF but not clickjacking if page framable. Short authorization code TTL limits utility. User must be logged in.
   - Sources: <local://oauth-authz-security> · <local://oauth-clickjacking> · <local://oauth-clickjacking-attack>
-- Cursorjacking offsets cursor visual from actual position to misdirect clicks  _(merged 1 duplicate row(s))_
+- Cursorjacking offsets cursor visual from actual position to misdirect clicks  _(merged 2 duplicate row(s))_
   - **Disproof:** Browsers restrict custom cursor hotspots and sizes. Modern browsers show real cursor alongside custom. Requires user to load attacker page with custom cursor.
   - Sources: <local://browser-cursor-restrictions> · <local://css-cursor-security> · <local://cursorjacking>
-- Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone  _(merged 1 duplicate row(s))_
+- Drag-and-drop jacking tricks users into dragging sensitive data into attacker-controlled drop zone  _(merged 2 duplicate row(s))_
   - **Disproof:** X-Frame-Options/CSP prevents framing. Draggable sensitive elements rare. User must perform drag action intentionally.
   - Sources: <local://data-extraction-dragdrop> · <local://dragdrop-jacking> · <local://html5-dragdrop-security>
-- Filejacking tricks users into uploading files via hidden file input overlay  _(merged 1 duplicate row(s))_
+- Filejacking tricks users into uploading files via hidden file input overlay  _(merged 2 duplicate row(s))_
   - **Disproof:** CSRF tokens on upload endpoints prevent. CORS blocking cross-origin uploads prevents. SameSite cookies prevent authenticated uploads. User must explicitly select file - cannot be fully automated.
   - Sources: <local://file-upload-clickjacking> · <local://filejacking> · <local://html5-file-api-security>
-- Likejacking forces users to like/share content on social platforms via hidden iframe  _(merged 1 duplicate row(s))_
+- Likejacking forces users to like/share content on social platforms via hidden iframe  _(merged 2 duplicate row(s))_
   - **Disproof:** Social platforms use X-Frame-Options on widget endpoints. OAuth confirm dialogs require explicit user consent. SameSite cookies prevent cross-site widget interaction.
   - Sources: <local://fb-likejacking-protection> · <local://likejacking> · <local://social-clickjacking>
 
 ## False-positive rules (when to reject it)
 
-- False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked  _(merged 1 duplicate row(s))_
+- False positive: X-Frame-Options: SAMEORIGIN present but target is cross-origin - framing still blocked  _(merged 2 duplicate row(s))_
   - **Disproof:** N/A - false positive rule.
   - Sources: <local://sameorigin-protection> · <local://scanner-fp-xfo> · <local://xfo-spec>
-- False positive: page allows framing but contains no sensitive single-click actions  _(merged 1 duplicate row(s))_
+- False positive: page allows framing but contains no sensitive single-click actions  _(merged 2 duplicate row(s))_
   - **Disproof:** N/A - false positive rule.
   - Sources: <local://action-sensitivity> · <local://clickjacking-fp-classification> · <local://clickjacking-impact>
 
 ## Chaining opportunities
 
-- Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session  _(merged 1 duplicate row(s))_
+- Clickjacking chains with CSRF when target action has no CSRF token but requires authenticated session  _(merged 2 duplicate row(s))_
   - **Disproof:** CSRF token breaks CSRF but not clickjacking. X-Frame-Options breaks clickjacking but not CSRF. Both defenses needed for full protection.
   - Sources: <local://clickjacking-csrf> · <local://combined-csrf-clickjacking> · <local://csrf-clickjacking-overlap>
-- Clickjacking chains with XSS when framed page contains XSS payload triggered by click  _(merged 1 duplicate row(s))_
+- Clickjacking chains with XSS when framed page contains XSS payload triggered by click  _(merged 2 duplicate row(s))_
   - **Disproof:** CSP blocking inline scripts prevents XSS execution. X-Frame-Options prevents framing. XSS requiring complex interaction (not single click) breaks chain.
   - Sources: <local://click-triggered-xss-framing> · <local://clickjacking-xss-chain> · <local://xss-clickjacking-delivery>
 
```
