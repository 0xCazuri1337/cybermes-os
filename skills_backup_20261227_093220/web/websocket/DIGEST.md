<!-- GENERATED from db/wks.db — do not edit -->
# WebSocket Weaknesses

> surface: `web` · CWE: 1004 · OWASP: A04:2021
> maturity: **mature** — 31 items, 31 supported, 12 FP rules, 1 chains

The persistent channel inherits origin, authorisation and message-validation weaknesses of its upgrade request.

**Aliases:** websockets, ws, cross site websocket hijacking

## Technique

- **Because the browser handshake cannot carry an Authorization header, a WebSocket endpoint is only authenticated if the credential arrives through the Sec-WebSocket-Protocol value or an explicit post-connect authentication frame; test each channel by omitting it and observing whether the connection still receives application data.**  
  `high_confidence` · score 0.945 · disproved by: The channel test fails if a connection with no credential still receives application data, or if an invalid or unsigned token is accepted. It also fails to implicate this endpoint if the deployment terminates authentication in a reverse proxy that injects an identity header rather than in the socket handler, in which case the trust boundary to test is the proxy, not the frame.
  sources: <https://www.w3.org/TR/websockets/> · <https://auth0.com/blog/cross-site-request-forgery-csrf/> · <https://developer.okta.com/blog/2020/10/28/secure-web-apps-websockets-nodejs>
- **A WebSocket handshake that authenticates the connection through an ambient session cookie, but never compares the Origin request header against an allow-list, lets any malicious page open a real-time channel on behalf of an authenticated victim.**  
  `high_confidence` · score 0.909 · disproved by: Refuted when a foreign-origin upgrade is answered 403 or 401, or when the handshake requires a per-connection secret the attacker's page cannot supply; also refuted when the endpoint independently re-authorizes every message after the handshake.
  sources: <https://portswigger.net/web-security/cross-site-websocket-hijacking> · <https://www.rfc-editor.org/rfc/rfc6455.txt> · <https://www.w3.org/TR/websockets/>
- **A client that can read and modify outbound WebSocket frames - such as price, quantity, user id, or amount - can cause the server to execute privileged actions on attacker-controlled payload values that it would never accept from an HTTP request.**  
  `high_confidence` · score 0.909 · disproved by: Refuted when frames are MAC-protected or encrypted per-message so a reader cannot modify them in-flight, or when the receiving side verifies a signature on every payload before acting.
  sources: <https://cwe.mitre.org/data/definitions/940.html> · <https://www.rfc-editor.org/rfc/rfc6455.txt> · <https://www.w3.org/TR/websockets/>
- **Browser WebSocket behavior : Unlike traditional HTTP requests, WebSocket connections are not restricted by the browser's same-origin policy.**  
  `high_confidence` · score 0.8155 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Browser WebSocket behavior : Unlike traditional HTTP requests, WebSocket connect”) does not occur under a test that isolates that control.
  sources: <https://socket.io/docs/v4/handling-cors/> · <https://securitylabs.datadoghq.com/articles/claude-mcp-cve-2025-52882/> · <https://www.rfc-editor.org/rfc/rfc6455.txt>
- **Take into account that cookies will work just fine if the web app and the API are served from the same domain, so you might not need token based authentication.**  
  `high_confidence` · score 0.788 · disproved by: Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Take into account that cookies will work just fine if the web app and the API ar”) does not occur under a test that isolates that control.
  sources: <https://portswigger.net/web-security/websockets> · <https://securitylabs.datadoghq.com/articles/claude-mcp-cve-2025-52882/> · <https://www.rfc-editor.org/rfc/rfc6455.txt>
- **** A server that completes `101 Switching Protocols` without validating `Sec-WebSocket-Key` (16-byte nonce, base64) or `Sec-WebSocket-Version: 13` accepts handshakes that no compliant browser would produce, opening the socket to crafted clients that bypass browser-side controls and complicate forensic attribution.**  
  `high_confidence` · score 0.7785 · disproved by: ** If upgrades with missing, non-base64, or wrong-length `Sec-WebSocket-Key` or with `Sec-WebSocket-Version != 13` are rejected (not 101) and only the compliant handshake completes, there is no handshake-validation gap.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html> · <https://deepstrike.io/blog/mastering-websockets-vulnerabilities> · <https://websocket.org/reference/headers/>
- **** A server that echoes an unvalidated subprotocol (or dispatches on it without allowlisting) lets the client select a privileged subprotocol namespace (e.g. `graphql-ws`, `mqtt`, vendor admin) the server enabled for a different origin or role, bypassing per-message auth when only the HTTP upgrade was checked.**  
  `high_confidence` · score 0.7785 · disproved by: ** If an unlisted subprotocol is rejected or falls back to a non-privileged default and the server never dispatches on `Sec-WebSocket-Protocol` to pick a different handler, there is no subprotocol bypass on that endpoint.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html> · <https://blog.includesecurity.com/2025/04/cross-site-websocket-hijacking-exploitation-in-2025/> · <https://websocket.org/reference/headers/>
- **A live socket.io endpoint can be version-fingerprinted from its handshake, so a hunter must compare the observed version against released advisories rather than assuming a framework version is safe.**  
  `high_confidence` · score 0.762 · disproved by: Falsified if the handshake does not expose a version that can be matched, or if the deployed version corresponds to a patched release whose advisory has been updated to exclude the observed flaw.
  sources: <https://nvd.nist.gov/vuln/search/results?form_type=CMP&results_type=overview&query_text=CVE-2020-7662> · <https://portswigger.net/web-security/cross-site-websocket-hijacking>
- **** Enabling `permessage-deflate` without a server-side expansion / ratio limit lets a single small compressed frame expand to gigabytes of decompressed memory, turning one WebSocket connection into a server-side DoS even under strict per-request rate limits (limits count HTTP requests, not frame bytes).**  
  `high_confidence` · score 0.756 · disproved by: ** If a highly compressible small frame is either rejected, truncated, or accepted with bounded decompressed size and server memory / event-loop latency stays flat across increasing ratios, there is no compression-bomb on that server.
  sources: <https://deepstrike.io/blog/mastering-websockets-vulnerabilities> · <https://websocket.org/guides/security/> · <https://websocket.org/reference/headers/>

## Test

- **A WebSocket test is proven when the server accepts a handshake without verifying the source, because the missing origin validation lets any site open the connection.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the untrusted Origin handshake is rejected and differs from the trusted baseline, so origin validation blocked it. The distinguishing check is the untrusted handshake result versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/1385.html> · <https://portswigger.net/web-security/websockets>
- **WebSocket authentication is proved by opening a WebSocket without a session cookie and observing whether the server serves authenticated data over that connection.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when an unauthenticated WebSocket handshake is rejected or the connection returns only public data identical to the anonymous HTTP baseline.
  sources: <https://portswigger.net/web-security/websockets> · <https://developer.mozilla.org/en-US/docs/Web/API/WebSocket>
- **WebSocket Origin check is proved by opening a WebSocket connection with a cross-site Origin and observing whether the server accepts the handshake.**  
  `high_confidence` · score 0.918 · disproved by: Refuted when a cross-site Origin handshake is rejected with 403 and only same-site Origins receive a 101 upgrade.
  sources: <https://portswigger.net/web-security/websockets> · <https://developer.mozilla.org/en-US/docs/Web/API/WebSocket>

## Validation

- **A WebSocket validation is proven when browser cookies included in the handshake let a malicious site hijack the authenticated connection, because the handshake carries the session cookie cross-site.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the malicious-site connection returns no authenticated messages and matches the unauthenticated control, so the handshake did not hijack the session. The distinguishing check is the malicious-site messages versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/1385.html> · <https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html>
- **A WebSocket that only pushes object identifiers has no data exposure to demonstrate, so a CSWSH or unauthenticated-socket report on such a channel is not substantiated until a test shows the frame itself carrying a field the reader could not otherwise obtain.**  
  `high_confidence` · score 0.839 · disproved by: The report is substantiated and this item disproved the moment a captured frame contains a real field: a full record, a permission-bearing value, or an internal identifier that resolves to data with no further authorization check. Also disprove it if the socket genuinely required authentication before any frame was emitted, since then there is no unauthenticated read to demonstrate.
  sources: <https://tailscale.com/docs/features/tailscale-serve> · <https://developer.okta.com/blog/2018/09/25/spring-webflux-websockets-react>
- **The convincing evidence for cross-site WebSocket reach is a raw upgrade request carrying an attacker-controlled Origin that still completes with HTTP 101 and then exchanges frames with the victim's authenticated session, which proves the handshake has no origin gate.**  
  `high_confidence` · score 0.838 · disproved by: If the same request with a foreign Origin receives 403 or 401 the handshake is gated and the finding fails; a 101 alone is not enough if the follow-on frames are unauthenticated, since an anonymous channel proves missing origin control but not victim-session impact.
  sources: <https://tomcat.apache.org/tomcat-9.0-doc/web-socket-howto.html> · <https://www.rfc-editor.org/rfc/rfc6455.txt>

## Fp Rule

- **A WebSocket endpoint that completes the upgrade for an arbitrary Origin is not Cross-Site WebSocket Hijacking until the server acts on an attacker-reachable frame or event; establishing the connection alone proves only that the handshake does not check Origin.**  
  `high_confidence` · score 0.89 · disproved by: The report is a false positive if the 101 is granted but every pushed frame and every send is refused without a credential the attacker lacks, or if the socket only ever emits public data. It is also a false positive if the state change required a second, attacker-independent authorization step that the attacker's frame could not satisfy.
  sources: <https://www.rfc-editor.org/rfc/rfc6455.txt> · <https://auth0.com/blog/confused-deputy-the-old-bug-that-ai-agents-keep-reintroducing/> · <https://developer.okta.com/blog/2022/07/08/spa-web-security-csrf-xss>
- **A WebSocket handshake is a normal HTTP upgrade request that still carries cookies, so SameSite only reduces cross-site reach for browsers that attach the cookie on this request; a server that never validates the Origin header at handshake time is exposed regardless of the SameSite attribute on its session cookie.**  
  `high_confidence` · score 0.8815 · disproved by: It is NOT exposed if the handshake is only reachable from a non-browser client that the attacker cannot author, or if the server enforces an origin allow-list at upgrade time; and the SameSite argument itself is falsified when the cookie is SameSite=None or when the vulnerable channel is used by a non-browser client whose cookie jar is not governed by SameSite at all.
  sources: <https://developer.mozilla.org/en-US/docs/Web/API/WebSocket> · <https://www.rfc-editor.org/rfc/rfc6455.txt> · <https://www.w3.org/TR/websockets/>
- **Receiving messages injected into a WebSocket channel by a malicious page is not XSS unless the handler reflects or evaluates the payload in an HTML context, so an attacker-controlled frame that is merely parsed as JSON is a data-integrity finding, not a script-execution one.**  
  `high_confidence` · score 0.8655 · disproved by: It IS XSS when the frame content is concatenated into a response body, written into innerHTML, or evaluated by the client; it is not when the payload stays inside JSON.parse or a typed schema field and no HTML sink receives it, in which case the correct class is injection into a data consumer rather than script execution.
  sources: <https://tomcat.apache.org/tomcat-9.0-doc/web-socket-howto.html> · <https://www.rfc-editor.org/rfc/rfc6455.txt>
- **A page or config string containing wss:// is not by itself evidence that the WebSocket channel is protected, because confidentiality and integrity come from actually running the handshake over TLS end to end rather than from the scheme label appearing in source.**  
  `high_confidence` · score 0.838 · disproved by: It IS protected when the handshake reaches wss:// and the transport negotiates TLS with a certificate the client validates; it is not protected when a wss:// literal is present but a proxy terminates or downgrades the upgrade, or when the code builds the URL from an attacker-controlled scheme value so the same code path can be handed a ws:// target.
  sources: <https://www.rfc-editor.org/rfc/rfc6455.txt> · <https://www.w3.org/TR/websockets/>
- **A WebSocket endpoint that only accepts a connection, echoes the caller's own frames back, and serves no other user's data is not cross-site WebSocket hijacking unless the handshake ALSO lacks Origin validation and the connection carries ambient credentials: hijack is the combination of cross-site connectability and session-authorised state.**  
  `high_confidence` · score 0.8355 · disproved by: It IS CSWSH if Origin is unvalidated AND the connection carries a session cookie or bearer token that lets the attacker read or mutate state belonging to the victim: another user's message, a private channel, an account action. Prove impact with a second identity, not with the attacker's own frame.
  sources: <https://www.zaproxy.org/docs/alerts/100025/> · <https://securitylabs.datadoghq.com/articles/claude-mcp-cve-2025-52882/>

## Evidence

- **A WebSocket endpoint that returns no Access-Control-Allow-Origin header is not thereby safe, because the upgrade handshake is not subject to CORS: the cross-origin request is delivered and accepted regardless, so the absence of CORS headers is the expected baseline rather than evidence of a control.**  
  `high_confidence` · score 0.934 · disproved by: The claim that the handshake bypasses CORS does not establish a vulnerability, and must not be reported as one by itself: an endpoint that validates Origin inside its own handshake handler, or that requires a non-cookie credential, is protected by a control CORS would never have supplied. The claim is also inapplicable to a transport that is not a browser WebSocket upgrade - a native client, a server-to-server connection, or a managed gateway that terminates the socket and re-origin-checks upstream - and to polling transports, where CORS does apply and its absence may genuinely block the cross-origin read.
  sources: <https://socket.io/docs/v4/handling-cors/> · <https://cwe.mitre.org/data/definitions/940.html> · <https://www.w3.org/TR/websockets/>
- **A server that accepts the upgrade without an Origin header at all, or with one that is unvalidated, proves nothing about its intent but does prove the endpoint cannot be relying on the browser's origin model, because nothing in the accepted handshake ever established who asked.**  
  `high_confidence` · score 0.934 · disproved by: The claim is false where the origin restriction is enforced by a different mechanism entirely - a per-connection token bound to the session, mutual TLS on the upgrade, or a gateway that terminates and re-checks - since the handshake need not carry Origin for the channel to be safe. It is also false for deployments where every legitimate client is non-browser and cannot send Origin, where requiring it would break the protocol without adding a control. An upgrade rejected specifically for a missing Origin is the opposite of the claim and is a working control.
  sources: <https://socket.io/docs/v4/handling-cors/> · <https://developer.mozilla.org/en-US/docs/Web/API/WebSocket> · <https://www.rfc-editor.org/rfc/rfc8441.html>
- **Cross-site WebSocket hijacking is proven when a handshake sent from a page on a foreign origin is answered 101 Switching Protocols and the connection then delivers a server frame, because the artifact is an established bidirectional channel the attacker page opened, not a rejected upgrade.**  
  `high_confidence` · score 0.909 · disproved by: The claim is false when the handshake is refused - a 403, a 401, or any status other than 101 - or when the connection is accepted but immediately closed before any frame is delivered, since no channel was established. It is also false where the WebSocket is authenticated by something the foreign page cannot supply, such as a bearer token in the URL query or a per-connection signature the attacker does not hold; a cookie-authenticated socket whose origin check passes because the attacker's page is same-origin is not cross-site and proves nothing. A 101 obtained from a raw client outside a browser is likewise not evidence, since it never demonstrated cross-origin reachability.
  sources: <https://cwe.mitre.org/data/definitions/940.html> · <https://developer.mozilla.org/en-US/docs/Web/API/WebSocket/readyState> · <https://www.rfc-editor.org/rfc/rfc8441.html>
- **The consequence of the hijack is proven when a frame the server pushes to the connection opened from the foreign origin contains data that page is not entitled to read - the victim's account state, another user's message, or an internal identifier - because that data left the server over a channel the attacker opened.**  
  `high_confidence` · score 0.8265 · disproved by: The claim is false when the connection delivers only data the attacker's own session is entitled to - its own messages, its own account state - since identical bytes on both sides mean nothing crossed a boundary. It is also false where no server frame arrives at all and the channel permits only client-to-server writes, where the pushed data is a public or already-unauthenticated feed, and where the frame was fetched by an ordinary authenticated HTTP request from the same page rather than arriving over the socket. A frame observed without a corresponding accepted foreign-origin handshake is unattributable and cannot support the claim.
  sources: <https://cwe.mitre.org/data/definitions/940.html> · <https://developer.mozilla.org/en-US/docs/Web/API/MessageEvent> · <https://developer.mozilla.org/en-US/docs/Web/API/WebSocket/readyState>

## Variant

- **A cross-site WebSocket hijacking variant exploits a CSRF weakness on the WebSocket handshake, so a handshake sent from an attacker-controlled site is processed with the victim's session context.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the attacker-origin handshake is rejected or receives no session data, matching the denial baseline, showing the handshake enforces origin.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> · <https://portswigger.net/web-security/websockets>

## Bypass

- **Passing the session credential in the WebSocket URL query string bypasses every header-stripping and referrer-policy control, because URLs are recorded verbatim in proxy, server and browser history even where the same token would never be logged as a header.**  
  `high_confidence` · score 0.9425 · disproved by: The bypass is not demonstrated if the token never appears in any log, proxy record, history entry or telemetry field you can reach, or if the server rejects query-string credentials outright at the upgrade. It also does not apply where the credential is single-use, short-lived and audience-bound, because its theft then yields nothing beyond the attacker's own session.
  sources: <https://portswigger.net/web-security/websockets> · <https://tailscale.com/docs/features/tailscale-serve> · <https://securitylabs.datadoghq.com/articles/claude-mcp-cve-2025-52882/>
- **A reverse proxy that routes HTTP endpoints through authentication can leave a WebSocket upgrade path outside that same authentication layer, so the bypass is demonstrated by finding an upgrade path the proxy forwards while the sibling HTTP route returns 401.**  
  `high_confidence` · score 0.9065 · disproved by: It is not a bypass when the proxy applies the same authentication rule to the upgrade request as to normal routes, or when the application independently authenticates and authorises every message after the handshake rather than trusting the connection to be pre-authorised.
  sources: <https://portswigger.net/web-security/websockets> · <https://securitylabs.datadoghq.com/articles/claude-mcp-cve-2025-52882/> · <https://www.rfc-editor.org/rfc/rfc6455.txt>
- **A reverse proxy that authenticates sibling HTTP routes can leave the WebSocket upgrade path unauthenticated, so an attacker reaches the authenticated WS endpoint by upgrading the request while the same endpoint returns 401 for normal HTTP.**  
  `high_confidence` · score 0.8545 · disproved by: Refuted when the proxy applies the identical authentication rule to upgrade requests as to normal routes, or when every message after the handshake is independently re-authorized regardless of the connection's pre-auth state.
  sources: <https://nginx.org/en/docs/http/ngx_http_proxy_module.html> · <https://www.rfc-editor.org/rfc/rfc6455.txt>
- **When handshake or transport authentication is present but individual WebSocket frames carry no second authorization check, a connected client can submit privileged frames such as deleteUser or getSecretConfig that the server would reject if sent over HTTP.**  
  `high_confidence` · score 0.8515 · disproved by: Refuted when every message is independently re-authorized against the session, or when the server rejects frames that request privileged actions without proof of entitlement.
  sources: <https://portswigger.net/web-security/websockets> · <https://socket.io/docs/v4/handling-cors/> · <https://cwe.mitre.org/data/definitions/940.html>
- **A socket.io server that only validates the initial handshake but does not enforce per-namespace and per-room permission checks lets a low-privilege socket join a privileged namespace or another user's room.**  
  `high_confidence` · score 0.824 · disproved by: Refuted when join and leave handlers enforce per-namespace/per-room permission checks, and when privileged namespaces require a role that the handshake does not grant.
  sources: <https://portswigger.net/web-security/websockets> · <https://socket.io/docs/v4/handling-cors/> · <https://cwe.mitre.org/data/definitions/940.html>

## Chain Link

- **CSWSH alone yields a privileged real-time channel; combined with missing per-message authentication or in-flight frame injection, that channel escalates to cross-tenant data exfiltration or account takeover.**  
  `high_confidence` · score 0.8465 · disproved by: The chain is unproven if the hijacked channel carries no data the attacker is not already entitled to read, if per-message auth stops every privileged frame, or if the server rejects attacker-controlled payload values before acting.
  sources: <https://cwe.mitre.org/data/definitions/940.html> · <https://portswigger.net/web-security/cross-site-websocket-hijacking>

## False-positive rules

- **Hypothesis:** A WebSocket handshake accepted from any origin proves cross-site WebSocket hijacking
  - **Invalidated by:** the attacker-origin handshake was rejected and the own-origin handshake received the session data, so the origin check held
  - **Rule:** an accepted handshake from one origin is not hijacking; require an attacker origin to receive another user session data before reporting CSWSH

- **Hypothesis:** A WebSocket message that changes state proves the channel lacks authorization
  - **Invalidated by:** the WebSocket message was rejected for the low-privilege user while the same action over HTTP was also rejected, so both channels enforced the same check
  - **Rule:** a state change over a WebSocket is not missing authorization until a low-privilege identity can perform it; compare the same action across both channels

- **Hypothesis:** An unencrypted WebSocket connection proves session data is exposed
  - **Invalidated by:** the plaintext endpoint refused the upgrade and redirected to the encrypted endpoint, so no session data travelled in clear
  - **Rule:** an available plaintext endpoint is not exposure; require session data to actually be sent over the unencrypted channel before reporting

- **Hypothesis:** A WebSocket echo of a script string proves stored XSS over the socket
  - **Invalidated by:** the fresh page load rendered the string as inert text and no script executed, so the socket echoed data without an execution sink
  - **Rule:** echo over a socket is not XSS; require the string to reach an execution context in a fresh load before claiming script injection

- **Hypothesis:** Receiving messages injected into a WebSocket channel by a malicious page is not XSS unless the handler reflects or evaluates the payload in an HTML context, so an attacker-controlled frame that is merely parsed as JSON is a data-integrity finding, not a script-execution one.
  - **Invalidated by:** It IS XSS when the frame content is concatenated into a response body, written into innerHTML, or evaluated by the client; it is not when the payload stays inside JSON.parse or a typed schema field and no HTML sink receives it, in which case the correct class is injection into a data consumer rather than script execution.
  - **Rule:** Receiving messages injected into a WebSocket channel by a malicious page is not XSS unless the handler reflects or evaluates the payload in an HTML context, so an attacker-controlled frame that is merely parsed as JSON is a data-integrity finding, not a script-execution one.

- **Hypothesis:** A WebSocket endpoint that only accepts a connection, echoes the caller's own frames back, and serves no other user's data is not cross-site WebSocket hijacking unless the handshake ALSO lacks Origin validation and the connection carries ambient credentials: hijack is the combination of cross-site connectability and session-authorised state.
  - **Invalidated by:** It IS CSWSH if Origin is unvalidated AND the connection carries a session cookie or bearer token that lets the attacker read or mutate state belonging to the victim: another user's message, a private channel, an account action. Prove impact with a second identity, not with the attacker's own frame.
  - **Rule:** A WebSocket endpoint that only accepts a connection, echoes the caller's own frames back, and serves no other user's data is not cross-site WebSocket hijacking unless the handshake ALSO lacks Origin validation and the connection carries ambient credentials: hijack is the combination of cross-site connectability and session-authorised state.

- **Hypothesis:** A page or config string containing wss:// is not by itself evidence that the WebSocket channel is protected, because confidentiality and integrity come from actually running the handshake over TLS end to end rather than from the scheme label appearing in source.
  - **Invalidated by:** It IS protected when the handshake reaches wss:// and the transport negotiates TLS with a certificate the client validates; it is not protected when a wss:// literal is present but a proxy terminates or downgrades the upgrade, or when the code builds the URL from an attacker-controlled scheme value so the same code path can be handed a ws:// target.
  - **Rule:** A page or config string containing wss:// is not by itself evidence that the WebSocket channel is protected, because confidentiality and integrity come from actually running the handshake over TLS end to end rather than from the scheme label appearing in source.
