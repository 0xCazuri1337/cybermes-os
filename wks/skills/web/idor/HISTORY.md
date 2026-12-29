# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 19:59 — 1 diff lines
- items: 39 (supported 36), FP rules 5, chains 2, state mature

```diff
(initial generation, 2026-12-05)
```

## 2026-12-06 03:55 — 197 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- idor@current
+++ idor@new
@@ -14,174 +14,32 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `api` · CWE CWE-639 · OWASP API1:2023
-> evidence: 39 items, 36 supported, 5 FP rules, 2 chains
-> maturity: **mature**
+> surface `api` · CWE 639 · OWASP API1:2023
+> evidence: 5 items, 5 supported, 0 FP rules, 0 chains
+> maturity: **researching** — missing: items, fp_rules, chain, skill
 
-A server fails to verify that the authenticated caller is entitled to the specific object identified by the request, so one user reaches another's data.
+The server does not verify the caller is entitled to the specific object the request names.
 
-**Also called:** broken object level authorization, bola, insecure direct object reference, object level authorization failure, horizontal privilege escalation via id, object identifiers, object id, object reference
+**Also called:** broken object level authorization, bola, insecure direct object reference
 
-
-## Prerequisites (do not start without these)
-
-- An IDOR hunt needs a parameter whose user-supplied value directly selects an object such as a picture, a comment, PII or a department, because that handle is what an attacker can repoint.  _(merged 1 duplicate row(s))_
-  - **Disproof:** No request parameter takes an object identifier from the client, so the object is chosen server-side and there is nothing for the tester to repoint.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://portswigger.net/web-security/access-control> · <https://kathan19.gitbook.io/howtohunt/idor/idor.md>
-- IDOR is exploitable at scale when object references are nested (child object under a parent path) or are sequential/guessable values.  _(merged 1 duplicate row(s))_
-  - **Disproof:** All references are high-entropy and non-derivable, or every nested route validates the parent-child relationship against the session owner before acting.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html>
-- IDOR/BOLA is only possible where a client-supplied identifier selects the object the server acts on, in the path, query string, header or body.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every request either carries no object identifier at all, or the identifier is server-generated/signed and cannot be altered without invalidating the request.
-  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/> · <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html>
-- IDOR/BOLA needs two things at once: an endpoint that accepts a user-controllable object id, and the absence of any check that the caller may access or modify the object that id resolves to.  _(merged 1 duplicate row(s))_
-  - **Disproof:** An endpoint that accepts an attacker-supplied object id but still refuses cross-account access with 403 or 404 because it verifies the caller's ownership refutes the missing-authorization half of the claim.
-  - Sources: <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
-
-## Recon signals (where to look)
-
-- A response that differs materially when you substitute another user's object id (200 + their data instead of 403/404) is the primary recon signal for BOLA.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The substituted-id response is byte-identical in status and body to the own-object response, or returns 403/404 with no B-owned fields anywhere in the payload.
-  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/> · <https://portswigger.net/web-security/access-control> · <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html>
-- Gaps in otherwise sequential id sequences, and object responses that embed foreign owner ids, are recon signals that a collection is enumerable and unfiltered.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every id returned is an opaque non-sequential token with no gaps to infer, and no response contains any foreign owner or tenant identifier.
-  - Sources: <https://portswigger.net/web-security/graphql> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL/>
 
 ## Techniques (what to change)
 
-- An insecure direct object reference is proven by requesting an identical endpoint under another user's identifier and receiving that user's record instead of a 403/404.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the server enforces an ownership check on the object identifier and returns 403/404 for a foreign object, which is the correct behaviour.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/05.%20Web%20Exploitation/30.%20Web%20Attacks/Web%20Attacks.md>
-- Call `AdminService.DeleteUser` / WS `admin:delete` / enqueue job with victim `object_id` succeeds as low-priv.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Non-HTTP transports return PERMISSION_DENIED/close with diff for low-priv vs admin; jobs validate tenant_id on dequeue.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html> · <https://github.com/BitterSecurity/Decepticon/blob/cc6044561ff32188dc0aa899bcc7d3666ffcfd1c/packages/decepticon/decepticon/skills/standard/exploit/web/bfla/SKILL.md>
-- IDOR coverage comes from pairing a forced-browse / auth-matrix pass that maps which roles may reach each endpoint with bulk sweeps of collected object ids, rather than probing one identifier at a time by hand.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A hunt that only issues single-id probes, or that never maps roles to endpoints, refutes this pairing as the thing that actually produces IDOR coverage.
-  - Sources: <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
-- Ideally, User IDs should be randomly generated to prevent the creation of predictable or sequential IDs, which could pose a security risk, especially in systems where User IDs might be exposed or inferred from external sources.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the response is byte-identical to the baseline when the same request is made without the crafted input. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Ideally, User IDs should be randomly generated to prevent the creation of predic”) does not occur under a test that isolates that control.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
-- Nested child refs, URL-matching discrepancies and GraphQL global node IDs all reach objects the checked field never validated.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Both legs of every nested path are independently authorized, routing variants 404, and node(id:)/nodes(ids:) is absent from the schema or enforces ownership.
-  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/> · <https://docs.github.com/en/graphql/guides/using-global-node-ids>
-- Object ids that are GUIDs or so-called encrypted values must still be tested, because obscuring the object id is not an ownership check.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Two accounts swapping or altering opaque object ids never see each other's object, showing the authorization decision is enforced on something other than the id value.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://www.postgresql.org/docs/current/ddl-rowsecurity.html> · <https://kathan19.gitbook.io/howtohunt/idor/idor.md>
-- The IDOR test is to modify the value of the parameter that points directly at an object and observe whether authorization is still enforced for the newly referenced object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Requesting another user's object id with the same session returns an authorization error and no data belonging to the other account.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://www.postgresql.org/docs/current/ddl-rowsecurity.html> · <https://kathan19.gitbook.io/howtohunt/idor/idor.md>
-- The core test is substituting the object identifier in every carrier of the same request - path, query, body, and header - with no other change.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Every carrier version of the request returns 403/404 or a B-owned payload identical in length and content to the baseline denial.
-  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/> · <https://portswigger.net/web-security/access-control/idor>
-- The system's authorization functionality does not prevent one user from gaining access to another user's data or record by modifying the key value identifying the data.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The system's authorization functionality does not prevent one user from gaining ”) does not occur under a test that isolates that control.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>
-- Token/URL issued to tenant A reaches tenant B object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Cross-tenant replay returns 403 and signature includes tenant+principal+expiry, fully bound.
-  - Sources: <https://securestartkit.com/blog/supabase-storage-multi-tenant-rls-2026> · <https://github.com/ShulkwiSEC/bb-huge/blob/main/skills/curated/bola-idor/SKILL.md> · <https://github.com/samugit83/redamon/blob/master/agentic/community-skills/idor_bola_exploitation.md>
-- `GET /api/obj/{id}` as B, then replay as A without Authorization (or swapping X-Tenant-ID / tenant slug / subdomain) returns B's object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A gets 401/403 or own-tenant object on every key variation; cache key includes Authorization+tenant.
-  - Sources: <https://gist.github.com/mq1n/6452eebe6f8c0c66f24dd84ffc6ea1ae> · <https://github.com/dmbs335/the-map/blob/main/02-auth/idor-bola.md> · <https://breachvex.com/learn/idor>
-- `POST /api/batch {ids:[mine,victim]}` or import archive with foreign keys binds victim objects to caller's project.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Entire batch fails atomic 403/404 and import drops/rejects all foreign keys.
-  - Sources: <https://portswigger.net/web-security/access-control/idor> · <https://github.com/anamorsyai/bugbounty-writeup-study-lab/blob/main/study/01-IDOR-BOLA.md> · <https://github.com/samugit83/redamon/blob/master/agentic/community-skills/idor_bola_exploitation.md>
-
-## Tests
-
-- An IDOR test is proven when authorization can be bypassed through a user-controlled key, because changing the key accesses another user's object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when changing the key returns an authorization error matching the nonexistent-key control, so the other object was not accessed. The distinguishing check is the changed-key object versus the baseline.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://portswigger.net/web-security/access-control/idor>
-- An IDOR/BOLA finding is only validated with two identities the tester controls, because a hardware serial number seen on the device proves nothing about the server-side ownership check on the object id.  _(merged 1 duplicate row(s))_
-  - **Disproof:** A validation run in which the second identity is not under the tester's control, or in which access is judged from a device serial number instead of a cross-account request against the object id, refutes this requirement.
-  - Sources: <https://portswigger.net/web-security/access-control> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/generic-methodologies-and-resources/pentesting-wifi/wifi-direct-and-iot-provisioning.md>
-- Object ID from another user returns another user's data when the server accepts a client-supplied object identifier without verifying the caller owns that object.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when an object ID from another user returns 403 and no other user's data is returned, identical to the baseline unauthorized response.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>
-- The minimal IDOR proof keeps one authenticated low-privilege session fixed and changes only the object ID, so any difference in the response is attributable to the missing authorization check rather than to session state.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the two responses are indistinguishable, or when the second object belongs to the same principal: a different body alone proves nothing about cross-user access.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://portswigger.net/web-security/access-control/idor> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/idor.md>
-- To decide this case, observe: As B, create a distinctive object (a draft document titled IDOR_CANARY_B_<random>, a support ticket, an invoice for a unique amount).  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (idor.validation.two_account_cross_tenant_read) states the full boundary.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/access-control/idor>
-
-## Validation bar (how to prove it)
-
-- A 404 for an out-of-range identifier is not evidence that the endpoint enforces ownership; the conclusive test is a differential response between two identifiers that both exist and belong to different principals.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The claim is wrong if the enumeration you used did return objects you do not own - a leaked identifier in a listing response, an export, a sitemap, a sequential id visible in a public page, or a second account you control. In that case the differential is already available and a 404 on some other id is irrelevant. It is also wrong if the endpoint applies authorisation before existence: a handler that checks ownership first and returns 403 for anything not owned, existing or not, produces 404s for nonexistent ids precisely because the check ran - so the 404 is evidence of the check in that ordering. And a 404 can come from a tenant lookup that scopes by account as well as by id, which is a real object gate, so the status code alone never settles it.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://docs.djangoproject.com/en/5.0/topics/auth/default/> · <https://docs.djangoproject.com/en/5.0/topics/db/queries/>
-- Cross-tenant read is only proven when user A retrieves an object created and exclusively owned by user B, with the two accounts fully separated.  _(merged 1 duplicate row(s))_
-  - **Disproof:** As A the request returns 403/404 or an empty record, and the canary string never appears in any A-visible response; or B's object turns out to be shared/public by design.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/access-control/idor> · <https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL/>
-- Cross-tenant write is proven only when user A's mutation changes state on B's object and B observes the change in their own authenticated session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The mutation returns 403/404 and B's object is byte-for-byte unchanged when re-read by B, or B's session shows a reverted/rolled-back state.
-  - Sources: <https://cwe.mitre.org/data/definitions/639.html> · <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>
-
-## False-positive rules (when to reject it)
-
-- Reject the finding when the object is intentionally public/shared, or when the returned record actually belongs to the reporter's own tenant or account.  _(merged 1 duplicate row(s))_
-  - **Disproof:** The payload's owner/tenant/organisation identifier equals the reporter's session identity or their org, or the resource is documented/public in the product UI with no sharing control.
-  - Sources: <https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/> · <https://portswigger.net/web-security/access-control/idor>
-
-## Evidence requirements
... (truncated)
```

## 2026-12-06 09:39 — 19 diff lines
- items: 5 (supported 5), FP rules 0, chains 0, state researching
- still missing: items, fp_rules, chain, skill

```diff
--- idor@current
+++ idor@new
@@ -14,13 +14,13 @@
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
-> surface `api` · CWE 639 · OWASP API1:2023
+> surface `api` · CWE CWE-639 · OWASP API1:2023
 > evidence: 5 items, 5 supported, 0 FP rules, 0 chains
 > maturity: **researching** — missing: items, fp_rules, chain, skill
 
-The server does not verify the caller is entitled to the specific object the request names.
+A server fails to verify that the authenticated caller is entitled to the specific object identified by the request, so one user reaches another's data.
 
-**Also called:** broken object level authorization, bola, insecure direct object reference
+**Also called:** broken object level authorization, bola, insecure direct object reference, object level authorization failure, horizontal privilege escalation via id
 
 
 ## Techniques (what to change)
```
