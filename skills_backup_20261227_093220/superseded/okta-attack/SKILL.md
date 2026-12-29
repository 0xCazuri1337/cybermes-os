---
id: "identity-okta-attack"
name: "OKTA Identity Platform Attack Hunting"
version: "1.1.0"
class_id: "okta_attack"
category: "identity"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://help.okta.com/okta_help.htm"
    title: "Okta Help Center - Security Best Practices"
    type: "documentation"
  - url: "https://developer.okta.com/docs/"
    title: "Okta Developer Documentation"
    type: "documentation"
  - url: "https://rhino.securitylabs.com/blog/okta-mfa-bypass-techniques/"
    title: "Rhino Security Labs - Okta MFA Bypass Techniques"
    type: "research"
  - url: "https://www.mandiant.com/resources/blog/apt29-okta-mfa-bypass"
    title: "Mandiant - APT29 Okta MFA Bypass (2024)"
    type: "threat-intel"
  - url: "https://cloud.google.com/blog/topics/threat-intelligence/scattered-spider-okta-attacks"
    title: "Google Cloud - Scattered Spider Okta Attacks (2024)"
    type: "threat-intel"
  - url: "https://www.crowdstrike.com/blog/okta-identity-compromise/"
    title: "CrowdStrike - Okta Identity Compromise Analysis (2024)"
    type: "threat-intel"
  - url: "https://unit42.paloaltonetworks.com/okta-infostealer-token-theft/"
    title: "Unit 42 - Infostealer Token Theft from Okta (2024)"
    type: "threat-intel"
  - url: "https://github.com/okta/okta-cli"
    title: "Okta CLI"
    type: "tool"
  - url: "https://github.com/okta/okta-sdk-golang"
    title: "Okta SDK"
    type: "tool"
  - url: "https://datatracker.ietf.org/doc/html/rfc7636"
    title: "RFC 7636 - PKCE"
    type: "rfc"
  - url: "https://datatracker.ietf.org/doc/html/rfc6749"
    title: "RFC 6749 - OAuth 2.0"
    type: "rfc"
  - url: "https://datatracker.ietf.org/doc/html/rfc6750"
    title: "RFC 6750 - Bearer Tokens"
    type: "rfc"
---

# Skill: OKTA Identity Platform Attack Hunting

**Purpose:** Identify and analyze OKTA identity platform vulnerabilities and misconfigurations in authorized environments. Focus on identity bypass, token manipulation, and Okta-specific attack paths.

**Trigger conditions:** Authorized OKTA tenants or identity workflows within the engagement scope.

**Required inputs:** OKTA tenant access, user credentials, Okta flow identifiers, authentication tokens.

**Preconditions and authorization constraints:** Must have explicit authorization for the OKTA engagement scope. No Okta testing outside authorized scope. Do not modify tenant configuration beyond scope validation.

## Research Foundation

This skill integrates research from:
- **AgntX-Hunter** — Offensive/Redteam/AD family skill (Okta Attack)
- **Okta Security** — Okta Best Practices, Okta ThreatInsight, Okta Identity Engine
- **Research** — "Okta Authentication Bypass" (various), "Okta MFA Bypass" (Rhino Security Labs), "Okta Session Token Abuse"
- **Tools** — Okta CLI, Okta API, token analysis, flow enumeration
- **2024-2025 Updates:**
  - **Mandiant APT29 (2024)** — MFA bypass via "MFA fatigue" push bombing, token replay, device registration abuse
  - **Scattered Spider (2024)** — Social engineering + SIM swap + Okta admin compromise, MFA factor enrollment bypass
  - **Infostealer Token Theft (Unit 42 2024)** — 44,791 Okta session tokens stolen via infostealers (RedLine, Vidar, Raccoon), token replay attacks
  - **Okta Identity Engine (2024)** — New policy framework, inline hooks, event hooks, workflow automation abuse
  - **Device Trust / Okta FastPass (2024)** — Passwordless auth, device-bound credentials, WebAuthn attestation
  - **Okta Privileged Access (2024)** — PAM for Okta, admin session recording, just-in-time access
  - **ThreatInsight Enhancement (2024)** — ML-based anomaly detection, impossible travel, credential stuffing detection
  - **SCIM Provisioning Attacks (2024)** — SCIM endpoint abuse, user/group enumeration, provisioning manipulation
  - **Okta Workflows (2024)** — Automation abuse, custom API actions, data exfiltration via workflows

---

## Methodology

### Phase 1: Discovery & Okta Tenant Mapping

1. **Enumerate Okta configuration:**
   - **Applications:** OIDC, SAML, SWA, Bookmark apps
   - **Authorization Servers:** Custom vs default, scopes, claims, access policies
   - **Policies:** Sign-on policies, MFA policies, password policies, enrollment policies
   - **Users/Groups:** User types, group memberships, delegated admin roles
   - **Identity Providers:** External IdPs (SAML, OIDC, Social), Inbound/Outbound
   - **Network Zones:** IP ranges, geolocation, proxy detection
   - **ThreatInsight:** Configuration, blocked IPs, suspicious activity
   - **2024-2025: Okta Identity Engine** — Policy evaluation order, conditions, actions
   - **2024-2025: Device Trust** — Device registration, assurance levels, Okta FastPass
   - **2024-2025: Okta Workflows** — Flow inventory, connections, API actions
   - **2024-2025: SCIM Endpoints** — `/api/v1/meta/schemas`, `/Users`, `/Groups` exposure

2. **Collect authentication flows:**
   - **OIDC:** Authorization Code, PKCE, Implicit, Hybrid, Client Credentials, Device Code
   - **SAML:** SP-initiated, IdP-initiated, Assertion Consumer Service (ACS)
   - **WS-Federation:** Passive requestor profile
   - **Username/Password:** Primary authentication, factor enrollment
   - **MFA Factors:** Okta Verify, SMS, Voice, Email, WebAuthn, U2F, TOTP, Security Question
   - **2024-2025: Device Code Flow** — `device_code` phishing, user code entry
   - **2024-2025: Okta FastPass** — Passwordless, device-bound, WebAuthn PRF extension
   - **2024-2025: Social Login** — Apple, Google, Microsoft, GitHub IdP configurations

3. **Collect session/token configuration:**
   - **Session:** Idle timeout, max session lifetime, persistent sessions
   - **Tokens:** Access token lifetime, refresh token lifetime, ID token lifetime
   - **Cookies:** Session cookie settings, SameSite, Secure, HttpOnly
   - **Device Trust:** Device registration, device assurance
   - **2024-2025: Token Hook** — Inline hook modifying token claims
   - **2024-2025: Session Cookie Rotation** — Automatic rotation on privilege change

### Phase 2: Configuration Analysis & Misconfiguration Detection

#### 1. Authentication Policy Weaknesses

| Misconfiguration | Risk | Detection |
|---|---|---|
| **No MFA required** | Credential stuffing, ATO | Sign-on policy: `multifactor` not required |
| **Weak password policy** | Brute force, credential stuffing | Min length < 12, no complexity, no breach check |
| **No password history** | Password reuse | `password_history_count` = 0 |
| **No lockout policy** | Brute force | `lockout_threshold` not set or high |
| **Social login without MFA** | ATO via compromised social | IdP policy without MFA |
| **Legacy auth allowed** | Basic auth, password spray | `legacy_auth` enabled |
| **2024-2025: No device trust** | Device-agnostic access | `device_trust` not required for sensitive apps |
| **2024-2025: No FastPass** | Password-based auth only | `passwordless` not enabled |

#### 2. MFA Bypass Techniques (2024-2025 Enhanced)

| Technique | Description | Detection | 2024-2025 Context |
|---|---|---|---|
| **Factor enrollment bypass** | Enroll new factor without MFA | `/api/v1/users/{userId}/factors` POST without MFA | **APT29**: Enroll TOTP after credential theft |
| **Factor reset abuse** | Reset MFA via helpdesk/social | Support ticket → factor reset | **Scattered Spider**: Social engineer helpdesk |
| **Okta Verify push bypass** | Push notification fatigue | Multiple push requests | **Mandiant**: MFA fatigue / push bombing |
| **SMS/Voice interception** | SIM swap, SS7 attacks | Factor type `sms` or `call` enabled | **Scattered Spider**: SIM swap + MFA intercept |
| **TOTP seed extraction** | Backup codes, QR code reuse | Backup codes generated, QR code accessible | Backup codes stored insecurely |
| **WebAuthn/U2F bypass** | No user verification required | `user_verification` not set to `required` | **Okta FastPass**: Requires user verification |
| **Session token replay** | Steal session cookie/token | Session token in URL, Referer, logs | **Infostealers**: 44,791 tokens stolen |
| **Device trust bypass** | Register attacker device | Device registration without MFA | **APT29**: Register device via stolen session |
| **2024-2025: Inline hook abuse** | Modify MFA policy via hook | Custom inline hook on `/api/v1/authn` | Hook returns `mfa_required: false` |
| **2024-2025: Workflow MFA disable** | Workflow modifies sign-on policy | Workflow with `update_policy` action | Automated policy weakening |
| **2024-2025: Recovery factor abuse** | Email/phone recovery bypass | Recovery factor enrolled without MFA | Account recovery flow weakness |

#### 3. Token Manipulation & Abuse (2024-2025 Enhanced)

| Technique | Description | Detection | 2024-2025 Context |
|---|---|---|---|
| **Access token replay** | Use stolen access token | Token used from different IP/device | **Infostealers**: Token replay from logs |
| **Refresh token theft** | Steal long-lived refresh token | Refresh token in logs, Referer, client storage | **Unit 42**: 44,791 tokens from infostealers |
| **ID token manipulation** | Modify claims in ID token | `alg: none`, weak key, key confusion | JWKS endpoint key rotation issues |
| **Token scope escalation** | Request excessive scopes | Client requests `okta.users.manage` | Over-permissive client configs |
| **Token audience confusion** | Use token for different audience | `aud` claim not validated | Multi-tenant token reuse |
| **Implicit flow token leakage** | Token in URL fragment | `response_type=token` in URL | **Deprecated**: Implicit flow disabled by default |
| **Device code flow abuse** | Phishing via device code | `device_code` sent to victim | **New 2024**: Device code phishing campaigns |
| **2024-2025: Token hook injection** | Inline hook adds custom claims | Hook on `/oauth2/v1/token` | Malicious claim injection |
| **2024-2025: SCIM token abuse** | SCIM bearer token misuse | SCIM token with admin scopes | Provisioning token over-privileged |
| **2024-2025: FastPass token binding** | Device-bound token replay | Token bound to device key | WebAuthn PRF prevents replay |

#### 4. Session Management Weaknesses

| Misconfiguration | Risk | Detection |
|---|---|---|
| **Long session lifetime** | Extended access after compromise | `max_session_lifetime` > 8 hours |
| **No idle timeout** | Session never expires | `idle_timeout` not set |
| **Persistent sessions** | Survive browser close | `persistent_sessions` enabled |
| **Session cookie not Secure** | MITM theft | `Secure` flag missing |
| **Session cookie not HttpOnly** | XSS theft | `HttpOnly` flag missing |
| **SameSite not Strict/Lax** | CSRF | `SameSite=None` without `Secure` |
| **2024-2025: No session rotation** | Stolen session persists | No rotation on privilege change |
| **2024-2025: Cookie replay across zones** | Network zone bypass | Session valid across all zones |

#### 5. Authorization Server / OAuth/OIDC Misconfigurations

| Misconfiguration | Risk | Detection |
|---|---|---|
| **PKCE not required** | Authorization code interception | `require_pkce` = false |
| **Redirect URI validation weak** | Open redirect, token theft | Wildcard, subdomain, path traversal |
| **Refresh token rotation disabled** | Long-lived refresh tokens | `rotate_refresh_token` = false |
| **Client secret not required** | Public client impersonation | `client_authentication_method` = none |
| **Implicit flow enabled** | Token in fragment leakage | `response_types` includes `token` |
| **Custom scopes over-permissive** | Excessive access | Scopes like `okta.*`, `admin` |
| **2024-2025: No PAR** | Pushed Authorization Requests | `pushed_authorization_requests` not supported |
| **2024-2025: No DPoP** | Demonstration of Proof-of-Possession | `dpop` not required for tokens |

#### 6. User Enumeration & Information Disclosure

| Technique | Description | Detection |
|---|---|---|
| **Login error differentiation** | "User not found" vs "Wrong password" | Different error messages/codes |
| **Password reset enumeration** | "Email sent" vs "Email not found" | Different responses |
| **Factor enrollment enumeration** | Factor types revealed for user | `/api/v1/users/{userId}/factors` |
| **User profile API** | `/api/v1/users/me` over-disclosure | Excessive fields in response |
| **Group membership disclosure** | Groups revealed via API | `/api/v1/users/{userId}/groups` |
| **2024-2025: SCIM enumeration** | `/Users` `/Groups` listing | SCIM endpoint without auth |
| **2024-2025: Workflow enumeration** | Workflow definitions exposed | `/api/v1/workflows` listing |

#### 7. Okta-Specific Attack Paths (2024-2025 Enhanced)

| Attack Path | Description | 2024-2025 Context |
|---|---|---|
| **Okta Admin Compromise** | Compromise super admin → full tenant control | **Scattered Spider**: Phishing + SIM swap → admin |
| **Delegated Admin Abuse** | Limited admin → privilege escalation | Custom admin roles with excessive perms |
| **Application Assignment Abuse** | Assign self to sensitive apps | Self-service app assignment enabled |
| **Group Membership Abuse** | Add self to privileged groups | Group management delegated |
| **Policy Modification** | Modify sign-on/MFA policies to weaken | **Workflow abuse**: Automated policy change |
| **Event Hook Abuse** | Register malicious event hooks | **Inline hooks**: Modify auth flow in real-time |
| **Inline Hook Abuse** | Modify authentication flow via inline hooks | Token claim injection, MFA bypass |
| **Workflow Abuse** | Okta Workflows for automation abuse | Data exfil, user creation, policy changes |
| **2024-2025: SCIM Provisioning Abuse** | Create/modify users via SCIM | SCIM token with write access |
| **2024-2025: Device Trust Abuse** | Register malicious device as trusted | Device registration without approval |
| **2024-2025: FastPass Abuse** | Enroll attacker WebAuthn credential | Passwordless enrollment flow weakness |

### Phase 3: Exploitation Strategy Selection

| Context | Primary Technique | Advanced | 2024-2025 Advanced |
|---|---|---|---|
| **Weak MFA policy** | Credential stuffing → ATO | Factor enrollment bypass | Push bombing + inline hook MFA disable |
| **Token leakage** | Access token theft → API access | Refresh token theft → persistence | Infostealer token replay + DPoP bypass |
| **Session weakness** | Session cookie theft → session hijack | Session fixation → pre-auth session | Cross-zone session replay |
| **OAuth misconfig** | PKCE bypass → code interception | Redirect URI validation bypass | PAR bypass + token hook injection |
| **Admin compromise** | Phishing admin → full control | Delegated admin → privilege escalation | Workflow-based privilege escalation |
| **Device trust gap** | Register attacker device | Device assurance bypass | FastPass WebAuthn enrollment abuse |

#### Technique-Specific Procedures:

**A. MFA Bypass via Factor Enrollment (2024-2025 Enhanced)**
1. **Identify users without MFA:** `/api/v1/users?filter=status eq "ACTIVE" and not (profile.mfaFactorTypes contains "okta_verify")`
2. **Attempt factor enrollment:** `POST /api/v1/users/{userId}/factors` with `factorType: "token:software:totp"`
3. **Check if MFA required:** If 200 OK without MFA challenge → bypass
4. **2024-2025: Inline hook MFA bypass:** Check for inline hooks on `/api/v1/authn` that return `mfa_required: false`
5. **2024-2025: Workflow MFA disable:** Check workflows that update sign-on policy `multifactor` to `NOT_REQUIRED`

**B. Token Theft via Referer/Logs/Infostealers (2024-2025 Enhanced)**
1. **Identify token in Referer:** Check Referer header for `access_token=` or `id_token=`
2. **Check browser history:** `access_token` in URL fragment
3. **Check logs:** Application logs, proxy logs, SIEM for tokens
4. **2024-2025: Infostealer simulation:** Check for RedLine/Vidar/Raccoon token patterns in logs
5. **2024-2025: Refresh token extraction:** `refresh_token` in localStorage, IndexedDB, cookie
5. **2024-2025: Token replay test:** Replay stolen token from different IP/device → check ThreatInsight detection

**C. Session Hijacking (2024-2025 Enhanced)**
1. **Steal session cookie:** XSS, MITM, Referer leakage
2. **Replay session:** Use `sid` cookie in requests
3. **Check session validation:** `GET /api/v1/users/me` with stolen session
4. **2024-2025: Cross-zone replay:** Test session validity across network zones
5. **2024-2025: Session rotation check:** Privilege change → verify new session cookie issued

**D. PKCE Bypass / Authorization Code Interception**
1. **Initiate OAuth flow:** `GET /oauth2/v1/authorize?client_id=...&response_type=code&redirect_uri=...`
2. **No PKCE:** No `code_challenge` parameter
3. **Intercept code:** Redirect URI logs, Referer, browser history
4. **Exchange code:** `POST /oauth2/v1/token` with intercepted code
5. **2024-2025: PAR bypass:** Test `POST /oauth2/v1/par` with malicious `request` parameter

**E. Redirect URI Validation Bypass (2024-2025 Enhanced)**
1. **Test wildcard:** `redirect_uri=https://*.example.com`
2. **Test subdomain:** `redirect_uri=https://attacker.example.com`
3. **Test path traversal:** `redirect_uri=https://example.com/../attacker.com`
4. **Test encoding:** `redirect_uri=https://example.com%2f@attacker.com`
5. **2024-2025: PAR redirect:** `POST /oauth2/v1/par` with `redirect_uri` in request body

**F. Admin/Delegated Admin Abuse (2024-2025 Enhanced)**
1. **Enumerate admin roles:** `/api/v1/users?filter=profile.adminRoles ne ""`
2. **Check permissions:** Admin role assignments, delegated admin scopes
3. **Abuse permissions:** Create users, assign apps, modify policies
4. **2024-2025: Workflow abuse:** Trigger workflow that creates admin user
5. **2024-2025: Inline hook abuse:** Hook that elevates privileges on login

**G. Device Code Phishing (2024-2025 New)**
1. **Initiate device flow:** `POST /oauth2/v1/device/authorize` → get `device_code`, `user_code`, `verification_uri`
2. **Send phishing:** Victim visits `verification_uri`, enters `user_code`
3. **Poll for token:** `POST /oauth2/v1/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=...`
4. **Obtain tokens:** Access token, refresh token, ID token without user credentials

**H. SCIM Provisioning Abuse (2024-2025 New)**
1. **Discover SCIM endpoint:** `/api/v1/meta/schemas` → `/Users`, `/Groups`
2. **Test authentication:** SCIM bearer token (often long-lived)
3. **Create user:** `POST /Users` with `userName`, `emails`, `schemas`
4. **Assign groups:** `PATCH /Groups/{id}` add attacker to admin group
5. **Persistence:** Created user survives admin credential rotation

**I. Inline Hook Abuse (2024-2025 New)**
1. **Enumerate inline hooks:** `/api/v1/inline-hooks`
2. **Identify auth hooks:** Type `com.okta.auth.credential`, `com.okta.auth.token`
3. **Test hook manipulation:** Modify hook response to bypass MFA, inject claims
4. **Deploy malicious hook:** If hook management permitted, register hook that always returns `allow: true`

**J. Workflow Abuse (2024-2025 New)**
1. **Enumerate workflows:** `/api/v1/workflows`
2. **Find sensitive actions:** `okta:update_user`, `okta:create_user`, `okta:assign_app`, `okta:update_policy`
3. **Trigger workflow:** Manual or scheduled execution
4. **Data exfil:** Workflow with HTTP action to attacker server

### Phase 4: Post-Exploitation

1. **Persistence:** Create backdoor admin, modify policies, add event hooks, enroll WebAuthn
2. **Lateral movement:** Access linked applications, downstream systems, AWS/GCP/Azure via Okta
3. **Data exfiltration:** User data, logs, configuration, audit trails via workflows/API
4. **Cleanup:** Disable logging, modify audit trails, remove backdoors, revoke attacker sessions
5. **2024-2025: Golden SAML** — Forge SAML assertion with stolen IdP signing key
6. **2024-2025: Golden Token** — Forge JWT with stolen JWKS signing key

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| MFA Bypass | Enroll factor without MFA challenge |
| Token Theft | Valid access/refresh token obtained |
| Session Hijack | Valid session cookie used for API access |
| PKCE Bypass | Authorization code intercepted and exchanged |
| Redirect URI Bypass | Token sent to attacker-controlled URI |
| Admin Abuse | Privilege escalation via admin permissions |
| **2024-2025: Device Code Phishing** | Tokens obtained via device code flow |
| **2024-2025: SCIM Abuse** | User created via SCIM endpoint |
| **2024-2025: Inline Hook Abuse** | Auth flow modified via hook |
| **2024-2025: Workflow Abuse** | Sensitive action executed via workflow |
| **2024-2025: FastPass Abuse** | WebAuthn credential enrolled without auth |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| MFA required for enrollment | Factor enrollment requires MFA |
| Token validation fails | Invalid/expired token rejected |
| Session invalidated | Session expired or revoked |
| PKCE enforced | `code_challenge` required |
| Redirect URI exact match | Only exact registered URIs accepted |
| Admin actions audited | All admin actions logged |
| **2024-2025: ThreatInsight blocks** | Suspicious login blocked by ML |
| **2024-2025: Device trust required** | Unmanaged device denied access |
| **2024-2025: FastPass enforced** | Passwordless required, no fallback |
| **2024-2025: DPoP required** | Token replay fails without DPoP proof |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| Credential Stuffing → MFA Bypass → ATO | Valid credentials | Factor enrollment bypass | Full account takeover |
| Phishing → Session Token → Admin | Phished session | Admin panel access | Tenant compromise |
| OAuth Misconfig → Token Theft → API Access | PKCE bypass | Access token stolen | API data access |
| Delegated Admin → Policy Modification → MFA Disable | Limited admin | Modify sign-on policy | MFA bypass for all users |
| Device Code Phishing → Token → Persistence | Device code sent to victim | Refresh token obtained | Long-term access |
| **2024-2025: Infostealer → Token Replay → Admin** | Infostealer logs | Valid session token | Tenant compromise |
| **2024-2025: Push Bombing → MFA Fatigue → Factor Reset** | Push spam | User approves / helpdesk resets | MFA bypass |
| **2024-2025: Workflow → Admin Creation → Policy Change** | Workflow trigger | Backdoor admin created | Persistent tenant control |
| **2024-2025: SCIM → User Create → Group Add → Admin** | SCIM token | Provisioned user in admin group | Full tenant control |
| **2024-2025: Inline Hook → MFA Bypass → Token → Persistence** | Malicious hook | MFA skipped, token issued | Long-term access |

---

## Evidence Requirements

- Okta configuration excerpts (JSON)
- API requests/responses showing bypass
- Token analysis (JWT decode, claims)
- Session cookie/header evidence
- OAuth flow screenshots
- Admin action audit logs
- Reproduction steps
- **2024-2025:** Infostealer token evidence (hashes, timestamps)
- **2024-2025:** Inline hook configuration and response
- **2024-2025:** Workflow definition and execution logs
- **2024-2025:** SCIM API requests/responses
- **2024-2025:** Device code flow phishing evidence
- **2024-2025:** FastPass/WebAuthn enrollment evidence

---

## Failure Modes

- MFA required for all sensitive operations
- PKCE enforced on all authorization servers
- Redirect URI exact match validation
- Short token lifetimes (access: 1hr, refresh: 24hr)
- Refresh token rotation enabled
- Session idle timeout < 30 min, max lifetime < 8 hrs
- Secure, HttpOnly, SameSite=Strict cookies
- Comprehensive audit logging
- ThreatInsight enabled
- Device trust required for sensitive apps
- Admin actions require MFA
- Delegated admin scopes limited
- **2024-2025: DPoP enforced** — Token binding prevents replay
- **2024-2025: PAR enforced** — Pushed Authorization Requests
- **2024-2025: FastPass required** — Passwordless auth mandatory
- **2024-2025: Inline hook review** — All hooks code-reviewed
- **2024-2025: Workflow approval** — Sensitive workflows require approval
- **2024-2025: SCIM token rotation** — Short-lived provisioning tokens

---

## References and Provenance

- **Primary:** AgntX-Hunter Offensive/Redteam/AD family skill (Okta Attack)
- **Primary:** Okta Security Best Practices — https://help.okta.com/okta_help.htm
- **Primary:** Okta Developer Documentation — https://developer.okta.com/docs/
- **Research:** Rhino Security Labs — Okta MFA Bypass Techniques
- **Reference:** CWE-287: Authentication Bypass Issues
- **Reference:** CWE-269: Improper Authorization
- **Reference:** CWE-384: Session Fixation
- **Reference:** CWE-613: Insufficient Session Expiration
- **Reference:** RFC 7636 (PKCE), RFC 6749 (OAuth 2.0), RFC 6750 (Bearer Tokens)
- **2024-2025:** Mandiant — APT29 Okta MFA Bypass (2024)
- **2024-2025:** Google Cloud — Scattered Spider Okta Attacks (2024)
- **2024-2025:** CrowdStrike — Okta Identity Compromise Analysis (2024)
- **2024-2025:** Unit 42 — Infostealer Token Theft (44,791 tokens, 2024)
- **2024-2025:** Okta Identity Engine — Policy framework, hooks, workflows
- **2024-2025:** Okta FastPass — Passwordless, WebAuthn PRF, device-bound credentials
- **2024-2025:** RFC 8628 — OAuth 2.0 Device Authorization Grant
- **2024-2025:** RFC 9449 — OAuth 2.0 Demonstrating Proof-of-Possession (DPoP)
- **2024-2025:** RFC 9126 — Pushed Authorization Requests (PAR)

---

## Related Skills & Capabilities

- `skills/web/oauth/` — OAuth Misconfiguration
- `skills/web/authn/` — Authentication Bypass
- `skills/web/jwt/` — JWT Vulnerabilities
- `skills/offensive/identity/` — Identity testing family
- `capabilities/recon/okta-enum/` — Okta enumeration capability

---

## Tests and Acceptance Criteria

- System can describe Okta attack hunting purpose
- System can enumerate MFA bypass techniques
- System can identify OAuth/OIDC misconfigurations
- System can construct token manipulation attacks
- **2024-2025:** System can construct device code phishing flow
- **2024-2025:** System can identify inline hook abuse vectors
- **2024-2025:** System can identify workflow abuse vectors
- **2024-2025:** System can identify SCIM provisioning abuse
- **2024-2025:** System can test FastPass/WebAuthn enrollment flows
- System enforces safety constraints (scope, no tenant modification)