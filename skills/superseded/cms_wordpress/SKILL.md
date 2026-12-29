---
id: "web-cms-wordpress"
name: "CMS & WordPress Security Testing"
version: "1.1.0"
class_id: "cms_wordpress"
category: "web"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://wpscan.com/"
    title: "WPScan - WordPress Security Scanner"
    type: "tool"
  - url: "https://github.com/wpscanteam/wpscan"
    title: "WPScan GitHub"
    type: "tool"
  - url: "https://patchstack.com/articles/wordpress-vulnerability-statistics-2024/"
    title: "WordPress Vulnerability Statistics 2024 (Patchstack)"
    type: "research"
  - url: "https://patchstack.com/articles/wordpress-vulnerability-statistics-2025-h1/"
    title: "WordPress Vulnerability Statistics H1 2025 (Patchstack)"
    type: "research"
  - url: "https://www.wordfence.com/threat-intel/vulnerabilities"
    title: "Wordfence Threat Intelligence"
    type: "threat-intel"
  - url: "https://github.com/OWASP/owasp-mstg"
    title: "OWASP Mobile Security Testing Guide"
    type: "standard"
  - url: "https://exploit-db.com/"
    title: "Exploit-DB"
    type: "reference"
  - url: "https://github.com/danielmiessler/SecLists"
    title: "SecLists - Wordlists"
    type: "wordlist"
---

# Skill: CMS & WordPress Security Testing

**Purpose:** Identify and exploit vulnerabilities in CMS platforms (WordPress, Joomla, Drupal, Magento) in authorized environments. Focus on plugin/theme enumeration, vulnerable component exploitation, admin takeover, and CMS-specific attack paths.

**Trigger conditions:** WordPress, Joomla, Drupal, Magento, or other CMS-detected targets. Also applies to CMS-like custom platforms.

**Required inputs:** Target CMS, version, WPScan/JoomScan/Droopescan, plugin/theme lists, exploit databases (WPScan API, Exploit-DB, Packet Storm).

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. No mass scanning outside scope. Do not exploit public exploits without verifying they are non-destructive. Use test accounts.

## Research Foundation

This skill integrates research from:
- **HTB Academy** — Module 19: Hacking WordPress (Enumeration, plugins, themes, users, XML-RPC, wp-config, admin takeover)
- **WPScan Documentation** — https://wpscan.com/
- **PortSwigger** — CMS-related labs
- **CWE** — CWE-1104 (Unmaintained Third Party Components), CWE-798 (Hardcoded Credentials), CWE-434 (Unrestricted Upload)
- **Research** — "WordPress Security in 2025", "CMS Attack Surface"
- **2024-2025 Updates:** Patchstack/Wordfence 2024-2025 statistics (7,966 vulnerabilities in 2024, 4,462 in H1 2025); **Plugins = 90% of vulnerabilities**, themes rising; **Supply chain attacks** (malicious plugin updates); **WPScan API v3**; **XML-RPC deprecation** in WP 6.5+; **Application Passwords** (WP 5.6+) as new attack surface; **REST API** enumeration improvements; **Full Site Editing (FSE)** block theme vulnerabilities

---

## Methodology

### Phase 1: CMS Detection & Version Enumeration

1. **CMS Identification:**
   - **WordPress:** `/wp-login.php`, `/wp-admin/`, `/wp-content/`, `/wp-includes/`, `<meta name="generator" content="WordPress X.Y">`
   - **Joomla:** `/administrator/`, `/components/`, `/modules/`, `<meta name="generator" content="Joomla! X.Y">`
   - **Drupal:** `/user/login`, `/sites/default/`, `X-Generator: Drupal X.Y`
   - **Magento:** `/admin`, `/skin/frontend/`, `X-Magento-Tags`
   - **Tools:** `whatweb`, `wpscan --url`, `joomscan`, `droopescan`

2. **Version Detection:**
   - **WordPress:** `/readme.html`, `/license.txt`, `/feed/` (generator tag), `/wp-includes/js/wp-emoji-release.min.js`
   - **Joomla:** `/administrator/manifests/files/joomla.xml`, `/language/en-GB/en-GB.xml`
   - **Drupal:** `/CHANGELOG.txt`, `/core/CHANGELOG.txt`, `X-Generator` header
   - **Magento:** `/magento_version`, `/downloader/`

3. **WPScan Basic (v3 API):**
   ```
   wpscan --url https://target.com --enumerate vp,vt,u --api-token <token> --format json
   ```
   - `vp` = vulnerable plugins
   - `vt` = vulnerable themes
   - `u` = users
   - **2024-2025:** `--enumerate ap,at` (all plugins/themes), `--plugins-detection aggressive`, `--themes-detection aggressive`

### Phase 2: Plugin & Theme Enumeration

1. **WordPress Plugin Enumeration:**
   - **WPScan:** `wpscan --url https://target.com --enumerate ap --plugins-detection aggressive --api-token <token>`
   - **Manual:** `/wp-content/plugins/<plugin>/readme.txt`, `/wp-content/plugins/<plugin>/`
   - **Common plugins:** WooCommerce, Contact Form 7, Yoast SEO, Elementor, WP Bakery, W3 Total Cache, Akismet, Jetpack, Wordfence, All-in-One WP Migration
   - **2024-2025:** **Supply chain risk** — check plugin update history, ownership changes, malicious commits

2. **WordPress Theme Enumeration:**
   - **WPScan:** `--enumerate at --themes-detection aggressive`
   - **Manual:** `/wp-content/themes/<theme>/style.css` (version in header)
   - **Common themes:** Astra, OceanWP, GeneratePress, Twenty Twenty-Four, Divi, Avada
   - **2024-2025:** **Block themes (FSE)** — `theme.json`, `patterns/`, `templates/` — new attack surface

3. **Vulnerable Plugin Lookup:**
   - **WPScan API:** `wpscan --url https://target.com --enumerate vp --api-token <token>`
   - **Exploit-DB:** `searchsploit wordpress <plugin>`
   - **Packet Storm:** Search plugin name
   - **NVD:** Search CVE by plugin name
   - **2024-2025 Stats (Patchstack):** 7,966 WP vulns in 2024, 4,462 in H1 2025 — **Plugins 90%, Themes ~8%, Core ~2%**

4. **Plugin Enumeration via JavaScript:**
   - **Source maps:** `/wp-content/plugins/<plugin>/js/*.js`
   - **Version strings:** `jQuery({version:"x"})`, `wp.version`
   - **REST API:** `/wp-json/wp/v2/plugins` (if exposed)
   - **2024-2025:** **WPGraphQL** — `graphql` endpoint for plugin data

### Phase 3: User Enumeration

1. **WordPress User Enumeration:**
   - **REST API:** `/wp-json/wp/v2/users` → JSON user list
   - **Author archives:** `/?author=1` → redirects to `/author/admin/`
   - **Login error:** "Invalid username" vs "Invalid password" (different errors)
   - **XML-RPC:** `wp.getUsersBlogs` (different errors) — **deprecated in WP 6.5+**
   - **OAuth:** `/wp-json/wp/v2/users?search=admin`
   - **WPScan:** `--enumerate u1-100`
   - **2024-2025: Application Passwords (WP 5.6+):** `/wp-json/wp/v2/users/me/application-passwords` — enumerate app passwords

2. **User Enumeration Impact:**
   - **Brute force:** Known usernames → password attack
   - **Phishing:** Targeted emails
   - **Credential stuffing:** Breach data correlation

### Phase 4: XML-RPC Attacks (Legacy — WP 6.5+ Deprecated)

1. **XML-RPC Discovery:**
   - `/xmlrpc.php` → POST to test
   - `<methodResponse>` in response = enabled

2. **XML-RPC Brute Force (Bypass Rate Limit):**
   ```
   POST /xmlrpc.php HTTP/1.1
   Content-Type: text/xml
   
   <?xml version="1.0"?>
   <methodCall>
     <methodName>wp.getUsersBlogs</methodName>
     <params>
       <param><value>admin</value></param>
       <param><value>password</value></param>
     </params>
   </methodCall>
   ```
   - XML-RPC bypasses login rate limits (often)
   - Tool: `wpscan --password-attack xmlrpc`
   - Tool: `nmap --script http-wordpress-brute`

3. **XML-RPC Pingback (SSRF):**
   ```
   <?xml version="1.0"?>
   <methodCall>
     <methodName>pingback.ping</methodName>
     <params>
       <param><value>http://attacker.com/</value></param>
       <param><value>https://target.com/</value></param>
     </params>
   </methodCall>
   ```
   - SSRF via pingback → internal port scanning, DoS

4. **XML-RPC Multicall (Amplification):**
   - `system.multicall` → multiple auth attempts in one request
   - 1000+ passwords per request → brute force amplification

### Phase 5: Common WordPress Vulnerabilities (2024-2025 Updated)

1. **Authentication Bypasses:**
   - **CVE-2017-8295:** Password reset host header injection
   - **CVE-2019-8942:** Authenticated RCE via image upload
   - **CVE-2020-28032:** XXE in REST API
   - **Plugin auth bypasses:** Many plugins have auth bypass CVEs
   - **2024-2025: Application Passwords** — bypass 2FA, long-lived tokens

2. **File Upload RCE:**
   - **Media upload:** Upload PHP → `/wp-content/uploads/` (blocked usually)
   - **Plugin upload:** Vulnerable plugins allow arbitrary upload
   - **Theme editor:** `/wp-admin/theme-editor.php` → edit PHP
   - **Plugin editor:** `/wp-admin/plugin-editor.php` → edit PHP
   - **2024-2025: FSE Block Patterns** — malicious block pattern upload

3. **SQL Injection:**
   - **Plugin SQLi:** Many plugins have SQLi CVEs
   - **Manual:** `/?cat=1' AND 1=1--`
   - **Tool:** `sqlmap -u "https://target.com/?cat=1" --batch`

4. **XSS:**
   - **Reflected:** Search parameter, redirect URL
   - **Stored:** Author names, comments, custom fields
   - **DOM:** Plugin JS files
   - **2024-2025: Block Editor (Gutenberg)** — block attribute XSS

5. **Sensitive Information Disclosure:**
   - **wp-config.php:** `/wp-config.php.bak`, `/.wp-config.php.swp`
   - **Debug logs:** `/wp-content/debug.log`
   - **Backups:** `/backup.zip`, `/wp-content/backups/`
   - **readme.html:** Version disclosure
   - **Registration:** `/wp-signup.php` (if enabled)
   - **Directory listing:** `/wp-content/uploads/` (if enabled)
   - **2024-2025: .env files** — Laravel-style env in WP roots

6. **Privilege Escalation:**
   - **Plugin settings:** Author → admin via plugin settings
   - **Theme editor:** Author → RCE via theme edit (sometimes)
   - **Plugin vulns:** Many plugins allow priv esc
   - **2024-2025: Contributor+ → Admin** via vulnerable plugins (e.g., Essential Addons, Elementor Pro CVEs)

### Phase 6: WordPress Admin Takeover

1. **Brute Force:**
   - **WPScan:** `wpscan --url https://target.com --passwords rockyou.txt --enumerate u`
   - **XML-RPC:** `wpscan --password-attack xmlrpc` (legacy)
   - **Rate limit bypass:** Header rotation, XML-RPC multicall (legacy)
   - **2024-2025: Application Passwords** — `wp application-password create` — no 2FA check

2. **Credential Attacks:**
   - **Default creds:** `admin/admin`, `admin/password`
   - **Credential stuffing:** HaveIBeenPwned, Dehashed
   - **Leaked backups:** `wp-config.php` → DB creds → dump users

3. **Password Reset:**
   - **Host header injection:** `Host: attacker.com` → reset link to attacker
   - **Predictable tokens:** Weak PRNG in reset token
   - **Token leakage:** Referer, logs

4. **OAuth/Social Login:**
   - **Misconfigured social login:** Account takeover
   - **Email spoofing:** No email verification in social login

5. **2024-2025: Session Hijacking:**
   - **Nonce prediction:** Weak `wp_nonce` generation
   - **Cookie theft:** XSS → `wordpress_logged_in_*` cookie

### Phase 7: WordPress Site Takeover

1. **Admin → RCE:**
   - **Theme editor:** `/wp-admin/theme-editor.php` → PHP shell
   - **Plugin upload:** Install malicious plugin
   - **Plugin editor:** `/wp-admin/plugin-editor.php` → PHP shell
   - **Media upload:** PHP in `wp-content/uploads/`
   - **wp-config.php:** Edit via plugin/theme
   - **2024-2025: FSE Template Editor** — `/wp-admin/site-editor.php` → PHP in templates

2. **Admin → Data Exfiltration:**
   - **User data:** `/wp-admin/users.php` → export
   - **Order data:** WooCommerce orders
   - **Customer PII:** User profiles
   - **2024-2025: GDPR export** — `/wp-admin/export_personal_data.php`

3. **Admin → Persistence:**
   - **New admin user:** Create without consent
   - **Rogue plugin:** Hidden backdoor
   - **Modified core files:** Backdoor in WordPress files
   - **Cron job:** `wp_schedule_event` backdoor
   - **2024-2025: Application Password** — persistent API access
   - **2024-2025: Must-Use Plugin** — `wp-content/mu-plugins/` — auto-loaded, hidden

### Phase 8: Other CMS (Joomla, Drupal, Magento)

1. **Joomla:**
   - **joomscan:** `joomscan -u https://target.com`
   - **Com_ components:** `/index.php?option=com_<component>`
   - **Admin:** `/administrator/`
   - **Common vulns:** Com_media upload, com_users SQLi

2. **Drupal:**
   - **droopescan:** `droopescan scan drupal -u https://target.com`
   - **Drupalgeddon:** CVE-2018-7600 (RCE), CVE-2018-7602
   - **REST API:** `/rest/`
   - **2024-2025:** Drupal 10+ — Symfony components, JSON:API

3. **Magento:**
   - **MageScan:** `magescan scan:all https://target.com`
   - **Magento Shoplift:** CVE-2015-1397 (SQLi)
   - **Admin:** `/admin`
   - **2024-2025:** Magento 2.4+ — GraphQL, PWA Studio

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| CMS Detection | WordPress/Joomla/Drupal identified |
| Version Detection | Exact CMS version found |
| Plugin Enumeration | Vulnerable plugins found (with CVE) |
| User Enumeration | Valid usernames obtained |
| XML-RPC | Enabled + brute force works (legacy) |
| Admin Takeover | Valid credentials found |
| RCE | Shell obtained |
| 2024-2025: App Passwords | Application password enumerated/created |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| Plugin found but not vulnerable | Current version, no CVE |
| XML-RPC disabled | 405/403 on POST |
| User enum blocked | Uniform error responses |
| Brute force lockout | Account locked after attempts |
| Upload blocked | PHP rejected in uploads |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| Plugin Vuln → RCE | Vulnerable plugin | Exploit CVE | Server compromise |
| User Enum → Brute Force → Admin | Username list | Password attack | Site takeover |
| XML-RPC → Brute Force → Admin | XML-RPC enabled | Multicall amplification | Site takeover |
| Host Header → Reset → Admin | Host injection | Reset email to attacker | Account takeover |
| Upload → RCE | PHP in uploads | Web shell | Server compromise |
| Admin → Persistence | Admin access | Rogue plugin/MU-plugin | Long-term compromise |
| App Password → API Access | App password created | REST API access | Persistent data access |

---

## Evidence Requirements

- CMS detection evidence
- Plugin/theme list with versions
- Vulnerable plugin CVEs
- User enumeration results
- XML-RPC test results
- Brute force/credential evidence
- RCE demonstration (redacted)
- Reproduction steps
- Application password evidence

---

## Failure Modes

- **Updated CMS/plugins** (no known CVEs)
- **WAF blocking** (rate limit, login lockout)
- **XML-RPC disabled** (WP 6.5+)
- **User enumeration blocked**
- **File upload restrictions** (PHP blocked)
- **Locked down /wp-admin/**
- **2FA enforced** (but App Passwords bypass)
- **Security plugins** (Wordfence, Sucuri, Patchstack)
- **Disallowed file edit** (`DISALLOW_FILE_EDIT`)

---

## References and Provenance

- **Primary:** HTB Academy — Module 19: Hacking WordPress
- **Secondary:** WPScan — https://wpscan.com/
- **Reference:** Exploit-DB — https://www.exploit-db.com/
- **Reference:** CVE-2017-8295 (WP host header), CVE-2018-7600 (Drupalgeddon), CVE-2015-1397 (Magento)
- **Reference:** CWE-1104, CWE-798, CWE-434
- **2024-2025:** Patchstack WordPress Vulnerability Statistics 2024/H1 2025, Wordfence Threat Intel, WPScan API v3

---

## Related Skills & Capabilities

- `skills/web/file_upload/` — File upload RCE
- `skills/web/sqli/` — SQL injection
- `skills/web/xss/` — XSS
- `skills/web/recon/` — CMS detection
- `capabilities/cms/wordpress/` — WordPress automation capability

---

## Tests and Acceptance Criteria

- System can describe CMS security purpose
- System can enumerate WordPress plugins/themes/users
- System can test XML-RPC attacks (legacy)
- System can identify common CMS CVEs
- System can test Application Passwords (WP 5.6+)
- System can test FSE/Block Editor vulnerabilities
- System enforces safety constraints (scope, non-destructive)