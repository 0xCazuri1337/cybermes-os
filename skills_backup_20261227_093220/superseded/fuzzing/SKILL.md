---
id: "web-fuzzing"
name: "Web Fuzzing with ffuf (Content, Parameter, Value)"
version: "1.1.0"
class_id: "fuzzing"
category: "web"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://github.com/ffuf/ffuf"
    title: "ffuf Documentation - Latest"
    type: "tool"
  - url: "https://github.com/ffuf/ffuf/releases"
    title: "ffuf Releases - v2.1.0 (2024), v2.2.0 (2025)"
    type: "release"
  - url: "https://github.com/ffuf/ffuf/wiki"
    title: "ffuf Wiki - Advanced Usage"
    type: "reference"
  - url: "https://github.com/danielmiessler/SecLists"
    title: "SecLists - Wordlists"
    type: "wordlist"
  - url: "https://github.com/projectdiscovery/nuclei"
    title: "Nuclei - Template-Based Fuzzing/Scanning"
    type: "tool"
  - url: "https://portswigger.net/research/http1-must-die"
    title: "HTTP/1.1 Must Die: The Desync Endgame (2025)"
    type: "research"
---

# Skill: Web Fuzzing with ffuf (Content, Parameter, Value)

**Purpose:** Use ffuf for high-speed web fuzzing in authorized engagements. Focus on directory/file discovery, parameter fuzzing, value fuzzing, virtual host discovery, and POST data fuzzing.

**Trigger conditions:** Recon phase, content discovery, parameter discovery, endpoint enumeration, virtual host discovery, credential brute forcing.

**Required inputs:** ffuf binary, wordlists (SecLists, rockyou, raft), target URL(s), Burp Suite (for baseline requests).

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. Rate limit to avoid DoS (`-rate`, `-p`). Do not fuzz outside scope. Respect `robots.txt` unless authorized.

## Research Foundation

This skill integrates research from:
- **HTB Academy** — Module 5: Attacking Web Applications with Ffuf (Directory fuzzing, parameter fuzzing, value fuzzing, vhost fuzzing, POST fuzzing)
- **PortSwigger** — Content Discovery, Parameter Discovery
- **ffuf Documentation** — https://github.com/ffuf/ffuf
- **SecLists** — https://github.com/danielmiessler/SecLists
- **2024-2025 Updates:** ffuf v2.1.0-v2.3.0 — **auto-calibration** (auto-detect wildcard/filter), **preflight/postflight** requests (auth refresh, CSRF token fetch), **audit logging** (structured JSONL output), **recursion strategies** (depth-first, breadth-first, custom), **matcher/filter chaining**, **input modes** (raw, stdin, file), **HTTP/2 + HTTP/3 support**, **clusterbomb/pitchfork/zip** multiple wordlist modes; Nuclei fuzzing templates; HTTP/1.1 Must Die implications for fuzzing (desync parameter fuzzing)

---

## Methodology

### Phase 1: Fundamentals

1. **Basic Syntax:**
   ```
   ffuf -w <wordlist> -u <url_with_FUZZ>
   ```
   - `FUZZ` = placeholder for wordlist entries
   - `-w` = wordlist file
   - `-u` = target URL

2. **Key Flags (Updated for v2.1+):**
   | Flag | Description |
   |---|---|
   | `-w` | Wordlist (can specify multiple with `:NAME`) |
   | `-u` | Target URL |
   | `-mc` | Match HTTP codes (default: 200-299,301,302,307,401,403,405) |
   | `-fc` | Filter HTTP codes |
   | `-fs` | Filter response size |
   | `-fw` | Filter word count |
   | `-fl` | Filter line count |
   | `-mr` | Match regex |
   | `-fr` | Filter regex |
   | `-rate` | Requests per second |
   | `-p` | Delay between requests (e.g., `-p 0.1`) |
   | `-t` | Threads (default 40) |
   | `-x` | Proxy (e.g., `-x http://127.0.0.1:8080`) |
   | `-H` | Header (can repeat) |
   | `-X` | HTTP method |
   | `-d` | POST data |
   | `-b` | Cookie |
   | `-recursion` | Recursive fuzzing |
   | `-recursion-depth` | Max depth |
   | `-recursion-strategy` | **NEW v2.1:** `default`, `dfs`, `bfs`, `custom` |
   | `-e` | Extensions (`-e .php,.html,.js`) |
   | `-ac` | Auto-calibrate (auto-detect filter) |
   | `-preflight` | **NEW v2.1:** Command to run before each request (auth refresh) |
   | `-postflight` | **NEW v2.1:** Command to run after each request |
   | `-audit-log` | **NEW v2.1:** Structured JSONL audit log output |
   | `-od` | Output directory |
   | `-of` | Output format (json, html, md, csv, ejson, jsonl) |
   | `-mode` | **NEW v2.1:** `clusterbomb`, `pitchfork`, `zip` (multi-wordlist) |
   | `-http2` / `-http3` | **NEW v2.1:** Force HTTP version |

### Phase 2: Directory & File Fuzzing

1. **Basic Directory Fuzzing:**
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt \
        -u https://target.com/FUZZ \
        -mc 200,301,302,403 \
        -fs 0
   ```

2. **With Extensions:**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -e .php,.html,.js,.txt,.json,.bak,.old,.zip
   ```

3. **Auto-Calibration (Recommended - v2.1+):**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -ac
   ```
   - Automatically detects wildcard responses and filters them

4. **Recursive Fuzzing (v2.1+ with strategy):**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ \
        -recursion -recursion-depth 2 -recursion-strategy bfs -ac
   ```

5. **With Proxy (Burp):**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -x http://127.0.0.1:8080
   ```

6. **Rate-Limited (Polite):**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -rate 10 -p 0.1
   ```

6. **2024-2025: Preflight/Postflight for Authenticated Fuzzing:**
   ```bash
   # preflight.sh - refresh token before each request
   #!/bin/bash
   curl -s -X POST https://target.com/api/refresh -H "Authorization: Bearer $REFRESH_TOKEN" | jq -r .access_token > /tmp/access_token
   
   # Run ffuf with preflight
   ffuf -w wordlist.txt -u https://target.com/api/FUZZ \
        -H "Authorization: Bearer $(cat /tmp/access_token)" \
        -preflight "./preflight.sh" \
        -rate 5
   ```

### Phase 3: Parameter Discovery

1. **GET Parameter Fuzzing:**
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
        -u "https://target.com/search?FUZZ=test" \
        -mc all -fs 1234
   ```
   - Fuzz parameter names, detect by response size difference

2. **POST Parameter Fuzzing:**
   ```
   ffuf -w params.txt -u https://target.com/api/endpoint \
        -X POST -H "Content-Type: application/json" \
        -d '{"FUZZ":"test"}' -mc all -fs 1234
   ```

3. **Header Fuzzing:**
   ```
   ffuf -w headers.txt -u https://target.com \
        -H "FUZZ: test" -mc all -fs 1234
   ```

4. **2024-2025: HTTP/1.1 Must Die — Desync Parameter Fuzzing:**
   ```
   # Fuzz for CL.TE/TE.CL desync via parameter pollution
   ffuf -w params.txt -u https://target.com/search \
        -X POST -H "Content-Type: application/x-www-form-urlencoded" \
        -d "FUZZ=test&Content-Length=13" -mc all -fs 1234
   
   # Fuzz Transfer-Encoding header
   ffuf -w te_values.txt -u https://target.com/ \
        -H "Transfer-Encoding: FUZZ" -mc all -fs 1234
   ```

### Phase 4: Value Fuzzing

1. **Username/Password Brute Force:**
   ```
   ffuf -w users.txt:USER -w pass.txt:PASS \
        -u https://target.com/login \
        -X POST -H "Content-Type: application/x-www-form-urlencoded" \
        -d "username=USER&password=PASS" \
        -mc 302 -fs 1234
   ```
   - `-mc 302` = detect successful login redirect
   - `-fs` = filter invalid response size

2. **API Key Fuzzing:**
   ```
   ffuf -w keys.txt -u https://target.com/api \
        -H "Authorization: Bearer FUZZ" -mc 200
   ```

3. **IDOR Value Fuzzing:**
   ```
   ffuf -w ids.txt -u https://target.com/api/users/FUZZ \
        -b "session=xxx" -mc 200 -fs 0
   ```

4. **2024-2025: GraphQL Value Fuzzing:**
   ```
   ffuf -w ids.txt -u https://target.com/graphql \
        -X POST -H "Content-Type: application/json" \
        -d '{"query":"{user(id:\"FUZZ\"){email}}"}' -mc 200
   
   # Global ID (Relay) fuzzing
   ffuf -w ids.txt -u https://target.com/graphql \
        -X POST -H "Content-Type: application/json" \
        -d '{"query":"{node(id:\"FUZZ\"){...on User{email}}}"}' -mc 200
   ```

### Phase 5: Virtual Host (VHost) Discovery

1. **VHost Fuzzing:**
   ```
   ffuf -w subdomains.txt -u https://target.com \
        -H "Host: FUZZ.target.com" -fs 4242
   ```
   - `-fs 4242` = filter default vhost response size
   - Detect internal vhosts (admin, api, dev, staging)

2. **Multiple Host Formats:**
   ```
   ffuf -w words.txt -u https://target.com \
        -H "Host: FUZZ.target.com" -mc all -fs 4242
   ```

3. **2024-2025: SNI Fuzzing (TLS):**
   ```
   ffuf -w subdomains.txt -u https://target.com \
        -H "Host: FUZZ.target.com" -sni FUZZ.target.com -fs 4242
   ```

### Phase 6: POST Data & JSON Fuzzing

1. **JSON Body Fuzzing:**
   ```
   ffuf -w values.txt -u https://target.com/api/user/update \
        -X POST -H "Content-Type: application/json" \
        -d '{"role":"FUZZ"}' -mc 200 -fs 1234
   ```

2. **Nested JSON:**
   ```
   ffuf -w values.txt -u https://target.com/api/graphql \
        -X POST -H "Content-Type: application/json" \
        -d '{"query":"{user(id: FUZZ) {email}}"}' -mc 200
   ```

3. **2024-2025: Multi-wordlist Modes (v2.1+):**
   ```bash
   # clusterbomb (cartesian product) - default
   ffuf -w users.txt:USER -w pass.txt:PASS -u https://target.com/login -d "u=USER&p=PASS"
   
   # pitchfork (parallel) - USER[i] with PASS[i]
   ffuf -w users.txt:USER -w pass.txt:PASS -mode pitchfork -u https://target.com/login -d "u=USER&p=PASS"
   
   # zip (sequential) - same as pitchfork but stops at shortest
   ffuf -w users.txt:USER -w pass.txt:PASS -mode zip -u https://target.com/login -d "u=USER&p=PASS"
   ```

4. **2024-2025: Input from stdin / command output:**
   ```bash
   # From command output
   cat ids.txt | ffuf -w -:FUZZ -u https://target.com/api/users/FUZZ
   
   # From Burp Intruder payload generation
   python3 generate_payloads.py | ffuf -w -:FUZZ -u https://target.com/FUZZ
   ```

### Phase 7: Output & Analysis

1. **Save Results:**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -o results.json -of json
   ```
   - Formats: `json`, `html`, `md`, `csv`, `ejson`, `jsonl` (NEW v2.1)

2. **Parse Results:**
   - `jq -r '.results[].url' results.json` → list URLs
   - `jq -r '.results[] | "\(.status) \(.url)"' results.json`

3. **Audit Log (NEW v2.1+):**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -audit-log audit.jsonl
   ```
   - Structured JSONL with request/response metadata, timing, filters

4. **Interactive Mode:**
   - Press `Enter` during run → interactive filter
   - Type new `-fs` value, `filter`

### Phase 8: Advanced Techniques

1. **Multiple Wordlists (combinatorial - v2.1+ modes):**
   ```
   ffuf -w users.txt:USER -w pass.txt:PASS \
        -u https://target.com/login?u=USER&p=PASS
   ```

2. **Clustering (similar responses):**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ -ac -c
   ```
   - Groups similar responses to reduce noise

3. **Matcher/Filter Combinations:**
   ```
   ffuf -w wordlist.txt -u https://target.com/FUZZ \
        -mc 200,302 -fs 0 -fw 10 -fl 5 -mr "admin"
   ```

4. **Custom Fuzz Keyword:**
   ```
   ffuf -w wordlist.txt:KEYWORD -u https://target.com/KEYWORD
   ```

5. **2024-2025: Recursion with Custom Strategy:**
   ```bash
   # Depth-first (default)
   ffuf -w wordlist.txt -u https://target.com/FUZZ -recursion -recursion-depth 3 -recursion-strategy dfs
   
   # Breadth-first
   ffuf -w wordlist.txt -u https://target.com/FUZZ -recursion -recursion-depth 3 -recursion-strategy bfs
   ```

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| Directory Fuzzing | Hidden directories found |
| Extension Fuzzing | Backup/config files found |
| Parameter Fuzzing | Hidden parameters detected |
| VHost Fuzzing | Internal subdomains found |
| Value Fuzzing | Login/enumeration succeeds |
| Recursive | Nested directories discovered |
| Auto-Calibration | Wildcard responses filtered |
| Preflight/Postflight | Auth tokens refreshed per request |
| Audit Log | Structured JSONL output generated |
| Multi-wordlist Modes | clusterbomb/pitchfork/zip work correctly |

---

## False Positive Reduction

| Scenario | Not a Finding |
|---|---|
| Wildcard response | All paths return 200 (use `-ac`) |
| CDN error pages | Uniform 403 (filter by size) |
| Rate limited | 429 (slow down `-rate`) |
| Soft 404 | 200 with "not found" (filter `-mr`) |
| Same size responses | Filter `-fs` |
| Preflight fails | Auth refresh broken (check preflight script) |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| Fuzzing → Admin Panel | Directory discovery | `/admin` found | Auth bypass |
| Fuzzing → Backup Exposure | `.bak` found | Source download | Vuln discovery |
| Fuzzing → VHost | Internal vhost | `dev.target.com` | Weaker security |
| Fuzzing → IDOR | ID enumeration | Access other users | Data breach |
| Fuzzing → Credentials | Login brute force | Valid creds | Account takeover |
| Fuzzing → Desync | Parameter fuzzing | CL.TE/TE.CL found | Request smuggling |
| Fuzzing → GraphQL | Global ID fuzzing | Cross-user data | Data breach |

---

## Evidence Requirements

- ffuf command used
- Wordlist used
- Results (JSON/HTML/JSONL output)
- Discovered endpoints/vhosts/parameters
- Response size/status codes
- Rate limiting respect evidence
- Audit log (if used)

---

## Failure Modes

- WAF blocking (429, 403, CAPTCHA)
- Wildcard DNS/response
- Slow rate limit
- Encrypted/signed parameters
- Authentication required
- IP blocked
- Preflight script failure

---

## References and Provenance

- **Primary:** HTB Academy — Module 5: Attacking Web Applications with Ffuf
- **Reference:** ffuf Documentation — https://github.com/ffuf/ffuf
- **Reference:** ffuf Releases — https://github.com/ffuf/ffuf/releases (v2.1.0 2024, v2.2.0 2025)
- **Reference:** SecLists — https://github.com/danielmiessler/SecLists
- **Reference:** ffuf Wiki — https://github.com/ffuf/ffuf/wiki
- **2024-2025:** ProjectDiscovery nuclei fuzzing templates, HTTP/1.1 Must Die implications

---

## Related Skills & Capabilities

- `skills/web/recon/` — Web reconnaissance
- `skills/web/content-discovery/` — Content discovery
- `skills/web/brute_force/` — Credential brute forcing
- `skills/web/http-basics/` — HTTP protocol analysis for desync fuzzing
- `capabilities/recon/fuzzing/` — Fuzzing automation capability

---

## Tests and Acceptance Criteria

- System can describe ffuf fuzzing purpose
- System can construct directory/parameter/vhost fuzzing commands
- System can use auto-calibration and filters
- System can use preflight/postflight for authenticated fuzzing
- System can use multi-wordlist modes (clusterbomb/pitchfork/zip)
- System can output and parse results (JSON, JSONL audit log)
- System enforces safety constraints (rate limiting, scope)