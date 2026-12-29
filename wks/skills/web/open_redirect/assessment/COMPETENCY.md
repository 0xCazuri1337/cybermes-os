# Methodology — Open Redirect

> Derived from 14 verified items. Regenerate with `python -m wks.methodgen --class open_redirect --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A redirect target is not constrained to a trusted destination.

**References.** CWE-601 · A01:2021

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**OAuth/OIDC flows with open redirect in authorization endpoint enable authorization code theft via redirect_uri manipulation to attacker-controlled domain**

Open redirect in OAuth/OIDC authorization endpoint creates a distinct attack vector from general redirect_uri validation flaws. When the authorization endpoint itself has an open redirect (e.g., /authorize?redirect_uri=https://legit.com/callback&client_id=...), an attacker can chain this with the OAuth flow: (1) Craft authorization request with redirect_uri pointing to attacker domain; (2) If authorization server has open redirect on its /authorize endpoint, it redirects to attacker domain WITH the authorization code in the fragment; (3) Attacker's page extracts code from fragment via JavaScript. This differs from OAuth redirect_uri validation bypass (which is about what redirect_uris the server accepts) - here the vulnerability is an OPEN REDIRECT on the auth server itself. Detection: test authorization endpoint for open redirect with redirect_uri parameter, check if code lands in attacker-controlled domain. Tools: custom OAuth open redirect testing scripts. Mitigation: Strict allowlist on authorization endpoint redirects, no open redirects on auth server endpoints, validate redirect_uri before any redirect occurs.

- *Disproof:* No open redirects on authorization endpoint, strict allowlist validation before any redirect, code never lands in attacker domain
- *Evidence:* high_confidence — [auth-server-redirect-validation](local://auth-server-redirect-validation); [cve-2023-oauth-auth-redirect](local://cve-2023-oauth-auth-redirect); [oauth-auth-server-open-redirect](local://oauth-auth-server-open-redirect)

**Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact**

Open redirect chaining: (1) SSRF via open redirect: redirect to internal metadata service (http://169.254.169.254) or internal admin panel; (2) XSS via open redirect: redirect to javascript:alert(1) or data: URIs if CSP not blocking; (3) OAuth token theft: redirect_uri pointing to attacker domain steals authorization code/token in fragment; (4) Referer header leakage: redirect to attacker domain leaks Referer with sensitive tokens; (5) CSP bypass: open redirect to allowed domain with XSS payload. Detection: test redirect to internal IPs, javascript: URIs, OAuth redirect_uri to attacker domain. Tools: SSRFmap, custom chaining scripts. Mitigation: Block internal IPs in redirects, CSP to block javascript:/data: URIs, validate redirect_uri strictly, SameSite cookies, Referrer-Policy.

- *Disproof:* Block internal IPs, CSP blocks javascript:/data:, strict redirect_uri validation, SameSite cookies, Referrer-Policy
- *Evidence:* high_confidence — [csp-referrer](local://csp-referrer); [cve-2021-34527](local://cve-2021-34527); [oauth-token-theft-redirect](local://oauth-token-theft-redirect)

**Open redirect chaining with SSRF, XSS, and OAuth token theft for higher impact**

Open redirect chaining: (1) SSRF via open redirect: redirect to internal metadata service (http://169.254.169.254) or internal admin panel; (2) XSS via open redirect: redirect to javascript:alert(1) or data: URIs if CSP not blocking; (3) OAuth token theft: redirect_uri pointing to attacker domain steals authorization code/token in fragment; (4) Referer header leakage: redirect to attacker domain leaks Referer with sensitive tokens; (5) CSP bypass: open redirect to allowed domain with XSS payload. Detection: test redirect to internal IPs, javascript: URIs, OAuth redirect_uri to attacker domain. Tools: SSRFmap, custom chaining scripts. Mitigation: Block internal IPs in redirects, CSP to block javascript:/data: URIs, validate redirect_uri strictly, SameSite cookies, Referrer-Policy.

- *Disproof:* Block internal IPs, CSP blocks javascript:/data:, strict redirect_uri validation, SameSite cookies, Referrer-Policy
- *Evidence:* high_confidence — [csp-referrer](local://csp-referrer); [cve-2021-34527](local://cve-2021-34527); [oauth-token-theft-redirect](local://oauth-token-theft-redirect)

**OAuth/OIDC redirect_uri validation flaws: wildcard matching, subdomain matching, path traversal in redirect_uri parameter**

OAuth/OIDC redirect_uri validation bypasses: (1) Wildcard matching: redirect_uri=https://*.example.com/callback matches attacker subdomain; (2) Subdomain matching: redirect_uri=https://trusted.evil.com allowed; (3) Path traversal: redirect_uri=https://example.com/../evil.com/callback; (4) Case sensitivity: redirect_uri=https://EXAMPLE.COM/callback; (5) Double encoding in redirect_uri; (6) Open redirect on auth server: redirect_uri=https://evil.com@auth.example.com/callback; (7) State parameter omission enabling CSRF; (8) PKCE bypass with redirect_uri manipulation. Detection: test redirect_uri variations against OAuth/OIDC endpoints, check for exact match vs prefix match. Tools: OAuth testing scripts, custom redirect_uri fuzzing. Mitigation: Exact string match for redirect_uri, pre-registered allowlist, no wildcards, validate state parameter, use PKCE.

- *Disproof:* Exact redirect URI match, pre-registered allowlist, no wildcards, validate state, PKCE mandatory
- *Evidence:* high_confidence — [auth-server-redirect-validation](local://auth-server-redirect-validation); [cve-2020-11065](local://cve-2020-11065); [cve-2023-oauth-auth-redirect](local://cve-2023-oauth-auth-redirect)

**Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters**

Open redirects occur when an application accepts user-controlled input for a redirect destination without proper validation. Attackers exploit this by crafting URLs that redirect victims to malicious sites. Common parameters: 'url', 'next', 'redirect', 'returnTo', 'goto', 'target', 'destination', 'continue', 'return_url', 'redirect_url'. Basic bypass techniques: (1) Absolute external URL: ?url=https://evil.com; (2) Protocol-relative URL: ?url=//evil.com; (3) Missing scheme validation allows javascript: URIs. Impact: phishing, credential theft, OAuth token theft, SSRF chaining. Detection: test all redirect parameters with external domains, check for allowlist bypasses, verify OAuth redirect_uri validation. Tools: ffuf, custom wordlists, nuclei templates. Mitigation: Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist.

- *Disproof:* Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist
- *Evidence:* high_confidence — [hackerone-open-redirect](local://hackerone-open-redirect); [mitre-t1566-002](local://mitre-t1566-002); [owasp-open-redirect](local://owasp-open-redirect)

**Open Redirect vulnerability allows attackers to redirect users to arbitrary external domains via user-controlled redirect parameters**

Open redirects occur when an application accepts user-controlled input for a redirect destination without proper validation. Attackers exploit this by crafting URLs that redirect victims to malicious sites. Common parameters: 'url', 'next', 'redirect', 'returnTo', 'goto', 'target', 'destination', 'continue', 'return_url', 'redirect_url'. Basic bypass techniques: (1) Absolute external URL: ?url=https://evil.com; (2) Protocol-relative URL: ?url=//evil.com; (3) Missing scheme validation allows javascript: URIs. Impact: phishing, credential theft, OAuth token theft, SSRF chaining. Detection: test all redirect parameters with external domains, check for allowlist bypasses, verify OAuth redirect_uri validation. Tools: ffuf, custom wordlists, nuclei templates. Mitigation: Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist.

- *Disproof:* Redirect allowlist enforced with exact matching, relative redirects only, user-supplied redirect parameters validated against allowlist
- *Evidence:* high_confidence — [hackerone-open-redirect](local://hackerone-open-redirect); [mitre-t1566-002](local://mitre-t1566-002); [owasp-open-redirect](local://owasp-open-redirect)

**Open Redirect technique from www.bugbountyhunter.com**

Become a bug bounty hunter - Learn about web application vulnerabilities and how to find them on bug bounty programs | BugBountyHunter.com You are currently browsing our old platform which contains outdated information and non-working challenges. Our membership platform continues to operate as normal for current members and you can access BARKER. Our new website is very close to being released, so please keep an eye on our site over the next month for fresh updated content! Bug Bounty Hunter Create an account --> Access your account Getting started Learn about vulnerability types Getting started in bug bounties Test your knowledge Free Web Application Challenges BugBountyHunter Membership --> Guides for your hunts ZSeano's Methodology Effective Note Taking for bug bounties Making use of JavaScript (.js) files Testing APIs Testing file uploads Bug Bounty ToolKit Finding bugs using WayBackMachine Useful Resources Disclosed HackerOne Reports Public HackerOne Programs Our community Endorsed Members Hackevents Member Articles My BARKER Experience — Contributed by bongo Reaching 1000+ reps on H1 and how you can do it too! — Contributed by iBruteforce My Hackevent Experience — Contributed by iBruteforce BugBountyHunter Experience & Review — Contributed by eliee BugBountyHunter.com Review — Contributed by gprime31 Challenge Available Mass assignement and learning new things — Contributed by Jomar Reaching 1000+ reps on H1 and how you can do it too! — Contributed by iBruteforce Choose vulnerability type &times; Cross Site Scripting (XSS) 5 labs available Cross Site Request Forgery (CSRF) 1 lab available Open Redirects (+Oauth flows) 3 labs available Broken Access Control Free Labs coming soon! Available for members Server Side Request Forgery (SSRF) Free Labs coming soon! Available for members SQL Injection (SQLi) Free Labs coming soon! Available for members Command Injection Insecure Direct Object Reference (IDOR) 1 Lab Available XML External Entity (XXE) Free Labs coming soon! Available for members Helping you become a Bug Bounty Hunter We're on a mission to be your go-to place for everything bug bounties and to help you learn how to get started. Learn how to test for security vulnerabilities on web applications with our various real-life web applications and begin to gain the confidence needed to apply your newly found knowledge on bug bounty programs. Browse and digest security researcher tutorials, guides, writeups and find information related to public bug bounty programs. Made with love by @zseano Learning about web application vulnerabilities New or experienced, learn about various vulnerability types on custom made web application challenges based on real bug bounty findings! Learn about new techniques and bypasses whilst embracing the mindset of a hacker. You have knowledge on what type of vulnerability you should be looking for but are you able to find it? There are no flags to find and instead you're learning about the various mistakes developers make when developing and how vulnerabilities arise from this. The stage is yours, take it and have some fun! Browse free challenges For newcomers Checking if a whitelisted string is found is a bad approach CORS Browse challenge 🔥 Level up What did the build leave behind? Information Disclosure Browse challenge 🔥 Level up You may only redirect to *.bugbountyhunter.com Open Redirect Browse challenge For newcomers You've been invited to the team Application Logic Browse challenge Extended learning ZSeano's Playground FastFoodHackings is a demo web application designed to test your approach to discovering vulnerabilities. You've learnt about various vulnerability types from our other challenges , but now can you go and find them without knowing where they are and using your newly acquired hacker mindset? With over 25 unique findings to discover but no knowledge on what to find, it's up to you to learn the hacker mindset and discover all of the vulnerabilities! Learn how the web application works and explore the various features available and begin your hunt! Please note there is no triage available for this demo. Visit playground BugBountyHunter Membership Gain confidence testing web applications with BARKER Take your learning to the next level and put your knowledge & skills around web vulnerabilities to the test and apply them on our fully working web application dubbed BARKER with real triage and access to a private community. BARKER contains over 100 real-life vulnerabilities , real bugs from real life scenarios , all you have to do is understand the features & begin testing for vulnerabilities! True hacker style. Signup, login and begin interacting with the various features and start testing for vulnerabilities instantly. Learn to write reports based on your findings which will then be triaged by us. The more bugs you find, the higher your level and rank on the leaderboard! Gain confidence as you go through the application & begin to understand how everything works, parameters used etc, rather than being told, " there's xss here, can you find the bypass? ". Over time the more you play with BARKER , the more you'll begin to find. How many bugs are staring at you in the face? Learn more about joining BugBountyHunter --> Our Community Learn from our members disclosed reports and see the various approaches taken to discovering vulnerabilities on our members Hackevent web application , FirstBlood . Follow their guides and get to know our members and browse their progress via their public profile. Contributed by members View our honourable members Notetaking for bug bounties An article contributed by one of our top hackers, iBruteforce giving you tips and advice on taking effective notes when participating in bug bounties BugBountyHunter Member Review A review of our membership from one of our top hackers, GPRIME31 . My methodology for "FirstBlood" Hackevent An article contributed by one of our top hackers, Jomar detailing his methodology during our members hackevent, FirstBlood Follow Us BugBountyHunt3r Important Information Make sure to read our "Hacking Disclaimer" , our terms of service and our privacy policy. Hands on Hacking Free Web Application Challenges ZSeano's Playground BARKER BugBountyHunter Membership -->

- *Disproof:* Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
- *Evidence:* high_confidence — [bugbountyhunter.com](https://www.bugbountyhunter.com/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html); [owasp.org](https://owasp.org/www-community/attacks/Open_redirect)

**Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination**

Whitelist validation bypasses: (1) Substring matching: allowed domain 'example.com' matches 'evil.example.com' or 'example.com.attacker.com'; (2) Subdomain takeover: allowed subdomain 'trusted.example.com' has dangling CNAME; (3) Path traversal: ?url=https://example.com/../evil.com; (4) URL encoding: double encoding (%252F%252F), mixed encoding, Unicode homographs; (5) Protocol-relative: ?url=//evil.com bypasses scheme checks; (6) Case sensitivity: ?url=https://EXAMPLE.COM; (7) Trailing slash/dot: ?url=https://example.com./evil.com. Detection: test whitelist with substring, subdomain, encoding, path traversal variants. Tools: custom redirect testing scripts, ffuf with encoding wordlists. Mitigation: Exact host match (not substring), no wildcards, validate parsed URL host against allowlist, reject encoded/relative URLs.

- *Disproof:* Exact host match enforced, no wildcards, validate parsed URL host, reject encoded/relative URLs
- *Evidence:* high_confidence — [cve-2020-11065](local://cve-2020-11065); [hackerone-whitelist](local://hackerone-whitelist); [owasp-redirect-cheatsheet](local://owasp-redirect-cheatsheet)

**Open Redirect whitelist bypass: substring matching, subdomain matching, and path traversal in redirect destination**

Whitelist validation bypasses: (1) Substring matching: allowed domain 'example.com' matches 'evil.example.com' or 'example.com.attacker.com'; (2) Subdomain takeover: allowed subdomain 'trusted.example.com' has dangling CNAME; (3) Path traversal: ?url=https://example.com/../evil.com; (4) URL encoding: double encoding (%252F%252F), mixed encoding, Unicode homographs; (5) Protocol-relative: ?url=//evil.com bypasses scheme checks; (6) Case sensitivity: ?url=https://EXAMPLE.COM; (7) Trailing slash/dot: ?url=https://example.com./evil.com. Detection: test whitelist with substring, subdomain, encoding, path traversal variants. Tools: custom redirect testing scripts, ffuf with encoding wordlists. Mitigation: Exact host match (not substring), no wildcards, validate parsed URL host against allowlist, reject encoded/relative URLs.

- *Disproof:* Exact host match enforced, no wildcards, validate parsed URL host, reject encoded/relative URLs
- *Evidence:* high_confidence — [cve-2020-11065](local://cve-2020-11065); [hackerone-whitelist](local://hackerone-whitelist); [owasp-redirect-cheatsheet](local://owasp-redirect-cheatsheet)

**Open Redirect technique from biscuitsecurity.gitbook.io**

Welcome to Biscuit Security | Biscuit Security For the complete documentation index, see llms.txt . Markdown versions of documentation pages are available by appending .md to page URLs. Skip to content ⌘ Ctrl k 👋 Welcome to Biscuit Security Mains 🧾 Resume For Cyber Security Freshie 📗 Browser extension For Bug Bounty 📀 POC Videos YT Channel 📺 55 YouTube Channels To Learn Hacking 👀 Hackers to Follow on Social Media 🏅 Learn The Basics 👩‍💻 Fun Programming Codes 🔮 Build your own Bug Bounty Methodology 🎴 Bug Bounty Checklist 😼 JS Analysis for Bug Bounty 🟧 Learn to Use Burp Suite Learn Android Bug Bounty 🎥 Video Tutorials ❤️ YouTube Channels 📰 Bug Bounty Reports 📚 Blogs & Writeups 🏹 GitHub Repository 👨‍👨‍👧 Conference Talks 🖨️ Automated Scanners ⚙️ Intentionally Vulnerable Apps 🎱 Learn Drozer For Android Pentesting 🪀 Learn Frida For Android Pentesting 🏈 Bypassing Security Protections in APKs via Objection and Frida 🪁 Security Tools For Android Pentesting 😼 PIDCAT for Android Bug Bounty Logging 🎹 CLI Commands & Shortcuts My Android Bug Bounty Lab Setup Learn iOS Bug Bounty 🍎 iOS Bug Bounty Resources 👀 People to Follow 📺 YouTube Channels 🎤 Conference Talks 🧪 My iOS Bug Bounty Lab Setup 🔐 SSL Pinning and Traffic Interception 🪀 Learn Frida for iOS Pentesting 🔬 Static Analysis and Reverse Engineering 🛡️ Jailbreak Detection and Bypasses 📰 Bug Bounty Writeups ⚙️ Intentionally Vulnerable Apps 🛠️ Security Tools for iOS Pentesting 🎓 Certifications 📖 Reference Learn IOT Pentesting/Bug Bounty Basic Terminologies IoT Pentesting Tools General Guide Videos IoT Pentesting YouTube Channels Blogs For IoT Security IoT Security GitHub Repos Recommended Books Talks On IoT Security Podcasts On IoT Hacking Live IoT Pentesting Online IoT Community Certification For IoT Pentesting Learn Thick Client Pentesting 🟥 Introduction Videos 📑 Introduction Articles ✅ Pentesting Checklist 📚 Bug Bounty Writeups 🐞 Thick Client Vulnerabilities 🍎 Thick Client For MacBook Apps 🥼 Intentionally vulnerable labs 🛠️ Tools for Thick Client Pentesting 🏠 Bug Bounty Programs with Thick Client Scope 💵 Paid Udemy Course 🕹️ Learn Game Hacking 🍎 Youtube Videos Bug Bounty Reports & Articles 0️⃣ Index 1️⃣ Takeover&#x27;s (Accounts, Sub-domains, etc) 2️⃣ IDOR (Indirect Object Reference) 3️⃣ Leaks & Disclosure (PII, API Key, etc) 4️⃣ Open Redirects 5️⃣ Request Forgery (CSRF & SSRF) 6️⃣ Injections (HTML, XSS, etc) 7️⃣ Broken Access Control & Broken Authentication 8️⃣ Web Socket 9️⃣ Miscellaneous Reports 🔟 IDN Homograph Attack WebSocket Writeups 🧻 User-Role Management Issue 0️ Cloud 1️ Low Hanging Fruits 2️ Cache Vulnerabilities 3️ DOS/DDOS 4️ Forced Browsing 5️ RCE 6️ OSINT Prompt Injection Exploiting Technologies 0️⃣ Introduction 1️⃣ Wordpress 2️⃣ GraphQL API 3️⃣ IDOR Vulnerability Powered by GitBook On this page Copy On this page 👋 Welcome to Biscuit Security Biscuit Security is a security research and bug bounty hub by Raunak Gupta. Notes, writeups, tools and learning resources for mobile, web, API and thick-client security. About Raunak Gupta I&#x27;m Raunak Gupta, also known as Biscuit. I&#x27;m a security researcher and bug bounty hunter, and I run Biscuit Security. My main focus is mobile and thick-client security, along with web and API testing. I&#x27;ve reported enough valid bugs to cross 100+ Hall of Fame entries, and I teach what I learn on Udemy, YouTube and Medium. Find me online YouTube Website Twitter / X GitHub Medium LinkedIn Udemy Start here 🧾 Resume For Cyber Security Freshie 📗 Browser extension For Bug Bounty 📀 POC Videos YT Channel 👀 Hackers to Follow on Social Media 0️⃣ Index 0️⃣ Introduction Next Resume For Cyber Security Freshie Last updated 14 days ago About Raunak Gupta Find me online Start here

- *Disproof:* Redirect allowlist enforced, relative redirects only, user-supplied redirect parameters validated
- *Evidence:* high_confidence — [biscuitsecurity.gitbook.io](https://biscuitsecurity.gitbook.io/); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html); [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2)

**Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values**

HTTP header-based open redirects: (1) Location header: server reflects user input in Location header; (2) Refresh header: Refresh: 0; url=userInput; (3) X-Forwarded-Host/X-Original-URL used in redirect logic; (4) Referer-based redirects: redirect to Referer header value; (5) Custom headers: X-Redirect-Url, X-Forwarded-Url. These often occur in reverse proxy / load balancer configurations. Detection: test header injection in redirect logic, check Referer-based redirects, test X-Forwarded-Host poisoning. Tools: custom header testing, Burp Suite. Mitigation: Never use user-controlled headers for redirect destinations, validate Host header, use static redirect targets.

- *Disproof:* Never use user-controlled headers for redirect destinations, validate Host header, static redirect targets
- *Evidence:* high_confidence — [cve-2021-41773](local://cve-2021-41773); [header-redirect](local://header-redirect); [host-header-poisoning](local://host-header-poisoning)

**Header-based open redirects: Location, Refresh, and other HTTP response headers with user-controlled values**

HTTP header-based open redirects: (1) Location header: server reflects user input in Location header; (2) Refresh header: Refresh: 0; url=userInput; (3) X-Forwarded-Host/X-Original-URL used in redirect logic; (4) Referer-based redirects: redirect to Referer header value; (5) Custom headers: X-Redirect-Url, X-Forwarded-Url. These often occur in reverse proxy / load balancer configurations. Detection: test header injection in redirect logic, check Referer-based redirects, test X-Forwarded-Host poisoning. Tools: custom header testing, Burp Suite. Mitigation: Never use user-controlled headers for redirect destinations, validate Host header, use static redirect targets.

- *Disproof:* Never use user-controlled headers for redirect destinations, validate Host header, static redirect targets
- *Evidence:* high_confidence — [cve-2021-41773](local://cve-2021-41773); [header-redirect](local://header-redirect); [host-header-poisoning](local://host-header-poisoning)

**JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input**

Client-side open redirects via JavaScript DOM sinks: (1) location.href = userInput; (2) location.assign(userInput); (3) location.replace(userInput); (4) window.open(userInput); (5) document.location = userInput; (6) document.URL = userInput; (7) Meta refresh: <meta http-equiv='refresh' content='0;url=' + userInput>; (8) CSP report-uri redirect. These bypass server-side validation since redirect happens in browser. Detection: grep for location.href/assign/replace/window.open with user input, check meta refresh, CSP report-uri. Tools: static analysis (SAST), DOM XSS scanners, manual code review. Mitigation: Validate redirect target on client side too, use allowlist for JS redirects, avoid user input in navigation sinks, Content-Security-Policy frame-ancestors.

- *Disproof:* Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
- *Evidence:* high_confidence — [dom-xss-redirect](local://dom-xss-redirect); [google-csp-report](local://google-csp-report); [meta-refresh](local://meta-refresh)

**JavaScript-based open redirects: DOM sinks (location.href, location.assign, window.open) with user-controlled input**

Client-side open redirects via JavaScript DOM sinks: (1) location.href = userInput; (2) location.assign(userInput); (3) location.replace(userInput); (4) window.open(userInput); (5) document.location = userInput; (6) document.URL = userInput; (7) Meta refresh: <meta http-equiv='refresh' content='0;url=' + userInput>; (8) CSP report-uri redirect. These bypass server-side validation since redirect happens in browser. Detection: grep for location.href/assign/replace/window.open with user input, check meta refresh, CSP report-uri. Tools: static analysis (SAST), DOM XSS scanners, manual code review. Mitigation: Validate redirect target on client side too, use allowlist for JS redirects, avoid user input in navigation sinks, Content-Security-Policy frame-ancestors.

- *Disproof:* Client-side allowlist validation, no user input in navigation sinks, CSP frame-ancestors
- *Evidence:* high_confidence — [dom-xss-redirect](local://dom-xss-redirect); [google-csp-report](local://google-csp-report); [meta-refresh](local://meta-refresh)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
