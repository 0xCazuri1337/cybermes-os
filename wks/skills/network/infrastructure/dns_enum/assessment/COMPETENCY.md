# Methodology — DNS Enumeration

> Derived from 21 verified items. Regenerate with `python -m wks.methodgen --class dns_enum --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** DNS names hosts and services, so a zone disclosure enumerates the network without touching it.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**HTTP Probing: identify live web servers and applications on discovered hosts via HTTP/HTTPS requests**

HTTP probing validates discovered hosts by making HTTP/HTTPS requests and analyzing responses. Techniques: (1) Basic connectivity: GET / with Host header, analyze status code, Server header, response size; (2) TLS probing: SNI, certificate extraction, ALPN, cipher suites; (3) Technology fingerprinting: Wappalyzer-style analysis of headers, HTML, JS, cookies; (4) Path discovery: common paths (/admin, /api, /health, /metrics, /.git, /robots.txt); (5) Virtual host enumeration: Host header brute force for vhosts; (6) Redirect analysis: follow redirects, detect open redirect, capture final destination; (7) HTTP/2/3 detection: ALPN negotiation, h2/h3 support. Tools: httpx, httprobe, h2check, curl, custom scripts. Mitigation: minimize response headers (ServerTokens Off), consistent error responses, disable directory listing, WAF rate limiting.

- *Disproof:* Minimize response headers, consistent error responses, disable directory listing, WAF rate limiting
- *Evidence:* high_confidence — [http-probing-best-practices](local://http-probing-best-practices); [projectdiscovery-httpx](local://projectdiscovery-httpx); [tls-fingerprinting](local://tls-fingerprinting)

**DNS hijacking (rogue DNS, cache poisoning, registrar compromise) redirects traffic to attacker infrastructure**

DNS hijacking redirects users to attacker-controlled servers: (1) Rogue DNS server - malware changes victim DNS settings to attacker NS, (2) Cache poisoning - inject false records into recursive resolver cache (Kaminsky attack, birthday paradox), (3) Registrar compromise - attacker gains control of domain registration, changes NS records, (4) BGP hijacking - reroute DNS traffic to attacker NS, (5) Home router DNS hijack - CSRF/default creds change router DNS. Detection: (1) Monitor DNS responses for unexpected IPs, (2) DNSSEC validation - detects cache poisoning, (3) Certificate Transparency - detects rogue certs for hijacked domains, (4) Registrar lock/monitoring - alerts on NS/WHOIS changes, (5) Multi-vantage DNS resolution - compare responses from different resolvers. Tools: (1) DNSViz - DNSSEC validation visualization, (2) dnsviz.net, (3) OpenDNS/Quad9/Cloudflare DNS for comparison, (4) Domain monitoring services (DomainTools, SecurityTrails). Mitigation: DNSSEC everywhere, registrar lock, multi-factor on registrar accounts, monitor NS/WHOIS changes, use multiple recursive resolvers for verification.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [blog.talosintelligence.com](https://blog.talosintelligence.com/2019/04/seaturtle.html); [cisa-dns-hijacking](local://cisa-dns-hijacking); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf)

**Historical DNS and Web Archive Analysis: use Wayback Machine, CommonCrawl, and passive DNS for historical attack surface**

Historical analysis reveals deprecated endpoints, old infrastructure, and leaked secrets. Techniques: (1) Wayback Machine: CDX API for URL snapshots, parameter extraction, directory structure; (2) CommonCrawl: petabyte-scale web crawl for historical content; (3) Passive DNS: SecurityTrails, Farsight DNSDB, CIRCL for historical DNS records; (4) Certificate transparency historical: all historical certificates for domain; (5) GitHub/GitLab history: deleted files, commit history, leaked keys; (6) Archive.today: on-demand snapshots; (7) URLScan.io: historical scans with DOM, network, screenshots; (8) AlienVault OTX: historical indicators, passive DNS; (9) Censys/Shodan historical: historical port scans, certificate history; (10) Netcraft: historical hosting, certificate, and OS data. Tools: waybackurls, gau, gauplus, httpx with CDX, cdx-toolkit. Mitigation: purge old versions, rotate secrets in history, monitor archives for leaks, request removal from archives.

- *Disproof:* Purge old versions, rotate secrets, monitor archives for leaks, request archive removal
- *Evidence:* high_confidence — [commoncrawl](local://commoncrawl); [gau](local://gau); [passive-dns](local://passive-dns)

**DNS subdomain brute force: dictionary attacks, permutation generation, wildcard detection**

DNS subdomain brute force chain: (1) Wordlist-based enumeration: common names (www, mail, api, dev, staging, admin), (2) Permutation generation: altdns, goaltdns, dnsgen for mutations, (3) Wildcard detection: filter false positives from catch-all A/* records, (4) Recursive bruteforce: found subdomains as new roots, (5) Tools: subfinder, amass, puredns, massdns, shuffledns, dnsgen, goaltdns, (6) Impact: Hidden service discovery, attack surface expansion, (7) Real-world: Standard recon step, thousands of subdomains found, (8) CVE: N/A (recon), (9) Prevention: Rate limiting, DNS response rate limiting (RRL), wildcard minimization, split DNS.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed
- *Evidence:* high_confidence — [blog.assetnote.io](https://blog.assetnote.io/2021/01/13/dns-enumeration-techniques/); [cloudflare.com](https://www.cloudflare.com/learning/dns/dns-records/); [github.com](https://github.com/projectdiscovery/subfinder)

**Dangling DNS records (CNAME to expired cloud resources) enable subdomain takeover attacks**

Subdomain takeover occurs when a DNS record points to a cloud resource that no longer exists: (1) CNAME to AWS S3 bucket that was deleted, (2) CNAME to GitHub Pages/Heroku/Azure/Firebase that was removed, (3) NS records delegating to expired domain, (4) A records pointing to released Elastic IPs. Attackers: (1) Enumerate all subdomains, (2) Check each for CNAME/NS/A records, (3) Verify target resource exists, (4) If not, claim the resource (create S3 bucket, GitHub Pages, etc.), (5) Serve malicious content on victim's subdomain. Tools: (1) subjack - automated takeover detection, (2) subzy - fast takeover verification, (3) nuclei - takeover templates, (4) takeover - Go tool for detection. Detection: Regular subdomain enumeration with takeover checking, monitor for new CNAME targets. Mitigation: Remove DNS records before deleting cloud resources, use infrastructure-as-code for DNS management, regular audits of DNS records.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [cisa-subdomain-takeover](local://cisa-subdomain-takeover); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf); [github.com](https://github.com/haccer/subjack)

**DNS zone transfer (AXFR) enumeration: misconfigured authoritative nameservers leaking full zone data**

DNS AXFR zone transfer chain: (1) Authoritative nameserver allows zone transfer to unauthorized clients, (2) AXFR request (opcode=AXFR) returns all DNS records in zone, (3) Reveals: subdomains, internal hosts, mail servers, IP ranges, TXT records, SPF/DKIM, (4) Tools: dig axfr @ns.target.com target.com, dnsrecon, dnsenum, fierce, (5) Impact: Full network map, internal infrastructure exposure, reconnaissance, (6) Real-world: Common misconfiguration in legacy DNS, (7) CVE: N/A (config), (8) Prevention: Restrict AXFR to authorized secondaries (allow-transfer), TSIG authentication, split-horizon DNS.

- *Disproof:* AXFR restricted to authorized secondaries only, TSIG authentication enforced, split-horizon DNS implemented
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc5936); [github.com](https://github.com/darkoperator/dnsrecon); [icann.org](https://www.icann.org/resources/pages/dns-security-2012-02-25-en)

**Subdomain brute-forcing with wordlists and permutation reveals hidden attack surface**

Subdomain enumeration via brute-forcing: (1) Dictionary attacks using wordlists (SecLists, assetnote, jhaddix), (2) Permutation attacks (adding prefixes/suffixes: dev-, staging-, admin-, api-), (3) DNS wildcard detection to filter false positives, (4) Recursive enumeration on discovered subdomains. Tools: (1) subfinder - passive sources (certificate transparency, search engines, APIs), (2) amass - active/passive with graph analysis, (3) puredns - mass DNS resolution with wildcard filtering, (4) dnsgen - permutation generation, (5) shuffledns - fast DNS resolver. Workflow: subfinder -> puredns (resolve) -> dnsgen (permute) -> puredns (resolve) -> httpx (probe). Detection: Monitor certificate transparency logs, DNS query logs for unusual patterns. Mitigation: Use random subdomain names, avoid predictable patterns, monitor CT logs for certificates issued to your domains.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [amass-github](local://amass-github); [assetnote-wordlists](local://assetnote-wordlists); [github.com](https://github.com/projectdiscovery/subfinder)

**Subdomain enumeration via passive DNS, certificate transparency, search engines, and active brute force**

Subdomain enumeration discovers subdomains for a target domain to expand attack surface. Passive techniques: (1) Certificate Transparency logs (crt.sh, certspotter); (2) Passive DNS (SecurityTrails, DNSDB, CIRCL); (3) Search engines (site:target.com, site:*.target.com); (4) Threat intelligence platforms (VirusTotal, AlienVault OTX); (5) DNS zone transfer attempts (AXFR); (6) SPF/DMARC record parsing. Active techniques: (1) DNS brute force with wordlists (subfinder, dnsx, massdns); (2) Permutation generation (altdns, goaltdns); (3) Recursive enumeration (discover subdomains of subdomains); (4) HTTP probing for live hosts (httpx); (5) Virtual host enumeration (ffuf, gobuster). Tools: subfinder, amass, dnsx, massdns, httpx, crt.sh API, certspotter. Mitigation: Monitor CT logs for unauthorized certificates, restrict zone transfers, use wildcard certificates carefully, DNSSEC.

- *Disproof:* Monitor CT logs, restrict AXFR, DNSSEC, wildcard certificate management
- *Evidence:* high_confidence — [certificate-transparency](local://certificate-transparency); [dns-zone-transfer](local://dns-zone-transfer); [owasp-subdomain-enum](local://owasp-subdomain-enum)

**DNS zone transfer (AXFR) misconfiguration allows full domain enumeration including internal hosts**

DNS zone transfer (AXFR) is a mechanism for replicating DNS zones between servers. When misconfigured to allow transfers to unauthorized parties, it leaks the entire DNS zone including: (1) All A, AAAA, CNAME, MX, NS, TXT records, (2) Internal hostnames (dev, staging, admin, vpn, git, jenkins), (3) Service records revealing infrastructure, (4) SPF/DKIM/DMARC records for email analysis. Attackers: (1) Identify authoritative NS via 'dig NS target.com', (2) Attempt AXFR from each NS: 'dig AXFR @ns1.target.com target.com', (3) If successful, enumerate all records for attack surface mapping. Tools: dig, dnsenum, dnsrecon, fierce, axfr. Detection: Regular AXFR testing, monitoring for unauthorized zone transfers. Mitigation: Restrict AXFR to authorized secondary NS only (allow-transfer { trusted-ips; }), use TSIG for authenticated transfers, split-horizon DNS for internal/external separation.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [cisa-dns-security](local://cisa-dns-security); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/dns-security_508.pdf); [csrc.nist.gov](https://csrc.nist.gov/publications/detail/sp/800-81-2/final)

**Domain Generation Algorithms (DGA) create algorithmic domains for resilient C2 - detection via ML/entropy analysis**

DGAs generate large numbers of pseudo-random domain names for C2 resilience: (1) Time-based DGAs - seed with current date/time, (2) Seed-based - static seed + counter, (3) Wordlist-based - combine dictionary words. Characteristics: (1) High entropy domain names (random characters), (2) Long domain labels (> 15 chars), (3) Unusual TLD usage (.xyz, .top, .cf, .tk), (4) High NXDOMAIN rate (most generated domains unregistered), (5) Bursty registration patterns. Detection: (1) Shannon entropy of domain labels, (2) N-gram analysis (DGAs lack natural language patterns), (3) ML classifiers (LSTM, CNN, Random Forest on domain features), (4) NXDOMAIN monitoring - high failure rate indicates DGA, (5) Passive DNS correlation - newly seen domains with similar patterns. Tools: (1) dga-detection - ML-based detector, (2) zeek-dga - Zeek DGA detection scripts, (3) commercial (Cisco Umbrella, Infoblox, Palo Alto). Mitigation: Sinkhole known DGA domains, block algorithmic TLDs, DNS firewall with ML detection, monitor for high NXDOMAIN rates from endpoints.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [arxiv.org](https://arxiv.org/abs/1906.01432); [cisco-umbrella-dga](local://cisco-umbrella-dga); [dga-detection-survey](local://dga-detection-survey)

**Passive DNS and historical DNS enumeration: Farsight, SecurityTrails, DNSDB, CIRCL, VirusTotal passive DNS**

Passive DNS enumeration chain: (1) Passive DNS sensors collect DNS responses globally, (2) Historical records: A, AAAA, CNAME, MX, NS, TXT over time, (3) Sources: Farsight DNSDB, SecurityTrails, CIRCL, VirusTotal, AlienVault, (4) Tools: amass (passive), subfinder (passive), dnsdbq, pdns, (5) Impact: Historical subdomains, deleted records, infrastructure changes, malware C2, (6) Real-world: Threat intelligence, incident response, attack surface mapping, (7) CVE: N/A (historical data), (8) Prevention: None (collected data), monitor own domain in passive DNS, fast flux detection.

- *Disproof:* Own domain monitored in passive DNS, fast flux detection deployed
- *Evidence:* high_confidence — [circl.lu](https://www.circl.lu/services/passive-dns/); [farsightsecurity.com](https://www.farsightsecurity.com/solutions/dnsdb/); [github.com](https://github.com/owasp-amass/amass)

**DNS tunneling exfiltrates data and establishes C2 channels via encoded DNS queries/responses**

DNS tunneling encodes data in DNS queries (subdomains) and responses (TXT/NULL/CNAME records): (1) Data exfiltration - encode stolen data in subdomain labels (base32, base64, custom), (2) C2 communication - commands in TXT responses, heartbeat via periodic queries, (3) Bypass firewalls - DNS usually allowed outbound. Attackers: (1) Register domain, set up authoritative NS, (2) Encode data in subdomains: data.chunk1.chunk2.attacker.com, (3) NS responds with commands in TXT records. Detection: (1) High entropy subdomains (Shannon entropy > 3.5), (2) Long subdomains (> 52 chars), (3) High query volume to single domain, (4) Unusual record types (TXT, NULL, CNAME for A queries), (5) Low TTL values. Tools: dnstop, dnscap, Packetbeat, Zeek DNS analyzer, commercial (Infoblox, Cisco Umbrella). Mitigation: DNS firewall (RPZ), query rate limiting, block known tunneling domains, monitor entropy/length anomalies.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [cisa-dns-tunneling](local://cisa-dns-tunneling); [cisa.gov](https://www.cisa.gov/sites/default/files/publications/dns-tunneling_508.pdf); [code.kryo.se](https://code.kryo.se/iodine/)

**Passive DNS analysis reveals historical resolutions, infrastructure relationships, and attack attribution**

Passive DNS collects DNS responses from recursive resolvers (ISP, enterprise) to build historical database: (1) Historical A/AAAA records - track IP changes over time, (2) CNAME chains - reveal infrastructure relationships, (3) NS records - identify hosting providers, name server changes, (4) MX records - email infrastructure mapping. Use cases: (1) Threat hunting - find domains resolving to malicious IPs, (2) Infrastructure mapping - cluster domains by shared IPs/NS, (3) Attribution - link campaigns via shared infrastructure, (4) Domain age/reputation - newly registered vs established. Sources: (1) Farsight DNSDB (commercial), (2) CIRCL Passive DNS (free API), (3) RiskIQ PassiveTotal, (4) VirusTotal Passive DNS, (5) SecurityTrails, (6) Hybrid Analysis. Tools: pdns (CLI for CIRCL), dnsdbq (Farsight), passive_total (RiskIQ). Workflow: Seed domain -> passive DNS -> pivot on IPs/NS -> cluster related domains -> enrich with WHOIS/SSL.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [circl-passive-dns](local://circl-passive-dns); [circl.lu](https://www.circl.lu/services/passive-dns/); [community.riskiq.com](https://community.riskiq.com/passivetotal/)

**SRV record enumeration reveals internal services (LDAP, Kerberos, SIP, XMPP, databases) for lateral movement**

DNS SRV records (_service._proto.domain) publish service endpoints for automatic discovery. Common SRV records attackers target: (1) _ldap._tcp - Active Directory domain controllers, (2) _kerberos._tcp - Kerberos KDCs, (3) _kpasswd._tcp - Kerberos password change, (4) _sip._tcp - SIP servers for VoIP, (5) _xmpp-client._tcp - XMPP/Jabber, (6) _autodiscover._tcp - Exchange autodiscover, (7) _minecraft._tcp - game servers, (8) Database SRV records (MongoDB, Redis, PostgreSQL). Attackers: (1) Query SRV records for target domain, (2) Identify internal service endpoints, (3) Target services for enumeration/exploitation. Tools: dig SRV, dnsrecon SRV enumeration, nmap --script dns-srv-enum. Detection: Monitor for excessive SRV queries, restrict SRV records to internal DNS views (split-horizon). Mitigation: Use split-horizon DNS - only publish SRV records internally, not in public DNS.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc2782); [dnsrecon-github](local://dnsrecon-github); [github.com](https://github.com/darkoperator/dnsrecon)

**Certificate Transparency logs reveal all TLS certificates issued for a domain including subdomains**

Certificate Transparency (CT) logs provide a public audit trail of all publicly trusted TLS certificates. Attackers use CT logs for: (1) Subdomain discovery - all subdomains with public TLS certs appear in logs, (2) Historical enumeration - find expired/old subdomains, (3) Certificate analysis - identify wildcard certs, SANs, issuers, (4) Monitoring - detect unauthorized cert issuance. Tools: (1) crt.sh - web interface and API, (2) certspotter - API and CLI, (3) ctfr - Python CT log scraper, (4) subfinder - includes CT sources, (5) amass - CT log integration. Query examples: 'curl https://crt.sh/?q=%25.target.com&output=json', 'certspotter --domain target.com'. Detection: Monitor CT logs for your domains using tools like CertSpotter monitoring, Facebook CT monitor. Mitigation: Use DNS-01 challenge for internal domains (no CT logging), monitor CT logs for your domains, use short-lived certificates.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [certspotter](local://certspotter); [chromium.org](https://www.chromium.org/Home/chromium-security/certificate-transparency/ct-policy/); [crt-sh](local://crt-sh)

**DNS enumeration via Certificate Transparency logs: subdomain discovery from CT logs, crt.sh, certspotter**

Certificate Transparency enumeration chain: (1) All public TLS certificates logged to CT logs, (2) CT logs contain subdomains in SAN (Subject Alternative Name), (3) Query crt.sh, certspotter, Google CT, Facebook CT, (4) Tools: subfinder (CT sources), amass (CT), certspotter, ctfr, (5) Impact: Historical subdomain discovery, expired certs reveal old infrastructure, (6) Real-world: Standard passive recon, finds subdomains not in DNS, (7) CVE: N/A (public data), (8) Prevention: None (public logs), monitor CT for own domains, use wildcard certs judiciously.

- *Disproof:* CT monitoring for own domains active, wildcard certs used judiciously
- *Evidence:* high_confidence — [crt.sh](https://crt.sh/); [github.com](https://github.com/projectdiscovery/subfinder); [sslmate.com](https://sslmate.com/certspotter/)

**DNS Reconnaissance: enumerate DNS records, zone transfers, and DNS infrastructure for attack surface mapping**

DNS reconnaissance maps DNS infrastructure and records. Techniques: (1) Record enumeration: A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, CAA, DNSKEY; (2) Zone transfer (AXFR/IXFR): attempt full zone download from authoritative NS; (3) Subdomain brute force: wordlist + permutation; (4) Reverse DNS: PTR records for IP ranges; (5) DNSSEC analysis: DS, DNSKEY, RRSIG, NSEC/NSEC3 walking; (6) Delegation tracing: follow NS chain from root; (7) Wildcard detection: NXDOMAIN vs synthesis; (8) Cache snooping: timing attacks on recursive resolvers; (9) DNS tunneling detection: high entropy subdomains, TXT record abuse; (10) Fast flux detection: rapidly changing A records. Tools: dnsrecon, dnsenum, fierce, dig, drill, massdns, dnsx. Mitigation: disable AXFR, DNSSEC signing, split-horizon DNS, rate limit recursive queries, monitor for tunneling.

- *Disproof:* Disable AXFR, DNSSEC signing, split-horizon DNS, rate limit recursive queries, monitor tunneling
- *Evidence:* high_confidence — [dnsrecon](local://dnsrecon); [dnssec](local://dnssec); [massdns](local://massdns)

**DNS zone walking via NSEC/NSEC3: enumerating zones with DNSSEC through authenticated denial of existence**

DNS zone walking NSEC/NSEC3 chain: (1) DNSSEC uses NSEC/NSEC3 for authenticated denial of existence, (2) NSEC: returns next secure name in zone, allowing full zone walk, (3) NSEC3: hashed names with salt, prevents trivial walk but offline enumeration possible, (4) NSEC3PARAM reveals salt, iterations, algorithm, (5) Tools: nsec3walker, dnsrecon, ldns-walk, (6) Impact: Zone enumeration despite DNSSEC, subdomain discovery, (7) Real-world: NSEC zones fully walkable, NSEC3 with weak salt crackable, (8) CVE: N/A (protocol design), (9) Prevention: Use NSEC3 with high iterations, salt rotation, opt-out for large zones, NSEC3 white lies.

- *Disproof:* NSEC3 with high iterations, salt rotation, opt-out for large zones, NSEC3 white lies deployed
- *Evidence:* high_confidence — [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc4034); [github.com](https://github.com/darkoperator/dnsrecon)

**NSEC/NSEC3 walking reveals all zone records in DNSSEC-signed zones through authenticated denial of existence**

DNSSEC uses NSEC/NSEC3 records for authenticated denial of existence. These can be walked to enumerate all records: (1) NSEC walking - NSEC records form a chain linking all zone names in canonical order. Query any name, get NSEC showing next name. Iterate to enumerate entire zone. (2) NSEC3 walking - NSEC3 uses hashed names with salt. Requires offline dictionary attack on hashes or zone walking via NSEC3PARAM. Tools: (1) nsec3walker - automated NSEC3 walking, (2) dnsrecon - NSEC/NSEC3 enumeration, (3) ldns-walk - LDNS zone walking tool. Attack: Start with known name, query for NSEC/NSEC3, extract next name/hash, repeat until full zone enumerated. NSEC3 with opt-out still leaks delegation information. Mitigation: Use NSEC3 with appropriate salt/iterations, enable opt-out for large zones, consider NSEC3 narrow pattern, monitor for excessive NSEC/NSEC3 queries.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [dnsrecon-github](local://dnsrecon-github); [github.com](https://github.com/darkoperator/dnsrecon); [icann-dnssec-enumeration](local://icann-dnssec-enumeration)

**Email Enumeration: discover valid email addresses via OSINT, breaches, and SMTP verification**

Email enumeration builds target lists for phishing, credential stuffing, and social engineering. Techniques: (1) OSINT: search engines (site:linkedin.com "@target.com"), GitHub commits, public docs; (2) Breach databases: HaveIBeenPwned, DeHashed, Intelligence X for leaked credentials; (3) Permutation generation: first.last@, flast@, firstl@ patterns from known names; (4) SMTP verification: VRFY, EXPN, RCPT TO (if enabled), catch-all detection; (5) Social media: LinkedIn Sales Navigator, Hunter.io, RocketReach, Clearbit; (6) Certificate transparency: email in certificate SAN/Subject; (7) DNS: SPF/DMARC records reveal authorized senders. Tools: hunter.io, theharvester, emailharvester, simplyemail, holehe. Mitigation: restrict VRFY/EXPN, catch-all handling, DMARC quarantine/reject, limit public employee directories, monitor for enumeration.

- *Disproof:* Restrict VRFY/EXPN, DMARC quarantine/reject, limit public directories, monitor enumeration
- *Evidence:* high_confidence — [dmarc-policy](local://dmarc-policy); [haveibeenpwned](local://haveibeenpwned); [hunter-io](local://hunter-io)

**Fast flux DNS (rapidly changing A/NS records) hides malicious infrastructure behind rotating IPs**

Fast flux is a DNS technique used by botnets to hide C2 servers: (1) Single flux - rapidly changing A records for a domain (TTL 0-300s), rotating through compromised hosts, (2) Double flux - also rotates NS records, adding another layer of indirection, (3) Domain flux - generates algorithmic domain names (DGA) for C2. Characteristics: (1) Very low TTL (often 0 or < 300s), (2) Many A records returning different IPs per query, (3) IPs geographically distributed, often residential, (4) NS records may also rotate (double flux). Detection: (1) Monitor TTL values - legitimate services rarely use TTL < 300, (2) Track IP count per domain - flux domains have 10-100+ IPs, (3) IP reputation - flux IPs often residential, compromised, (4) NS record changes - double flux shows NS rotation. Tools: passive DNS (Farsight, CIRCL, RiskIQ), Zeek, custom monitoring. Mitigation: DNS firewall blocking known flux domains, sinkhole DGA domains, monitor for low TTL + high IP count patterns.

- *Disproof:* Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
- *Evidence:* high_confidence — [circl-passive-dns](local://circl-passive-dns); [circl.lu](https://www.circl.lu/services/passive-dns/); [datatracker.ietf.org](https://datatracker.ietf.org/doc/html/rfc5507)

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
