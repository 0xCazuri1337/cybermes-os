<!-- GENERATED from db/wks.db — do not edit -->
# DNS Enumeration

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 21 items, 21 supported, 0 FP rules, 0 chains

DNS names hosts and services, so a zone disclosure enumerates the network without touching it.

**Aliases:** dns enumeration, zone transfer, axfr, dns zone, zone walking, ad integrated dns, srv record, dns records

## Technique

- **HTTP Probing: identify live web servers and applications on discovered hosts via HTTP/HTTPS requests**  
  `high_confidence` · score 0.909 · disproved by: Minimize response headers, consistent error responses, disable directory listing, WAF rate limiting
  sources: <local://http-probing-best-practices> · <local://projectdiscovery-httpx> · <local://tls-fingerprinting> · <local://vhost-enumeration> · <local://wappalyzer>
- **DNS hijacking (rogue DNS, cache poisoning, registrar compromise) redirects traffic to attacker infrastructure**  
  `high_confidence` · score 0.89 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://blog.talosintelligence.com/2019/04/seaturtle.html> · <https://dnsviz.net/> · <https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf> · <https://www.doxpara.com/> · <https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en> · <local://cisa-dns-hijacking> · <local://dnsviz> · <local://icann-dnssec-deployment> · <local://kaminsky-attack> · <local://talos-seaturtle>
- **Historical DNS and Web Archive Analysis: use Wayback Machine, CommonCrawl, and passive DNS for historical attack surface**  
  `high_confidence` · score 0.8815 · disproved by: Purge old versions, rotate secrets, monitor archives for leaks, request archive removal
  sources: <local://commoncrawl> · <local://gau> · <local://passive-dns> · <local://urlscan-io> · <local://wayback-cdx>
- **DNS subdomain brute force: dictionary attacks, permutation generation, wildcard detection**  
  `high_confidence` · score 0.8625 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed
  sources: <https://blog.assetnote.io/2021/01/13/dns-enumeration-techniques/> · <https://github.com/ProjectAnte/dnsgen> · <https://github.com/d3mondev/puredns> · <https://github.com/owasp-amass/amass> · <https://github.com/projectdiscovery/subfinder> · <https://github.com/subfinder/goaltdns> · <https://owasp.org/www-community/attacks/DNS_Zone_Transfer> · <https://projectdiscovery.io/blog/dns-enumeration-subdomain-takeover/> · <https://www.cloudflare.com/learning/dns/dns-records/>
- **Dangling DNS records (CNAME to expired cloud resources) enable subdomain takeover attacks**  
  `high_confidence` · score 0.8625 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers> · <https://hackerone.com/hacktivity?querystring=subdomain%20takeover> · <https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf> · <local://cisa-subdomain-takeover> · <local://hackerone-takeover> · <local://nuclei-takeover-templates> · <local://subjack-github> · <local://subzy-github>
- **DNS zone transfer (AXFR) enumeration: misconfigured authoritative nameservers leaking full zone data**  
  `high_confidence` · score 0.8625 · disproved by: AXFR restricted to authorized secondaries only, TSIG authentication enforced, split-horizon DNS implemented
  sources: <https://datatracker.ietf.org/doc/html/rfc5936> · <https://github.com/darkoperator/dnsrecon> · <https://github.com/fwaeytens/dnsenum> · <https://www.icann.org/resources/pages/dns-security-2012-02-25-en> · <https://www.man7.org/linux/man-pages/man1/dig.1.html>
- **Subdomain brute-forcing with wordlists and permutation reveals hidden attack surface**  
  `high_confidence` · score 0.8625 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://github.com/assetnote/commonspeak2-wordlists> · <https://github.com/d3mondev/puredns> · <https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS> · <https://github.com/owasp-amass/amass> · <https://github.com/projectdiscovery/subfinder> · <local://amass-github> · <local://assetnote-wordlists> · <local://owasp-dns-recon> · <local://portswigger-subdomain-enum> · <local://projectdiscovery-subdomain-guide> · <local://puredns-github> · <local://seclists-github> · <local://subfinder-github>
- **Subdomain enumeration via passive DNS, certificate transparency, search engines, and active brute force**  
  `high_confidence` · score 0.835 · disproved by: Monitor CT logs, restrict AXFR, DNSSEC, wildcard certificate management
  sources: <local://certificate-transparency> · <local://dns-zone-transfer> · <local://owasp-subdomain-enum> · <local://portswigger-subdomain-takeover> · <local://projectdiscovery-subfinder>
- **DNS zone transfer (AXFR) misconfiguration allows full domain enumeration including internal hosts**  
  `high_confidence` · score 0.835 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://csrc.nist.gov/publications/detail/sp/800-81-2/final> · <https://datatracker.ietf.org/doc/html/rfc5936> · <https://github.com/darkoperator/dnsrecon> · <https://github.com/fwaeytens/dnsenum> · <https://www.cisa.gov/sites/default/files/publications/dns-security_508.pdf> · <local://cisa-dns-security> · <local://dnsenum-github> · <local://dnsrecon-github> · <local://nist-sp800-81-2> · <local://rfc5936-axfr>
- **Domain Generation Algorithms (DGA) create algorithmic domains for resilient C2 - detection via ML/entropy analysis**  
  `high_confidence` · score 0.8265 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://arxiv.org/abs/1906.01432> · <https://github.com/corelight/zeek-dga> · <https://github.com/sergiosm/dga-domains> · <https://umbrella.cisco.com/blog/dga-detection> · <https://www.microsoft.com/en-us/security/blog/2017/03/27/necurs-dga/> · <local://cisco-umbrella-dga> · <local://dga-detection-survey> · <local://dga-domains-github> · <local://ms-necurs-dga> · <local://zeek-dga-github>
- **Passive DNS and historical DNS enumeration: Farsight, SecurityTrails, DNSDB, CIRCL, VirusTotal passive DNS**  
  `high_confidence` · score 0.8265 · disproved by: Own domain monitored in passive DNS, fast flux detection deployed
  sources: <https://github.com/owasp-amass/amass> · <https://securitytrails.com/> · <https://www.circl.lu/services/passive-dns/> · <https://www.farsightsecurity.com/solutions/dnsdb/> · <https://www.virustotal.com/gui/home/upload>
- **DNS tunneling exfiltrates data and establishes C2 channels via encoded DNS queries/responses**  
  `high_confidence` · score 0.8265 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://code.kryo.se/iodine/> · <https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html> · <https://github.com/iagox86/dnscat2> · <https://github.com/rbsec/dnsscan> · <https://www.cisa.gov/sites/default/files/publications/dns-tunneling_508.pdf> · <local://cisa-dns-tunneling> · <local://dnscat2-github> · <local://dnsscan-github> · <local://iodine-dns-tunnel> · <local://zeek-dns-analyzer>
- **Passive DNS analysis reveals historical resolutions, infrastructure relationships, and attack attribution**  
  `high_confidence` · score 0.8265 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://community.riskiq.com/passivetotal/> · <https://datatracker.ietf.org/doc/html/rfc7872> · <https://github.com/CIRCL/pdns> · <https://www.circl.lu/services/passive-dns/> · <https://www.farsightsecurity.com/solutions/dnsdb/> · <local://circl-passive-dns> · <local://farsight-dnsdb> · <local://pdns-github> · <local://rfc7872-passive-dns> · <local://riskiq-passivetotal>
- **SRV record enumeration reveals internal services (LDAP, Kerberos, SIP, XMPP, databases) for lateral movement**  
  `high_confidence` · score 0.8265 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://datatracker.ietf.org/doc/html/rfc2782> · <https://github.com/darkoperator/dnsrecon> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/dd197481(v=ws.11)> · <https://nmap.org/nsedoc/scripts/dns-srv-enum.html> · <https://www.isc.org/bind/> · <local://dnsrecon-github> · <local://ms-ad-srv> · <local://nmap-dns-srv-enum> · <local://rfc2782-srv> · <local://split-horizon-dns>
- **Certificate Transparency logs reveal all TLS certificates issued for a domain including subdomains**  
  `high_confidence` · score 0.799 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://crt.sh/> · <https://datatracker.ietf.org/doc/html/rfc6962> · <https://github.com/UnaPibaGeek/ctfr> · <https://sslmate.com/certspotter/> · <https://www.chromium.org/Home/chromium-security/certificate-transparency/ct-policy/> · <local://certspotter> · <local://crt-sh> · <local://ctfr-github> · <local://google-ct-policy> · <local://rfc6962-ct>
- **DNS enumeration via Certificate Transparency logs: subdomain discovery from CT logs, crt.sh, certspotter**  
  `high_confidence` · score 0.799 · disproved by: CT monitoring for own domains active, wildcard certs used judiciously
  sources: <https://crt.sh/> · <https://github.com/UnaPibaGeek/ctfr> · <https://github.com/owasp-amass/amass> · <https://github.com/projectdiscovery/subfinder> · <https://sslmate.com/certspotter/>
- **DNS Reconnaissance: enumerate DNS records, zone transfers, and DNS infrastructure for attack surface mapping**  
  `high_confidence` · score 0.799 · disproved by: Disable AXFR, DNSSEC signing, split-horizon DNS, rate limit recursive queries, monitor tunneling
  sources: <local://dnsrecon> · <local://dnssec> · <local://massdns> · <local://nsec-walking> · <local://zone-transfer>
- **DNS zone walking via NSEC/NSEC3: enumerating zones with DNSSEC through authenticated denial of existence**  
  `high_confidence` · score 0.799 · disproved by: NSEC3 with high iterations, salt rotation, opt-out for large zones, NSEC3 white lies deployed
  sources: <https://datatracker.ietf.org/doc/html/rfc4034> · <https://datatracker.ietf.org/doc/html/rfc4470> · <https://datatracker.ietf.org/doc/html/rfc5155> · <https://github.com/darkoperator/dnsrecon> · <https://github.com/gnod/nsec3walker>
- **NSEC/NSEC3 walking reveals all zone records in DNSSEC-signed zones through authenticated denial of existence**  
  `high_confidence` · score 0.799 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://github.com/darkoperator/dnsrecon> · <https://github.com/venlust/nsec3walker> · <https://tools.ietf.org/html/rfc5155> · <https://www.icann.org/en/system/files/files/dnssec-zone-enumeration-28feb14-en.pdf> · <https://www.nlnetlabs.nl/projects/ldns/> · <local://dnsrecon-github> · <local://icann-dnssec-enumeration> · <local://ldns-walk> · <local://nsec3walker-github> · <local://rfc5155-nsec3>
- **Email Enumeration: discover valid email addresses via OSINT, breaches, and SMTP verification**  
  `high_confidence` · score 0.799 · disproved by: Restrict VRFY/EXPN, DMARC quarantine/reject, limit public directories, monitor enumeration
  sources: <local://dmarc-policy> · <local://haveibeenpwned> · <local://hunter-io> · <local://smtp-vrfy> · <local://theharvester>
- **Fast flux DNS (rapidly changing A/NS records) hides malicious infrastructure behind rotating IPs**  
  `high_confidence` · score 0.799 · disproved by: Rate limiting active, DNS RRL enabled, wildcard minimized, split DNS deployed, zone transfers restricted to authorized secondaries
  sources: <https://datatracker.ietf.org/doc/html/rfc5507> · <https://github.com/zeek/zeek/tree/master/scripts/base/protocols/dns> · <https://www.circl.lu/services/passive-dns/> · <https://www.farsightsecurity.com/solutions/dnsdb/> · <https://www.microsoft.com/en-us/security/blog/2009/02/12/conficker-fast-flux/> · <local://circl-passive-dns> · <local://farsight-dnsdb> · <local://ms-conficker-fast-flux> · <local://rfc5507-fast-flux> · <local://zeek-fast-flux>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
