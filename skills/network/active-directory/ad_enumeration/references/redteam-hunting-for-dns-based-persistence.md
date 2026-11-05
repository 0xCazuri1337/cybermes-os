---
name: hunting-for-dns-based-persistence
description: Hunts for DNS-based persistence mechanisms such as DNS hijacking, dangling CNAME records enabling subdomain takeover, wildcard DNS abuse, unauthorized zone or NS delegation changes, DNS tunneling, DDNS abuse, and host-file/registry DNS overrides, using passive DNS history (SecurityTrails API), Route53/Azure DNS/Cloudflare audit logs, Windows DNS logging, and zone transfer analysis. Use when investigating suspected DNS hijacking or subdomain takeover, or when threat hunting for DNS record tampering that persists across credential rotations and endpoint reimaging.
domain: cybersecurity
subdomain: threat-hunting
tags:
- dns
- persistence
- threat-hunting
- passive-dns
- dns-hijacking
- subdomain-takeover
- dns-tunneling
- ddns
- hosts-file
- securitytrails
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1584.001
- T1583.002
- T1572
- T1552.004
---

# Hunting for DNS-based Persistence

## Overview

Attackers establish DNS-based persistence by hijacking DNS records, creating unauthorized subdomains, abusing wildcard DNS entries, modifying NS delegations, tunneling data over DNS, abusing dynamic DNS (DDNS) providers, or overriding host resolution via the hosts file or registry TCP/IP parameters. These techniques survive credential rotations, endpoint reimaging, and traditional remediation because the DNS layer persists independently of compromised hosts. Detection requires passive DNS historical analysis, zone file auditing, cloud DNS audit logs, Windows DNS server auditing, and endpoint artifact inspection.

This skill covers hunting methodologies using SecurityTrails passive DNS API, DNS audit logs from Route53/Azure DNS/Cloudflare, Windows DNS Server audit and analytic logs, sysmon event 22, and zone transfer analysis.

## When to Use

- When investigating security incidents that require hunting for DNS-based persistence.
- When building detection rules or threat hunting queries for DNS tampering, DNS tunneling, DDNS abuse, or host-file/registry DNS overrides.
- When SOC analysts need structured procedures for this analysis type.
- When validating security monitoring coverage for related attack techniques (DNS hijacking, subdomain takeover, DNS tunneling, DDNS abuse, hosts-file override).

## Prerequisites

- SecurityTrails API key (free tier provides 50 queries/month) or alternative passive DNS service (e.g., Farsight DNSDB).
- Cloud DNS provider audit logging enabled: AWS CloudTrail for Route53, Azure Activity Log for Azure DNS, Cloudflare Audit Logs.
- Access to DNS provider query/answer logs: Route53 Resolver query logs, Cloudflare DNS logs.
- Windows DNS Server audit and analytic logs enabled (`Applications and Services Logs > Microsoft > Windows > DNS-Server`).
- Sysmon Event ID 22 (DNS Query) and Event IDs 12/13/14 (registry) for endpoint telemetry.
- Read access to `C:\Windows\System32\drivers\etc\hosts` and the registry key `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` (DataBasePath, NameServer, SearchList).
- Zeek `dns.log` (or equivalent DNS log source) for DNS tunneling and exfiltration analysis.
- Python 3.9+ with `requests` library for automated walks.
- Historical DNS baseline for comparison.

## Signals

### DNS Record Modifications (hijacking / dangling CNAME / wildcard / NS / MX / TXT)

- A/AAAA record changes to IPs outside the authorized baseline or pointing to recently registered / malicious infrastructure.
- CNAME records pointing to decommissioned services (S3 buckets, GitHub Pages repositories, Azure Web Apps, Heroku apps, CloudFront distributions) — subdomain takeover candidates.
- Wildcard (`*`) records resolving random subdomains to unexpected IPs.
- NS delegation changes to unauthorized nameservers (non-provider, non-administrative).
- MX record changes redirecting email to attacker-controlled MX hosts.
- TXT record changes containing encoded payloads or unusual values.

### DNS Tunneling (exfiltration / C2 over DNS)

- Long subdomain labels (typically > 30–50 characters) encoding data.
- High Shannon entropy subdomain strings (typically > 3.5–4.0) with high consonant/digit ratios (Base32/Base64).
- Sustained, high-volume queries to a single apex domain from one host (hundreds to thousands per hour).
- Unusual record types at volume — sustained TXT, NULL, or CNAME queries (A/AAAA are normal; TXT/NULL are uncommon).
- High NXDOMAIN rate (> 30%) coupled with repeated failed lookups typical of DGA.
- Query timing that forms a beaconing pattern (sub-second to minute-scale intervals).

### Host File / Registry DNS Override (persistence that bypasses DNS)

- Uncommented, non-default entries in `C:\Windows\System32\drivers\etc\hosts` (especially redirects of security, update, authentication, or finance domains to unexpected IPs).
- `DataBasePath` registry value under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` pointing to a relocated hosts file (canonical file may be clean while a hidden file drives redirection).
- `NameServer` value under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` changed to unexpected IPs (rogue DNS servers, third-party resolver, DoH-to-plaintext tunnel).
- `SearchList` under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` modified to search attacker-controlled suffixes.
- DNS client service disabled or pointing to an unexpected resolver; DoH (dns.google, mozilla.cloudflare-dns.com) queries bypassing the site resolver.

### Dynamic DNS (DDNS) Abuse

- Queries to domains registered under known DDNS/tunneling provider TLDs: `no-ip.com`, `no-ip.org`, `ddns.net`, `hopto.org`, `zapto.org`, `duckdns.org`, `dyndns.org`, `afraid.org`, `ngrok.io`, `trycloudflare.com`, `loca.lt`, `portmap.io`, `3utilities.com`, `bounceme.net`, `redirectme.net`.
- Domains that change resolved IPs frequently (high IP churn over short windows) — a hallmark of DDNS.
- High query volume to a single DDNS hostname from a single internal source IP.
- Multiple hosts on a flat network resolving to different, frequently-rotating IPs (DDNS used for botnet C2).

## Techniques

### 1. DNS Hijacking (A/AAAA, MX, NS, TXT record tampering)

Attackers modify DNS records to redirect traffic or email to attacker-controlled infrastructure. Because DNS changes persist independently of hosts, this survives credential rotation and reimaging.

**Hunting steps:**
1. Export the authorized zone baseline (all A, AAAA, CNAME, MX, NS, TXT records).
2. Use passive DNS (SecurityTrails, Farsight DNSDB) to retrieve historical record values and identify changes.
3. Compare current records to the baseline; flag unauthorized changes, new records, and CNAMEs to decommissioned services.
4. Query the authoritative nameserver directly for the records in question and confirm ownership.

**Key artifacts:**
- `dig A example.com +short` — current A record.
- `dig ANY example.com +noall +answer` — all record types.
- `dig NS example.com +trace` — NS delegation chain.
- `dig AXFR example.com @ns1.example.com` — zone transfer (authorized testing only; restricted to secondary IPs).

### 2. Dangling CNAMEs / Subdomain Takeover

A CNAME pointing to a cloud service (S3, GitHub Pages, Azure Web Apps, Heroku, CloudFront, Shopify) that no longer has a corresponding resource. An attacker who claims that resource gains a valid TLS certificate and can serve content on your subdomain.

**Hunting steps:**
1. Enumerate subdomains via passive DNS or active enumeration.
2. Resolve each CNAME and check whether the target service has a live resource (try creating a matching bucket/repo/distribution to confirm takeover; for testing, verify with dig + short).
3. Prioritize dangling CNAMEs pointing to security, update, or authentication infrastructure.

**Known takeover services:** AWS S3 (`*.s3.amazonaws.com`), GitHub Pages (`*.github.io`), Azure Web Apps (`*.azurewebsites.net`), Heroku (`*.herokuapp.com`), CloudFront (`*.cloudfront.net`), Shopify (`*.myshopify.com`), Pantheon (`*.pantheonsite.io`), ReadMe (`*.readme.io`), Surge (`*.surge.sh`), Unbounce (`*.unbouncepages.com`), WordPress (`*.wordpress.com`).

### 3. Wildcard DNS Abuse

A wildcard (`*`) record resolves **every** subdomain not explicitly defined. Attackers abuse this to catch-all subdomains for C2 or phishing.

**Hunting steps:**
1. Resolve a random, unregistered subdomain (e.g., `randomtestxyz123.example.com`) and check the response IP.
2. If it resolves to a live IP (not NXDOMAIN), a wildcard exists; test whether the IP is malicious, newly registered, or part of a known botnet.
3. Check the zone file for a wildcard record (`* IN A`).

### 4. NS Delegation Hijacking

Attackers change the NS records for a zone to point to attacker-controlled nameservers, giving them full control over the authoritative answer.

**Hunting steps:**
1. Compare current NS records against the registrar NS and known provider nameservers (AWS Route53, Azure DNS, Cloudflare, Google, NS1).
2. Look for NS records pointing to unrecognized servers, or to nameservers registered recently.
3. Verify the registrar lock status and confirm no unauthorized transfer requests were made.

### 5. DNS Tunneling (exfiltration / C2)

Attackers encode data in DNS query subdomains and use a DNS server they control as the receiver.

**Hunting steps:**
1. On the DNS server or with Zeek `dns.log`, extract the FQDN of every query.
2. Compute Shannon entropy per subdomain label; flag labels > 30 characters with entropy > 3.5.
3. Flag queries where the total FQDN length exceeds 50–100 characters, or where the number of unique subdomain labels per apex exceeds 50 in a window.
4. Flag high volumes of TXT/NULL record types (tunnel tools use TXT responses with maximum payload size).
5. Flag high NXDOMAIN rates per client.
6. Cross-reference queried domains against known tool signatures (iodine, dnscat2, dns2tcp, tunneling frameworks).
7. Query passive DNS for the domain's registration date, nameserver, and historical resolution patterns.

### 6. Dynamic DNS (DDNS) Abuse

Attackers use free/paid DDNS services to point a hostname at a frequently-changing residential ISP IP, evading firewall allow-lists and deny-lists.

**Hunting steps:**
1. Maintain a blocklist of DDNS/tunneling provider domains and their IP ranges.
2. Search DNS query logs for queries to those domains (or that resolve through those providers' nameservers).
3. Flag high query volume to a DDNS hostname from a single internal source IP.
4. Flag domains that change IPs frequently (compare A records over time).
5. Investigate traffic direction and ports: DDNS C2 typically uses non-standard ports or high-volume HTTPS/TLS.

### 7. Hosts File / Registry DNS Override

Malware or an attacker modifies the hosts file or registry TCP/IP parameters so that resolution bypasses (or is hijacked by) the legitimate DNS chain.

**Hunting steps:**
1. Read the hosts file; flag any uncommented entry that maps a known security, update, authentication, or finance domain to an unexpected IP.
2. Read the `DataBasePath` registry value; flag any value that points to a location other than `C:\Windows\System32\drivers\etc`.
3. Read the `NameServer` and `SearchList` values; flag unexpected IPs and non-default suffix lists.
4. Correlate with Sysmon Event IDs 12/13/14 (registry modification) and Event 22 (DNS query) to confirm the change preceded or coincided with redirection.
5. Verify whether a relocated hosts file exists at the path in `DataBasePath` even if the canonical file is clean.

### 8. Zone Transfer / Dynamic Update Abuse (internal DNS)

Unrestricted AXFR/IXFR transfers leak the entire internal zone to unauthorized servers. Unauthorized dynamic updates let a third party register host records.

**Hunting steps:**
1. Monitor DNS Server Analytic logs for AXFR/IXFR requests from unexpected source IPs (allowed secondaries only).
2. Monitor dynamic-update events from hosts that are not the record's owner.
3. Lock zone transfers to authorized secondary IP lists.

## Validation

- **Passive DNS corroboration:** Cross-reference a change against Farsight DNSDB or a second passive DNS source to confirm the change is not an API artifact or a transient response.
- **Threat intelligence correlation:** Check resolution targets and requested domains against ISAC feeds, MISP, abuse.ch, and vendor threat intel.
- **Cloud audit log correlation:** Confirm Route53 AZChanges / Azure Activity Log / Cloudflare audit log entries match the suspected DNS change (recorder/actor, timestamp, old/new values).
- **Endpoint verification:** On the affected host, run `ipconfig /all` (check DNS servers), `ipconfig /displaydns` (check cache), and read `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` (check NameServer, DataBasePath, SearchList) to confirm whether the DNS chain was redirected locally.
- **DNSSEC validation:** Verify DNSSEC signatures (`dig DNSKEY`, `dig RRSIG`) to confirm the zone is validly signed and the answer chain is trustworthy.
- **Zone file comparison:** Re-download the zone file from the authoritative server and diff against the documented baseline; flag serial increments out of order.
- **Reimage check:** Re-image a host with a known-clean baseline and repeat the hunt to confirm the finding was not a local artifact.

## FP Rules

- **Legitimate DDNS:** Internal devices or remote workers using DDNS for legitimate purposes (remote access, labs, IoT). Suppress hosts that are known-good; validate the IP is the device's true public IP before flagging.
- **Cloud provider internal queries:** Zone transfers and query logs from authorized secondary nameservers, health-check IP addresses, and CloudFront/Cloudflare edge resolvers are legitimate. Allowlist known providers and health-check ranges.
- **Enterprise DoH/DoT:** Corporate browsers and security tools using DoH to approved resolvers is normal; only flag DoH endpoints that are not site-approved.
- **Legitimate hosts file entries:** Test, lab, and development entries (e.g., `127.0.0.1 localhost`), sanctioned load balancer overrides, and internal documentation redirects. Whitelist documented entries in a change log.
- **Wildcard DNS legitimate use:** Mail forwarding, load-balancing, and vendor catch-all records are common. Verify the wildcard target IP is within the vendor's documented range before treating it as malicious.
- **Zone transfer from authorized secondaries:** Allowable by design. Restrict AXFR to known secondary IP lists and compare against the analytic log.
- **Dynamic updates from self-owned hosts:** Legitimate DHCP self-registration comes from the requesting host itself. Flag dynamic updates sourced from a different host than the record owner.
- **High query volume threshold:** Set a per-source-IP, per-domain window (e.g., > 100 unique subdomain requests per hour) rather than a single-query threshold to reduce noise.

## Edge Cases

- **DNSSEC-signed zones:** Zone transfers include RRSIG/NSEC/DNSKEY records; a DNSSEC-valid transfer is not itself malicious. Mask or allowlist these record types during diffing.
- **Split-horizon / internal DNS:** Internal zones differ from public zones; a subdomain that is internal-only may be NXDOMAIN publicly. Validate your query source and compare against the internal zone, not the public one.
- **DNS-over-HTTPS (DoH):** Corporate DoH proxies may encrypt query content; rely on SNI (where visible), upstream DNS logs, or explicit DoH allow-list for classification.
- **High-availability / multi-region DNS:** Records may intentionally differ across regions (geo-DNS, latency-based routing); validate the region and routing policy before flagging a record change.
- **Mobile and guest networks:** Personal DNS resolvers (Cloudflare 1.1.1.1, Google 8.8.8.8, nextDNS) are common on BYOD; these may mask malicious DNS but can also be used to evade detection — treat as a risk signal, not a finding.
- **Legacy Windows hosts file parsing:** Non-ASCII whitespace, comments after entries, and IPv6 entries (`::1`) can trip naive parsers; strip comments and handle the `#` delimiter carefully.
- **DDNS provider IP churn:** DDNS IPs change as ISPs reassign; a single record change is not inherently malicious. Correlate with query volume, destination ports, and traffic behavior.
- **Cloud DNS propagation delay:** Route53 propagation can take up to 60 seconds after a ChangeResourceRecordSets API call; a record may appear stale in a passive DNS snapshot that is still correct at the authoritative server.
- **Subdomain takeover false positives:** A dangling CNAME may indicate a decommissioned resource (intentionally) rather than a live takeover. Confirm resource existence before escalating.

## Examples

### Zeek dns.log — tunneling detection

```bash
# Long query names (tunneling indicator)
zeek-cut query < dns.log | awk '{print length, $0}' | sort -rn | head -20

# TXT record queries (tunnel-prone)
zeek-cut query qtype_name < dns.log | awk '$2=="TXT"' | sort | uniq -c | sort -rn | head

# NXDOMAIN count per client (DGA hunt)
zeek-cut id.orig_h rcode_name < dns.log | awk '$2=="NXDOMAIN"{c[$1]++} END{for(h in c) print c[h], h}' | sort -rn | head

# High-entropy subdomain label (tunneling)
zeek-cut query < dns.log | python3 -c "
import sys, math
from collections import Counter
for line in sys.stdin:
    domain = line.strip()
    sub = domain.split('.')[0]
    if len(sub) < 8: continue
    counts = Counter(sub)
    entropy = -sum((v/len(sub))*math.log2(v/len(sub)) for v in counts.values())
    if entropy > 3.8: print(f'{entropy:.2f} {domain}')
"
```

### dig — record, wildcard, and delegation checks

```bash
# All record types
dig ANY example.com +noall +answer

# Test for wildcard records
dig A randomtest123.example.com +short

# Check NS delegation chain
dig NS example.com +trace

# Verify DNSSEC
dig DNSKEY example.com +dnssec +short

# Zone transfer (authorized testing only)
dig AXFR example.com @ns1.example.com
```

### Sigma rule — hosts file modification

```yaml
title: Hosts File Unrecognized Entry
id: 0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d
status: experimental
description: Detects an uncommented modification in the Windows hosts file.
author: hunter
date: 2026/02

logsource:
    category: file_access
    product: windows
    definition: 'Windows hosts file'

detection:
    selection:
        TargetFilename: 'C:\Windows\System32\drivers\etc\hosts'
        Image: 'C:\Windows\System32\notepad.exe'
        # Registry-set hosts file path (DataBasePath) is an alternate indicator —
        # detect via registry event 12/13 instead.
    filter:
        TargetFilename endswith '.hosts'
        not (Image contains 'Windows Defender')
        not (Image contains 'Microsoft Configuration')
        not (Image contains 'WindowsUpdate')
    condition: selection and filter
falsepositives:
    - Legitimate admin edits, documentation/test redirects
level: medium
```

### Sigma rule — Windows TCP/IP registry DNS change

```yaml
title: Windows TCP/IP DNS Server Changed
id: 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: Detects modification of the NameServer registry value under Tcpip Parameters.
author: hunter
date: 2026/02

logsource:
    category: registry_event
    product: windows
    definition: 'Sysmon registry events (EID 12/13/14) on Tcpip Parameters'

detection:
    selection:
        Image: 'C:\Windows\System32\reg.exe'
        TargetObject: 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
        EventCode: 13
        Details|contains: 'NameServer'
    filter:
        TargetObject endswith 'Tcpip\Parameters'
    condition: selection and filter
falsepositives:
    - Manual DNS reconfiguration by IT
level: medium
```

### Windows endpoint verification commands

```powershell
# Show DNS server configuration
ipconfig /all

# Show DNS resolver cache
ipconfig /displaydns

# Clear the DNS cache
ipconfig /flushdns

# Read hosts file (requires admin)
Get-Content C:\Windows\System32\drivers\etc\hosts

# Read registry hosts file path
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters -Name DataBasePath

# Read registry DNS servers
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters -Name NameServer

# Read registry search list
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters -Name SearchList

# List DNS server logs
Get-WinEvent -LogName 'Microsoft-Windows-DNS-Server/Operational' -MaxEvents 50
```

### Route53 / CloudTrail audit log query (pseudo)

```sql
-- AWS CloudTrail: Route53 AZChange events
SELECT 
    eventTime,
    eventName,
    requestParameters.domainName,
    requestParameters.recordType,
    requestParameters.oldValue,
    requestParameters.newValue,
    sourceIPAddress,
    userIdentity.principalId
FROM CloudTrail
WHERE eventName IN ('ChangeResourceRecordSets', 'ChangeTagsForResource')
  AND sourceIPAddress NOT IN ('known-approved-tools-ec2-ip')
  AND eventTime > ago(7d)
ORDER BY eventTime DESC;
```

### Python — SecurityTrails walk (existing agent.py pattern extended)

```python
import requests, json, argparse

def get_a_records(domain, api_key):
    url = f"https://api.securitytrails.com/v1/history/{domain}/dns/a"
    r = requests.get(url, headers={"APIKEY": api_key}, timeout=30)
    r.raise_for_status()
    return r.json().get("records", [])

def detect_wildcard(domain, api_key):
    """Random-subdomain probe: if a random subdomain resolves, a wildcard exists."""
    random_sub = f"randomprobe{abc123}.{domain}"
    # Use a passive-DNS lookup or dig; here we assume dig is available.
    import subprocess
    out = subprocess.run(["dig", "+short", "A", random_sub], capture_output=True, text=True).stdout
    return out.strip() or "NXDOMAIN"
```

## Sources

1. MITRE ATT&CK — Detection Strategies: `[DET0843] Detection of DNS`, `[DET0891] Detection of DNS Server`, `[DET0892] Detection of Domains`, `[DET0934] Behavioral Detection of DNS Protocol Misuse for Command and Control` — https://attack.mitre.org/detectionstrategies/
2. MITRE ATT&CK — `T1584.001 Compromise DNS Service`, `T1583.002 Compromise DNS Service`, `T1572 Protocol Tunneling (DNS tunneling)`, `T1552.004 Unsecured Credentials (Credentials in Files)` — https://attack.mitre.org/techniques/
3. AWS Route 53 — Query logging, CloudTrail AZChanges, and Global Resolver DNS query logging — https://docs.aws.amazon.com/Route53/
4. Cloudflare Observability — Audit Logs (`audit_logs`, `audit_logs_v2`) and DNS logs — https://developers.cloudflare.com/observability/logs/datasets/
5. Microsoft Learn — "Troubleshoot DNS Client Name Resolution Issues" (hosts-file precedence over DNS) — https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/troubleshoot-dns-client-resolution-issues
6. Microsoft Learn — "Enable DNS Logging and Diagnostics in Windows Server" (DNS-Server audit and analytic event IDs) — https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-logging-and-diagnostics
7. Microsoft Learn — "Configure a domain suffix search list on DNS clients" (SearchList registry value under Tcpip Parameters) — https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/configure-domain-suffix-search-list-domain-name-system-clients
8. Forenza — "Hosts File: DNS Override Forensic Analysis" (DataBasePath registry relocation, hosts-file override, detection priorities) — https://forenza.io/network-hosts-file/
9. Malwarebytes Labs — "Hosts File Hijacks" and "Adware: Reroute and Intercept" (DNS hijack levels, hosts file and registry DNS settings) — https://www.malwarebytes.com/blog/news/
10. SecurityTrails API documentation — passive DNS history, subdomains, WHOIS — https://securitytrails.com/corp/api
11. Cisco — "Dynamic Detection of Malicious DDNS" (DDNS abuse indicators, RPZ recommendation) — https://blogs.cisco.com/security/dynamic-detection-of-malicious-ddns
12. Splunk — "Analytics Story: Dynamic DNS" (KQL search for DDNS provider abuse, nslookup-based exfiltration) — https://research.splunk.com/stories/dynamic_dns/
13. KQL Search — "Dynamic DNS / Tunneling Provider Domain Abuse" (KQL query for no-ip, ddns.net, duckdns, ngrok, etc.) — https://www.kqlsearch.com/query/20-dns-dynamicdns-provider-abuse
14. Zeek dns.log analysis — high-entropy subdomain, long label, TXT/NULL volume, NXDOMAIN rate heuristics — https://cyberramen.com/en/cheatsheets/dns-log-analysis
15. Decryption Digest — "Detect DNS Tunneling: Network Analysis and SIEM Rules" (query length and entropy thresholds, frequency analysis) — https://www.decryptiondigest.com/blog/how-to-detect-dns-tunneling-in-network-traffic
16. "Detecting Command And Control Over DNS" (Grade A skill) — entropy and length thresholds, Zeek dns.log workflow, tool signature matching (iodine, dnscat2, dns2tcp) — https://www.skillsdirectory.com/skills/thedixitjain-detecting-command-and-control-over-dns
17. "Detecting Exfiltration over DNS with Zeek" — Shannon entropy, label-length, unique-subdomain-count, query-volume scoring — https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/skills/detecting-exfiltration-over-dns-with-zeek/SKILL.md
18. etcsec — "AD DNS Zone Transfer & Dynamic Update Security" (DNS Server audit/analytic logs, AXFR from unexpected sources, dynamic update ownership) — https://etcsec.com/blog/active-directory-dns-zone-transfer-insecure-dynamic-update-security
19. Microsoft Learn — "Windows Server DNS Zone Transfers: Security and Troubleshooting" (AXFR/IXFR event IDs, DNSSEC zone transfers) — https://racknotes.pro/windows-server-dns-zone-transfer/
20. Cisco — "DNS Abuse Detection: Obfuscation via Dynamic DNS" (DDNS provider TLDs, public suffix list, passive DNS for dynamic IPs) — https://www.first.org/global/sigs/dns/stakeholder-advice/obfuscation-via-dynamic-dns
