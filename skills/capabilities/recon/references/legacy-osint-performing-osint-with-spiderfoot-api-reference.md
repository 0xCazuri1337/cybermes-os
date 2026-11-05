# SpiderFoot OSINT API Reference

Current surface is SpiderFoot **6.x**: API on **8001**, frontend on **3000**, PostgreSQL backend.
Query `GET /api/health` first; verify the version before hard-coding paths.

## REST Endpoints

### List modules
```bash
GET /api/modules
GET /api/data/modules
```

### Start a scan
```bash
POST /api/scans
Content-Type: application/json

{
  "name": "eng-domain-recon",
  "target": "example.com",
  "modules": ["sfp_dnsresolve", "sfp_sslcert", "sfp_whois", "sfp_threatcrowd"],
  "useCase": "footprint",
  "profile": "footprint",
  "type_filter": ["INTERNET_NAME", "IP_ADDRESS"],
  "engine": "shodan",
  "stealth_level": 1
}
```
Response: `{"id": "<scan_id>", "status": "NOT_STARTED", ...}`.

### Get scan detail / status
```bash
GET /api/scans/{scan_id}
# {"id": "...", "name": "...", "target": "...", "status": "RUNNING|FINISHED|ABORTED|ERROR-FAILED"}
```

### Stop a scan
```bash
POST /api/scans/{scan_id}/stop
```

### Delete a scan
```bash
DELETE /api/scans/{scan_id}
```

### Stream events live (SSE)
```bash
GET /api/scans/{scan_id}/events/stream
```

### List events (paginated)
```bash
GET /api/scans/{scan_id}/events?event_type=INTERNET_NAME&limit=200
# {"events": [{...}], "total": N, "page": 1, "total_pages": N}
```
Event fields: `event_type`, `event_data`, `module`, `source`, plus parent/child links.

### Correlations
```bash
GET /api/scans/{scan_id}/correlations
# {"correlations": [...], "total": N}
```

### Scan summary
```bash
GET /api/scans/{scan_id}/summary
```

### Export
```bash
GET /api/scans/{scan_id}/export?format=json|csv|stix|sarif
GET /api/scans/{scan_id}/export/stream
```

### Scan logs
```bash
GET /api/scans/{scan_id}/logs
```

### Module catalogs
```bash
GET /api/data/modules
GET /api/data/module-categories
GET /api/data/module-types
```

### Health
```bash
GET /api/health
```

## Event field model

| Field | Type | Description |
|---|---|---|
| `event_type` | string | Typed signal (e.g. `IP_ADDRESS`, `EMAILADDR`, `DOMAIN_NAME`) |
| `event_data` | string | The discovered value |
| `module` | string | Producing module (e.g. `sfp_dnsresolve`) |
| `source` | string | Input that produced the event |
| `false_positive` | string|null | `null` (unreviewed), `"TRUE"`, `"FALSE"` |

## Scan input fields

| Field | Description |
|---|---|
| `name` | Required scan name |
| `target` | domain, subdomain, hostname, IP, CIDR, ASN, email, phone, username, name, crypto address, org |
| `modules` | Module IDs to enable; omit or `[]` for all |
| `useCase` | `passive`, `footprint`, `investigate`, `all`, `tools-only` |
| `profile` | `tools-only`, `full`, `passive`, `web-audit` |
| `type_filter` | Whitelist of `event_type` values |
| `engine` | Search engine override (e.g. `shodan`) |
| `stealth_level` | 0-3 throttles active probing |

## Scan use cases

| Use case | Description |
|---|---|
| `passive` | Lowest footprint; start here and on third parties |
| `footprint` | Broad attack-surface mapping (subdomains, IPs, ports, certs) |
| `investigate` | WHOIS, reputation, and enrichment analysis |
| `all` | All modules; slowest, use only on owned targets |
| `tools-only` | The 36 active-tool modules for deep technical recon |

## Data element types (signals)

| Type | Description | Example modules |
|---|---|---|
| `INTERNET_NAME`, `DOMAIN_NAME` | Discovered hostnames | `sfp_dnsresolve`, `sfp_subfinder`, `sfp_tool_amass`, `sfp_crt` |
| `IP_ADDRESS`, `CO_HOSTED_SITE`, `AFFILIATE_INTERNET_NAME` | IPs / co-hosted / related sites | `sfp_whois`, `sfp_shodan`, `sfp_censys` |
| `SSL_CERTIFICATE_ISSUED`, `DNS_TEXT` | TLS/cert and DNS text | `sfp_sslcert`, `sfp_ssl`, `sfp_tool_tlsx` |
| `EMAILADDR`, `EMAILADDR_GENERIC` | Email addresses | `sfp_email`, `sfp_hunter`, `sfp_emailrep` |
| `LEAKSITE_CONTENT` | Breached / leaked content | `sfp_haveibeenpwned`, `sfp_dehashed` |
| `MALICIOUS_INTERNET_NAME`, `MALICIOUS_IP_ADDRESS` | Reputation | `sfp_virustotal`, `sfp_abuseipdb` |
| `WEBSERVER_TECHNOLOGY`, `PORT`, `SERVICE_BANNER` | Exposure | `sfp_httpx`, `sfp_tool_whatweb` |

## CLI usage (sf.py)

```bash
# Start a scan
python3 sf.py -s example.com -t INTERNET_NAME,IP_ADDRESS,SSL_CERTIFICATE_ISSUED \
  -u footprint -o json -q

# -u: all | footprint | investigate | passive | tools-only
# -t: event types to collect
# -f: filter to those types
# -o: tab | csv | json
```

## Python API (current)

```python
import requests

BASE = "http://127.0.0.1:8001"

def start(target, modules, use_case="passive"):
    r = requests.post(f"{BASE}/api/scans", json={
        "name": "agent-scan", "target": target,
        "modules": modules, "useCase": use_case, "stealth_level": 1,
    }, timeout=30)
    r.raise_for_status()
    return r.json()["id"]

def collect(scan_id, event_type=None):
    params = {"event_type": event_type} if event_type else {}
    r = requests.get(f"{BASE}/api/scans/{scan_id}/events", params=params, timeout=60)
    r.raise_for_status()
    return r.json()["events"]

def flag_false_positive(scan_id, event_ids):
    requests.post(f"{BASE}/api/scans/{scan_id}/false-positive",
                  json={"event_ids": event_ids, "false_positive": True}, timeout=30)
```
