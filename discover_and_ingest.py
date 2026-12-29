#!/usr/bin/env python3
"""
Automated content discovery and ingestion for WKS v3.
Fetches content from configured sources, extracts techniques, and ingests through quality gate.
"""

import json
import sqlite3
import sys
import os
import re
import time
import hashlib
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, 'C:/Users/Administrator/.hermes/cyber-v3')

from lib.knowledge import upsert_item, assess_quality
from lib.store import add_evidence
from lib.orchestration import preliminary_route, finalize_route

DB_PATH = 'C:/Users/Administrator/.hermes/cyber-v3/db/v3_wks.db'
SOURCES_DIR = 'C:/Users/Administrator/.hermes/cyber-v3/knowledge/sources'
INCOMING_DIR = 'C:/Users/Administrator/.hermes/cyber-v3/knowledge/incoming/pending'
CACHE_DIR = 'C:/Users/Administrator/.hermes/cyber-v3/.cache/discovery'

os.makedirs(CACHE_DIR, exist_ok=True)
os.makedirs(INCOMING_DIR, exist_ok=True)

# Quality dimension defaults
DEFAULT_DIMS = {
    "source_credibility": 0.8,
    "technical_specificity": 0.8,
    "evidence_strength": 0.7,
    "reproducibility": 0.7,
    "corroboration": 0.6,
    "practical_usefulness": 0.8,
    "recency": 0.9,
    "internal_consistency": 0.8,
    "real_world_demo": 0.7,
    "limitations_documented": 0.6,
}

# Known bug class mappings for technique extraction - ALL 70 MATURE CLASSES
BUG_CLASS_KEYWORDS = {
    # Web vulnerabilities
    'idor': ['idor', 'insecure direct object reference', 'object reference', 'access control', 'authorization bypass'],
    'authz': ['auth bypass', 'authentication bypass', 'bypass auth', 'login bypass', '2fa bypass', 'mfa bypass', 'authorization bypass'],
    'sqli': ['sql injection', 'sqli', 'sqlmap', 'union inject', 'blind sqli'],
    'xss': ['xss', 'cross-site scripting', 'cross site scripting', 'reflected xss', 'stored xss', 'dom xss'],
    'ssrf': ['ssrf', 'server side request forgery', 'server-side request forgery'],
    'cmd': ['rce', 'remote code execution', 'command injection', 'code execution'],
    'path_traversal': ['lfi', 'local file inclusion', 'file inclusion', 'path traversal', 'rfi', 'remote file inclusion'],
    'xxe': ['xxe', 'xml external entity', 'xml injection'],
    'csrf': ['csrf', 'cross-site request forgery', 'cross site request forgery'],
    'open_redirect': ['open redirect', 'redirect', 'url redirect'],
    'jwt': ['jwt', 'json web token', 'jwt attack', 'jwt vulnerability'],
    'oauth': ['oauth', 'oidc', 'openid connect', 'oauth2'],
    'session': ['session fixation', 'session hijacking', 'session token', 'session management', 'saml', 'sso', 'single sign-on'],
    'graphql': ['api security', 'api vulnerability', 'graphql', 'rest api', 'api testing'],
    'bizlogic': ['business logic', 'logic flaw', 'race condition', 'idempotency', 'logic bypass', 'workflow bypass', 'payment bypass', 'coupon bypass'],
    'file_upload': ['file upload', 'unrestricted file upload', 'upload bypass'],
    'deser': ['deserialization', 'serialization', 'ysoserial', 'gadget chain'],
    'ssti': ['ssti', 'server side template injection', 'template injection'],
    'cache_poisoning': ['cache poisoning', 'web cache poisoning', 'cache deception'],
    'smuggling': ['http smuggling', 'request smuggling', 'te.cl', 'cl.te'],
    'cors': ['cors', 'cross-origin', 'misconfiguration'],
    'subdomain_takeover': ['subdomain takeover', 'dangling subdomain', 'subdomain hijack'],
    'info_disclosure': ['information disclosure', 'sensitive data', 'debug endpoint', 'api key leak'],
    'rate_limit': ['rate limit', 'rate limiting', 'throttling', 'dos'],
    'nosql': ['nosql injection', 'nosql', 'mongodb injection'],
    'otp': ['mfa bypass', '2fa bypass', 'otp bypass', 'totp bypass'],
    'clickjacking': ['clickjacking', 'ui redress', 'frame injection'],
    'host_header': ['host header injection', 'host header attack', 'host header poisoning'],
    'mass_assign': ['mass assignment', 'mass assign', 'parameter pollution'],
    'prototype_pollution': ['prototype pollution', 'prototype pollution attack'],
    'race': ['race condition', 'time of check', 'toctou', 'concurrency'],
    'eol_software': ['end of life', 'eol software', 'outdated software', 'legacy software'],
    'cache_deception': ['cache deception', 'web cache deception'],
    'ldap': ['ldap injection', 'ldap attack'],
    'websocket': ['websocket', 'ws vulnerability', 'websocket security'],
    'crlf': ['crlf injection', 'http response splitting', 'carriage return line feed'],
    'api_trust': ['api trust', 'trust boundary', 'api abuse'],
    'supply_chain': ['supply chain', 'dependency confusion', 'software supply chain'],
    # Network/Infrastructure
    'password_attacks': ['credential stuffing', 'password spray', 'password spraying', 'brute force', 'kerberos', 'ntlm', 'pass the hash'],
    'lateral_movement': ['lateral movement', 'pass the hash', 'pass the ticket', 'smb', 'wmi', 'winrm', 'dcom'],
    'exposed_services': ['service enumeration', 'port scan', 'nmap', 'exposed service', 'open port', 'shodan'],
    'service_enumeration': ['reconnaissance', 'recon ', 'subdomain', 'subdomain enum', 'asset discovery', 'amass', 'subfinder'],
    'service_enumeration_detail': ['reconnaissance', 'recon ', 'subdomain', 'subdomain enum', 'asset discovery', 'amass', 'subfinder'],
    'dns_enum': ['dns enumeration', 'dns enum', 'dns reconnaissance', 'zone transfer', 'subdomain enumeration'],
    'ldap_enum': ['ldap enumeration', 'ldap recon', 'active directory enum', 'ad enumeration'],
    'internal_recon': ['internal reconnaissance', 'internal recon', 'network reconnaissance', 'internal network'],
    'container_escape': ['container escape', 'container breakout', 'docker escape', 'kubernetes escape'],
    'linux_privesc': ['linux privilege escalation', 'linux privesc', 'linux local root'],
    'rdp': ['rdp', 'remote desktop protocol', 'rdp attack', 'rdp brute force'],
    'segmentation_analysis': ['network segmentation', 'segmentation analysis', 'network segment'],
    'smb': ['smb', 'smb enumeration', 'smb attack', 'smb relay'],
    'tunneling_pivoting': ['tunneling', 'pivoting', 'ssh tunnel', 'port forwarding', 'pivot attack'],
    'winrm': ['winrm', 'windows remote management', 'winrm enumeration', 'winrm lateral'],
    # AD/Windows
    'ad_acl_abuse': ['acl abuse', 'active directory acl', 'dacl abuse', 'sacl abuse', 'ad acl'],
    'ad_delegation': ['delegation', 'constrained delegation', 'unconstrained delegation', 'resource-based constrained delegation', 'rbcd', 'kerberos delegation'],
    'ad_enumeration': ['active directory enumeration', 'ad enumeration', 'ad recon', 'bloodhound', 'sharpview'],
    'ad_group_policy': ['group policy', 'gpo', 'group policy object', 'gpupdate', 'group policy abuse'],
    'ad_kerberos': ['kerberos', 'kerberoasting', 'as-rep roasting', 'golden ticket', 'silver ticket', 'kerberos attack'],
    'ad_ldap': ['ldap enumeration', 'ldap query', 'active directory ldap', 'ad ldap'],
    'ad_ntlm': ['ntlm', 'ntlm relay', 'ntlm relay attack', 'petitpotam', 'ntlm coercion'],
    'ad_trust_abuse': ['trust abuse', 'forest trust', 'domain trust', 'trust relationship', 'inter-forest trust'],
    'adcs_abuse': ['adcs', 'certificate services', 'ad cs', 'certificate abuse', 'esco', 'certipy'],
    'credential_access': ['credential access', 'credential dumping', 'lsass', 'sekurlsa', 'mimikatz'],
    'pass_the_hash': ['pass the hash', 'pth', 'overpass the hash', 'pass the ticket'],
    'windows_privesc_hijack': ['dll hijacking', 'binary hijacking', 'path hijacking', 'windows hijack'],
    'windows_privesc_service': ['service abuse', 'service permission', 'windows service privesc', 'sc.exe'],
    'windows_privesc_token': ['token impersonation', 'token manipulation', 'incognito', 'make token', 'token theft'],
    # Network/Red team
    'exposed_rmm': ['rmm', 'remote monitoring', 'management software', 'tactical rmm', 'meshcentral'],
    'supply_chain': ['supply chain', 'dependency confusion', 'software supply chain'],
}

def load_sources():
    """Load all source URLs from knowledge/sources/"""
    sources = {}
    for source_file in Path(SOURCES_DIR).glob('*.txt'):
        category = source_file.stem
        urls = []
        with open(source_file, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    urls.append(line)
        sources[category] = urls
    return sources

def fetch_url(url, timeout=30):
    """Fetch URL content with retries."""
    import urllib.request
    import urllib.error

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
    }

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            content = response.read().decode('utf-8', errors='ignore')
            return content, response.getcode()
    except urllib.error.HTTPError as e:
        return None, e.code
    except Exception as e:
        return None, str(e)

def extract_text_from_html(html):
    """Extract readable text from HTML."""
    # Remove scripts and styles
    html = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
    html = re.sub(r'<style[^>]*>.*?</style>', '', html, flags=re.DOTALL | re.IGNORECASE)
    # Remove HTML tags
    html = re.sub(r'<[^>]+>', ' ', html)
    # Decode HTML entities
    html = html.replace('&nbsp;', ' ').replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>')
    # Normalize whitespace
    html = re.sub(r'\s+', ' ', html)
    return html.strip()

def extract_techniques_from_text(text, source_url, source_category):
    """Extract potential techniques from text content."""
    techniques = []
    text_lower = text.lower()

    # Find mentions of bug classes
    class_mentions = {}
    for class_id, keywords in BUG_CLASS_KEYWORDS.items():
        count = 0
        for kw in keywords:
            count += text_lower.count(kw.lower())
        if count > 0:
            class_mentions[class_id] = count

    if not class_mentions:
        return techniques

    # Split into paragraphs and look for technique-like content
    paragraphs = [p.strip() for p in text.split('\n') if len(p.strip()) > 100]

    for class_id, mention_count in sorted(class_mentions.items(), key=lambda x: -x[1])[:3]:
        # Find relevant paragraphs for this class
        relevant_paras = []
        for para in paragraphs:
            para_lower = para.lower()
            if any(kw in para_lower for kw in BUG_CLASS_KEYWORDS.get(class_id, [])):
                relevant_paras.append(para)

        if relevant_paras:
            # Create technique entry
            technique = {
                'technique_id': f'{class_id}_{hashlib.md5(source_url.encode()).hexdigest()[:8]}',
                'title': f'{class_id.replace("_", " ").title()} technique from {urlparse(source_url).netloc}',
                'summary': relevant_paras[0][:300] if relevant_paras else f'Research from {source_url}',
                'details': '\n\n'.join(relevant_paras[:5]),
                'references': [{'title': urlparse(source_url).netloc, 'url': source_url, 'accessed': datetime.now().strftime('%Y-%m-%d')}],
                'quotes': relevant_paras[:3],
                'evidence': {
                    'tool_output': f'Source: {source_url}\nCategory: {source_category}',
                    'reproduction': 'See source for details'
                },
                'tags': [class_id, source_category],
                'confidence': min(0.9, 0.5 + mention_count * 0.1)
            }
            techniques.append(technique)

    return techniques

def discover_from_source_category(category, urls, max_urls=10):
    """Discover techniques from a category of sources."""
    all_techniques = []

    for url in urls[:max_urls]:
        print(f"  Fetching: {url}")
        content, status = fetch_url(url)

        if content and status == 200:
            # Check cache
            cache_key = hashlib.md5(url.encode()).hexdigest()
            cache_file = Path(CACHE_DIR) / f"{cache_key}.json"

            if cache_file.exists():
                with open(cache_file, 'r') as f:
                    cached = json.load(f)
                if cached.get('content') == content:
                    print(f"    Cached, skipping")
                    continue

            # Extract text
            text = extract_text_from_html(content)

            # Save cache
            with open(cache_file, 'w') as f:
                json.dump({'url': url, 'content': content, 'fetched': datetime.now().isoformat()}, f)

            # Extract techniques
            techniques = extract_techniques_from_text(text, url, category)
            print(f"    Found {len(techniques)} techniques")
            all_techniques.extend(techniques)
        else:
            print(f"    Failed: {status}")

        time.sleep(1)  # Rate limiting

    return all_techniques

def save_discovered_techniques(techniques, class_id):
    """Save discovered techniques to incoming JSON file."""
    filepath = Path(INCOMING_DIR) / f'{class_id}_discovered.json'

    # Load existing if any
    existing = {}
    if filepath.exists():
        with open(filepath, 'r') as f:
            existing = json.load(f)

    existing_items = existing.get('items', [])
    existing_keys = {item['technique_id'] for item in existing_items}

    # Add new techniques
    new_items = []
    for tech in techniques:
        if tech['technique_id'] not in existing_keys:
            new_items.append(tech)
            existing_keys.add(tech['technique_id'])

    if new_items:
        existing['items'] = existing_items + new_items
        existing['last_updated'] = datetime.now().isoformat()
        existing['source'] = 'automated_discovery'

        with open(filepath, 'w') as f:
            json.dump(existing, f, indent=2)

        print(f"  Saved {len(new_items)} new techniques to {filepath}")
    else:
        print(f"  No new techniques to save")

def ingest_discovered_file(filepath, class_id):
    """Ingest a discovered JSON file through the quality gate."""
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")

    try:
        with open(filepath, 'r') as f:
            data = json.load(f)

        items = data.get('items', [])
        created = 0

        for item_data in items:
            technique_id = item_data.get('technique_id', '')
            title = item_data.get('title', '')
            summary = item_data.get('summary', '')
            details = item_data.get('details', '')
            references = item_data.get('references', [])
            quotes = item_data.get('quotes', [])
            evidence = item_data.get('evidence', {})
            tags = item_data.get('tags', [])
            confidence = item_data.get('confidence', 0.7)

            item_key = f"{class_id}.{technique_id}"

            # Check if already exists
            existing = con.execute("SELECT id FROM item WHERE item_key = ?", (item_key,)).fetchone()
            if existing:
                continue

            # Build body
            body_parts = [details]
            if references:
                body_parts.append("\n\nReferences:")
                for ref in references:
                    body_parts.append(f"- {ref.get('title', '')}: {ref.get('url', '')} (accessed {ref.get('accessed', '')})")
            if quotes:
                body_parts.append("\n\nKey Quotes:")
                for q in quotes:
                    body_parts.append(f"- {q}")
            if evidence:
                body_parts.append("\n\nEvidence:")
                body_parts.append(f"Tool output: {evidence.get('tool_output', '')}")
                body_parts.append(f"Reproduction: {evidence.get('reproduction', '')}")
            body = "\n".join(body_parts)
            claim = f"{title}: {summary}"

            # Preliminary route (uses target_registry_id and summary)
            route = preliminary_route(f"item:{item_key}", claim[:200])

            # Upsert item - determine surface based on class_id
            web_classes = ['authn', 'exposed_services', 'recon', 'authz', 'sqli', 'xss', 'ssrf', 'cmd', 'path_traversal', 'rfi', 'xxe', 'csrf', 'open_redirect', 'jwt', 'oauth', 'saml_vulnerabilities', 'session', 'graphql', 'bizlogic', 'file_upload', 'deser', 'ssti', 'cache_poisoning', 'smuggling', 'cors', 'subdomain_takeover', 'info_disclosure', 'rate_limit', 'nosql', 'otp', 'idor', 'clickjacking', 'host_header', 'mass_assign', 'prototype_pollution', 'race', 'eol_software', 'exposed_rmm', 'api_trust', 'container_escape', 'dns_enum', 'ldap_enum', 'service_enumeration', 'service_enumeration_detail', 'subdomain_takeover', 'supply_chain', 'tunneling_pivoting', 'websocket', 'windows_privesc_hijack', 'windows_privesc_service', 'windows_privesc_token', 'winrm', 'ad_acl_abuse', 'ad_delegation', 'ad_enumeration', 'ad_group_policy', 'ad_kerberos', 'ad_ldap', 'ad_ntlm', 'ad_trust_abuse', 'adcs_abuse', 'credential_access', 'crlf', 'ldap', 'cache_deception', 'ldap', 'websocket', 'password_attacks', 'lateral_movement', 'exposed_services', 'service_enumeration', 'service_enumeration_detail', 'dns_enum', 'ldap_enum', 'internal_recon', 'container_escape', 'linux_privesc', 'rdp', 'segmentation_analysis', 'smb', 'tunneling_pivoting', 'winrm', 'ad_acl_abuse', 'ad_delegation', 'ad_enumeration', 'ad_group_policy', 'ad_kerberos', 'ad_ldap', 'ad_ntlm', 'ad_trust_abuse', 'adcs_abuse', 'credential_access', 'pass_the_hash', 'windows_privesc_hijack', 'windows_privesc_service', 'windows_privesc_token', 'exposed_rmm', 'supply_chain']
            surface = "web" if class_id in web_classes else "network"

            item = upsert_item(
                con,
                item_key=item_key,
                class_id=class_id,
                claim=claim,
                kind="technique",
                surface=surface,
                severity_hint="medium",
                hunting_value=4,
                body=body,
                status="active",
                origin=f"auto_discovery:{Path(filepath).name}",
            )

            item_id = item['id']
            print(f"    Created: {item_key} (id={item_id})")

            # Add evidence
            evidence_count = 0
            if evidence.get('tool_output'):
                add_evidence(
                    con,
                    kind="tool_output",
                    finding_id=None,
                    target="",
                    endpoint=technique_id,
                    request_raw=evidence.get('tool_output', ''),
                    response_raw=evidence.get('reproduction', ''),
                    payload=json.dumps({"technique_id": technique_id, "class_id": class_id}),
                    provenance="auto_discovery",
                    class_id=class_id,
                    item_id=item_id,
                )
                evidence_count += 1

            if quotes:
                for i, quote in enumerate(quotes):
                    add_evidence(
                        con,
                        kind="source_evidence",
                        finding_id=None,
                        target="",
                        endpoint=f"{technique_id}_quote_{i}",
                        request_raw="",
                        response_raw=quote,
                        payload=json.dumps({"technique_id": technique_id, "quote_index": i}),
                        provenance="auto_discovery",
                        class_id=class_id,
                        item_id=item_id,
                    )
                    evidence_count += 1

            if references:
                for i, ref in enumerate(references):
                    add_evidence(
                        con,
                        kind="source_evidence",
                        finding_id=None,
                        target="",
                        endpoint=f"{technique_id}_ref_{i}",
                        request_raw="",
                        response_raw=f"{ref.get('title', '')}: {ref.get('url', '')}",
                        payload=json.dumps({"technique_id": technique_id, "ref_index": i, "url": ref.get('url', '')}),
                        provenance="auto_discovery",
                        class_id=class_id,
                        item_id=item_id,
                    )
                    evidence_count += 1

            # Assess quality
            dims = DEFAULT_DIMS.copy()
            dims["source_credibility"] = min(0.95, 0.6 + confidence * 0.3)
            dims["technical_specificity"] = min(0.95, 0.6 + len(details) / 8000)
            dims["evidence_strength"] = min(0.9, 0.5 + evidence_count * 0.05)
            dims["corroboration"] = min(0.9, 0.4 + len(references) * 0.1)
            dims["recency"] = 0.95
            dims["internal_consistency"] = 0.8
            dims["limitations_documented"] = 0.6 if "mitigation" in details.lower() or "bypass" in details.lower() else 0.4
            dims["real_world_demo"] = 0.6 if any(kw in details.lower() for kw in ['poc', 'proof of concept', 'exploit', 'in the wild']) else 0.4
            dims["practical_usefulness"] = 0.7
            dims["reproducibility"] = 0.6

            try:
                result = assess_quality(
                    con,
                    item_id=item_id,
                    dims=dims,
                    provenance="auto_discovery:v1",
                    validation_state="discovered",
                )
                print(f"      Quality: score={result['score']:.4f} state={result['validation_state']}")
            except Exception as e:
                print(f"      Quality assessment failed: {e}")

            created += 1

        con.commit()
        print(f"  Ingested {created} new items for {class_id}")
        return created

    finally:
        con.close()

def run_discovery_cycle():
    """Run one complete discovery and ingestion cycle."""
    print(f"\n{'='*60}")
    print(f"DISCOVERY CYCLE: {datetime.now().isoformat()}")
    print(f"{'='*60}")

    sources = load_sources()
    total_new = 0

    for category, urls in sources.items():
        print(f"\n[Category: {category}] {len(urls)} sources")

        # Discover techniques
        techniques = discover_from_source_category(category, urls, max_urls=5)

        # Group by class_id
        by_class = {}
        for tech in techniques:
            for tag in tech.get('tags', []):
                if tag in BUG_CLASS_KEYWORDS:
                    if tag not in by_class:
                        by_class[tag] = []
                    by_class[tag].append(tech)

        # Save and ingest per class
        for class_id, class_techniques in by_class.items():
            save_discovered_techniques(class_techniques, class_id)
            filepath = Path(INCOMING_DIR) / f'{class_id}_discovered.json'
            if filepath.exists():
                new_items = ingest_discovered_file(filepath, class_id)
                total_new += new_items

    print(f"\n=== Cycle Complete ===")
    print(f"Total new items ingested: {total_new}")
    return total_new

def run_continuous(discovery_interval=3600, max_cycles=None):
    """Run continuous discovery cycles."""
    cycle = 0
    total_ingested = 0

    while max_cycles is None or cycle < max_cycles:
        cycle += 1
        try:
            new_items = run_discovery_cycle()
            total_ingested += new_items
            print(f"\nCycle {cycle} complete. Total ingested this session: {total_ingested}")

            # Regenerate skills periodically
            if cycle % 3 == 0:
                print("\nRegenerating skills...")
                import subprocess
                result = subprocess.run([
                    sys.executable, '-m', 'tools.author_missing_skills', '--apply'
                ], cwd='C:/Users/Administrator/.hermes/cyber-v3', capture_output=True, text=True)
                print(result.stdout)
                if result.stderr:
                    print(result.stderr)

        except Exception as e:
            print(f"Cycle {cycle} error: {e}")
            import traceback
            traceback.print_exc()

        if max_cycles is None or cycle < max_cycles:
            print(f"\nWaiting {discovery_interval}s until next cycle...")
            time.sleep(discovery_interval)

    print(f"\n=== Session Complete ===")
    print(f"Total cycles: {cycle}")
    print(f"Total items ingested: {total_ingested}")

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Automated content discovery and ingestion')
    parser.add_argument('--once', action='store_true', help='Run one cycle and exit')
    parser.add_argument('--interval', type=int, default=3600, help='Interval between cycles (seconds)')
    parser.add_argument('--max-cycles', type=int, default=None, help='Maximum cycles to run')
    args = parser.parse_args()

    if args.once:
        run_discovery_cycle()
    else:
        run_continuous(discovery_interval=args.interval, max_cycles=args.max_cycles)