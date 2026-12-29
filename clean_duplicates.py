import sqlite3

conn = sqlite3.connect('db/v3_wks.db')
c = conn.cursor()

classes_to_clean = ['ad_acl_abuse', 'ad_enumeration', 'ad_ldap', 'ad_ntlm', 'dns_enum',
                    'exposed_rmm', 'exposed_services', 'lateral_movement', 'mass_assign',
                    'misconfig', 'open_redirect', 'pass_the_hash', 'prototype_pollution',
                    'service_enumeration_detail', 'segmentation_analysis', 'subdomain_takeover',
                    'tunneling_pivoting']

total_deleted = 0

# Clean empty ': ' claims
for class_id in classes_to_clean:
    c.execute('SELECT id FROM item WHERE class_id = ? AND claim = ": "', (class_id,))
    items = c.fetchall()
    if len(items) > 1:
        to_delete = [i[0] for i in items[1:]]
        placeholders = ','.join(['?'] * len(to_delete))
        c.execute(f'DELETE FROM item WHERE id IN ({placeholders})', to_delete)
        total_deleted += len(to_delete)
        print(f'{class_id}: deleted {len(to_delete)} empty claim duplicates (kept 1)')
    elif len(items) == 1:
        print(f'{class_id}: only 1 empty claim item, keeping it')
    else:
        print(f'{class_id}: no empty claim items')

# Define all duplicate groups to clean
duplicate_groups = [
    # (class_id, claim_prefix, description)
    ('ad_acl_abuse', 'Attackers and defenders commonly have difficulty', 'generic claim'),
    ('ad_ntlm', 'This exposes enterprises to vulnerabilities', 'generic claim'),
    ('adcs_abuse', 'PKI enables digital signatures', 'generic claim'),
    ('api_trust', 'If you try to do a redirect', 'redirect claim'),
    ('api_trust', 'Take into account that cookies', 'cookies claim'),
    ('authn', 'A JSON response body', 'json response'),
    ('authn', 'Some applications decide', '2fa status code'),
    ('authn', 'The password reset', 'password reset'),
    ('authn', 'Where a target enforces', 'weak password'),
    ('authz', 'An attacker could read', 'read sensitive data'),
    ('authz', 'The product does not', 'authorization check'),
    ('cache_deception', 'Benefit: This capability', 'benefit claim'),
    ('cache_deception', 'HTTP Cache APIs', 'http cache apis'),
    ('cache_deception', 'It is a fully integrated', 'integrated api'),
    ('cache_poisoning', 'A cache considers', 'cache fresh'),
    ('cache_poisoning', 'Although caching is', 'caching optional'),
    ('cache_poisoning', 'If a cache receives', 'delta-seconds'),
    ('cache_poisoning', 'The cache key is', 'cache key'),
    ('cache_poisoning', 'When a cached response', 'not fresh'),
    ('cors', 'CORS candidates', 'cors candidates'),
    ('cors', 'CORS, or Cross Origin', 'cors definition'),
    ('cors', 'To decide this case', 'fp_rule'),
    ('crlf', 'A CRLF defect', 'crlf defect'),
    ('crlf', 'Seeing a %0d%0a', 'crlf echoed'),
    ('crlf', 'When the client browser', 'client browser'),
    ('csrf', 'A cross-site request forgery finding', 'finding actionable'),
    ('csrf', 'A cross-site request forgery proof', 'proof-of-concept'),
    ('csrf', 'A hunter can break', 'break defenses'),
    ('csrf', 'Where an endpoint', 'endpoint clickjacking'),
    ('deser', 'Serialization and deserialization', 'serialization'),
    ('dns_enum', 'An XSS vulnerability may allow', 'xss claim'),
    ('file_upload', 'Because a bypassed upload', 'bypassed upload'),
    ('file_upload', 'End-user upload capability', 'end-user upload'),
    ('file_upload', 'Files are scanned', 'files scanned'),
    ('file_upload', 'To decide this case', 'fp_rule'),
    ('host_header', 'On any AEM instance', 'aem instance'),
    ('idor', 'An IDOR hunt needs', 'idor hunt'),
    ('idor', 'Object ids that are', 'object ids guids'),
    ('idor', 'The IDOR test is', 'idor test'),
    ('jwt', 'A JWT exists to establish', 'jwt authenticity'),
    ('jwt', 'The JWT header is', 'jwt header'),
    ('lateral_movement', 'An XSS vulnerability', 'xss chain'),
    ('lateral_movement', 'SQL injection is', 'sql injection'),
    ('lateral_movement', 'These flaws enable', 'flaws enable'),
    ('lateral_movement', 'This exposes enterprises', 'exposes enterprises'),
    ('lateral_movement', 'This will make us', 'make us effective'),
    ('ldap_enum', 'Man-in-the-middle attacks', 'mitm'),
    ('ldap_enum', 'This binding ensures', 'binding ensures'),
    ('ldap_enum', 'When you enable LDAP', 'ldap signing'),
    ('mass_assign', 'Mass assignment', 'mass assignment'),
    ('mass_assign', 'To decide this case', 'fp_rule'),
    ('misconfig', 'In this exploit chain', 'exploit chain'),
    ('misconfig', 'It does not indicate', 'not indicate'),
    ('misconfig', 'The attacker sends', 'attacker sends'),
    ('misconfig', 'The grep -q', 'grep guard'),
    ('misconfig', 'They should be seen', 'should be seen'),
    ('misconfig', 'To decide this case', 'fp_rule'),
    ('oauth', 'A front-channel GET', 'front-channel'),
    ('oauth', 'Base64 in a SAML', 'base64 saml'),
    ('oauth', 'In the authorization code', 'auth code'),
    ('oauth', 'Only the front-channel', 'only front-channel'),
    ('open_redirect', 'A convincing observation for this class is: A server', 'server content-length'),
    ('open_redirect', 'A convincing observation for this class is: HEAD', 'head method'),
    ('open_redirect', 'A convincing observation for this class is: Redirection', 'redirection 3xx'),
    ('open_redirect', 'A vulnerability in the Cisco', 'cisco jabber'),
    ('open_redirect', 'CVE-2016-9224', 'cve-2016'),
    ('open_redirect', 'Missing authentication lets', 'missing auth'),
    ('open_redirect', 'To decide this case', 'fp_rule'),
    ('open_redirect', 'When a site bounces', 'site bounces'),
    ('pass_the_hash', 'For all exercises', 'exercises'),
    ('pass_the_hash', 'This exposes enterprises', 'exposes enterprises'),
    ('password_attacks', 'Event 4625', 'event 4625'),
    ('password_attacks', 'The badPasswordTime', 'badpasswordtime'),
    ('prototype_pollution', 'A sanitizer that removes', 'sanitizer'),
    ('prototype_pollution', 'If an application strips', 'application strips'),
    ('prototype_pollution', 'Prototype pollution causes', 'causes dos'),
    ('prototype_pollution', 'Prototype pollution sources', 'sources'),
    ('prototype_pollution', 'To decide this case', 'fp_rule'),
    ('segmentation_analysis', 'As the methods of', 'methods evolve'),
    ('segmentation_analysis', 'While accessing and managing', 'accessing managing'),
    ('service_enumeration', 'As a result, it is imperative', 'imperative'),
    ('service_enumeration', 'Comprehensive device discovery', 'device discovery'),
    ('service_enumeration', 'If an exploit is not', 'exploit not published'),
    ('service_enumeration', 'Threat Validation and Stress', 'threat validation'),
    ('service_enumeration', 'Utilizing this method', 'utilizing method'),
    ('service_enumeration_detail', 'As a result, it is imperative', 'imperative detail'),
    ('session', 'The 302 occurs', '302 occurs'),
    ('session', 'To decide this case', 'fp_rule'),
    ('smuggling', 'In this exploit chain', 'exploit chain'),
    ('smuggling', 'It basically enables', 'basically enables'),
    ('smuggling', 'The attacker sends', 'attacker sends'),
    ('smuggling', 'The grep -q', 'grep guard'),
    ('smuggling', 'They should be seen', 'should be seen'),
    ('sqli', 'A UNION-based SQL injection', 'union sqli'),
    ('ssrf', 'A referrer-analysing service', 'referrer service'),
    ('ssrf', 'An SSRF whose response', 'blind ssrf'),
    ('ssrf', 'Choice of URL is', 'choice of url'),
    ('ssrf', 'Server-side fetch functionality', 'server-side fetch'),
    ('ssrf', 'The attacker action in', 'attacker action'),
    ('ssti', 'If an attacker can influence', 'attacker influence'),
    ('ssti', 'Template engines can be used', 'template engines'),
    ('ssti', 'The programmer might not', 'programmer might'),
    ('ssti', 'To decide this case', 'fp_rule'),
    ('subdomain_takeover', 'A dangling CNAME candidate', 'dangling cname'),
    ('subdomain_takeover', 'A subdomain becomes', 'subdomain becomes'),
    ('subdomain_takeover', 'A subdomain takeover is', 'takeover established'),
    ('subdomain_takeover', 'A taken-over subdomain', 'taken-over dangerous'),
    ('subdomain_takeover', 'Subdomain takeover, a brief', 'brief explanation'),
    ('subdomain_takeover', 'The takeover is usually', 'takeover severe'),
    ('subdomain_takeover', 'This can, over time', 'can over time'),
    ('subdomain_takeover', 'This often happens', 'often happens'),
    ('subdomain_takeover', 'To decide this case', 'fp_rule'),
    ('supply_chain', 'The payload path itself', 'payload path'),
    ('tunneling_pivoting', 'This is known as pivoting', 'pivoting'),
    ('websocket', 'If you try to do a redirect', 'redirect context'),
    ('websocket', 'Take into account that cookies', 'cookies same domain'),
    ('websocket', 'To decide this case', 'fp_rule'),
    ('winrm', 'From a system that has', 'system has'),
    ('winrm', 'In a red team scenario', 'red team'),
    ('winrm', 'Post exploitation commands', 'post exploitation'),
    ('winrm', 'Upon exploitation the module', 'upon exploitation'),
    ('winrm', 'WinRM stands for', 'winrm stands'),
    ('xss', 'A message listener that', 'message listener'),
    ('xss', 'HTML injection in an unprivileged', 'html injection'),
    ('xss', 'In an HTML attribute-value', 'attribute-value'),
    ('xss', 'The DOM sink to hunt', 'dom sink'),
    ('xxe', 'Missing authentication lets', 'missing auth'),
]

for class_id, claim_prefix, desc in duplicate_groups:
    c.execute('SELECT id FROM item WHERE class_id = ? AND claim LIKE ?', (class_id, f'{claim_prefix}%'))
    items = c.fetchall()
    if len(items) > 1:
        to_delete = [i[0] for i in items[1:]]
        placeholders = ','.join(['?'] * len(to_delete))
        c.execute(f'DELETE FROM item WHERE id IN ({placeholders})', to_delete)
        total_deleted += len(to_delete)
        print(f'{class_id}: deleted {len(to_delete)} duplicate "{desc}"')

conn.commit()
print(f'Total duplicates deleted: {total_deleted}')
conn.close()