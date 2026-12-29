import sys
sys.path.insert(0, '.')
from wks.relevance import assess

# Test lateral_movement.pass_the_ticket
claim = 'Pass-the-Ticket (PtT) - Kerberos Ticket Reuse'
body = 'PtT extracts Kerberos tickets (TGT for user, TGS for service) from LSASS memory and injects them into current logon session. Tools: Mimikatz sekurlsa::tickets /export, Rubeus dump /ptt, Kekeo tgt::ask...'
result = assess('lateral_movement', claim + ' ' + body)
print(f'lateral_movement.pass_the_ticket -> {result}')

# Test pass_the_hash.pth_resource_based_constrained_delegation_detailed
claim = 'Resource-Based Constrained Delegation (RBCD) allows computer accounts to impersonate users via msDS-AllowedToActOnBehalfOfOtherIdentity'
body = 'Resource-Based Constrained Delegation (RBCD) shifts delegation config to resource (target) via msDS-AllowedToActOnBehalfOfOtherIdentity. Attack chain: (1) Obtain write access to target computer/servic...'
result = assess('pass_the_hash', claim + ' ' + body)
print(f'pass_the_hash.pth_resource_based_constrained_delegation_detailed -> {result}')

# Test misconfig items
claim = 'CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, CircleCI) with secrets in logs, env vars, or artifacts leak credentials'
body = 'CI/CD secret exposure vectors: (1) Secrets printed in build logs (echo $SECRET, printenv), (2) Secrets in environment variables accessible to all steps, (3) Artifacts containing .env files, config fil...'
result = assess('misconfig', claim + ' ' + body)
print(f'misconfig.ci_cd_secrets_exposed -> {result}')

claim = 'Cloud IAM policies with excessive permissions (admin roles, wildcard actions, overly broad resources) enable lateral movement and privilege escalation'
body = 'Cloud IAM misconfigurations across AWS/Azure/GCP: (1) AWS: AdministratorAccess attached to users/roles, wildcard (*) in resource ARNs, PassRole allowing role assumption, (2) Azure: Owner/Contributor a...'
result = assess('misconfig', claim + ' ' + body)
print(f'misconfig.iam_overprivileged -> {result}')

claim = 'Debug endpoints (/actuator, /debug, /trace, /health, /metrics, .git/, .env, swagger-ui) exposed in production leak sensitive information'
body = 'Exposed debug endpoints in production: (1) Spring Boot Actuator (/actuator/*) — env, beans, mappings, heapdump, (2) Django Debug Toolbar, Flask Debug, (3) /debug, /trace, /health with detailed info,...'
result = assess('misconfig', claim + ' ' + body)
print(f'misconfig.debug_endpoints_exposed -> {result}')

claim = 'Unencrypted services (HTTP, FTP, Telnet, LDAP, SNMP v1/v2c, Redis, MongoDB, Elasticsearch) allow credential sniffing and MITM'
body = 'Unencrypted service exposure: (1) HTTP instead of HTTPS — credentials, session tokens in cleartext, (2) FTP — credentials and file content unencrypted, (3) Telnet — full session including passwo...'
result = assess('misconfig', claim + ' ' + body)
print(f'misconfig.unencrypted_services -> {result}')

# Test dns_enum.subdomain_bruteforce
claim = 'Subdomain brute-forcing with wordlists and permutation reveals hidden attack surface'
body = 'Subdomain enumeration via brute-forcing: (1) Dictionary attacks using wordlists (SecLists, assetnote, jhaddix), (2) Permutation attacks (adding prefixes/suffixes: dev-, staging-, admin-, api-), (3) DN...'
result = assess('dns_enum', claim + ' ' + body)
print(f'dns_enum.subdomain_bruteforce -> {result}')

# Test pass_the_hash items
claim = 'Defense-in-depth hardening against Pass-the-Hash: Credential Guard, Protected Users, LSASS protection, tiered admin'
body = 'PtH mitigation requires layered defense. Priority controls: (1) Windows Defender Credential Guard (VBS): Virtualizes LSASS, isolates secrets, blocks hash injection (sekurlsa::pth fails), requires Win1...'
result = assess('pass_the_hash', claim + ' ' + body)
print(f'pass_the_hash.pth_mitigation_hardening_detailed -> {result}')

claim = 'Tool comparison for Pass-the-Hash: Impacket, Mimikatz, Rubeus, Evil-WinRM, CrackMapExec, FreeRDP'
body = 'PtH tool landscape: (1) Impacket (Python): psexec.py (SMB service), smbexec.py (named pipe), wmiexec.py (WMI/RPC), atexec.py (Task Scheduler), secretsdump.py (hash extraction), getTGT.py (OPTH). Cross...'
result = assess('pass_the_hash', claim + ' ' + body)
print(f'pass_the_hash.pth_tools_comparison_detailed -> {result}')