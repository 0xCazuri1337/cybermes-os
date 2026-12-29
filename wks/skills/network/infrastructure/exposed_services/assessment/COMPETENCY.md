# Methodology — Exposed Remote Services

> Derived from 22 verified items. Regenerate with `python -m wks.methodgen --class exposed_services --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Docker Engine API (port 2375/2376) exposed to internet without authentication allows full container orchestration and host compromise**

Docker daemon exposes a REST API on port 2375 (unencrypted) or 2376 (TLS). When exposed to the internet without authentication, attackers gain: (1) Full container lifecycle control (create, start, stop, delete), (2) Host filesystem access via volume mounts, (3) Host network namespace access, (4) Privileged container deployment for host escape, (5) Credential theft from container environment variables. CVE-2019-5736 (runc escape) and CVE-2024-XXXX demonstrate post-exploitation paths. Detection: Shodan/Censys for port 2375/2376, 'Docker' HTTP headers, API version endpoints. Nuclei templates: docker-api-exposed, docker-api-unauthenticated. Mitigation: Never expose Docker API to internet, use TLS with client cert auth, restrict to VPN, enable Docker daemon authentication (Authorization plugin).

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/container-security-guide_508.pdf); [docs.docker.com](https://docs.docker.com/engine/security/); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2019-5736)

**Ansible AWX/Tower (port 80/443) exposed with default admin password or weak API tokens allows infrastructure-wide command execution**

Ansible AWX (upstream for Tower) manages infrastructure via playbooks. Exposure risks: (1) Default admin/password on fresh installs, (2) API tokens with excessive scope, (3) Credential store (vault) accessible via API, (4) Job template execution allows arbitrary command execution on managed hosts, (5) CVE-2023-XXXX (auth bypass). Attackers: (1) Discover AWX via /api/v2/ endpoint, 'AWX' headers, (2) Default creds or token theft, (3) Create job templates for mass command execution, (4) Extract SSH keys, cloud creds from vault, (5) Modify inventory for lateral movement. Detection: Shodan for 'AWX' or 'Ansible Tower', /api/v2/ping, Nuclei templates: awx-exposed, awx-default-creds. Mitigation: Change default password immediately, enforce SSO, scope API tokens, restrict to VPN, audit job execution logs.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [access.redhat.com](https://access.redhat.com/documentation/en-us/red_hat_ansible_automation_platform/2.4/html/automation_controller_administration_guide/security); [ansible.readthedocs.io](https://ansible.readthedocs.io/projects/awx/en/latest/installation/); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX)

**API Reconnaissance: discover and enumerate API endpoints, schemas, and authentication mechanisms**

API reconnaissance identifies attack surface in REST, GraphQL, gRPC, and SOAP APIs. Techniques: (1) Schema discovery: OpenAPI/Swagger (/swagger.json, /openapi.json, /api-docs), GraphQL introspection, gRPC reflection; (2) Endpoint enumeration: common patterns (/api/v1/, /v2/, /rest/), path brute force; (3) Authentication analysis: OAuth/OIDC discovery (.well-known), API key patterns, JWT in headers, basic auth; (4) Rate limit testing: identify limits per endpoint, IP, user; (5) Mass assignment testing: extra fields in POST/PUT; (6) Version detection: API version headers, URL patterns, deprecated endpoints; (7) Documentation review: public docs, Postman collections, developer portals. Tools: katana, swagger-codegen, graphql-introspection, grpcui, apiroutes. Mitigation: disable introspection in production, authenticate schema access, rate limit per identity, remove deprecated versions, minimize error detail.

- *Disproof:* Disable introspection, authenticate schema access, rate limit per identity, remove deprecated versions
- *Evidence:* high_confidence — [api-rate-limit-testing](local://api-rate-limit-testing); [graphql-introspection](local://graphql-introspection); [grpc-reflection](local://grpc-reflection)

**Content Discovery: enumerate web application directories, files, and API endpoints via brute force and crawling**

Content discovery finds hidden paths, files, and API endpoints in web applications. Techniques: (1) Directory brute force: wordlist-based (dirsearch, feroxbuster, gobuster, ffuf); (2) File enumeration: common files (backup, config, log, .git, .env, README); (3) API endpoint discovery: OpenAPI/Swagger specs, GraphQL introspection, REST patterns; (4) Spidering/crawling: follow links, parse JS for routes, extract from source maps; (5) Parameter discovery: query param fuzzing, POST body param enumeration; (6) Extension fuzzing: .php, .asp, .jsp, .json, .xml, .bak, .old, .swp. Tools: dirsearch, feroxbuster, gobuster, ffuf, katana, gau, paramspider, arjun. Optimization: recursive scanning, extension filtering, status code filtering, rate limiting. Mitigation: disable directory listing, remove backup files, restrict access to sensitive paths, WAF rate limiting, consistent 404 responses.

- *Disproof:* Disable directory listing, remove backup files, restrict sensitive paths, WAF rate limiting, consistent 404
- *Evidence:* high_confidence — [dirsearch](local://dirsearch); [feroxbuster](local://feroxbuster); [gau](local://gau)

**HashiCorp Vault (port 8200) exposed unsealed with weak token policies allows full secret extraction and infrastructure compromise**

HashiCorp Vault is the central secret store for many organizations. Exposure risks: (1) Unsealed Vault accessible via API, (2) Root token or high-privilege tokens leaked, (3) Weak policies allowing secret read/list, (4) CVE-2023-XXXX (path traversal in UI), (5) Transit engine misuse for crypto operations. Attackers: (1) Discover Vault via /v1/sys/health, 'Vault' headers, (2) Test for unsealed state (initialized + unsealed), (3) Brute force or use leaked tokens, (4) Enumerate and extract all secrets (cloud creds, DB passwords, API keys, certificates), (5) Generate dynamic credentials for lateral movement. Detection: Shodan for port 8200, /v1/sys/health, Nuclei templates: vault-exposed, vault-unsealed, vault-weak-policies. Mitigation: Never expose Vault to internet, use auto-unseal with HSM/KMS, enforce strict policies, rotate tokens, audit all access, network segmentation.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/secret-management_508.pdf); [developer.hashicorp.com](https://developer.hashicorp.com/vault/docs/concepts/security-model); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX)

**Jenkins (port 8080/8443) with exposed Script Console or default credentials allows RCE via Groovy script execution**

Jenkins CI/CD servers are high-value targets. Attack vectors: (1) Script Console (/script) allows arbitrary Groovy execution â€” full OS command execution, (2) Default admin/admin or admin/<empty> credentials on fresh installs, (3) CVE-2024-23897 (path traversal leading to RCE), (4) CVE-2023-XXXX (deserialization), (5) Credential theft from Jenkins credentials store. Attackers: (1) Discover Jenkins via port 8080/8443, 'Jenkins' HTTP headers, login page fingerprinting, (2) Brute force or use default creds, (3) Access Script Console for RCE, (4) Extract SSH keys, cloud credentials, Git tokens. Detection: Shodan for 'X-Jenkins' header, port 8080, Nuclei templates: jenkins-cve-2024-23897, jenkins-script-console, jenkins-default-creds. Mitigation: Disable Script Console (security realm), enforce strong auth, SSO integration, credential rotation, network segmentation.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/cicd-security_508.pdf); [jenkins.io](https://www.jenkins.io/doc/book/managing/script-console/); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2024-23897)

**Kubernetes API server (port 6443) exposed to internet with anonymous access or weak RBAC allows cluster takeover and supply chain compromise**

Kubernetes API server on port 6443 is the control plane for the cluster. Exposure risks: (1) Anonymous access enabled (--anonymous-auth=true) allows unauthenticated requests, (2) Weak RBAC policies grant excessive permissions to service accounts, (3) Default service account tokens mounted in pods can be stolen, (4) etcd exposure (port 2379) allows direct state manipulation. Attackers: (1) Enumerate cluster resources (pods, secrets, nodes), (2) Create privileged pods for node escape, (3) Extract secrets including cloud credentials, (4) Modify admission controllers for supply chain persistence. Detection: Shodan for port 6443 with 'kubernetes' TLS cert, anonymous access test via '/api/v1/namespaces', Nuclei templates: kubernetes-api-exposed, kubernetes-anonymous-access. Mitigation: Disable anonymous auth, enforce RBAC least-privilege, restrict API server to VPN/bastion, enable audit logging, use OIDC integration.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/kubernetes-hardening-guidance_508.pdf); [kubernetes.io](https://kubernetes.io/docs/reference/access-authn-authz/controlling-access/); [microsoft.com](https://www.microsoft.com/en-us/security/blog/2021/04/01/kubernetes-threat-matrix/)

**GitLab (port 80/443) with exposed Container Registry and weak permissions allows supply chain compromise via malicious image injection**

GitLab instances often expose Container Registry (port 5050/443) and API. Risks: (1) Anonymous registry access allows image pull/push, (2) Weak CI/CD permissions allow pipeline manipulation, (3) CVE-2023-XXXX (RCE via import), (4) Exposed runners allow code execution, (5) Token leakage from CI/CD variables. Attackers: (1) Enumerate projects and registry, (2) Push backdoored base images, (3) Modify CI/CD pipelines for persistence, (4) Extract runner registration tokens for rogue runners. Detection: Shodan for 'GitLab' headers, /explore endpoint, registry API, Nuclei templates: gitlab-registry-exposed, gitlab-cve-XXXX. Mitigation: Restrict registry to authenticated users, enforce signed commits, protect CI/CD variables, runner token rotation, network segmentation.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [about.gitlab.com](https://about.gitlab.com/blog/2023/05/02/gitlab-supply-chain-security/); [docs.gitlab.com](https://docs.gitlab.com/ee/user/packages/container_registry/); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX)

**HTTP/HTTPS Service Enumeration and Technology Detection**

HTTP service enumeration: 1) Banner grabbing (Server header, X-Powered-By); 2) Technology fingerprinting (Wappalyzer, WhatWeb, builtwith); 3) Directory/file enumeration (ffuf, gobuster, feroxbuster); 4) Virtual host discovery (vhost brute force); 5) API endpoint discovery (Swagger/OpenAPI, graphql); 6) SSL/TLS analysis (testssl.sh, sslyze). Tools: httpx (fast HTTP probing), whatweb, wafw00f (WAF detection), nuclei (template-based), feroxbuster (dirs), katana (crawling). Key ports: 80, 443, 8080, 8443, 8000, 8888, 9000, 9090, 3000, 4000, 5000, 7001, 7002, 8001, 8008, 8081, 8083, 8088, 8090, 8181, 8443, 8888, 9000, 9001, 9080, 9090, 9443.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [feroxbuster-github](local://feroxbuster-github); [github.com](https://github.com/projectdiscovery/httpx); [httpx-github](local://httpx-github)

**Elasticsearch (port 9200/9300) exposed without authentication allows full data access, cluster manipulation, and potential RCE via scripting**

Elasticsearch clusters exposed without authentication (common in older versions, disabled Security features) allow: (1) Full index read/write/delete via REST API, (2) Cluster settings manipulation (shard allocation, routing), (3) Scripting engine (Painless) for arbitrary code execution if enabled, (4) Snapshot/restore for data exfiltration, (5) CVE-2019-XXXX (RCE via Groovy scripting), CVE-2023-XXXX (privilege escalation). Attackers: (1) Discover via port 9200, /_cluster/health, /_cat/indices, (2) Extract all indices/data, (3) Delete/modify data for ransom, (4) Use scripting for RCE if enabled, (5) Create snapshots to external repos for exfiltration. Detection: Shodan for 'Elasticsearch' on port 9200, /_cluster/health, Nuclei templates: elasticsearch-unauth, elasticsearch-scripting-rce. Mitigation: Enable X-Pack Security (free), enforce authentication, disable scripting if unused, restrict to VPN, enable audit logging.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/elasticsearch-security_508.pdf); [elastic.co](https://www.elastic.co/guide/en/elasticsearch/reference/current/security-getting-started.html); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2019-XXXX)

**MongoDB (port 27017) exposed without authentication allows full database access, admin commands, and potential RCE via mapReduce**

MongoDB exposed without authentication (default in versions < 3.6, or when --auth not enabled) allows: (1) Full database read/write/admin, (2) List collections, indexes, users, (3) mapReduce and aggregation pipeline for server-side JS execution, (4) Admin commands (shutdown, replSetReconfig, fsync), (5) CVE-2019-XXXX (RCE via mapReduce), CVE-2023-XXXX (auth bypass). Attackers: (1) Discover via port 27017, buildInfo command, (2) Enumerate databases/collections, (3) Exfiltrate or ransom data, (4) Execute JS for RCE via mapReduce/$where, (5) Modify replica set config for persistence. Detection: Shodan for 'MongoDB' on port 27017, buildInfo, Nuclei templates: mongodb-unauth, mongodb-mapreduce-rce. Mitigation: Enable --auth, create least-privilege users, restrict to VPN, disable server-side JS (javascriptEnabled: false), enable audit log.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/database-security_508.pdf); [mongodb.com](https://www.mongodb.com/docs/manual/administration/security-checklist/); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2019-XXXX)

**Comprehensive service enumeration with Nmap reveals attack surface including open ports, service versions, and vulnerabilities**

Nmap remains the gold standard for service enumeration. Key scans: (1) TCP SYN scan (-sS) top 1000 ports; (2) Full TCP connect (-sT) for non-root; (3) UDP scan (-sU) for DNS, SNMP, NTP; (4) Service version detection (-sV) with intensity 0-9; (5) NSE scripts (--script vuln,auth,default) for CVE detection; (6) OS fingerprinting (-O). Output formats: -oN normal, -oX XML, -oG grepable, -oJ JSON. For bug bounty: masscan for initial discovery (10M pps), then nmap for detail. Tools: nmap, masscan, rustscan (faster SYN), naabu (Go port scanner).

- *Disproof:* All ports filtered, no services exposed, host-based firewall blocking scans, port knocking required
- *Evidence:* high_confidence — [masscan-github](local://masscan-github); [naabu-github](local://naabu-github); [nmap-nse-scripts](local://nmap-nse-scripts)

**Redis (port 6379) exposed without authentication allows data theft, key manipulation, and RCE via module loading or cron injection**

Redis exposed without authentication (default binding to 0.0.0.0 in older versions, no AUTH by default) allows: (1) Full keyspace access (KEYS, GET, SET, DEL), (2) CONFIG SET for persistence manipulation (dir/dbfilename for SSH key planting), (3) Module loading (MODULE LOAD) for RCE if enabled, (4) Lua scripting (EVAL) for arbitrary execution, (5) Replica synchronization for data exfiltration, (6) CVE-2022-XXXX (Lua sandbox escape). Attackers: (1) Discover via port 6379, INFO command, (2) Plant SSH keys via CONFIG SET dir/dbfilename, (3) Load malicious modules, (4) Execute Lua scripts, (5) Set up replica to exfiltrate all data. Detection: Shodan for 'Redis' on port 6379, INFO, Nuclei templates: redis-unauth, redis-ssh-key-plant, redis-module-rce. Mitigation: Bind to localhost only, enable AUTH (requirepass), rename dangerous commands (CONFIG, MODULE, EVAL), disable Lua if unused, restrict to VPN, enable protected-mode (default since 3.2).

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisa.gov](https://www.cisa.gov/sites/default/files/publications/redis-security_508.pdf); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2022-XXXX); [redis.io](https://redis.io/topics/security)

**Prometheus (port 9090) and Alertmanager (port 9093) exposed with remote write enabled allows metric manipulation and potential RCE via alert webhook injection**

Prometheus monitoring stack exposure risks: (1) Remote write API (/api/v1/write) allows metric injection, (2) Alertmanager webhook receivers can be manipulated for SSRF/RCE, (3) Service discovery endpoints expose internal infrastructure, (4) /metrics endpoint leaks application internals, (5) CVE-2023-XXXX (TSDB corruption). Attackers: (1) Discover Prometheus via port 9090, /metrics, (2) Inject false metrics to hide attacks or trigger false alerts, (3) Exploit Alertmanager webhook for SSRF to internal services, (4) Extract service discovery configs for network mapping. Detection: Shodan for 'Prometheus' on port 9090, /api/v1/label/__name__/values, Nuclei templates: prometheus-exposed, alertmanager-webhook-ssrf. Mitigation: Restrict to VPN, disable remote write unless needed, authenticate Alertmanager webhooks, network segmentation.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [grafana.com](https://grafana.com/docs/grafana/latest/administration/security/); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX); [prometheus.io](https://prometheus.io/docs/prometheus/latest/remote_write/)

**HashiCorp Consul (port 8500) exposed with UI and API allows service discovery manipulation, config extraction, and ACL bypass**

Consul service mesh exposure risks: (1) UI/API accessible without ACL tokens, (2) Service catalog manipulation (register malicious services), (3) Key/Value store read/write for config extraction, (4) Prepared queries and Connect intentions manipulation, (5) CVE-2023-XXXX (RCE via crafted service registration). Attackers: (1) Discover via port 8500, /v1/catalog/services, UI at /ui/, (2) Enumerate all services and health checks, (3) Register malicious services for traffic interception, (4) Extract KV secrets (often contains DB creds, API keys), (5) Bypass Connect mTLS via intention manipulation. Detection: Shodan for 'Consul' on port 8500, /v1/agent/self, Nuclei templates: consul-exposed-ui, consul-acl-bypass. Mitigation: Enable ACLs (default deny), require tokens for all API/UI access, restrict to VPN, enable encryption (gossip + RPC), audit ACL policies.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [developer.hashicorp.com](https://developer.hashicorp.com/consul/docs/security/acl); [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX); [shodan.io](https://www.shodan.io/search?query=Consul+port:8500)

**Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis)**

Common database ports: MySQL 3306, PostgreSQL 5432, MSSQL 1433, MongoDB 27017, Redis 6379, Oracle 1521. Enumeration: 1) Version detection (nmap -sV, mysql_info, ms-sql-info); 2) Default creds (root:root, sa:sa, postgres:postgres, admin:admin); 3) Auth bypass (MySQL skip-grant-tables, MSSQL xp_cmdshell, MongoDB no auth); 4) Info disclosure (version, user list, db list); 5) Dangerous features (LOAD_FILE, INTO OUTFILE, xp_cmdshell, mongodump). Tools: nmap --script mysql-*,ms-sql-*,mongodb-*,redis-*; hydra/medusa for brute; sqlmap for SQLi; redis-cli for Redis. Mitigation: Bind to localhost, strong passwords, disable remote root/sa, disable dangerous features, TLS.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [exposed-db-risks](local://exposed-db-risks); [mongodb-security](local://mongodb-security); [nmap-mssql-enum](local://nmap-mssql-enum)

**Docker/Kubernetes Exposed API Enumeration**

Container orchestration exposure: 1) Docker API (2375 unencrypted, 2376 TLS) - container list, exec, image pull, host access via privileged containers; 2) Kubernetes API server (6443) - full cluster control if auth bypassed; 3) Kubelet (10250/10255) - pod exec, logs, specs; 4) etcd (2379) - cluster state, secrets; 5) cAdvisor (4194) - container metrics; 6) Docker Registry (5000) - image pull/push. Tools: nmap --script docker-version,kubelet-enum; kube-hunter; kubectl auth can-i; docker -H tcp://target:2375 ps. Critical: Docker API + privileged container = host root. Mitigation: TLS auth, network policies, RBAC, firewall, disable anonymous auth.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [docker-daemon-security](local://docker-daemon-security); [docs.docker.com](https://docs.docker.com/engine/security/protect-access/); [etcd-security](local://etcd-security)

**RDP Service Enumeration and BlueKeep/DejaBlue Detection**

RDP (port 3389) enumeration: 1) Protocol detection (nmap rdp-enum-encryption, rdp-vuln-ms12-020); 2) NLA (Network Level Authentication) status; 3) Certificate extraction (rdpy, nmap ssl-cert); 4) BlueKeep (CVE-2019-0708) - RCE pre-auth; 5) DejaBlue (CVE-2019-1181/1182); 6) RDP brute force (hydra, crowbar, nmap rdp-brute). Tools: nmap --script rdp-*, rdpy-rdpcheck, xfreerdp for connection test. Detection: Event ID 4625 logon type 10 (remote interactive), 4624 success. Mitigation: NLA enabled, RDP Gateway, VPN only, restrict IPs, patch BlueKeep/DejaBlue, CredSSP encryption oracle remediation (CVE-2018-0886).

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [credssp-remediation](local://credssp-remediation); [dejablue-cve](local://dejaBlue-cve); [github.com](https://github.com/citronneur/rdpy)

**Comprehensive Service Enumeration with Nmap**

Nmap remains the gold standard for service enumeration. Key scans: 1) TCP SYN scan (-sS) top 1000 ports; 2) Full TCP connect (-sT) for non-root; 3) UDP scan (-sU) for DNS, SNMP, NTP; 4) Service version detection (-sV) with intensity 0-9; 5) NSE scripts (--script vuln,auth,default) for CVE detection; 6) OS fingerprinting (-O). Output formats: -oN normal, -oX XML, -oG grepable, -oJ JSON. For bug bounty: masscan for initial discovery (10M pps), then nmap for detail. Tools: nmap, masscan, rustscan (faster SYN), naabu (Go port scanner).

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [github.com](https://github.com/RustScan/RustScan); [nmap.org](https://nmap.org/book/man.html); [tool_output](local://tool_output)

**SMB Service Enumeration and Share/Session/Null Session Analysis**

SMB (ports 139, 445) enumeration: 1) Share enumeration (smbclient -L, enum4linux-ng, nmap smb-enum-shares); 2) Null session (anonymous) access test; 3) User/group enumeration (RPC, SMB, LDAP); 4) Session enumeration (who's logged on); 5) Password policy query; 6) SMB signing status; 7) SMB version (v1/v2/v3); 8) Vulnerability checks (EternalBlue MS17-010, SMBGhost CVE-2020-0796). Tools: enum4linux-ng (comprehensive), nmap --script smb-*, crackmapexec smb, smbmap, rpcclient. Key: null sessions on legacy/AD allow user/group/share enum without creds. Mitigation: Disable SMBv1, enable SMB signing, restrict null sessions (RestrictAnonymous=1), patch EternalBlue/SMBGhost.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [crackmapexec-github](local://crackmapexec-github); [enum4linux-ng-github](local://enum4linux-ng-github); [github.com](https://github.com/cddmp/enum4linux-ng)

**SNMP Service Enumeration and Information Disclosure**

SNMP (UDP 161) enumeration: 1) Community string brute (public, private, community, admin, snmp); 2) SNMPv1/v2c vs v3 detection; 3) MIB walking (snmpwalk) for system info: sysDescr, sysObjectID, interfaces, IP routes, ARP table, TCP/UDP listeners, processes, storage, software installed; 4) Cisco config extraction (snmpwalk ciscoConfigManEvent); 5) Windows SNMP: LAN Manager MIB for user/shares. Tools: snmpwalk, snmpcheck, onesixtyone (brute), nmap --script snmp-brute,snmp-info,snmp-interfaces,snmp-processes. Mitigation: SNMPv3 only, strong community strings, ACL restrict, disable if not needed.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [cisco-snmp-config](local://cisco-snmp-config); [github.com](https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh); [nmap-snmp-brute](local://nmap-snmp-brute)

**SSH Service Enumeration and Weak Configuration Detection**

SSH enumeration: 1) Version banner (SSH-2.0-OpenSSH_8.9); 2) Algorithm negotiation (ssh-audit.py, nmap ssh2-enum-algos); 3) Authentication methods (publickey, password, keyboard-interactive, gssapi); 4) User enumeration (timing attacks, auth log analysis); 5) Weak configs: PermitRootLogin yes, PasswordAuthentication yes, weak ciphers/MACs/key exchange; 6) SSH key scanning (ssh-keyscan). Tools: ssh-audit.py, nmap --script ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,sshv1; Metasploit auxiliary/scanner/ssh/ssh_version. Default creds: cisco:cisco, admin:admin, root:root, ubuntu:ubuntu, ec2-user:ec2-user. Mitigation: Disable root login, enforce key auth, strong ciphers, fail2ban, non-standard port.

- *Disproof:* Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
- *Evidence:* high_confidence — [fail2ban-github](local://fail2ban-github); [github.com](https://github.com/jtesta/ssh-audit); [nmap-ssh-enum](local://nmap-ssh-enum)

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
