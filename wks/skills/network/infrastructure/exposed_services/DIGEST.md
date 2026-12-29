<!-- GENERATED from db/wks.db — do not edit -->
# Exposed Remote Services

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 23 items, 22 supported, 0 FP rules, 0 chains

An administrative protocol reachable from where it should not be concedes its authentication surface to that reachability.

**Aliases:** exposed service, exposed services, remote services, internet facing service, management interface exposure

## Technique

- **Docker Engine API (port 2375/2376) exposed to internet without authentication allows full container orchestration and host compromise**  
  `high_confidence` · score 0.915 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://docs.docker.com/engine/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2019-5736> · <https://unit42.paloaltonetworks.com/docker-api-attack/> · <https://www.cisa.gov/sites/default/files/publications/container-security-guide_508.pdf> · <https://www.shodan.io/search?query=port:2375>
- **Ansible AWX/Tower (port 80/443) exposed with default admin password or weak API tokens allows infrastructure-wide command execution**  
  `high_confidence` · score 0.89 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://access.redhat.com/documentation/en-us/red_hat_ansible_automation_platform/2.4/html/automation_controller_administration_guide/security> · <https://ansible.readthedocs.io/projects/awx/en/latest/api/authentication/> · <https://ansible.readthedocs.io/projects/awx/en/latest/installation/> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://www.shodan.io/search?query=AWX>
- **API Reconnaissance: discover and enumerate API endpoints, schemas, and authentication mechanisms**  
  `high_confidence` · score 0.89 · disproved by: Disable introspection, authenticate schema access, rate limit per identity, remove deprecated versions
  sources: <local://api-rate-limit-testing> · <local://graphql-introspection> · <local://grpc-reflection> · <local://openapi-discovery> · <local://owasp-api-top10>
- **Content Discovery: enumerate web application directories, files, and API endpoints via brute force and crawling**  
  `high_confidence` · score 0.8815 · disproved by: Disable directory listing, remove backup files, restrict sensitive paths, WAF rate limiting, consistent 404
  sources: <local://dirsearch> · <local://feroxbuster> · <local://gau> · <local://katana-crawler> · <local://paramspider>
- **HashiCorp Vault (port 8200) exposed unsealed with weak token policies allows full secret extraction and infrastructure compromise**  
  `high_confidence` · score 0.8625 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://developer.hashicorp.com/vault/docs/concepts/security-model> · <https://developer.hashicorp.com/vault/tutorials/operations/operations-hardening> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://www.cisa.gov/sites/default/files/publications/secret-management_508.pdf> · <https://www.shodan.io/search?query=port:8200>
- **Jenkins (port 8080/8443) with exposed Script Console or default credentials allows RCE via Groovy script execution**  
  `high_confidence` · score 0.8625 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://nvd.nist.gov/vuln/detail/CVE-2024-23897> · <https://www.cisa.gov/sites/default/files/publications/cicd-security_508.pdf> · <https://www.jenkins.io/doc/book/managing/script-console/> · <https://www.jenkins.io/security/advisories/> · <https://www.shodan.io/search?query=X-Jenkins>
- **Kubernetes API server (port 6443) exposed to internet with anonymous access or weak RBAC allows cluster takeover and supply chain compromise**  
  `high_confidence` · score 0.8625 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://kubernetes.io/docs/reference/access-authn-authz/controlling-access/> · <https://nvd.nist.gov/vuln/detail/CVE-2020-8554> · <https://www.cisa.gov/sites/default/files/publications/kubernetes-hardening-guidance_508.pdf> · <https://www.microsoft.com/en-us/security/blog/2021/04/01/kubernetes-threat-matrix/> · <https://www.shodan.io/search?query=kubernetes+port:6443>
- **GitLab (port 80/443) with exposed Container Registry and weak permissions allows supply chain compromise via malicious image injection**  
  `high_confidence` · score 0.854 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://about.gitlab.com/blog/2023/05/02/gitlab-supply-chain-security/> · <https://docs.gitlab.com/ee/user/packages/container_registry/> · <https://docs.gitlab.com/runner/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://www.shodan.io/search?query=GitLab>
- **HTTP/HTTPS Service Enumeration and Technology Detection**  
  `high_confidence` · score 0.854 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://github.com/projectdiscovery/httpx> · <https://github.com/projectdiscovery/nuclei> · <local://feroxbuster-github> · <local://httpx-github> · <local://nuclei-github> · <local://tool_output> · <local://wappalyzer-github> · <local://whatweb-github>
- **Elasticsearch (port 9200/9300) exposed without authentication allows full data access, cluster manipulation, and potential RCE via scripting**  
  `high_confidence` · score 0.835 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://nvd.nist.gov/vuln/detail/CVE-2019-XXXX> · <https://www.cisa.gov/sites/default/files/publications/elasticsearch-security_508.pdf> · <https://www.elastic.co/blog/elasticsearch-ransomware> · <https://www.elastic.co/guide/en/elasticsearch/reference/current/security-getting-started.html> · <https://www.shodan.io/search?query=port:9200>
- **MongoDB (port 27017) exposed without authentication allows full database access, admin commands, and potential RCE via mapReduce**  
  `high_confidence` · score 0.835 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://nvd.nist.gov/vuln/detail/CVE-2019-XXXX> · <https://www.cisa.gov/sites/default/files/publications/database-security_508.pdf> · <https://www.mongodb.com/blog/post/mongodb-security-ransomware> · <https://www.mongodb.com/docs/manual/administration/security-checklist/> · <https://www.shodan.io/search?query=MongoDB+port:27017>
- **Comprehensive service enumeration with Nmap reveals attack surface including open ports, service versions, and vulnerabilities**  
  `high_confidence` · score 0.835 · disproved by: All ports filtered, no services exposed, host-based firewall blocking scans, port knocking required
  sources: <local://masscan-github> · <local://naabu-github> · <local://nmap-nse-scripts> · <local://nmap-ref-guide> · <local://rustscan-github>
- **Redis (port 6379) exposed without authentication allows data theft, key manipulation, and RCE via module loading or cron injection**  
  `high_confidence` · score 0.835 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://nvd.nist.gov/vuln/detail/CVE-2022-XXXX> · <https://redis.io/topics/security> · <https://redis.io/topics/security#ssh-key-planting> · <https://www.cisa.gov/sites/default/files/publications/redis-security_508.pdf> · <https://www.shodan.io/search?query=Redis+port:6379>
- **Prometheus (port 9090) and Alertmanager (port 9093) exposed with remote write enabled allows metric manipulation and potential RCE via alert webhook injection**  
  `high_confidence` · score 0.8265 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://grafana.com/docs/grafana/latest/administration/security/> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://prometheus.io/docs/alerting/latest/configuration/#webhook_config> · <https://prometheus.io/docs/prometheus/latest/remote_write/> · <https://www.shodan.io/search?query=Prometheus+port:9090>
- **HashiCorp Consul (port 8500) exposed with UI and API allows service discovery manipulation, config extraction, and ACL bypass**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://developer.hashicorp.com/consul/docs/connect> · <https://developer.hashicorp.com/consul/docs/security/acl> · <https://developer.hashicorp.com/consul/tutorials/security/harden-consul> · <https://nvd.nist.gov/vuln/detail/CVE-2023-XXXX> · <https://www.shodan.io/search?query=Consul+port:8500>
- **Database Service Enumeration (MySQL, PostgreSQL, MSSQL, MongoDB, Redis)**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://nmap.org/nsedoc/scripts/ms-sql-info.html> · <https://nmap.org/nsedoc/scripts/mysql-info.html> · <local://exposed-db-risks> · <local://mongodb-security> · <local://nmap-mssql-enum> · <local://nmap-mysql-enum> · <local://redis-security> · <local://tool_output>
- **Docker/Kubernetes Exposed API Enumeration**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://docs.docker.com/engine/security/protect-access/> · <https://github.com/aquasecurity/kube-hunter> · <local://docker-daemon-security> · <local://etcd-security> · <local://k8s-anon-auth> · <local://kube-hunter-github> · <local://kubelet-security> · <local://tool_output>
- **RDP Service Enumeration and BlueKeep/DejaBlue Detection**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://github.com/citronneur/rdpy> · <https://nmap.org/nsedoc/scripts/rdp-vuln-ms12-020.html> · <local://credssp-remediation> · <local://dejaBlue-cve> · <local://nla-mitigation> · <local://nmap-rdp-vuln> · <local://rdpy-github> · <local://tool_output>
- **Comprehensive Service Enumeration with Nmap**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://github.com/RustScan/RustScan> · <https://nmap.org/book/man.html> · <local://tool_output>
- **SMB Service Enumeration and Share/Session/Null Session Analysis**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/cddmp/enum4linux-ng> · <local://crackmapexec-github> · <local://enum4linux-ng-github> · <local://smb-signing> · <local://smb-vulns> · <local://smbv1-disable> · <local://tool_output>
- **SNMP Service Enumeration and Information Disclosure**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://github.com/offensive-security/exploitdb/tree/master/exploits/multiple/remote/5068.sh> · <https://nmap.org/nsedoc/scripts/snmp-brute.html> · <local://cisco-snmp-config> · <local://nmap-snmp-brute> · <local://onesixtyone-github> · <local://snmp-enum-script> · <local://snmpv3-security> · <local://tool_output>
- **SSH Service Enumeration and Weak Configuration Detection**  
  `high_confidence` · score 0.799 · disproved by: Service not exposed to internet, firewall rules restrict access, authentication enforced, non-default ports used
  sources: <https://github.com/jtesta/ssh-audit> · <https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html> · <local://fail2ban-github> · <local://nmap-ssh-enum> · <local://openssh-security> · <local://ssh-audit-github> · <local://ssh-weak-configs> · <local://tool_output>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
