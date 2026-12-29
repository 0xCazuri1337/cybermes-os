<!-- GENERATED from db/wks.db — do not edit -->
# Service-Specific Configuration Assessment

> surface: `net` · CWE: CWE-16 · OWASP: —
> maturity: **researching** — 14 items, 14 supported, 0 FP rules, 0 chains

A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.

**Aliases:** service configuration, configuration assessment, service hardening, protocol configuration, misconfigured service

## Technique

- **HashiCorp Vault enumeration for secret access and cluster compromise**  
  `high_confidence` · score 0.89 · disproved by: Auto-unseal, MFA, short TTL, audit devices, no dev mode
  sources: <https://blog.detectify.com/2022/04/15/vault-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-28841> · <https://developer.hashicorp.com/vault/api-docs> · <https://developer.hashicorp.com/vault/tutorials/security> · <https://www.shodan.io/search?query=Vault+port%3A8200>
- **Kubernetes API server enumeration for cluster access and privilege escalation**  
  `high_confidence` · score 0.8625 · disproved by: Private API server, RBAC enforced, network policies active, audit logging enabled
  sources: <https://blog.aquasec.com/kubernetes-security-best-practices> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-1002105> · <https://github.com/aquasecurity/kube-hunter> · <https://github.com/inguardians/peirates> · <https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.28/>
- **Docker daemon exposure for container escape and host compromise**  
  `high_confidence` · score 0.86 · disproved by: Docker TCP socket not exposed, TLS auth enabled, rootless mode, user namespaces
  sources: <https://docs.docker.com/engine/security/> · <https://blog.detectify.com/2019/08/20/docker-daemon-exposure/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-5736> · <https://docs.docker.com/engine/api/v1.45/> · <https://www.shodan.io/search?query=Docker+port%3A2375>
- **Jenkins Script Console enumeration for RCE and credential theft**  
  `high_confidence` · score 0.835 · disproved by: Auth enabled, matrix auth, script security, CSRF protection, updated
  sources: <https://blog.detectify.com/2019/03/15/jenkins-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-23897> · <https://www.jenkins.io/doc/book/managing/script-console/> · <https://www.jenkins.io/doc/book/security/> · <https://www.shodan.io/search?query=Jenkins+port%3A8080>
- **Apache Solr enumeration for data access, RCE, and cluster compromise**  
  `high_confidence` · score 0.8265 · disproved by: Auth enabled, DIH disabled, config API secured, updated
  sources: <https://blog.detectify.com/2019/11/15/solr-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-12629> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-0193> · <https://solr.apache.org/guide/security.html> · <https://www.shodan.io/search?query=Solr+port%3A8983>
- **Apache Kafka enumeration for message access, cluster config, and data exfiltration**  
  `high_confidence` · score 0.799 · disproved by: SASL (SCRAM/Kerberos), TLS, ACLs, quotas enabled
  sources: <https://blog.detectify.com/2021/08/15/kafka-security/> · <https://github.com/edenhill/kafkacat> · <https://kafka.apache.org/documentation/#security> · <https://kafka.apache.org/documentation/#security_acl> · <https://www.shodan.io/search?query=Kafka+port%3A9092>
- **Automated service enumeration pipeline with nuclei, nmap, and custom scripts**  
  `high_confidence` · score 0.799 · disproved by: Pipeline configured with proper prioritization, alerting, and deduplication
  sources: <https://blog.detectify.com/2022/02/15/automated-service-enumeration/> · <https://github.com/blacklanternsecurity/bbot> · <https://github.com/projectdiscovery/nuclei-templates> · <https://github.com/six2dez/reconftw> · <https://nmap.org/book/man-version-detection.html>
- **Elasticsearch enumeration for data access, RCE, and cluster compromise**  
  `high_confidence` · score 0.799 · disproved by: X-Pack Security enabled, TLS, API keys, dynamic scripting disabled
  sources: <https://blog.detectify.com/2018/05/15/elasticsearch-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-3120> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2015-1427> · <https://www.elastic.co/guide/en/elasticsearch/reference/current/security-settings.html> · <https://www.shodan.io/search?query=Elasticsearch+port%3A9200>
- **GitLab API enumeration for source code access, CI/CD abuse, and supply chain**  
  `high_confidence` · score 0.799 · disproved by: Token scopes limited, tokens expired, private by default, SAST enabled
  sources: <https://blog.detectify.com/2021/05/15/gitlab-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22205> · <https://docs.gitlab.com/ee/api/> · <https://docs.gitlab.com/ee/security/> · <https://www.shodan.io/search?query=GitLab>
- **MongoDB enumeration for data theft, command execution, and ransomware**  
  `high_confidence` · score 0.799 · disproved by: Auth enabled, bindIp localhost, TLS, RBAC configured
  sources: <https://blog.detectify.com/2017/01/15/mongodb-security/> · <https://www.mongodb.com/docs/manual/security/> · <https://www.mongodb.com/docs/manual/tutorial/server-side-javascript/> · <https://www.shodan.io/search?query=MongoDB+port%3A27017> · <https://www.zdnet.com/article/mongodb-ransomware-attacks/>
- **PostgreSQL enumeration for data access, command execution, and lateral movement**  
  `high_confidence` · score 0.799 · disproved by: Strong passwords, scram-sha-256, SSL, row-level security, no trust auth
  sources: <https://blog.detectify.com/2020/02/15/postgresql-security/> · <https://www.postgresql.org/docs/current/auth-methods.html> · <https://www.postgresql.org/docs/current/extensions.html> · <https://www.postgresql.org/docs/current/sql-copy.html> · <https://www.shodan.io/search?query=PostgreSQL+port%3A5432>
- **RabbitMQ enumeration for queue access, management API abuse, and message theft**  
  `high_confidence` · score 0.799 · disproved by: Strong passwords, guest user deleted, TLS, management disabled on public
  sources: <https://blog.detectify.com/2020/12/15/rabbitmq-security/> · <https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-32687> · <https://www.rabbitmq.com/management.html> · <https://www.rabbitmq.com/ssl.html> · <https://www.shodan.io/search?query=RabbitMQ+port%3A15672>
- **Redis enumeration for data theft, command execution, and persistence**  
  `high_confidence` · score 0.799 · disproved by: requirepass set, dangerous commands renamed, bind localhost, TLS enabled
  sources: <https://blog.detectify.com/2018/11/15/redis-security/> · <https://github.com/RicterZ/redis-rogue-server> · <https://redis.io/commands/eval> · <https://redis.io/topics/security> · <https://www.shodan.io/search?query=Redis+port%3A6379>
- **Prometheus enumeration for metric scraping, service discovery, and alerting abuse**  
  `high_confidence` · score 0.763 · disproved by: Basic auth, TLS, reverse proxy, remote write disabled
  sources: <https://blog.detectify.com/2020/10/15/prometheus-security/> · <https://github.com/prometheus/prometheus/issues/3985> · <https://prometheus.io/docs/prometheus/latest/guidelines/> · <https://prometheus.io/docs/prometheus/latest/querying/api/> · <https://www.shodan.io/search?query=Prometheus+port%3A9090>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
