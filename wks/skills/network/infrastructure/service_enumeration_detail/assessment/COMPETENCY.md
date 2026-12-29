# Methodology — Service-Specific Configuration Assessment

> Derived from 14 verified items. Regenerate with `python -m wks.methodgen --class service_enumeration_detail --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A service's own configuration — signing, binding, authentication method — determines whether its protocol weaknesses are reachable.

**References.** CWE-16

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**HashiCorp Vault enumeration for secret access and cluster compromise**

Vault enumeration chain: (1) Discover exposed Vault: Shodan 'Vault', port:8200, (2) Version: GET /v1/sys/health, (3) Seal status: sealed/unsealed, (4) Auth methods: GET /v1/sys/auth, (5) Mounts: GET /v1/sys/mounts - secret engines, (6) Token auth: X-Vault-Token header, (7) AppRole: role_id + secret_id, (8) Kubernetes auth: JWT + role, (9) Transit engine: encrypt/decrypt/sign/verify, (10) Tools: vault CLI, hvac (Python), (11) CVE-2022-28841: path traversal, (12) Misconfigs: dev mode, root token exposure, weak policies, (13) Prevention: auto-unseal, MFA, short TTL, audit devices, (14) Detection: token creation, policy changes, seal/unseal, auth failures.

- *Disproof:* Auto-unseal, MFA, short TTL, audit devices, no dev mode
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2022/04/15/vault-security/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-28841); [developer.hashicorp.com](https://developer.hashicorp.com/vault/api-docs)

**Kubernetes API server enumeration for cluster access and privilege escalation**

Kubernetes API server enumeration chain: (1) Discover exposed API server: Shodan 'Kubernetes', port:6443, 8443, 10250, (2) Anonymous access: GET /api, /version, /healthz, /metrics, (3) Service account tokens: /var/run/secrets/kubernetes.io/serviceaccount/token, (4) RBAC enumeration: list roles, rolebindings, clusterroles, clusterrolebindings, (5) Node access: kubelet API on 10250/10255, (6) etcd: port 2379, 2380 - cluster state, secrets, (7) Tools: kubectl, kube-hunter, kubeaudit, peirates, (8) CVE-2018-1002105: proxy subresource privilege escalation, (9) Misconfigs: anonymous auth, weak RBAC, public API, (10) Prevention: RBAC, network policies, audit logging, private API, (11) Detection: anonymous requests, unusual API calls, token usage.

- *Disproof:* Private API server, RBAC enforced, network policies active, audit logging enabled
- *Evidence:* high_confidence — [blog.aquasec.com](https://blog.aquasec.com/kubernetes-security-best-practices); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-1002105); [github.com](https://github.com/aquasecurity/kube-hunter)

**Docker daemon exposure for container escape and host compromise**

Docker daemon enumeration chain: (1) Discover exposed Docker: Shodan 'Docker', port:2375 (unencrypted), 2376 (TLS), (2) API version: GET /version, /info, (3) Container enumeration: GET /containers/json?all=1, (4) Image enumeration: GET /images/json, (5) Exec/Create containers: POST /containers/create, POST /exec, (6) Host mount: -v /:/host for filesystem access, (7) Privileged container: --privileged for host access, (8) Tools: docker CLI (DOCKER_HOST), docker-explorer, (9) CVE-2019-5736: runc escape, (10) Misconfigs: no TLS, no auth, public exposure, (11) Prevention: TLS auth, rootless mode, user namespaces, (12) Detection: unusual container creates, exec, host mounts.

- *Disproof:* Docker TCP socket not exposed, TLS auth enabled, rootless mode, user namespaces
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2019/08/20/docker-daemon-exposure/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-5736); [docs.docker.com](https://docs.docker.com/engine/security/)

**Jenkins Script Console enumeration for RCE and credential theft**

Jenkins enumeration chain: (1) Discover exposed Jenkins: Shodan 'Jenkins', port:8080, 8443, (2) Version: /login, /api/json, (3) Script Console: /script - Groovy execution as Jenkins user, (4) Credentials: /credentials/ - decrypt stored secrets, (5) Build history: /job/*/build/*/log - secrets in logs, (6) Agent/Node: /computer/ - agent compromise, (7) Pipeline: /pipeline-syntax - Groovy sandbox bypass, (8) Tools: jenkins-cli, jenkinsapi, custom scripts, (9) CVE-2024-23897: path traversal -> RCE, (10) Misconfigs: no auth, weak auth, script console enabled, (11) Prevention: auth, matrix auth, script security, CSRF, update, (12) Detection: script console usage, credential access, agent connections.

- *Disproof:* Auth enabled, matrix auth, script security, CSRF protection, updated
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2019/03/15/jenkins-security/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-23897); [jenkins.io](https://www.jenkins.io/doc/book/managing/script-console/)

**Apache Solr enumeration for data access, RCE, and cluster compromise**

Solr enumeration chain: (1) Discover exposed Solr: Shodan 'Solr', port:8983, (2) Cores/Collections: /solr/admin/cores, /api/collections, (3) Config: /solr/<core>/config - request handlers, (4) DataImportHandler: DIH for arbitrary file read/JNDI RCE, (5) Velocity/FreeMarker templates: RCE via template injection, (6) Replication: /replication - master/slave, (7) Config API: /api/cores/<core>/config - modify config, (8) Tools: solr-client, custom scripts, (9) CVE-2019-0193: DataImportHandler RCE, CVE-2017-12629: RCE via runExecutable, (10) Misconfigs: no auth, default config, DIH enabled, (11) Prevention: auth, disable DIH, secure config API, update, (12) Detection: config changes, DIH usage, template access.

- *Disproof:* Auth enabled, DIH disabled, config API secured, updated
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2019/11/15/solr-security/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-0193); [shodan.io](https://www.shodan.io/search?query=Solr+port%3A8983)

**Apache Kafka enumeration for message access, cluster config, and data exfiltration**

Kafka enumeration chain: (1) Discover exposed Kafka: Shodan 'Kafka', port:9092, 9093, (2) Broker list: bootstrap.servers, (3) Topics: list topics, describe configs, (4) Consumer groups: list groups, describe offsets, (5) ACLs: describe ACLs, (6) Config: describe cluster config, (7) Tools: kafka-topics.sh, kafka-consumer-groups.sh, kafkacat, (8) KRaft mode: metadata quorum, (9) Misconfigs: no auth (PLAINTEXT), no ACLs, public exposure, (10) Prevention: SASL (SCRAM, Kerberos), TLS, ACLs, quota, (11) Detection: topic creation, consumer group joins, config changes, offset resets.

- *Disproof:* SASL (SCRAM/Kerberos), TLS, ACLs, quotas enabled
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2021/08/15/kafka-security/); [github.com](https://github.com/edenhill/kafkacat); [kafka.apache.org](https://kafka.apache.org/documentation/#security)

**Automated service enumeration pipeline with nuclei, nmap, and custom scripts**

Service enumeration automation chain: (1) Target discovery: subdomain enum -> httpx -> live hosts, (2) Port scan: nmap -sS -p- --min-rate 1000, (3) Service detection: nmap -sV --version-intensity 9, (4) Nuclei templates: -t cves/ -t exposures/ -t misconfigurations/, (5) Custom scripts: per-service enumeration (Redis INFO, PostgreSQL version, etc.), (6) Output parsing: JSON/CSV for downstream, (7) Deduplication: by host:port:service, (8) Prioritization: CVSS, exploitability, hunting value, (9) Tools: reconftw, bbot, custom pipeline, (10) CI/CD: scheduled runs, alerting on new findings, (11) Reporting: executive summary, technical details, remediation.

- *Disproof:* Pipeline configured with proper prioritization, alerting, and deduplication
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2022/02/15/automated-service-enumeration/); [github.com](https://github.com/six2dez/reconftw); [nmap.org](https://nmap.org/book/man-version-detection.html)

**Elasticsearch enumeration for data access, RCE, and cluster compromise**

Elasticsearch enumeration chain: (1) Discover exposed ES: Shodan 'Elasticsearch', port:9200, 9300, (2) Cluster health: GET /_cluster/health, (3) Indices: GET /_cat/indices, (4) Nodes: GET /_cat/nodes, (5) Groovy/Painless scripting: _search with script for RCE (CVE-2014-3120, CVE-2015-1427), (6) Snapshot/restore: register repo, restore malicious snapshot, (7) _cluster/settings: persistent settings modification, (8) Tools: curl, elasticsearch-exploit, (9) Misconfigs: no auth (pre-6.8), public exposure, dynamic scripting enabled, (10) Prevention: X-Pack Security, TLS, API keys, disable dynamic scripting, (11) Detection: script queries, snapshot API, settings changes.

- *Disproof:* X-Pack Security enabled, TLS, API keys, dynamic scripting disabled
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2018/05/15/elasticsearch-security/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-3120); [elastic.co](https://www.elastic.co/guide/en/elasticsearch/reference/current/security-settings.html)

**GitLab API enumeration for source code access, CI/CD abuse, and supply chain**

GitLab enumeration chain: (1) Discover exposed GitLab: Shodan 'GitLab', port:80, 443, (2) Version: /api/v4/version, (3) Public projects: /api/v4/projects?visibility=public, (4) Access tokens: personal, project, group, deploy tokens, (5) CI/CD variables: /api/v4/projects/:id/variables - secrets, (6) Pipeline triggers: /api/v4/projects/:id/trigger/pipeline, (7) Container Registry: /api/v4/projects/:id/registry/repositories, (8) Package Registry: npm, maven, pypi packages, (9) Tools: gitlab-cli, python-gitlab, (10) CVE-2021-22205: ExifTool RCE, (11) Misconfigs: public repos, weak tokens, exposed registry, (12) Prevention: token scopes, expire tokens, private by default, SAST, (13) Detection: token usage, pipeline triggers, registry pushes.

- *Disproof:* Token scopes limited, tokens expired, private by default, SAST enabled
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2021/05/15/gitlab-security/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22205); [docs.gitlab.com](https://docs.gitlab.com/ee/api/)

**MongoDB enumeration for data theft, command execution, and ransomware**

MongoDB enumeration chain: (1) Discover exposed MongoDB: Shodan 'MongoDB', port:27017, (2) Version: db.version(), (3) Database/listCollections: show dbs, show collections, (4) User enumeration: db.getUsers(), (5) ServerStatus: db.serverStatus(), (6) JavaScript execution: db.eval(), $where, mapReduce, (7) File operations: fsync, getLog, (8) Replication: rs.status(), rs.config(), (9) Tools: mongo shell, mongodump, mongoexport, (10) Misconfigs: no auth, public binding, weak passwords, (11) Ransomware: automated wipe + ransom note, (12) Prevention: auth, bindIp, TLS, RBAC, (13) Detection: db.eval, $where, admin commands, failed auth.

- *Disproof:* Auth enabled, bindIp localhost, TLS, RBAC configured
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2017/01/15/mongodb-security/); [mongodb.com](https://www.mongodb.com/docs/manual/security/); [shodan.io](https://www.shodan.io/search?query=MongoDB+port%3A27017)

**PostgreSQL enumeration for data access, command execution, and lateral movement**

PostgreSQL enumeration chain: (1) Discover exposed PostgreSQL: Shodan 'PostgreSQL', port:5432, (2) Version: SELECT version(), (3) User enumeration: SELECT usename FROM pg_user, (4) Database enumeration: SELECT datname FROM pg_database, (5) Superuser check: current_user, session_user, (6) COPY TO/FROM: file read/write (superuser), (7) Large objects: lo_import/lo_export for file ops, (8) Extensions: pg_read_server_files, pg_write_server_files, pg_execute_server_program, (9) dblink: cross-database queries, (10) Tools: psql, sqlmap, pgadmin, (11) Misconfigs: weak passwords, trust auth, public exposure, superuser app user, (12) Prevention: strong passwords, scram-sha-256, SSL, row-level security, (13) Detection: COPY commands, extension loads, dblink usage, failed logins.

- *Disproof:* Strong passwords, scram-sha-256, SSL, row-level security, no trust auth
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2020/02/15/postgresql-security/); [postgresql.org](https://www.postgresql.org/docs/current/auth-methods.html); [shodan.io](https://www.shodan.io/search?query=PostgreSQL+port%3A5432)

**RabbitMQ enumeration for queue access, management API abuse, and message theft**

RabbitMQ enumeration chain: (1) Discover exposed RabbitMQ: Shodan 'RabbitMQ', port:5672 (AMQP), 15672 (management), (2) Management API: /api/overview, /api/queues, /api/exchanges, /api/bindings, (3) Users/permissions: /api/users, /api/permissions, (4) Policies: /api/policies, (5) Queue messages: /api/queues/<vhost>/<queue>/get - consume messages, (6) Definitions export: /api/definitions - full config, (7) Tools: rabbitmqadmin, management plugin, (8) CVE-2021-32687: management plugin RCE, (9) Misconfigs: default guest/guest, public management, no TLS, (10) Prevention: strong passwords, delete guest, TLS, disable management on public, (11) Detection: queue gets, user creation, policy changes, definition export.

- *Disproof:* Strong passwords, guest user deleted, TLS, management disabled on public
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2020/12/15/rabbitmq-security/); [cve.mitre.org](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-32687); [rabbitmq.com](https://www.rabbitmq.com/management.html)

**Redis enumeration for data theft, command execution, and persistence**

Redis enumeration chain: (1) Discover exposed Redis: Shodan 'Redis', port:6379, (2) INFO command: version, memory, clients, replication, (3) CONFIG GET: dir, dbfilename, requirepass, bind, (4) KEYS *: enumerate all keys, (5) Lua scripting: EVAL for command execution, (6) Module loading: MODULE LOAD for RCE (Redis 4.0+), (7) Replication: SLAVEOF for rogue master, (8) SSH key planting: CONFIG SET dir /root/.ssh, dbfilename authorized_keys, (9) Tools: redis-cli, redis-rogue-server, (10) Misconfigs: no password, public binding, dangerous commands enabled, (11) Prevention: requirepass, rename dangerous commands, bind localhost, TLS, (12) Detection: CONFIG commands, MODULE LOAD, SLAVEOF, unusual keys.

- *Disproof:* requirepass set, dangerous commands renamed, bind localhost, TLS enabled
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2018/11/15/redis-security/); [github.com](https://github.com/RicterZ/redis-rogue-server); [redis.io](https://redis.io/topics/security)

**Prometheus enumeration for metric scraping, service discovery, and alerting abuse**

Prometheus enumeration chain: (1) Discover exposed Prometheus: Shodan 'Prometheus', port:9090, (2) Targets: /api/v1/targets - all scrape targets with labels, (3) Service discovery: /api/v1/targets/metadata, (4) Alerting: /api/v1/alerts, /api/v1/rules, (5) Query API: /api/v1/query - arbitrary PromQL, (6) Remote write: /api/v1/write - metric injection, (7) Snapshot: /api/v1/snapshot - backup, (8) Tools: promtool, prometheus-client, (9) Misconfigs: no auth, public API, remote write enabled, (10) Prevention: basic auth, TLS, proxy, disable remote write, (11) Detection: unusual queries, remote write, snapshot creation.

- *Disproof:* Basic auth, TLS, reverse proxy, remote write disabled
- *Evidence:* high_confidence — [blog.detectify.com](https://blog.detectify.com/2020/10/15/prometheus-security/); [github.com](https://github.com/prometheus/prometheus/issues/3985); [prometheus.io](https://prometheus.io/docs/prometheus/latest/querying/api/)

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
