# HTB Machine Security Assessment DAG Plan

**Goal:** Conduct structured security assessment of HTB machine 10.129.242.132 and identify exploitable vulnerabilities

**Criteria (ID and one-line state the verify node must confirm):**
- C1 #TOKEN: met - Comprehensive recon completed with valid host discovery
- C2 #TOKEN: met - All open ports identified and services fingerprinted
- C3 #TOKEN: met - Vulnerability scan completed with findings documented
- C4 #TOKEN: met - Manual exploitation testing performed on at least 3 service classes
- C5 #TOKEN: met - Privilege escalation vectors identified and verified on Linux
- C6 #TOKEN: met - Report generated with evidence, CVSS scores, and remediation guidance

---

## Node Definitions

### Node 1: Recon & Host Discovery
- **ID:** recon
- **Label:** Recon & Host Discovery
- **Category:** build
- **Role:** build
- **Depends on:** (none - root node)
- **Write scope:** `.hermes/cyber-v3/knowledge/incoming/`
- **Task:** 
  TARGET=10.129.242.132
  Perform network reconnaissance using amass, subfinder, and assetfinder to discover all live hosts and subdomains associated with the target. Run `amass enum -d 10.129.242.132 -passive` and `subfinder -d 10.129.242.132 -silent`. Collect DNS records, WHOIS data, and reverse IP lookup. Output all findings to `recon.txt` with timestamps and source attribution for each entry.

- **Deliverable:** `recon.txt` containing complete host discovery data, live host list, and DNS mapping

- **Verify:** `wc -l recon.txt` > 0 && grep -c "live" recon.txt > 0

- **Stop when:** No new hosts discovered after 2 consecutive amass/subfinder runs, or time exceeds 30 minutes

### Node 2: Port Scanning
- **ID:** port-scan
- **Label:** Port Scanning & Service Detection
- **Category:** build
- **Role:** build
- **Depends on:** recon
- **Write scope:** `.hermes/cyber-v3/knowledge/incoming/`
- **Task:**
  TARGET=10.129.242.132
  Conduct full port scanning using nmap with service detection and version detection. Run `nmap -sS -sV -Pn -p- 10.129.242.132 -oX scan.xml`. Parse results to identify open ports, running services, and version numbers. Correlate with recon data to eliminate false positives.

- **Deliverable:** `scan.xml` (nmap XML output) and `open-ports.txt` (curated list)

- **Verify:** `xmlstarlet select -t -m "//host/port[@state='open']" -v "portid" scan.xml | wc -c` > 0

- **Stop when:** nmap scan fails or times out, or no open ports found

### Node 3: Service Enumeration
- **ID:** enum
- **Label:** Service Enumeration & Fingerprinting
- **Category:** build
- **Role:** build
- **Depends on:** port-scan
- **Write scope:** `.hermes/cyber-v3/knowledge/incoming/`
- **Task:**
  TARGET=10.129.242.132
  Enumerate each identified service. For HTTP: run `gobuster dir -u http://10.129.242.132 -w wordlist.txt`. For SSH: attempt banner grabbing. For SQL databases: collect version banners. Use `nmap --script` for service-specific enumeration. Capture all banners, endpoints, and configuration artifacts.

- **Deliverable:** `enum.txt` with service banners, endpoints, and collected artifacts

- **Verify:** `grep -c "banner\|version\|endpoint" enum.txt` > 3

- **Stop when:** Enumeration fails for all services, or time exceeds 20 minutes per service

### Node 4: Vulnerability Scanning
- **ID:** vuln-scan
- **Label:** Vulnerability Scanning
- **Category:** build
- **Role:** build
- **Depends on:** enum
- **Write scope:** `.hermes/cyber-v3/knowledge/incoming/`
- **Task:**
  TARGET=10.129.242.132
  Run automated vulnerability scanning using nuclei with validated templates. Execute `nuclei -u http://10.129.242.132 -t cves/ -l open-ports.txt -o nuclei-results.txt`. Also run `nmap --script vuln` against open ports. Collect and de-duplicate findings. Map each finding to CVE IDs where available.

- **Deliverable:** `nuclei-results.txt` with vulnerability findings and CVE mappings

- **Verify:** `grep -c "CVE-" nuclei-results.txt` > 0

- **Stop when:** Nuclei scan fails, or no templates match available services

### Node 5: Manual Exploitation
- **ID:** exploit
- **Label:** Manual Exploitation Testing
- **Category:** build
- **Role:** build
- **Depends on:** vuln-scan
- **Write scope:** `.hermes/cyber-v3/knowledge/incoming/evidence/`
- **Task:**
  TARGET=10.129.242.132
  Manually test the most critical vulnerabilities identified in the scan. For each: attempt exploit using appropriate techniques (SQL injection, command injection, auth bypass, etc.). Document: attack vector, payload, result (success/fail), and any data extracted. Limit to 3 most critical vulnerabilities per the CVSS scores from the vuln-scan node. Never test beyond authorized scope.

- **Deliverable:** `exploitation-evidence.md` with documented attack attempts and results

- **Verify:** `grep -c "EXPLOITED\|vulnerable\|confirmed" exploitation-evidence.md` > 0

- **Stop when:** Exploitation attempt causes service disruption, or all 3 critical tests completed

### Node 6: Privilege Escalation (Linux)
- **ID:** priv-escal
- **Label:** Linux Privilege Escalation
- **Category:** build
- **Role:** build
- **Depends on:** exploit
- **Write scope:** `.hermes/cyber-v3/knowledge/incoming/evidence/`
- **Task:**
  TARGET=10.129.242.132
  If a shell is obtained, perform Linux privilege escalation checks: kernel exploits, misconfigured sudo, cron jobs, world-writable files, insecure PATH, Docker socket access, and credential dumping. Document each vector attempted and result. Focus on post-exploitation techniques only after initial exploitation node succeeds.

- **Deliverable:** `priv-escalation-report.md` with escalation vectors and results

- **Verify:** `grep -c "escalated\|root\|privilege" priv-escalation-report.md` > 0

- **Stop when:** No shell obtained, or escalation checks completed for obtained shell

### Node 7: Reporting
- **ID:** report
- **Label:** Findings Report & Remediation
- **Category:** build
- **Role:** build
- **Depends on:** priv-escal (or exploit if no privilege escalation)
- **Write scope:** `.hermes/cyber-v3/reports/`
- **Task:**
  Synthesize all findings into a structured report. Include: executive summary, methodology, each finding with CVSS v3.1 score, proof-of-concept, reproducibility steps, risk rating, and remediation guidance. Format per bug bounty program requirements. Cross-reference all evidence with node IDs and timestamps.

- **Deliverable:** `HTB-10.129.242.132-report.md` in reports directory

- **Verify:** Report contains all 6 criteria met entries and has > 0 findings with CVSS scores

- **Stop when:** Report is complete and saved, or all node outputs reviewed

### Node 8: Verification (Parent-run)
- **ID:** verify
- **Label:** Goal Verification
- **Category:** verify
- **Role:** verify
- **Depends on:** recon, port-scan, enum, vuln-scan, exploit, priv-escal, report
- **Write scope:** (read-only - validates earlier outputs)
- **Task:**
  Validate every criterion is met by reading each node's handoff/output:
  - C1: Confirm recon.txt has live hosts with source attribution
  - C2: Confirm open-ports.txt has port entries from nmap scan
  - C3: Confirm nuclei-results.txt has CVE entries
  - C4: Confirm exploitation-evidence.md has 3+ documented test results
  - C5: Confirm priv-escalation-report.md has escalation findings
  - C6: Confirm report.md exists with all findings cross-referenced

  Run each verification command and record results. The goal is verified only when every criterion says `met`.

- **Deliverable:** `verification-handoff.md` with criterion status (met/unmet/unobserved)

- **Verify:** Each criterion line in handoff says `met`

- **Stop when:** All 6 criteria verified, or any criterion unmet (triggers repair)

---

## Graph Structure & Dependencies

```
recon → port-scan → enum → vuln-scan → exploit → priv-escal → report
          ↘              ↘              ↘
            → (parallel) → (parallel) → (parallel)
```

**Key constraints:**
- No two nodes sharing write scope without an edge between them
- write_scope progression: incoming/ → incoming/evidence/ → reports/
- Verify node depends on ALL producer nodes
- Fast path not applicable (7 build nodes + 1 verify = 8 nodes, exceeds fast path limit of 6)

---

## Runtime Workflow

1. **Define** the run with `omh_dag action=define` (goal, criteria, nodes as above)
2. **Dispatch** nodes in topological order: recon → port-scan → enum → vuln-scan → exploit → priv-escal → report
3. **Settle** each node from its handoff, checking criteria
4. **Verify** node runs after all producers complete, checks all 6 criteria
5. **Report** goal status: verified (all met), unverified (some missed), or needs_repair

---

## Repair & Extend Protocol

If any criterion is `unmet`:
- `omh_dag action=repair node=<failed_node_id> nodes=[...]` - add targeted testing nodes
- Max 2 repair cycles per run
- If still failing after 2 cycles, use `omh_dag action=extend` for gap analysis
- After all nodes pass, extend once for any missing criteria, then verify again

---

## Completion Criteria

The run reports `verdict: verified` only when:
- Every producer node is under an accepted `role=verify` node
- Every criterion says `met` in the verify node's handoff
- Report is generated and saved

Otherwise: `verdict: unverified` with criteria status breakdown, or `verdict: needs_repair` if repair cycles remain.