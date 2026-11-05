---
name: performing-hash-cracking-with-hashcat
description: Cracks password hashes with Hashcat, covering hash-type identification,
  dictionary/brute-force/rule-based attack modes, custom rule creation, GPU benchmarking,
  and password-strength/compliance reporting. Use for authorized penetration testing
  or security audits that need to evaluate password strength or crack captured hashes.
domain: cybersecurity
subdomain: cryptography
tags:
- cryptography
- hash-cracking
- password-security
- hashcat
- penetration-testing
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
---
# Performing Hash Cracking with Hashcat

## Overview

Hash cracking is an essential skill for penetration testers and security auditors to evaluate password strength. Hashcat is the world's fastest password recovery tool, supporting over 300 hash types with GPU acceleration. This skill covers using hashcat for authorized password auditing, understanding attack modes, creating effective rule sets, and generating hash analysis reports. This is strictly for authorized penetration testing and password policy assessment.


## When to Use

- When conducting security assessments that involve performing hash cracking with hashcat
- When following incident response procedures for related security events
- When performing scheduled security testing or auditing activities
- When validating security controls through hands-on testing

## Prerequisites

- Familiarity with cryptography concepts and tools
- Access to a test or lab environment for safe execution
- Python 3.8+ with required dependencies installed
- Appropriate authorization for any testing activities

## Objectives

- Identify hash types from captured hashes
- Execute dictionary, brute-force, and rule-based attacks
- Create custom hashcat rules for targeted cracking
- Analyze password strength from cracking results
- Generate compliance reports on password policy effectiveness
- Benchmark GPU performance for hash cracking

## Key Concepts

### Hashcat Attack Modes

| Mode | Flag | Description | Use Case |
|------|------|-------------|----------|
| Dictionary | -a 0 | Wordlist attack | Known password patterns |
| Combination | -a 1 | Combine two wordlists | Compound passwords |
| Brute-force | -a 3 | Mask-based enumeration | Short passwords |
| Rule-based | -a 0 -r | Dictionary + transformation rules | Complex variations |
| Hybrid | -a 6/7 | Wordlist + mask | Passwords with appended numbers |

### Common Hash Types

| Hash Mode | Type | Example Use |
|-----------|------|-------------|
| 0 | MD5 | Legacy web apps |
| 100 | SHA-1 | Legacy systems |
| 1000 | NTLM | Windows credentials |
| 1800 | sha512crypt | Linux /etc/shadow |
| 3200 | bcrypt | Modern web apps |
| 13100 | Kerberos TGS-REP | Active Directory |

## Security Considerations

- Only perform hash cracking with explicit written authorization
- Secure all captured hash data in transit and at rest
- Report all cracked passwords immediately to asset owners
- Use results to improve password policies, not exploit users
- Destroy cracked password data after engagement concludes
- Follow rules of engagement for penetration test scope

## Validation Criteria

- [ ] Hash type identification is correct
- [ ] Dictionary attack cracks weak passwords
- [ ] Rule-based attack cracks policy-compliant passwords
- [ ] Mask attack cracks short passwords
- [ ] Results report shows password strength distribution
- [ ] All operations performed within authorized scope

Research conducted for improving the `performing-hash-cracking-with-hashcat` skill.
All source URLs cited inline; full list in the `Sources` section.

---

## Prerequisites

- **Authorization**: Explicit written authorization from the asset owner. Scope, data handling, and results-reporting chain documented before any cracking. (OWASP Password Storage Cheat Sheet; NIST SP 800-63B; skill's existing "Security Considerations".)
- **Hashcat** v8.0.0+ (latest stable; open-source MIT license): https://hashcat.net/hashcat/
  - **Backends**: CUDA (NVIDIA driver + CUDA Toolkit), HIP/ROCm (AMD), Metal (Intel/AMD on macOS), OpenCL (Intel CPU Runtime/PoCL on CPU-only).
  - **Platform**: Linux, Windows, macOS; also BSD and Android builds.
- **Hash-mode reference**: http://hashcat.net/wiki/doku.php?id=hashcat ("Over 720 hash modes"; also `hashcat -h`/`-hh` on the installed build).
- **Wordlists**:
  - SecLists (password/privilege-escalation dictionaries): https://github.com/danielmiessler/SecLists
  - RockYou (classic breach wordlist, ~14M passwords)
  - CrackStation wordlist (1.49B words): https://crackstation.net/crackstation-wordlist-password-cracking-dictionary.htm
- **Python 3.8+** with standard `subprocess`/`hashlib`/`re`/`pathlib` for helper scripts (existing `agent.py` interface uses exactly these).
- **Hash identification tooling**: `hashcat --identify`, `hashid`, `haiti`.
- **Optional but recommended**: hashcat-utils (hashcat-utils/cracker, dumper, examples, etc.) from https://github.com/hashcat/hashcat-utils.

> Note: The legacy "hashcat-legacy" (CPU) and "oclHashcat" (GPU) are **separate projects** from modern hashcat 8.x.

---

## Signals

### Detection / identification of hashing & cracking activity

- **Hash identification signals** (passive, pre-attack):
  - `hashcat --identify` on a hash string or file returns the mode number + algorithm name.
  - `hashid`, `haiti` for batch files.
  - Look for hash prefixes that indicate type: `$2y$`/`$2b$` (bcrypt), `$6$` (sha512crypt), `$5$` (sha256crypt), `$3$`/`$1$` (md5crypt/MD5 Unix), NTLM (32 hex), LM (32 hex split into two 7-char halves), Kerberos TGS/AS-REP (hex, 13100/18200).
- **Cracking-session signals** (observed during/after attack):
  - Status output: `Status...........: Cracked` / `Exhausted` / `Paused` / `Running` / `Quitting`.
  - Session name + `--restore` command line; restore files (`.restore`).
  - `--json` / `--machine-readable` status for automation.
- **Forensic signals** (detection of cracking activity on a target):
  - File: unexpected creation of memory dump files (`lsass*.dmp`) — MITRE T1003.
  - File: access to `SAM` (`%SystemRoot%\system32\config\SAM`) and SYSTEM hive.
  - Process: LSASS access via API calls (e.g., `LsaLookupAuthenticationPackage`, `NtOpenProcessToken`).
  - Network: Kerberos TGS/AS-REP extraction (Kerberoasting / AS-REP Roasting) — modes 13100/18200.
  - Outbound: hash dump tools used by adversaries and by testers alike; detection should be identical.

### Environment signals to check before running hashcat

- GPU present? Driver + backend version mismatch is the #1 cause of failure (CUDA/OpenCL/Metal version gates).
- RAM/VRAM: large wordlists + large hash sets may exceed host/device memory.
- CPU-only fallback: OpenCL on CPU (`--force` may be needed to ignore warnings).
- Thermal watchdog: hashcat aborts at 90°C (host) / 80°C (bridge units) for many kernels — plan cooling/thermal throttling.

---

## Techniques

### 1. Attack modes (`-a` / `--attack-mode`)

| Mode | Name | Description |
|------|------|-------------|
| 0 | Straight | Wordlist attack, no transformations. |
| 1 | Combination | Pair two wordlists (all pairwise concatenations). |
| 2 | Toggle-Case | Flip case of each candidate (digits/specials ignored). |
| 3 | Brute-Force / Mask | Keyspace enumeration per charset mask. |
| 4 | PCFG | Trained grammar/prism of common passwords; most likely first. |
| 5 | Table | Table-defined per-position character substitution. |
| 6 | Hybrid (Wordlist + Mask) | Wordlist left, mask right. |
| 7 | Hybrid (Mask + Wordlist) | Mask left, wordlist right. |
| 8 | Generic | Generic attack (e.g., for encrypted documents). |
| 9 | Association | "Association" mode for some hash types. |
| 12 | Hybrid (Mask-tail) | Mask specifies where the word goes (e.g., `?l?d` inserts word before digits). |

> The legacy user manual lists modes 0-5-12; the **current hashcat wiki is authoritative** and adds 4, 8, 9, 12. Use `hashcat -h` on the installed build for ground truth.

### 2. Hash modes (`-m`) — common ones for engagements

| Mode | Hash type | Where found |
|------|-----------|-------------|
| 0 | MD5 | Legacy web app databases |
| 100 | SHA-1 | Older application storage |
| 1000 | NTLM | Windows SAM, NTDS.dit, Pass-the-Hash |
| 1400 | SHA-256 | Modern web app storage |
| 1700 | SHA-512 | Modern web app storage |
| 1800 | sha512crypt (`$6$`) | Linux `/etc/shadow` |
| 3000 | LM | Legacy Windows |
| 3200 | bcrypt (`$2*$`) | Modern web apps, PHP |
| 5500 | NetNTLMv1 | Responder captures |
| 5600 | NetNTLMv2 | Responder captures |
| 13100 | Kerberos TGS-REP (RC4) | Kerberoasting |
| 18200 | Kerberos AS-REP | AS-REP Roasting |
| 22000 | WPA-PBKDF2-PMKID+EAPOL | Wireless captures |
| 34000 | Argon2 | Recently built apps |

> Hashcat's wiki organizes modes into categories: Raw Hash, Raw Hash salted/iterated, Generic KDF, Network Protocol, Forums/CMS/E-Commerce, Database Server, FTP/HTTP/SMTP/LDAP, OS, Enterprise Application, Archive, FDE, FBE, Document, Password Manager, One-Time Password, Framework, Private Key, Instant Messaging. Choose the category matching your captured hashes.

### 3. Mask characters (`-a 3`)

| Placeholder | Characters |
|-------------|------------|
| `?l` | `a-z` |
| `?u` | `A-Z` |
| `?d` | `0-9` |
| `?s` | `<space> !"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~` |
| `?a` | `?l?u?d?s` |
| `?h` | `0-9a-f` |
| `?H` | `0-9A-F` |
| `?b` | 0x00-0xff |

### 4. Rules (`-r`)

- Rules are a **small transformation language**: modify, remove, or add characters; conditionals to reject candidates.
- `-r` works in **every attack mode**; the built-in `best64.rule` is the high-coverage first pass.
- Common rule primitives (from hashcat wiki `rule_based_attack`):
  - `$X` — Append character X; `^X` — Prepend character X; `+N` — Truncate left by N; `-N` — Truncate right by N; `?l`/`?u`/`?d`/`?s` — single-char case/change; `@*` — Reverse; etc.
  - Chaining: multiple single-char functions can be combined in one rule (e.g., `c` then `l` then `3`).
  - On-the-fly generation: `-g` (e.g., `-g 512000` generates 512k rules).
- Rules multiply candidate count; runtime grows proportionally. Use `--stdout` to preview candidates before running.
- Custom rules can encode organization-specific transformations (e.g., append a year, substitute leetspeak, capitalize first letter).

### 5. Hybrid attacks (`-a 6/7/12`)

- Wordlist base + mask; e.g., `hashcat -m 0 -a 6 hashes.txt rockyou.txt ?d?d?d?d` appends 4 digits to every wordlist word.
- Combined with rules on either side.

### 6. PCFG attack (`-a 4`)

- A trained grammar of common password structures (e.g., "capital letter + 7 lowercase + 2 digits") places the most likely candidates first.
- Uses a massive probabilistic model (OMEN tables) — can require significant memory.

### 7. Session management & robustness

- `--session <name>`: named session; `--restore` re-runs the exact command line.
- `--checkpoint` / `[c]` in interactive mode: pause, checkpoint, rewind, advance, bypass.
- `--restore-file-path`, `--restore-position`.
- `--keep-guessing`: continue guessing after a hash is cracked (useful for scanning).
- `--self-test-disable` / `--force`: for environments with driver/OpenCL quirks.
- `--status`, `--status-json`, `--json`, `--machine-readable`: structured output for automation.

### 8. Output & persistence

- `--outfile <file>` / `--outfile-format` / `--outfile-json`: recovered passwords.
- Potfile (default `potfile.sqlite`, `-o /dev/null` to disable).
- `--status-timer=N`: update frequency of the status screen.

### 9. Benchmarking

- `hashcat -b`: built-in benchmark; also `--benchmark`.
- Benchmark results guide which hash modes and attack strategies are feasible within a time budget.

### 10. Post-cracking

- `hashcat -m <mode> hashes.txt --show`: recovered passwords.
- `hashcat-utils`: `dumper`, `examples`, `rand dimers`, etc., for analyzing cracked sets.
- Pattern analysis: length distribution, charset distribution, common base words, policy compliance — the core of the "password strength report".

---

## Validation

Validation criteria for the skill (mirroring the existing skill):

- [ ] Hash type identification is correct (via `hashcat --identify` + cross-check).
- [ ] Dictionary attack cracks weak passwords (fast wins).
- [ ] Rule-based attack cracks policy-compliant passwords (best64 + custom).
- [ ] Mask attack cracks short passwords (bounded keyspace).
- [ ] Results report shows password strength distribution (length, charset, base-word patterns).
- [ ] All operations performed within authorized scope.
- [ ] Results reported immediately to asset owners; cracked data destroyed after engagement.

---

## FP (False Positive) Rules

- **Do not treat `Exhausted` as an error** — it means the attack completed and not all hashes cracked; this is a valid end state, not a failure.
- **Distinguish `Cracked` (all recovered) from `Exhausted`**; a single cracked hash is `Cracked`/`Recovered: 1/N`.
- **`--show` only lists recovered/handled hashes**; a hash present in the file but not in `--show` output is still uncracked (not a crack failure).
- **Hashcat's potfile is a cache of recovered passwords, not proof of policy success.** A hash that matches a common word already in the potfile should be re-verified by re-cracking or by checking the crack status directly.
- **Hash collisions are possible**: two different plaintexts can produce the same hash output for weak algorithms (MD5/SHA1). Verify by inspection, not by matching count alone.
- **bcrypt truncates at 72 bytes; sha512crypt truncates at 72 bytes.** A hash produced from a longer password will be identical to a truncated version — do not assume longer input was cracked.
- **Salt handling**: salted hashes cannot be cracked with precomputed tables; a "collision" across salts is not possible with a proper salt.
- **`-m` guess mistakes** produce silent wrong results: always confirm mode with `hashcat --identify` before the run.
- **Self-tests and kernel warnings**: a run that reports `Warning: ... kernel ...` and exits non-zero may still have partially cracked; verify.
- **False positives from rule generation**: rules can produce candidates that look like passwords but aren't actually equal to the original; only the `--show`/potfile output is authoritative.
- **Do not report success based on speed numbers alone**; verify recovered count against hash count.

---

## Edge Cases

- **bcrypt `$2*$`**: max password length 72 bytes — longer passwords are truncated. GPU-accelerated bcrypt kernels are typically slower (~50-2000 H/s per device); expect long runtimes.
- **sha512crypt / sha256crypt**: 0-72 bytes of the password are used — truncation means a 100-char password behaves like a 72-char one.
- **md5crypt / MD5 (Unix)**: legacy `$1$`/`$3$` formats; often weak and fast to crack.
- **LM hash**: only supports 7-char chunks, uppercase-only charset effectively, and 14-char limit — trivially cracked with a mask attack.
- **NetNTLMv1 vs NetNTLMv2**: NetNTLMv1 is weaker/slower to crack; NetNTLMv2 is stronger (still crackable with wordlists + masks).
- **Kerberos TGS-REP (13100) vs AS-REP (18200)**: TGS-REP requires a service ticket (Kerberoasting); AS-REP requires accounts with pre-auth disabled (AS-REP Roasting). Target different account classes.
- **Hash recipes (mode 4000+)**: e.g., `pbkdf2_sha256(md5(salt) . pass)`; use `--hash-recipe` to define custom construction.
- **Salted hashes**: cannot use rainbow tables; each hash must be attacked individually (does not protect against chosen-plaintext dictionary attacks).
- **Unicode/UTF-8**: charsets `?a` and `?b` cover most; ensure wordlists and charsets match the expected character set.
- **Password length limits**: bcrypt/ssha512crypt have 72-byte limits; `?a`-masks beyond 72 bytes may be unsupported by the kernel.
- **Salty/Long hashes**: Oracle, MSSQL, etc., have their own modes (case-by-case).
- **GPU thermal throttling**: the built-in thermal watchdog aborts at high temperature; use `--status-timer` for monitoring, plan cooling, or use a lower runtime.
- **Multi-device / mixed device types**: hashcat supports several devices and mixed CUDA+OpenCL in one session; watch `Speed.#N` and `Speed.*` reporting.
- **Checkpoint/restore**: large mask attacks should be checkpointed / use `--restore` to survive interruption; restore files are version/command-specific.
- **Wordlist formats**: hashcat reads plain text, gzip, xz, zstd-compressed wordlists; compressed files must be seekable for some features.
- **Keyboard-interactive mode**: `-a 2` (toggle-case) and `-a 4` (PCFG) are CPU-heavy but useful for narrow cases.
- **Symmetric output**: with multiple hashes, cracked count must be reported per-hash or as aggregate, not per-session.

---

## Examples

### 1. Identify hash type
```bash
hashcat --identify hashes.txt
# -> "NTLM, MD5, sha512crypt, bcrypt ..." per line
```

### 2. Dictionary attack (MD5)
```bash
hashcat -m 0 -a 0 hashes.txt rockyou.txt
```

### 3. Dictionary + rules (best64)
```bash
hashcat -m 0 -a 0 hashes.txt rockyou.txt -r rules/best64.rule
```

### 4. Mask attack (8 lowercase)
```bash
hashcat -m 0 -a 3 hashes.txt ?l?l?l?l?l?l?l?l
```

### 5. Hybrid (wordlist + 4 digits)
```bash
hashcat -m 0 -a 6 hashes.txt rockyou.txt ?d?d?d?d
```

### 6. Benchmark
```bash
hashcat -b
```

### 7. Show recovered passwords
```bash
hashcat -m 1000 hashes.txt --show
```

### 8. Kerberos TGS-REP (Kerberoasting)
```bash
hashcat -m 13100 kerberoast.hashes.txt wordlist.txt
```

### 9. Status in JSON (automation)
```bash
hashcat -m 0 -a 0 hashes.txt wordlist.txt --status-json
```

### 10. Resume after interruption
```bash
hashcat --restore  # prints the command line, then stops
hashcat --restore    # re-run resume
```

---

## Sources

### Primary / authoritative
1. Hashcat official wiki — hashcat (v8.0.0): https://hashcat.net/wiki/doku.php?id=hashcat
2. Hashcat official site — features, hash modes list: https://hashcat.net/hashcat/
3. Hashcat GitHub (source, docs, releases): https://github.com/hashcat/hashcat
4. Hashcat wiki — mask attack: https://hashcat.net/wiki/doku.php?id=mask_attack
5. Hashcat wiki — rule-based attack: https://hashcat.net/wiki/doku.php?id=rule_based_attack
6. Hashcat wiki — hybrid attack: https://hashcat.net/wiki/doku.php?id=hybrid_attack
7. Hashcat github docs — hashcat-hash-recipe, hashcat-requirements: https://github.com/hashcat/hashcat/tree/master/docs
8. Hashcat GitHub — hashcat-utils: https://github.com/hashcat/hashcat-utils
9. Hashcat user manual V1.2 (PDF): https://hashcat.net/files/hashcat_user_manual.pdf

### Standards / guidance
10. NIST SP 800-63B — Digital Identity Guidelines (Authentication and Lifecycle Management): https://pages.nist.gov/800-63-3/sp800-63b.html (superseded by SP 800-63-4, Aug 1 2025)
11. OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
12. NIST SP 800-63-4 (current): https://pages.nist.gov/800-63-4/

### ATT&CK mapping
13. MITRE ATT&CK T1003 — OS Credential Dumping: https://attack.mitre.org/techniques/T1003/
14. MITRE ATT&CK T1003 — Credential Dumping Mitigation: https://attack.mitre.org/mitigations/T1003/

### Wordlists / tools
15. SecLists (password dictionaries): https://github.com/danielmiessler/SecLists
16. CrackStation wordlist + online cracker: https://crackstation.net/
17. CrackStation wordlist download: https://crackstation.net/crackstation-wordlist-password-cracking-dictionary.htm

### Context / related
18. MITRE ATT&CK T1600 (Initial Access) — skill metadata linkage: https://attack.mitre.org/techniques/T1600/
19. MITRE ATT&CK T1573 (Encrypted Channel) — skill metadata linkage: https://attack.mitre.org/techniques/T1573/
20. MITRE ATT&CK T1553 (Subverting Trust Controls) — skill metadata linkage: https://attack.mitre.org/techniques/T1553/
