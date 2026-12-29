# Methodology — Password Attacks against Active Directory

> Derived from 5 verified items. Regenerate with `python -m wks.methodgen --class password_attacks --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.

**References.** CWE-521

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Credential Stuffing at Scale**

Credential stuffing leverages billions of credentials from prior breaches (Collections #1-5, COMB, etc.). Modern tooling (Sentry MBA, SNIPR, OpenBullet) enables distributed attacks with CAPTCHA bypass, header rotation, and residential proxy integration. Detection evasion includes rate limit distribution across IP ranges, JA3 fingerprint randomization, and behavioral mimicry. Mitigation requires MFA, device fingerprinting, and credential screening against known breaches (HIBP API).

- *Disproof:* MFA enforced, password complexity, account lockout, rate limiting, breached password detection
- *Evidence:* high_confidence — [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html); [hibp-api](local://hibp-api); [ja3-fingerprinting](local://ja3-fingerprinting)

**Active Directory Password Policy Exploitation**

AD enforces password policies via Default Domain Policy and FGPP (PSOs). FGPP applies to users/groups via msDS-PSOAppliesTo. Attack vectors: 1) Password history bypass - users rotate through N+1 passwords; 2) Minimum age bypass - immediate change after admin reset; 3) Complexity requirements predictable patterns (CompanyName2024!, SeasonYear!); 4) Reversible encryption (Store passwords using reversible encryption) enables plaintext retrieval via DCSync. Tools: PowerView Get-DomainPasswordPolicy, CrackMapExec --password-policy, secretsdump.py for DCSync.

- *Disproof:* MFA enforced, password complexity, account lockout, rate limiting, breached password detection
- *Evidence:* high_confidence — [ad-password-policy](local://ad-password-policy); [cme-password-policy](local://cme-password-policy); [fine-grained-pso](local://fine-grained-pso)

**Kerberos Pre-Authentication Attacks (AS-REP Roasting)**

When 'Do not require Kerberos preauthentication' is set on a user account (UF_DONT_REQUIRE_PREAUTH), the KDC returns an AS-REP encrypted with the user's RC4-HMAC key (derived from password) without requiring a timestamp encrypted with that key. This allows offline brute-force of the password. Tool: Rubeus 'asreproast' module. Detection: Event ID 4768 with pre-auth type 0. Remediation: Ensure all accounts require pre-auth (default in AD since 2008).

- *Disproof:* MFA enforced, password complexity, account lockout, rate limiting, breached password detection
- *Evidence:* high_confidence — [event-4768](local://event-4768); [github.com](https://github.com/GhostPack/Rubeus); [impacket-getnpusers](local://impacket-getnpusers)

**Password Spraying Against Active Directory**

Password spraying tries few common passwords (Password1, Welcome1, Company2024!) against many valid usernames. AD default lockout threshold is typically 5-10 failed attempts with 30-min observation window. Tools: Spray365 (O365), Kerbrute (Kerberos), Ruler (Exchange/Autodiscover), MSOLSpray (Azure AD). Critical: enumerate valid usernames first via Kerberos pre-auth (AS-REQ), LDAP bind, or O365 user enumeration. Optimal spray: 1 password per 30-60 min per account.

- *Disproof:* MFA enforced, password complexity, account lockout, rate limiting, breached password detection
- *Evidence:* high_confidence — [azure-smart-lockout](local://azure-smart-lockout); [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html); [github.com](https://github.com/ROPnOP/kerbrute)

**NTLM Relay for Password Hash Capture**

NTLM relay attacks capture NetNTLMv2 challenge-response hashes by positioning between client and server. Vectors: LLMNR/NBT-NS poisoning (Responder), WPAD, MITM6 (IPv6), PetitPotam (EFSRPC coercion), PrinterBug (SpoolSample). Captured hashes cracked with hashcat mode 5600 (NetNTLMv2) or relayed directly to SMB/LDAP/HTTP for authentication. Tools: Responder, ntlmrelayx.py (impacket), mitm6, PetitPotam. Mitigation: Disable LLMNR/NBT-NS, enable SMB signing, EPA for LDAP, disable Web Proxy Auto-Discovery.

- *Disproof:* MFA enforced, password complexity, account lockout, rate limiting, breached password detection
- *Evidence:* high_confidence — [adcs-esc8](local://adcs-esc8); [epa-mitigation](local://epa-mitigation); [github.com](https://github.com/lgandx/Responder)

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
