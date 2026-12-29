<!-- GENERATED from db/wks.db — do not edit -->
# Password Attacks against Active Directory

> surface: `ad` · CWE: CWE-521 · OWASP: —
> maturity: **researching** — 5 items, 5 supported, 0 FP rules, 0 chains

Directory authentication is online and per-account, so many accounts against one password succeeds where many passwords against one account triggers lockout.

**Aliases:** password spraying, spray, password attack, password quality, credential stuffing, password reuse, lockout evasion

## Technique

- **Active Directory Password Policy Exploitation**  
  `high_confidence` · score 0.799 · disproved by: MFA enforced, password complexity, account lockout, rate limiting, breached password detection
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-> · <local://ad-password-policy> · <local://cme-password-policy> · <local://fine-grained-pso> · <local://hibp-password-block> · <local://ms-fgpp> · <local://nist-800-63b> · <local://powerview-github> · <local://tool_output>
- **Kerberos Pre-Authentication Attacks (AS-REP Roasting)**  
  `high_confidence` · score 0.799 · disproved by: MFA enforced, password complexity, account lockout, rate limiting, breached password detection
  sources: <https://github.com/GhostPack/Rubeus> · <https://posts.specterops.io/kerberos-pre-authentication-attacks-11b0c2b5e5e8> · <local://event-4768> · <local://impacket-getnpusers> · <local://kerberos-aes> · <local://kerbrute-enum> · <local://rubeus-asrep-roast> · <local://rubeus-github> · <local://specterops-kerberos-preauth> · <local://tool_output>
- **NTLM Relay for Password Hash Capture**  
  `high_confidence` · score 0.781 · disproved by: MFA enforced, password complexity, account lockout, rate limiting, breached password detection
  sources: <https://github.com/lgandx/Responder> · <https://github.com/secureauthcorp/impacket> · <local://adcs-esc8> · <local://epa-mitigation> · <local://impacket-ntlmrelayx> · <local://mitm6-ipv6> · <local://ntlmrelayx> · <local://responder-github> · <local://responder-llmnr> · <local://tool_output>

## Known gaps

Not yet satisfied: `items`, `fp_rules`, `chain`, `skill`
