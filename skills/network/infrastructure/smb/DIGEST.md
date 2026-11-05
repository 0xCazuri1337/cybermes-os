<!-- GENERATED from db/wks.db — do not edit -->
# SMB/CIFS Abuse

> surface: `net` · CWE: CWE-732 · OWASP: —
> maturity: **mature** — 22 items, 22 supported, 9 FP rules, 1 chains

SMB carries authentication, file access and remote execution, and its signing configuration decides whether a captured authentication can be relayed.

**Aliases:** smb, cifs, null session, guest session, smb signing, smb1, named pipe coercion, share enumeration, psexec

## Signal

- **A server that still answers SMB_COM_NEGOTIATE with an SMBv1 dialect (NT LM 0.12) leaves a transaction path whose integrity check is a per-message bit in the SMB header rather than a property of the established session, and it is that path the pre-authentication primitives are written against, so a differential proving that SMB2 signing closes a relay path establishes nothing about this host.**  
  `high_confidence` · score 0.976 · disproved by: Wrong when the NEGOTIATE response contains no SMBv1 dialect at all - DialectIndex 0xFFFF, or a dialect list holding only SMB 2.0.2 through 3.1.1 - and the same host terminates a connection that offers only NT LM 0.12: the SMB1 transaction path does not exist there, no pre-authentication primitive can reach it, and an SMB2 signing differential is the only relevant test. The claim is also not a statement of exploitability: a host that returns the SMBv1 dialect and then refuses the transaction primitive outright (patched for MS17-010) has the surface but no working primitive on it, which makes the dialect a lead to record rather than a finding to file.
  sources: <https://datatracker.ietf.org/doc/html/draft-leach-cifs-v1-spec-01> · <https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/manage-smb-dialects>

## Technique

- **SMB is not only file transfer: an authenticated SMB session is a remote execution channel, which is why administrative shares are worth more to an adversary than the data on them.**  
  `high_confidence` · score 0.8615 · disproved by: If the target host requires SMB signing and has no administrator shares exposed, then a captured or coerced SMB authentication cannot be relayed or used for remote execution and only ordinary file access is possible.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://www.rfc-editor.org/rfc/rfc1002.html>
- **An SMB client that is granted a write-caching opportunistic lock reads and writes the file out of its own cache under the file id the server assigned, so a server that hands the same file id to two different files collapses both onto one client cache key and the client returns the other file's data, meaning the bytes a victim reads over SMB are not necessarily the bytes sitting on the share.**  
  `high_confidence` · score 0.824 · disproved by: Wrong when the server never grants a write-caching opportunistic lock - a share configured with oplocks disabled, or one that breaks the lock on every conflicting open - because each client read then goes back to the server for the bytes and no cache key can serve another file's data, so the length the client reports always tracks the file on the share. Also wrong where the two paths really are issued distinct file ids and the client-side length always matches the server-side file: the differential to record is the two file ids against the two reported lengths, and when they agree the claim does not hold.
  sources: <https://learn.microsoft.com/en-us/windows/win32/fileio/opportunistic-locks> · <https://web.mit.edu/samba/swat/help/Samba3-HOWTO/locking.html> · <https://bugzilla.samba.org/show_bug.cgi?id=14928>
- **Anonymous or guest access to an SMB share, and the enumeration that reveals it, is the usual route to credentials or a file drop on a Windows target.**  
  `high_confidence` · score 0.818 · disproved by: Refuted when the share requires authentication and rejects guest/anonymous sessions, and no share permits a write, so the share yields neither credentials nor a file drop.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/04.%20Exploitation/19.%20Attacking%20Common%20Services/Attacking%20Common%20Services.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Cheatsheets/Mix-OSCP-CPTS/Footprinting%20Services.md>

## Test

- **An SMB test verifies admin share access by comparing an anonymous share request against a baseline authenticated share request.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same anonymous admin share access to share content and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB test verifies dialect negotiation by comparing a legacy dialect offer against a baseline offer of a modern dialect only.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same acceptance of a legacy SMB dialect and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB test verifies named pipe access by comparing an authenticated pipe request against a baseline request without authentication.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same named pipe access without authentication and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB test verifies null session share enumeration by comparing a null session share listing against a baseline listing with authentication required.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same share content returned through a null session and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB test verifies the signing state that bounds relay by comparing authenticated behavior on a signing-required target against a baseline signing-disabled target.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request shows the same SMB relay acceptance on the target and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **To decide this case, observe: Discard when the tester reported that authentication succeeded but no session could be used: without the shared session key the attacker cannot generate valid SMB signatures, and modern Windows hosts require signing by default.**  
  `high_confidence` · score 0.863 · disproved by: This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (smb.fprule.signing_required_ends_relay) states the full boundary.
  sources: <https://mollysec.com/posts/smb-signing-and-ntlm-relay-explained/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>

## Validation

- **A relay finding is bounded by the negotiated signing state, so the validation that separates a real relay path from a non-finding is a differential test of the same request with and without a valid signature, not the mere presence of an SMB listener.**  
  `high_confidence` · score 0.8905 · disproved by: If the server accepts unsigned or wrongly-signed SMB sessions on the relevant share, the differential shows no rejection and the relay ceiling is not established by configuration alone; conversely if the server enforces signing on both ends, the relay link is closed and the finding does not hold regardless of listener exposure.
  sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing> · <https://www.tenable.com/blog/cve-2024-8260-smb-force-authentication-vulnerability-in-opa-could-lead-to-credential-leakage>

## Fp Rule

- **Hidden administrative shares (C$, ADMIN$, IPC$) answering on tcp/445 inside the corporate network are the DEFAULT Windows configuration, not an exposed-share vulnerability; do not file their existence as a finding unless the share is reachable from outside the assessed scope boundary or is created outside the default set (a custom share, a webroot share, or a share added by an operator).**  
  `high_confidence` · score 0.844 · disproved by: The same share is reachable from a host outside the assessed scope boundary (for example the public internet or a partner network), or the share name is not one of the Windows default administrative shares - a custom data share, an IIS webroot such as \inetpub\wwwroot, or a share created by an operator during deployment - which means somebody chose to expose it.
  sources: <https://redcanary.com/threat-detection-report/techniques/windows-admin-shares/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>
- **SMB signing not required is only exploitable when a victim that can be coerced also has admin reach to an unsigned target.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where the environment has no reachable unsigned target but does expose an unsigned web service such as AD CS enrolment, which gives an equivalent path.
  sources: <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/> · <https://www.rapid7.com/blog/post/2023/07/13/pentales-old-vulns-new-tricks/>
- **When the target enforces SMB signing the relay stops at authentication, so a signed-session failure is not a broken-signing finding.**  
  `high_confidence` · score 0.844 · disproved by: Would be wrong where CVE-2019-1019 style session-key retrieval was possible, since then signing provides no protection against relay.
  sources: <https://mollysec.com/posts/smb-signing-and-ntlm-relay-explained/> · <https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/>
- **SMB traffic originating from a built-in Windows redirection feature or a living-off-the-land tooling pattern is a lookalike and is legitimately not attacker-driven pivoting.**  
  `high_confidence` · score 0.808 · disproved by: If the portproxy entry is present in the system's own configuration with a documented change owner and a legitimate reason (application load balancer, legacy app redirect), and the SMB peer matches that application's backend, then the traffic is administrative redirection and not attacker pivoting.
  sources: <https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy> · <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>

## Evidence

- **A convincing observation for this class is: The observable that triggers this false positive is a share enumeration against an internal Windows host returning C$, ADMIN$ and IPC$ - names that appear on essentially every domain-joined machine because the Lanman Server enables them so that administrators and management software can drive hosts remotely over SMB.**  
  `high_confidence` · score 0.808 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (smb.fp_rule.admin_shares_present_is_default_windows) states the full boundary.
  sources: <https://redcanary.com/threat-detection-report/techniques/windows-admin-shares/> · <https://www.ired.team/offensive-security/lateral-movement/lateral-movement-with-psexec.md>

## Variant

- **An SMB variant executes a service through psexec over an admin share and returns a process on the target host.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB variant relays an NTLM authentication to a share and obtains share access as the relayed account.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB variant uses valid accounts and admin shares to move laterally to a host and execute a process as the account.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing>
- **An SMB variant uses administrator-level Valid Accounts over SMB and admin shares, so an authenticated SMB session can interact with systems, transfer files and run transferred binaries remotely.**  
  `high_confidence` · score 0.96 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege SMB session is denied share access and matches the denial baseline, showing admin shares enforce privilege.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/>
- **An SMB variant moves laterally through file shares, so access to one SMB share on a host becomes a path to interact with file shares on other hosts in the network.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so shares on the second host are unreachable from the first and match the no-share baseline, showing SMB access does not cross hosts.
  sources: <https://attack.mitre.org/techniques/T1021/002/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/>

## Chain Link

- **A server that initiates an outbound SMB connect to an attacker-chosen host will answer that host's challenge with its own NTLM credentials, so a force-authentication primitive converts an unauthenticated connection into a relayable credential without the attacker ever holding a password.**  
  `high_confidence` · score 0.899 · disproved by: If SMB signing is mandatory on the first connection, or the target refuses outbound SMB to untrusted peers, or channel binding pins the second service to a TLS channel the attacker does not hold, no NTLM response is emitted or accepted and the relay link has nothing to work with.
  sources: <https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening> · <https://www.tenable.com/blog/cve-2024-8260-smb-force-authentication-vulnerability-in-opa-could-lead-to-credential-leakage>

## False-positive rules

- **Hypothesis:** SMB-based lateral movement: unexpected SMB sessions from a host that was not an admin workstation
  - **Invalidated by:** the portproxy entry was a sanctioned administrative redirect with a documented owner, and the SMB peer was that application's backend; the toolkit was also living off the land by design, using built-in SMB/WMI/WinRM
  - **Rule:** an SMB session from a management or tooling host is not lateral movement until the redirection and the protocol abuse are shown to lack a sanctioned administrative owner

- **Hypothesis:** SMB signing disabled proves SMB relay will succeed
  - **Invalidated by:** the relayed authentication was rejected and signing was required on the target, so relay would not succeed
  - **Rule:** disabled signing on one host is not relayability; require a relayed authentication to the actual target to succeed

- **Hypothesis:** A public SMB share proves data exposure
  - **Invalidated by:** the anonymous session saw only an empty public folder and no data files, so the share exposed nothing sensitive
  - **Rule:** a public share is not exposure until it actually contains readable data; list the anonymous view, not just the share name

- **Hypothesis:** SMB traffic originating from a built-in Windows redirection feature or a living-off-the-land tooling pattern is a lookalike and is legitimately not attacker-driven pivoting.
  - **Invalidated by:** If the portproxy entry is present in the system's own configuration with a documented change owner and a legitimate reason (application load balancer, legacy app redirect), and the SMB peer matches that application's backend, then the traffic is administrative redirection and not attacker pivoting.
  - **Rule:** SMB traffic originating from a built-in Windows redirection feature or a living-off-the-land tooling pattern is a lookalike and is legitimately not attacker-driven pivoting.

- **Hypothesis:** SMB signing not required is only exploitable when a victim that can be coerced also has admin reach to an unsigned target.
  - **Invalidated by:** Would be wrong where the environment has no reachable unsigned target but does expose an unsigned web service such as AD CS enrolment, which gives an equivalent path.
  - **Rule:** SMB signing not required is only exploitable when a victim that can be coerced also has admin reach to an unsigned target.

## Related classes (via chains)

- `exposed_services` Exposed Remote Services (2 chains)
- `lateral_movement` Lateral Movement (1 chains)
