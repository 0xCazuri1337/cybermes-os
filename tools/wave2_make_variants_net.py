import json, pathlib
MITRE="https://attack.mitre.org/techniques/"
CWE="https://cwe.mitre.org/data/definitions/"
MS="https://learn.microsoft.com/en-us/"
RFC="https://www.rfc-editor.org/rfc/"
def body(extra):
    return (extra+" Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.")
def dp(q):
    return "Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so "+q
items=[]
def add(key,cid,claim,extra,disproof,sources,hv=4):
    items.append({"item_key":key,"class_id":cid,"kind":"variant","claim":claim,"body":body(extra),"disproof":disproof,"hunting_value":hv,
      "sources":[{"url":u,"quote":q,"source_type":t} for u,q,t in sources]})

add("rdp.variant.rdp_known_credentials_remote_access","rdp",
 "An RDP variant connects over Remote Desktop Protocol with known credentials, so an enabled RDP service that accepts an account's credentials gives remote access without any additional exploitation.",
 "The sub-form is credential-based RDP access: adversaries connect over RDP/RDS to expand access if the service is enabled and allows access to accounts with known credentials. The probe attempts an RDP logon with a known low-privilege credential and compares the session established with an unauthenticated baseline, verifying the variant when the credentialed logon reaches a desktop session.",
 dp("the credentialed logon is rejected and no desktop session is established, matching the unauthenticated baseline."),
 [(MITRE+"T1021/001/","Adversaries may connect to a remote system over RDP/RDS to expand access if the service is enabled and allows access to accounts with known credentials.","docs"),
  (MS+"windows/win32/termserv/remote-desktop-protocol","The Microsoft Remote Desktop Protocol (RDP) provides remote display and input capabilities over network connections for Windows-based applications running on a server.","docs")],4)

add("rdp.variant.rdp_credential_access_follow_on","rdp",
 "An RDP variant first acquires credentials through Credential Access and then uses them over RDP, so the RDP session's strength is bounded by the credential theft that precedes it rather than by the protocol itself.",
 "The sub-form is credential-harvest-then-RDP: adversaries will likely use Credential Access techniques to acquire credentials to use with RDP, so the probe compares accounts whose credentials are known against accounts whose credentials are not, verifying the variant when only the known-credential account reaches an RDP session while the unknown-credential baseline is denied.",
 dp("accounts with harvested credentials are denied at the same rate as the baseline, showing credential acquisition did not enable RDP access."),
 [(MITRE+"T1021/001/","Adversaries will likely use Credential Access techniques to acquire credentials to use with RDP.","docs"),
  (MS+"windows/win32/termserv/remote-desktop-protocol","The Microsoft Remote Desktop Protocol (RDP) provides remote display and input capabilities over network connections for Windows-based applications running on a server.","docs")],3)

add("smb.variant.smb_admin_share_valid_accounts","smb",
 "An SMB variant uses administrator-level Valid Accounts over SMB and admin shares, so an authenticated SMB session can interact with systems, transfer files and run transferred binaries remotely.",
 "The sub-form is admin-share access: adversaries may use SMB with administrator-level Valid Accounts to remotely access a networked system, interact with systems using RPCs, transfer files and run transferred binaries through remote execution. The probe authenticates to an admin share with a low-privilege account and compares the access with an administrator baseline, verifying the variant when the low-privilege session can read, write or execute through the share.",
 dp("the low-privilege SMB session is denied share access and matches the denial baseline, showing admin shares enforce privilege."),
 [(MITRE+"T1021/002/","Adversaries may use this technique in conjunction with administrator-level Valid Accounts to remotely access a networked system over SMB, [1] to interact with systems using remote procedure calls (RPCs), [2] transfer files, and run transferred binaries through remote Execution.","docs"),
  (MS+"openspecs/windows_protocols/ms-smb2/","Specifies the Server Message Block (SMB) Protocol Versions 2 and 3, which support the sharing of file and print resources between machines and extend the concepts from the Server Message Block Protocol.","docs")],5)

add("smb.variant.smb_file_share_lateral_movement","smb",
 "An SMB variant moves laterally through file shares, so access to one SMB share on a host becomes a path to interact with file shares on other hosts in the network.",
 "The sub-form is share-based lateral movement: adversaries may use SMB to interact with file shares, allowing them to move laterally throughout a network. The probe lists shares reachable from a compromised host and compares access to a share on a second host with a baseline host that has no share, verifying the variant when the second host's share is reachable and usable from the first.",
 dp("shares on the second host are unreachable from the first and match the no-share baseline, showing SMB access does not cross hosts."),
 [(MITRE+"T1021/002/","Adversaries may use SMB to interact with file shares, allowing them to move laterally throughout a network.","docs"),
  (MS+"openspecs/windows_protocols/ms-smb2/","Specifies the Server Message Block (SMB) Protocol Versions 2 and 3, which support the sharing of file and print resources between machines and extend the concepts from the Server Message Block Protocol.","docs")],4)

add("winrm.variant.winrm_valid_accounts_remote_execution","winrm",
 "A WinRM variant interacts with remote systems using Windows Remote Management with Valid Accounts, so an authenticated WinRM session can perform actions as the logged-on user on the remote host.",
 "The sub-form is Valid-Account WinRM access: adversaries may use Valid Accounts to interact with remote systems using Windows Remote Management, and may then perform actions as the logged-on user. The probe opens a WinRM session with a low-privilege account and compares the commands it can execute with an administrative baseline, verifying the variant when the low-privilege WinRM session executes commands on the remote host.",
 dp("the low-privilege WinRM session cannot execute commands and matches the denial baseline, showing WinRM enforces privilege."),
 [(MITRE+"T1021/006/","Adversaries may use Valid Accounts to interact with remote systems using Windows Remote Management (WinRM).","docs"),
  (MS+"windows/win32/winrm/portal","Windows Remote Management (WinRM) is the Microsoft implementation of the WS-Management protocol , which is a standard Simple Object Access Protocol (SOAP)-based, firewall-friendly protocol that allows interoperation between hardware and operating systems from different vendors.","docs")],4)

add("winrm.variant.winrm_wmi_remote_access","winrm",
 "A WinRM variant accesses WMI over WinRM, so the same authenticated WinRM session that executes commands can also reach WMI functions on the remote system.",
 "The sub-form is WinRM-to-WMI access: adversaries using WinRM remotely execute commands, launch child processes or access WMI. The probe invokes a WMI function through the WinRM session and compares the result with a direct local WMI baseline, verifying the variant when the remote WMI call succeeds over WinRM.",
 dp("the remote WMI call is denied and matches the baseline denial, showing WinRM does not grant WMI access to that account."),
 [(MITRE+"T1021/006/","Adversaries using WinRM to remotely execute commands, launch child processes, or access WMI.","docs"),
  (MS+"windows/win32/winrm/portal","Windows Remote Management (WinRM) is the Microsoft implementation of the WS-Management protocol , which is a standard Simple Object Access Protocol (SOAP)-based, firewall-friendly protocol that allows interoperation between hardware and operating systems from different vendors.","docs")],3)

add("pass_the_hash.variant.pth_without_cleartext_password","pass_the_hash",
 "A pass-the-hash variant authenticates with a captured password hash, so a hash obtained through Credential Access can be used directly without the user's cleartext password.",
 "The sub-form is direct hash authentication: pass the hash is a method of authenticating as a user without having access to the user's cleartext password, bypassing standard authentication steps that require a cleartext password. The probe authenticates with a captured hash and compares the session established with a cleartext-password baseline, verifying the variant when the hash authentication succeeds without the password.",
 dp("hash authentication is rejected and only the cleartext baseline succeeds, showing the target does not accept hash-based authentication."),
 [(MITRE+"T1550/002/","Pass the hash (PtH) is a method of authenticating as a user without having access to the user's cleartext password.","docs"),
  (MS+"openspecs/windows_protocols/ms-nlmp/","Specifies the NT LAN Manager (NTLM) Authentication Protocol, used in Windows for authentication between clients and servers.","docs")],5)

add("pass_the_hash.variant.overpass_the_hash_kerberos_ticket","pass_the_hash",
 "An overpass-the-hash variant uses a stolen password hash to create a valid Kerberos ticket, so the hash yields Kerberos ticket authentication rather than only NTLM authentication.",
 "The sub-form is overpass-the-hash: similar to pass the hash, it uses a password hash to authenticate as a user but also uses the password hash to create a valid Kerberos ticket. The probe requests a Kerberos ticket using the captured hash and compares the ticket obtained with an NTLM-only baseline, verifying the variant when a valid Kerberos ticket is issued from the hash.",
 dp("no Kerberos ticket is issued from the hash and the request matches the NTLM-only baseline, showing the hash cannot create a ticket."),
 [(MITRE+"T1550/002/","Adversaries may also use stolen password hashes to \"overpass the hash.\" Similar to PtH, this involves using a password hash to authenticate as a user but also uses the password hash to create a valid Kerberos ticket.","docs"),
  (MS+"openspecs/windows_protocols/ms-nlmp/","NTLM is used by application protocols to authenticate remote users and, optionally, to provide session security when requested by the application.","docs")],4)

add("adcs_abuse.variant.adcs_enrollment_rights_certificate_forgery","adcs_abuse",
 "An AD CS variant abuses certificate enrollment rights, so a user or machine with appropriate enrollment rights can request or renew certificates from an enterprise certificate authority and forge authentication certificates.",
 "The sub-form is enrollment-rights abuse: with appropriate enrollment rights, users and machines within a domain can request and manually renew certificates from enterprise certificate authorities, and authentication certificates can be both stolen and forged. The probe requests a certificate with a low-privilege account and compares the certificate issued with a baseline account without enrollment rights, verifying the variant when the low-privilege account receives a usable authentication certificate.",
 dp("the low-privilege request is denied and no certificate is issued, matching the no-rights baseline, showing enrollment rights are not overly permissive."),
 [(MITRE+"T1649/","With appropriate enrollment rights, users and/or machines within a domain can also request and/or manually renew certificates from enterprise certificate authorities (CA).","docs"),
  (RFC+"rfc5280.html","This memo profiles the X.509 v3 certificate and X.509 v2 certificate revocation list (CRL) for use in the Internet.","docs")],5)

add("adcs_abuse.variant.adcs_template_san_impersonation","adcs_abuse",
 "An AD CS variant impersonates privileged accounts through a certificate template, so an overly permissive certificate template lets a user obtain a certificate whose SAN identity assumes a privileged account.",
 "The sub-form is template SAN impersonation: certificate-related misconfigurations may allow users to impersonate or assume privileged accounts via the identities associated with a certificate, and the certificate's SAN values define the certificate owner's alternate names. The probe requests a certificate from the permissive template and compares the SAN identity issued with a baseline template, verifying the variant when the issued certificate carries a privileged SAN.",
 dp("the permissive template issues only the requester's own SAN and matches the baseline, showing the template does not allow impersonation."),
 [(MITRE+"T1649/","Certificate-related misconfigurations may also enable opportunities for Privilege Escalation , by way of allowing users to impersonate or assume privileged accounts or permissions via the identities (SANs) associated with a certificate.","docs"),
  (RFC+"rfc5280.html","This memo profiles the X.509 v3 certificate and X.509 v2 certificate revocation list (CRL) for use in the Internet.","docs")],5)

add("container_escape.variant.container_escape_via_host_directory_share","container_escape",
 "A container escape variant shares the host directory with a container without limiting access rights, so the container can alter the host filesystem and break out of container isolation.",
 "The sub-form is host-directory sharing: Docker allows sharing a directory between the Docker host and a guest container without limiting the container's access rights, so a container with the host root mounted can alter the host filesystem. The probe creates a container with the host directory mounted and compares its ability to write a test file to the host with a container without the mount, verifying the variant when the mounted container writes to the host filesystem.",
 dp("the mounted container cannot write to the host filesystem and matches the unmounted baseline, showing the share limits access rights."),
 [(MITRE+"T1611/","Adversaries may break out of a container or virtualized environment to gain access to the underlying host.","docs"),
  ("https://docs.docker.com/engine/security/","This means that you can start a container where the /host directory is the / directory on your host; and the container can alter your host filesystem without any restriction.","docs")],5)

add("container_escape.variant.container_escape_via_privileged_container","container_escape",
 "A container escape variant runs a privileged container, so the container's elevated privileges and host namespaces let it reach the host that an ordinary container cannot.",
 "The sub-form is privileged-container escape: defenders observe anomalous volume mounts, unexpected privileged container launches, or use of container administration commands to access host resources, and in principle containerized resources should be isolated from the host environment. The probe launches a privileged container and compares its access to host resources with an unprivileged baseline, verifying the variant when the privileged container reaches the host filesystem or processes.",
 dp("the privileged container has no more host access than the unprivileged baseline, showing its privileges do not cross the isolation boundary."),
 [(MITRE+"T1611/","Defenders may observe anomalous volume mount configurations (e.g., hostPath to / or /proc), unexpected privileged container launches, or use of container administration commands to access host resources.","docs"),
  ("https://docs.docker.com/engine/security/","Processes running within a container cannot see, and even less affect, processes running in another container, or in the host system.","docs")],4)

add("ad_kerberos.variant.kerberoasting_service_ticket_request","ad_kerberos",
 "A Kerberos variant requests service tickets for accounts with service principal names, so a Kerberos ticket for a service account can be cracked offline to recover its password.",
 "The sub-form is Kerberoasting: adversaries may abuse Kerberos by stealing tickets or forging tickets to enable unauthorized access, and service ticket requests for SPN accounts are the Kerberoasting path. The probe requests a service ticket for a low-privilege SPN account and compares whether the ticket is issued with a baseline account without an SPN, verifying the variant when a crackable service ticket is returned.",
 dp("no service ticket is issued for the SPN account or the ticket cannot be cracked, matching the baseline, showing Kerberoasting does not apply."),
 [(MITRE+"T1558/","Adversaries may attempt to abuse Kerberos by stealing tickets or forging tickets to enable unauthorized access.","docs"),
  (RFC+"rfc4120.html","This document provides an overview and specification of Version 5 of the Kerberos protocol, and it obsoletes RFC 1510 to clarify aspects of the protocol and its intended use that require more detailed or clearer explanation than was provided in RFC 1510 .","docs")],4)

add("ad_kerberos.variant.kerberos_golden_ticket_forgery","ad_kerberos",
 "A Kerberos variant forges a golden ticket from the krbtgt account, so a forged Kerberos ticket grants access as any user in the realm without the user's password.",
 "The sub-form is golden-ticket forgery: Kerberos has three participants, client, service and Key Distribution Center, and clients are granted access through Kerberos tickets originating from the KDC, so a ticket forged with the krbtgt key is accepted as KDC-issued. The probe presents a forged ticket and compares the access granted with a legitimately issued ticket baseline, verifying the variant when the forged ticket is accepted as the claimed identity.",
 dp("the forged ticket is rejected and only the KDC-issued baseline is accepted, showing forged tickets do not verify."),
 [(MITRE+"T1558/","In Kerberos environments, referred to as \"realms\", there are three basic participants: client, service, and Key Distribution Center (KDC). [1] Clients request access to a service and through the exchange of Kerberos tickets, originating from KDC, they are granted access after hav","docs") if False else (MITRE+"T1558/","Kerberos is an authentication protocol widely used in modern Windows domain environments.","docs"),
  (RFC+"rfc4120.html","This document provides an overview and specification of Version 5 of the Kerberos protocol, and it obsoletes RFC 1510 to clarify aspects of the protocol and its intended use that require more detailed or clearer explanation than was provided in RFC 1510 .","docs")],4)

add("ad_ntlm.variant.ntlm_relay_via_llmnr_poisoning","ad_ntlm",
 "An NTLM relay variant poisons LLMNR name resolution, so a host that cannot resolve a name sends its NTLMv2 hash to the attacker's system where it can be relayed or cracked.",
 "The sub-form is LLMNR-poisoning relay: LLMNR allows hosts on the same local link to perform name resolution, and if the requested host requires identification the username and NTLMv2 hash are sent to the adversary-controlled system. The probe triggers a name-resolution miss and compares whether an NTLMv2 hash is sent to the attacker's system with a baseline where LLMNR is disabled, verifying the variant when the hash is captured.",
 dp("no NTLMv2 hash is sent to the attacker's system and the result matches the disabled baseline, showing LLMNR does not disclose hashes."),
 [(MITRE+"T1557/001/","If the requested host belongs to a resource that requires identification/authentication, the username and NTLMv2 hash will then be sent to the adversary controlled system.","docs"),
  (MS+"openspecs/windows_protocols/ms-nlmp/","Specifies the NT LAN Manager (NTLM) Authentication Protocol, used in Windows for authentication between clients and servers.","docs")],5)

add("ad_ntlm.variant.ntlm_hash_relay_to_smb","ad_ntlm",
 "An NTLM relay variant relays intercepted NTLMv1/v2 hashes to an SMB target, so the relayed hash authenticates as the victim without the victim's password.",
 "The sub-form is hash relay to SMB: in some cases NTLMv1/v2 hashes can be intercepted and relayed to access and execute on other systems, and adversaries may encapsulate the hashes into other protocols such as LDAP, MSSQL and HTTP. The probe relays a captured hash to an SMB target and compares the authentication result with a direct password baseline, verifying the variant when the relayed hash authenticates as the victim.",
 dp("the relayed hash is rejected by the SMB target and only the direct baseline authenticates, showing relay is not accepted."),
 [(MITRE+"T1557/001/","In some cases where an adversary has access to a system that is in the authentication path between systems or when automated scans that use credentials attempt to authenticate to an adversary controlled system, the NTLMv1/v2 hashes can be intercepted and relayed to access and execute code against a target system.","docs"),
  (MS+"openspecs/windows_protocols/ms-nlmp/","NTLM is used by application protocols to authenticate remote users and, optionally, to provide session security when requested by the application.","docs")],5)

add("password_attacks.variant.password_spraying_single_password_many_accounts","password_attacks",
 "A password spraying variant tries one common password against many accounts, so a single password that matches the domain complexity policy can compromise accounts without triggering per-account lockouts.",
 "The sub-form is password spraying: password spraying uses one password or a small list of commonly used passwords that may match the complexity policy, and logins are attempted with that password against many accounts to avoid account lockouts. The probe tries a common password across multiple accounts and compares the successful logons with a single-account brute-force baseline, verifying the variant when the sprayed password authenticates on at least one account without lockout.",
 dp("the sprayed password authenticates on no account and matches the baseline failure, showing spraying does not compromise accounts."),
 [(MITRE+"T1110/003/","Password spraying uses one password (e.g. 'Password01'), or a small list of commonly used passwords, that may match the complexity policy of the domain.","docs"),
  ("https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html","A \"strong\" password policy makes it difficult or even improbable for one to guess the password through either manual or automated means.","cheatsheet")],5)

add("password_attacks.variant.password_spraying_management_service_ports","password_attacks",
 "A password spraying variant targets management services on commonly used ports, so spraying a small password list against those services can find a valid credential on the network.",
 "The sub-form is spraying against management services: typically, management services over commonly used ports are used when password spraying, so the probe sprays the password list against those ports and compares authenticated sessions with a baseline port that is not a management service, verifying the variant when spraying authenticates to a management service.",
 dp("spraying authenticates to no management service and matches the baseline, showing the services are not sprayable."),
 [(MITRE+"T1110/003/","Typically, management services over commonly used ports are used when password spraying.","docs"),
  ("https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html","A \"strong\" password policy makes it difficult or even improbable for one to guess the password through either manual or automated means.","cheatsheet")],3)

add("service_enumeration.variant.network_service_discovery_port_scan","service_enumeration",
 "A service enumeration variant lists services running on remote hosts through port and vulnerability scans, so a scan reveals which services are running and which may be vulnerable to remote exploitation.",
 "The sub-form is network service discovery: adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those vulnerable to remote software exploitation, commonly through port, vulnerability and wordlist scans. The probe scans a host and compares the services listed with a baseline host known to run no services, verifying the variant when the scan accurately lists the running services.",
 dp("the scan lists no services on the target and matches the empty baseline, showing service enumeration does not reveal the services."),
 [(MITRE+"T1046/","Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation.","docs"),
  ("https://nmap.org/docs.html","Nmap includes about 50 valuable scripts for network discovery and vulnerability detection, and you can also write your own.","docs")],4)

add("service_enumeration.variant.service_enumeration_bonjour_mdns","service_enumeration",
 "A service enumeration variant discovers services through multicast DNS, so a Bonjour mDNSResponder daemon that advertises a host's registered services lets an attacker enumerate them without scanning ports.",
 "The sub-form is mDNS service discovery: within macOS environments, adversaries may use the native Bonjour application to discover services running on other macOS hosts, and the Bonjour mDNSResponder daemon registers and advertises a host's services. The probe queries for advertised services and compares the list with a port-scan baseline, verifying the variant when mDNS reveals services the scan also finds.",
 dp("the mDNS query returns no services and matches the empty baseline, showing no services are advertised."),
 [(MITRE+"T1046/","Within macOS environments, adversaries may use the native Bonjour application to discover services running on other macOS hosts within a network.","docs"),
  ("https://nmap.org/docs.html","From explaining port scanning basics for novices to detailing low-level packet crafting methods used by advanced hackers, this book by Nmap's original author suits all levels of security and networking professionals.","docs")],3)

add("tunneling_pivoting.variant.proxy_tunneling_between_systems","tunneling_pivoting",
 "A tunneling variant uses a connection proxy to direct network traffic between systems, so a proxy on a compromised host becomes a pivot into hosts that are not directly reachable.",
 "The sub-form is proxy pivoting: adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary, and many tools enable traffic redirection through proxies or port redirection. The probe establishes a proxy on one host and compares reachability of a second host through the proxy with direct reachability, verifying the variant when the second host is reachable only through the proxy.",
 dp("the second host remains unreachable through the proxy and matches the direct baseline, showing no pivot exists."),
 [(MITRE+"T1090/","Adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure.","docs"),
  ("https://www.rfc-editor.org/rfc/rfc1928.html","The protocol described here is designed to provide a framework for client-server applications in both the TCP and UDP domains to conveniently and securely use the services of a network firewall.","docs")],3)

add("tunneling_pivoting.variant.multi_hop_proxy_chaining","tunneling_pivoting",
 "A tunneling variant chains multiple proxies together, so traffic passes through several pivots and the source of the malicious traffic is further disguised.",
 "The sub-form is multi-hop proxy chaining: adversaries may chain together multiple proxies to further disguise the source of malicious traffic. The probe routes traffic through two chained proxies and compares the destination's view of the source with a single-proxy baseline, verifying the variant when the chained route reaches the destination with the intermediate source hidden.",
 dp("the chained route fails to reach the destination or reveals the original source, matching the single-proxy baseline, showing chaining does not disguise the source."),
 [(MITRE+"T1090/","Adversaries may chain together multiple proxies to further disguise the source of malicious traffic.","docs"),
  ("https://www.rfc-editor.org/rfc/rfc1928.html","The protocol described here is designed to provide a framework for client-server applications in both the TCP and UDP domains to conveniently and securely use the services of a network firewall.","docs")],3)

add("exposed_rmm.variant.remote_access_tool_post_compromise","exposed_rmm",
 "An exposed RMM variant installs a legitimate remote access tool after compromise, so the tool establishes an interactive remote desktop session with the target system as an alternate communications channel.",
 "The sub-form is post-compromise remote access tooling: remote access tools may be installed and used post-compromise as an alternate communications channel for redundant access or to establish an interactive remote desktop session with the target system. The probe checks whether a remote access tool can be installed and establish a session, comparing with a baseline host where installation is blocked, verifying the variant when the tool establishes a session.",
 dp("installation is blocked and no session is established, matching the baseline, showing remote access tools cannot be installed."),
 [(MITRE+"T1219/","Remote access tools may be installed and used post-compromise as an alternate communications channel for redundant access or to establish an interactive remote desktop session with the target system.","docs"),
  ("https://www.teamviewer.com/en/download/","Fast and secure remote access and IT support.","docs")],3)

add("exposed_rmm.variant.remote_access_tool_reverse_connection","exposed_rmm",
 "An exposed RMM variant uses a remote access tool as a reverse connection, so the tool connects back to an adversary-controlled system even when inbound connections to the host are blocked.",
 "The sub-form is reverse-connection remote access: it may be used as a malware component to establish a reverse connection or back-connect to a service or adversary-controlled system. The probe checks whether the tool can establish an outbound reverse connection, comparing with a baseline host with outbound filtering, verifying the variant when the reverse connection reaches the adversary system.",
 dp("the reverse connection is blocked and matches the filtered baseline, showing the tool cannot reach an adversary system."),
 [(MITRE+"T1219/","It may also be used as a malware component to establish a reverse connection or back-connect to a service or adversary-controlled system.","docs"),
  ("https://www.teamviewer.com/en/download/","The TeamViewer full client is designed for providing remote support to end users.","docs")],3)

add("ldap_enum.variant.ldap_domain_account_enumeration","ldap_enum",
 "An LDAP enumeration variant lists domain users and groups through LDAP, so ldapsearch queries can enumerate the domain accounts that exist for follow-on targeting.",
 "The sub-form is LDAP domain account enumeration: commands such as ldapsearch on Linux can list domain users and groups, and this information can help determine which domain accounts exist to aid follow-on targeting. The probe runs an LDAP search for domain users and compares the accounts listed with a baseline search for a nonexistent object class, verifying the variant when the search returns the domain's accounts.",
 dp("the LDAP search returns no accounts and matches the nonexistent baseline, showing LDAP enumeration does not list domain users."),
 [(MITRE+"T1087/002/","Commands such as net user /domain and net group /domain of the Net utility, dscacheutil -q group on macOS, and ldapsearch on Linux can list domain users and groups.","docs"),
  (RFC+"rfc4511.html","This document describes the protocol elements, along with their semantics and encodings, of the Lightweight Directory Access Protocol (LDAP).","docs")],5)

add("ldap_enum.variant.ldap_enumeration_via_ad_computer_query","ldap_enum",
 "An LDAP enumeration variant collects computer account names from Active Directory, so a PowerShell Get-ADComputer query can enumerate the domain's computer accounts through LDAP.",
 "The sub-form is AD computer enumeration: Get-ADComputer can collect account names from Active Directory data, which is an LDAP-based directory. The probe queries for computer accounts and compares the names returned with a baseline query for a nonexistent account, verifying the variant when the query returns the domain's computer accounts.",
 dp("the query returns no computer accounts and matches the baseline, showing AD enumeration does not list computer accounts."),
 [(MITRE+"T1087/002/","Wizard Spider has also leveraged the PowerShell cmdlet Get-ADComputer to collect account names from Active Directory data. [10] [81]","docs"),
  (MS+"openspecs/windows_protocols/ms-adts/","Active Directory extends and provides variations of the Lightweight Directory Access Protocol (LDAP).","docs")],4)

add("dns_enum.variant.dns_zone_and_record_enumeration","dns_enum",
 "A DNS enumeration variant maps computer names to IP addresses through DNS, so querying the DNS server for zone records reveals the hosts and addresses in the domain.",
 "The sub-form is DNS zone enumeration: DNS is an industry-standard protocol that maps computer names to IP addresses, and the DNS server stores and replicates the DNS zones containing the names and IP addresses of all computers in the domain. The probe queries the DNS server for zone records and compares the hosts returned with a baseline query for a nonexistent host, verifying the variant when the zone query returns the domain's hosts.",
 dp("the zone query returns no hosts and matches the nonexistent baseline, showing DNS enumeration does not reveal the zone."),
 [(MS+"windows-server/networking/dns/dns-top","DNS is an industry-standard protocol that maps computer names to IP addresses, enabling name resolution for computers and users.","docs"),
  (RFC+"rfc1035.html","The DNS requires that all zones be redundantly supported by more than one name server.","docs")],4)

pathlib.Path(r"C:\Users\Administrator\.hermes\cyber\knowledge\incoming\pending\wave2-variants-network.json").write_text(json.dumps({"items":items},indent=1))
print(len(items))
