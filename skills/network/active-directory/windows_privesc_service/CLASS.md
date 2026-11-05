<!-- GENERATED from db/wks.db — do not edit -->
# Windows Privilege Escalation via Service and Named-Pipe Abuse

## Definition

A privileged service is induced to load or impersonate an attacker-chosen identity, so the escalation runs with SYSTEM through a legitimate service entry point.

- **CWE:** CWE-269
- **OWASP:** A04:2021
- **Surface:** ad
- **Aliases:** []

Canonical home for `windows_privesc_service`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

Not yet researched.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

Not yet researched.

## Exploitation

**An unquoted service path containing spaces lets an attacker place a malicious executable at an earlier search location to gain SYSTEM privileges.**

When a service binary path has spaces and no quotes, Windows resolves it ambiguously. For C:\Program Files\My App\service.exe it tries C:\Program.exe, then C:\Program Files\My.exe, then the real path. If the attacker can write to C:\ or an intermediate directory, placing a malicious binary at the first resolvable location causes it to run as SYSTEM when the service starts.

*Disproof:* The service path is fully quoted, or no writable directory exists in the resolution chain.

**Helpline documents CVE-2017-9362 as a route from an authenticated user to elevated privileges, and the authoritative record confirms the same weakness in the affected product.**

HTB machine Helpline (official write-up, doc 180, 37202 chars, sha1 b917aad15b86) describes CVE-2017-9362. Mechanism as documented on the machine: The XML payload to read the file would be , <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///C:\Temp\Password Audit\it_logins.txt"> ]>< A PI version=' 1.0' l ocale= ' en'>

Authoritative record: ManageEngine ServiceDesk Plus before 9312 contains an XML injection at add Configuration items CMDB API.

*Disproof:* Refuted when the running product is outside the affected version range, or when the specific weakness (CVE-2017-9362) is patched on the target: the documented escalation then does not exist, whatever the advisory still says.

**A service registry key where a non-administrator holds only KEY_CREATE_SUB_KEY cannot have its existing values edited, but creating the legacy Performance subkey with Library, Open, Collect and Close names makes the next privileged performance counter consumer load an attacker-chosen DLL inside its own process, so subkey-only write access becomes privilege escalation as NT AUTHORITY\SYSTEM.**

The payload is Microsoft's documented V1 provider registration: a Performance subkey under HKLM\SYSTEM\CurrentControlSet\Services\<service> holding Library (DLL name or full path), Open, Collect and Close, all REG_SZ. When a consumer requests performance data the system uses those values to choose which DLL to load and which exports to call, and V1 providers are implemented as a provider DLL loaded into the consumer process, so the code runs with the CONSUMER's privileges rather than the service's. Hunt: enumerate service keys for a non-admin principal holding RegistryRights CreateSubKey or AppendData/AddSubdirectory (AccessChk -k -w on RpcEptMapper, Dnscache and any other service key; the subkey does not exist by default on those services, which is why subkey-create alone suffices), create the Performance subkey with the four values, then trigger a privileged consumer - `Get-WmiObject -List | Where-Object { $_.Name -like 'Win32_Perf*' }` loads the DLL inside wmiprvse.exe as NT AUTHORITY\SYSTEM, whereas perfmon.exe only loads it in your own session. Reference: https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md

*Disproof:* Refuted when the service key grants the caller no subkey-create right, when a `Disable Performance Counters` value already exists on that key, or when the only consumer reachable is a process the attacker already controls (perfmon run as the attacker) - the DLL has to load inside a process that is already SYSTEM for the escalation to hold.

**An endpoint agent's SYSTEM service that accepts the update server address over an unauthenticated localhost IPC channel and installs whatever MSI that server returns lets a local user redirect the service's update source, so the SYSTEM service's own installer runs attacker code as NT AUTHORITY\SYSTEM.**

No memory corruption is needed; the flaw is that a privileged service trusts an unprivileged caller about WHERE to fetch software and WHAT to trust. Chain: (1) drive the agent's localhost IPC (JSON over loopback between a low-integrity UI process and the SYSTEM service) with a provisioning or reconfiguration command whose token and config carry the rogue server address; (2) answer the endpoints the client polls - a config with a very short update interval, a PEM CA that the service installs into the Local Machine Trusted Root store, and a check-update response pointing at a fake version; (3) the service downloads the MSI into its ProgramData directory and, because it accepts any publicly-signed certificate, honours a check_msi_digest flag that can be turned off and a benign CERT_DIGEST MSI property that is never enforced, installs it as NT AUTHORITY\SYSTEM. Hunt for the pattern rather than the product: any SYSTEM service that will accept a server URL from an unprivileged IPC caller and that validates updates by public-CA signature instead of a pinned vendor chain is a candidate. Reference: https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md

*Disproof:* Refuted when the agent pins its update endpoint to a fixed allow-list that refuses the rogue host, when it validates the returned package against a vendor certificate chain rather than any publicly-signed certificate, or when the IPC command needs an administrator-authenticated token: without both the redirect and the attacker-signed MSI install succeeding, the service never runs attacker code.

**Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.**

Service trigger conditions such as a named-pipe connection attempt let an attacker force a privileged service to start, so trigger conditions are themselves a service-start primitive.

HackTricks reference: service triggers (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md)

*Disproof:* The target service has no trigger registered, or the condition cannot be satisfied from the attacker's context.

**The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.**

The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a primary token for the spawned process.

HackTricks reference: named pipe client impersonation (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md)

*Disproof:* SeImpersonatePrivilege is absent, or no privileged client can be coerced to connect to a rogue pipe instance.

**Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.**

Any named-pipe server that a privileged client connects to can be turned into that client's privileges by calling ImpersonateNamedPipeClient, making pipe ACLs and client reachability the deciding factors.

HackTricks reference: named pipe client impersonation (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md)

*Disproof:* The pipe server never impersonates its client, or no privileged client can reach the pipe.

**Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.**

Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or desynchronize their privileged IPC.

HackTricks reference: named pipe client impersonation (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md)

*Disproof:* The privileged pipe is created without FILE_APPEND_DATA, or instance matching does not place the attacker's instance ahead of legitimate ones.

**Starting dormant built-in services such as RemoteRegistry, WebClient/WebDAV or EFS creates new RPC and named-pipe listeners, so a mere service-start primitive chains into further attack surface.**

Starting dormant built-in services such as RemoteRegistry, WebClient/WebDAV or EFS creates new RPC and named-pipe listeners, so a mere service-start primitive chains into further attack surface.

HackTricks reference: service triggers (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md)

*Disproof:* The services cannot be started by a non-privileged caller, or starting them exposes no new listeners.

**A service object whose DACL grants a non-administrator SERVICE_CHANGE_CONFIG lets that user call ChangeServiceConfig and rewrite the service binary path the Service Control Manager runs, so the next start of that service executes attacker-chosen code as the service account.**

Two conditions, and the escalation needs both. (1) The service object DACL must carry a non-administrator ACE (Authenticated Users, Users, INTERACTIVE, or a service account) holding SERVICE_CHANGE_CONFIG, WRITE_DAC or SERVICE_ALL_ACCESS. `sc sdshow <name>` and AccessChk -c are the enumeration; the SCM documentation states that SERVICE_CHANGE_CONFIG 'grants the caller the right to change the executable file that the system runs' and 'should be granted only to administrators'. (2) With that right, `sc config <name> binpath= "<command>"` (ChangeServiceConfig) rewrites the command the Service Control Manager will run, so restarting the service launches the attacker's command under the service account, typically LocalSystem. Verify the write landed by reading back `sc qc <name>`, then trigger execution with `sc stop`/`sc start` or a reboot for an auto-start service. A rewrite the SCM refuses, or a service the caller cannot start, is not an escalation. Reference: https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md

*Disproof:* Refuted when `sc sdshow <service>` shows no non-administrator ACE carrying SERVICE_CHANGE_CONFIG or WRITE_DAC, or when the SCM refuses or resets the rewritten binpath: the reconfigured command must actually be the one launched under the service account, and a service that is disabled and cannot be started demonstrates no execution.

**The service binary path (ImagePath) in the registry decides which executable the service control manager launches, so a registry write to a service key is equivalent to control over the service binary.**

Registry configuration is the mechanism, because the executable path the control manager launches is read from that key. Test procedure: record the service registry key values of a test service as the baseline, then modify the executable path value to a benign marker binary and compare the service configuration after the change against the baseline and against a service key without registry write access as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the service configuration is unchanged after the modification attempt and matches the no-write-access control, so registry access does not control the executable path The distinguishing check is the service registry configuration after the modification versus the configuration of the no-write-access control service If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**A Windows service can start automatically at system boot and run with no user logged on, so a service created by an administrator executes under SYSTEM at every boot regardless of who is authenticated.**

Boot-time SYSTEM execution is the mechanism, because the service context is assigned by the control manager at boot. Test procedure: record the processes running at boot before the test service is installed as the baseline, then install a benign marker service that writes a file on start and reboot the test machine and compare the marker file against the baseline and against a service that is demand-started as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when no marker file is written after the reboot and the boot process list matches the baseline, so the installed service does not execute at boot The distinguishing check is the marker file written after reboot versus the boot process list without the test service installed If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Variations

**A named pipe trigger variant starts the service when a client attempts to connect to the pipe, because the Service Control Manager auto-starts the service before the client can connect.**

Test procedure: record the service state with no client connection as the baseline, then open a client connection to the named pipe and compare the service state and listening pipe against the baseline and against an unknown pipe as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A service that starts on pipe connection attempt but not on an unknown pipe shows the trigger variant.

*Disproof:* Refuted when a client connection to the named pipe does not start the service and the state matches the baseline with no connection, so the pipe trigger did not fire. The distinguishing check is the service state after the pipe connection versus the baseline.

**An RPC endpoint trigger variant starts the service when the Endpoint Mapper is queried for its interface, because the Service Control Manager starts the service so it can register its endpoint.**

Test procedure: record the service state with no Endpoint Mapper query as the baseline, then query the Endpoint Mapper for the service interface and compare the service state and registered endpoint against the baseline and against an unknown interface as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A service that starts only for its own interface query shows the endpoint trigger variant.

*Disproof:* Refuted when querying the Endpoint Mapper for the service interface does not start the service and no endpoint is registered, so the trigger did not fire. The distinguishing check is the service state after the interface query versus the baseline.

**An unquoted service path variant escalates privileges when Windows launches an executable placed in a higher-level directory, because the unquoted path makes Windows search parent folders first.**

Test procedure: record the service startup result with a quoted path as the baseline, then start an unquoted service with a planted executable in a parent folder and compare the result against the baseline and against a quoted service as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A planted executable launched with service privileges that exceeds the baseline proves the unquoted path variant.

*Disproof:* Refuted when the planted executable is not launched and the result matches the quoted baseline, so the path was not exploited. The distinguishing check is the planted launch result versus the baseline.

**The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.**

The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.

HackTricks reference: wts impersonator (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md)

*Disproof:* The named pipe is absent or ACLs prevent a non-privileged caller from reaching the session enumeration and token APIs.

**Service permissions set through the Service Descriptor Definition Language can hide a Windows service from standard enumeration tools such as Get-Service and sc query, so a clean enumeration list does not prove no service exists.**

Enumeration evasion is a distinct sub-form because the hidden service is real but invisible to the tools used to inventory it. Test procedure: record the standard enumeration listing on a test host as the baseline, then register a benign marker service with restrictive permissions and compare the standard listing against the baseline and against a direct registry query of the service key as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the marker service appears in the standard enumeration listing and matches the registry query control, so the permission restriction does not hide the service The distinguishing check is the standard enumeration listing for the hidden service versus the direct registry query result for the same service key If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Using services to install and execute malicious drivers is a distinct sub-form of service abuse, because the payload runs in kernel mode instead of as a user-mode SYSTEM process.**

Kernel-mode execution is the distinguishing sub-form because the privilege boundary crossed is the kernel, not just SYSTEM. Test procedure: record the loaded driver list on a test machine as the baseline, then register a benign test driver through the service path and compare the driver list and the execution marker against the baseline and against a user-mode service with the same binary as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when no new driver loads and the driver list matches the baseline exactly, so the service path did not execute the driver binary The distinguishing check is the loaded driver list after the service registration versus the loaded driver list with a user-mode service as the control If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.windows_privesc_service.auto.01` — windows_privesc_service: observe, exercise, confirm (goal: `Establish, exercise and confirm a windows_privesc_service condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a...

Adjacent behaviour that produces the same observable result: The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or...

Adjacent behaviour that produces the same observable result: The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
**Hypothesis:** Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
- Invalidated by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- **Rejection rule:** Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "The complete named-pipe client impersonation chain requires both SeImpersonatePrivilege and a privileged client such as a SYSTEM service that will connect to an attacker-created pipe, after which the resulting token is duplicated into a..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.

**Hypothesis:** Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
- Invalidated by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- **Rejection rule:** Reject a windows_privesc_service finding until it is distinguished from the adjacent behaviour this class also covers. "Because FILE_CREATE_PIPE_INSTANCE shares its access bit with FILE_APPEND_DATA, a low-privilege user can squat a second server instance under a privileged pipe's name and, since instances are matched FIFO, receive real clients and relay or..." and "The Terminal Services RPC named pipe \pipe\LSM_API_service is itself a privesc surface: it allows enumerating logged-on sessions and starting a process with a selected user's token." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.

**Hypothesis:** A service running as SYSTEM proves privilege escalation
- Invalidated by: the service binary and configuration were writable only by administrators, so the tester could not redirect its execution
- **Rejection rule:** a SYSTEM service is not escalation until its execution can be redirected; check write permissions on the binary and configuration

**Hypothesis:** A service with an unquoted path proves service hijacking
- Invalidated by: the service started its real binary by a quoted absolute path and no planted program was executed, so the unquoted path was not exploitable
- **Rejection rule:** an unquoted path is not hijacking until a planted program is actually executed by the service; test the startup behaviour

## Validation

**A service control manager lock that requires LockServiceDatabase proves database control when a caller can hold the lock, because only a holder can serialize service database changes.**

Test procedure: record the lock status with no holder as the baseline, then acquire the database lock and compare the lock status and concurrent change behaviour against the baseline and against a second caller as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A lock that blocks concurrent changes while held shows the caller controls the database.

*Disproof:* Refuted when acquiring the lock does not change the lock status or block concurrent changes, so the caller does not control the database. The distinguishing check is the concurrent change result while the lock is held versus the baseline unheld state.

**Replacing a Windows service ImagePath registry value with a new binary persists malicious execution across reboot, because the service control manager launches the new binary every time the service starts.**

Configuration persistence across reboot is the validation, because the registry value is what re-creates the execution. Test procedure: record the service configuration and the absence of the marker file as the baseline, then point the ImagePath of a test service at a benign marker binary and reboot the test machine and compare the marker file and the service registry value against the baseline and against an unchanged service as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when no marker file appears after the reboot and the service registry value is unchanged from the baseline, so the ImagePath replacement did not persist execution The distinguishing check is the marker file after reboot versus the unchanged service registry value in the control baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

**Named pipe client impersonation lets a pipe server adopt the client security context and spawn a process as the connecting SYSTEM service, because the server calls ImpersonateNamedPipeClient and duplicates the token.**

Test procedure: record the process context with no client connection as the baseline, then connect a privileged client to an attacker pipe and compare the spawned process identity against the baseline and against a low-privilege client as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A spawned process that runs as the connecting service shows the token was adopted.

*Disproof:* Refuted when a privileged client connection does not produce a process running as that client and the spawned identity matches the low-privilege baseline, so impersonation did not occur. The distinguishing check is the spawned process identity for the privileged client versus the low-privilege control.

**A service trigger that starts a service when a condition occurs lets a low-privilege caller start the service without SERVICE_START, because the Service Control Manager fires the trigger on the condition.**

Test procedure: record the service state for a low-privilege caller with no start rights as the baseline, then cause the trigger condition and compare the service state and new listener against the baseline and against a disabled trigger as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A service that starts for a caller with no start rights only after the trigger condition shows the trigger path.

*Disproof:* Refuted when causing the trigger condition does not change the service state for a caller with no start rights, so the trigger did not start the service. The distinguishing check is the service state after the trigger condition versus the baseline with no condition.

**A service abuse test verifies writable service binary access by comparing SCM service access rights against the baseline for the service control manager.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the service binary ACL and the SCM access rights, compare SERVICE_CHANGE_CONFIG and SERVICE_ALL_ACCESS against the baseline for authorised administrators, and verify with a second query of the service object security descriptor. The primitive is confirmed only when a non-administrator holds change-config on a SYSTEM service.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a readable service binary from a writable one that grants code execution as SYSTEM.

**SERVICE_CHANGE_CONFIG is the service access right that permits rewriting the binary path the Service Control Manager runs; a service DACL finding needs a non-administrator principal holding that right, not merely start or stop permission.**

The write primitive is the access right, not the service's presence. Microsoft defines SERVICE_CHANGE_CONFIG as the right required to call ChangeServiceConfig or ChangeServiceConfig2 and notes that it can change the executable the system runs. The HackTricks service-DACL example reaches the same conclusion for Authenticated Users holding SERVICE_ALL_ACCESS. A test should read the service security descriptor, identify the principal and the specific access mask, and then attempt ChangeServiceConfig in a lab. SERVICE_START or SERVICE_STOP alone does not rewrite the binary, so a service that a low-privileged user can start is not automatically a privilege-escalation finding.

*Disproof:* The finding fails when the non-administrator principal has only start or stop rights, when SERVICE_CHANGE_CONFIG is absent from the effective DACL, or when ChangeServiceConfig is denied despite the apparent permission.

**A service abuse test is proven when a benign service created with administrator privileges executes its marker action as SYSTEM, while the identical binary run interactively executes as the creating user.**

Created-as-administrator versus executed-as-SYSTEM is the falsifiable differential for service escalation. Test procedure: record the identity of a benign marker binary run interactively by the test user as the baseline, then register the identical binary as a service and start it through the service control manager and compare the marker action identity against the baseline and against a demand-start change as the control. Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred.

*Disproof:* Refuted when the service marker action runs as the creating user and the identity matches the interactive baseline, so the service does not execute under a higher privilege The distinguishing check is the identity of the marker action started through the service control manager versus the identity of the same binary run interactively If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1543/003/>
  - <https://attack.mitre.org/techniques/T1574/010/>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/269.html>
  - <https://cwe.mitre.org/data/definitions/611.html>
- **elastic.co** (docs)
  - <https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/privilege_escalation_unquoted_service_path>
- **github.com** (practitioner)
  - <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows/win32/perfctrs/about-performance-counters>
  - <https://learn.microsoft.com/en-us/windows/win32/perfctrs/creating-the-applications-performance-key>
  - <https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights>
  - <https://learn.microsoft.com/en-us/windows/win32/services/services>
- **raw.githubusercontent.com** (reference)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/stealing-credentials/wts-impersonator.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/README.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/named-pipe-client-impersonation.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/service-triggers.md>
- **sec-consult.com** (practitioner)
  - <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
- **services.nvd.nist.gov** (research)
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-9362>
  - <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-0309>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
