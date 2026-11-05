<!-- GENERATED from db/wks.db — do not edit -->
# Internal Network Reconnaissance

## Definition

An internal network is not uniform: naming and addressing patterns predict what a host runs, so enumeration is inference as much as probing.

- **CWE:** CWE-200
- **OWASP:** None
- **Surface:** net
- **Aliases:** ["internal recon", "internal reconnaissance", "internal enumeration", "host discovery", "network mapping", "subnet discovery", "service enumeration", "port scan"]

Canonical home for `internal_recon`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**Hosts responding to ping do not prove the internal network is mapped, because mapping requires the hosts' services to be reachable, not merely the hosts themselves.**

Mechanism: the prerequisite probes the services of each responding host and records which services answer. Only service reachability advances a host from reachable to mapped. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if only public services respond and internal services are unreachable; then ping mapped hosts but not the internal network.

## Attack Surface

Surface: **net**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A burst of network enumeration utilities in short succession is the signal of internal reconnaissance, because legitimate administration rarely chains discovery tools.**

Mechanism: detection correlates execution of net, ping and tracert in quick succession, often chained with movement tools. The signal compares the burst against a baseline of ordinary administrative tool use. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every enumeration command belongs to a documented administrator's session; then the burst is administration, not reconnaissance.

**An internal reconnaissance signal is a subnet response that marks the internal network range, verified by comparing the route against the baseline private range.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the subnet and compare the route against the baseline private range; verify the signal only when the response places the host inside the internal network. Replay to confirm.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a subnet signal from an internet-facing address.

## Exploitation

**If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic.**

h no edits. ","attrs":{"style":{"font-size":"11pt"}}}]},{"uid":"926c1ce8624240f59b682fbc73990e0a","type":"esqlSnippet","attrs":{"code":"/*\n Broad sweep: hunt one user's activity across every linked project.\n*/\nFROM logs-* METADATA _index\n /* METADATA _index is your project attribution. Linked-project rows arrive\n with the project alias as an index prefix; there is no ECS \"project\"\n field. If you need to know which tenant an event came from, this is how. */\n| WHERE user.name == \"svc-deploy\" AND event.category == \"authentication\"\n| KEEP _index, @timestamp, event.action, source.ip, host.name\n /* KEEP is not cosmetic. Dragging full _source at depth was many times\n slower than projecting columns in our testing. If a cross-project query\n feels slow, check this before you blame the fan-out. */\n| SORT @timestamp DESC\n| LIMIT 500"},"children":[{"text":""}]},{"uid":"acbee15c9fcd40d29fc72518a4df15d2","type":"p","children":[{"text":""}],"attrs":{}},{"uid":"36f15cd16e8c4b6b9a44352c47a0c767","type":"image","attrs":{

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If you need to know which tenant an event came from, this is how. */\n| WHERE us”) does not occur under a test that isolates that control.

**Apache does not class allowlist bypasses like this one as product vulnerabilities, because Log4j does not deserialize data during normal logging.**

ed in August is a Java deserialization vulnerability in Log4j 2's `FilteredObjectInputStream`, and we reproduced it on official Maven Central `log4j-api` and `log4j-core 2.26.1`. Getting to command execution took two more things that Log4j itself does not ship. You need a process that still deserializes Java-serialized `LogEvent` objects, and you need a gadget library already sitting on that JVM. Apache does not class allowlist bypasses like this one as product vulnerabilities, because Log4j does not deserialize data during normal logging. In this post, we will cover:\n\n* The mechanism, cited from the official `2.26.1` source, and how it differs from Log4Shell.\n* What we did and did not observe in the lab, including the two conditions for command execution.\n* Which Elastic rules would fire on post-exploitation.\n* Hunting queries for Java-spawned shells and leftover serialized `LogEvent` collectors.\n\n## Why Apache does not cla

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Apache does not class allowlist bypasses like this one as product vulnerabilities, because".

**We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`).**

alize log-event streams; bypasses of that allowlist are treated as hardening, not as product vulnerabilities; the application that deserializes is responsible for validating the byte stream.\n\nThis post is grounded in public sources, Apache's own security page, discussion [logging-log4j2#4168](https://github.com/apache/logging-log4j2/discussions/4168), and a lab we ran on official `2.26.1` JARs. We are not claiming complete detection of every custom deserializer.\n\n## How this Java deserialization vulnerability differs from Log4Shell\nLog4j 2 can *emit* log events over the network (for example, `SocketAppender`). A separate process can *receive* those events. One historical way of receiving events was Java serialization: read an `ObjectInputStream` and cast to `LogEvent`.\n\nThat receive style is how [CVE-2017-5645](https://nvd.nist.gov/vuln/detail/CVE-2017-5645) worked. Apache's advisory: when the TCP or UDP socket server received serialized log events, a crafted binary payload could execute code. Affect

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“We are not claiming complete detection of every custom deserializer.\n\n## How t”) does not occur under a test that isolates that control.

**Chained together, they let an attacker-controlled object graph deserialize with no filter applied.**

https://github.com/apache/logging-log4j2/discussions/4168) on 1 July 2026 (`MarshalledObject.get()` deserializes with no Log4j filter). That discussion frames the work as 2.x hardening. Issue #4255 later named the same path.\n\n## How the Java deserialization allowlist bypass works\nNone of the pieces here is a bug on its own. The bypass comes from three behaviors in the official `2.26.1` source. Chained together, they let an attacker-controlled object graph deserialize with no filter applied. Here they are in order:\n\n| Step | Component | Behaviour | Why it matters |\n| :---- | :---- | :---- | :---- |\n| 1 | `SerializationUtil.REQUIRED_JAVA_CLASSES` | `java.rmi.MarshalledObject` sits on the allowlist as a Message delegate | The carrier class is permitted by design |\n| 2 | `FilteredObjectInputStream.resolveClass()` | Checks only class descriptors present on the stream it reads | A pa

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Chained together, they let an attacker-controlled object graph deserialize with no filter ".

**The receiver can still look healthy and fall back to `SimpleMessage(messageString)`.\n\n`MarshalledObject.get()` deserializes `objBytes` on an inner `ObjectInputStream` that is not a `FilteredObjectInputStream`.**

= null) {\n try {\n return marshalledMessage.get();\n } catch (final Exception ex) {\n // ignore me\n }\n }\n return new SimpleMessage(messageString);\n}\n```\n\nSource: [`Log4jLogEvent.java` at `rel/2.26.1`](https://github.com/apache/logging-log4j2/blob/rel/2.26.1/log4j-core/src/main/java/org/apache/logging/log4j/core/impl/Log4jLogEvent.java#L1265-L1274). Any exception from `get()` is processed. The receiver can still look healthy and fall back to `SimpleMessage(messageString)`.\n\n`MarshalledObject.get()` deserializes `objBytes` on an inner `ObjectInputStream` that is not a `FilteredObjectInputStream`. On JDK 9+, `MarshalledObject` can copy the *enclosing* stream's JEP 290 `ObjectInputFilter`. `FilteredObjectInputStream` in 2.26.1 does not call `setObjectInputFilter()`, so that copy is `null` unless something else installed a filter. Discussion #4168 states the same Java 8 / Java 9+ split.\n\nLog4j already has a nested-object path that *re-applies* the filter: `SerializationUtil.writeWrappedObj

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The receiver can still look healthy and fall back to `SimpleMessage(messageString)`.\n\n`M".

**The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredObjectInputStream` both ship in core, so a stock deployment using the built-in socket server is exposed without any leftover or custom receiver. #4255 bypasses the CVE-2017-5645 fix inside the same release that introduced it.**

`TcpSocketServer` / `ObjectInputStreamLogEventBridge` are gone from current `2.x` `log4j-core` sources. For current versions, the remaining exposure is leftover or custom code that still does new `FilteredObjectInputStream(socket.getInputStream())` and `readObject()` into a `LogEvent`. Historical `TcpSocketServer` constructed new `ServerSocket(port)`, which listens on all interfaces of that host. The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredObjectInputStream` both ship in core, so a stock deployment using the built-in socket server is exposed without any leftover or custom receiver. #4255 bypasses the CVE-2017-5645 fix inside the same release that introduced it. Whether a given leftover collector is reachable without credentials depends on how it was deployed. We are not stating that every collector is unauthenticated.\n\n## What we reproduced on Log4j 2.26.1\nWe used official Maven Central `log4j-api` 2.26.1 and `log4j-core` 2.26.1. The receiver implemented the public FOIS-plus-`LogEvent` read, bound to loopback for the run.\n\n* A class that `FilteredO

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The exception is 2.8.2: there, `TcpSocketServer` and the (log4j-core) `FilteredObjectInput".

**Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-api); we confirmed command execution on 2.8.2 and on 2.11.0–2.26.1. Versions 2.9.1 and 2.10.0 carry the field, but no FOIS, so the specific allowlist bypass does not apply there.**

ctInputStream` in `log4j-api` |\n| :---- | :---- | :---- |\n| `2.6.2`, `2.7` | absent | absent |\n| `2.8` | present | absent |\n| `2.8.2` | present | present (log4j-core) |\n| `2.9.1,` `2.10.0` | present | absent |\n| `2.11.0` through `2.26.1` | present | present (log4j-api) |\n\nThe bypass requires both the `marshalledMessage` field and a `FilteredObjectInputStream` to be the bypassed component. Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-api); we confirmed command execution on 2.8.2 and on 2.11.0–2.26.1. Versions 2.9.1 and 2.10.0 carry the field, but no FOIS, so the specific allowlist bypass does not apply there. We did not test every 2.x release, nor did we test Log4j 3 (discussion [#4168](https://archive.ph/Xowgn) says serialization is dropped there).\n\nThe defensive takeaway is the classpath: if the JVM that deserializes `LogEvent`s also ships a known gadget library, command execution is in play. If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that JVM.\n\n## Settin

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "Both coincide at 2.8.2 (FOIS in log4j-core) and at 2.11.0 through 2.26.1 (FOIS in log4j-ap".

**If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that JVM.\n\n## Setting up detection for Java deserialization attacks\n1.**

ions 2.9.1 and 2.10.0 carry the field, but no FOIS, so the specific allowlist bypass does not apply there. We did not test every 2.x release, nor did we test Log4j 3 (discussion [#4168](https://archive.ph/Xowgn) says serialization is dropped there).\n\nThe defensive takeaway is the classpath: if the JVM that deserializes `LogEvent`s also ships a known gadget library, command execution is in play. If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that JVM.\n\n## Setting up detection for Java deserialization attacks\n1. Deploy [Elastic Defend](https://www.elastic.co/docs/solutions/security/configure-elastic-defend) with process and network events on hosts that run JVMs (Complete EDR if you can).\n2. Enable the pre-built SIEM rules listed under Detection. \n3. Inventory processes that deserialize Java-serialized `LogEvent`s: leftover `TcpSocketServer`, `log4j-server` samples, `SerializedLayout` on a socket, or an

*Disproof:* This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "If it does not, the inner `get()` can still run unfiltered code in whatever *is* on that J".

**Internal host discovery begins with a ping sweep or ARP scan to enumerate live hosts on adjacent subnets before port scanning.**

From a compromised foothold, run nmap -sn or an ARP sweep (arp-scan, netdiscover) against the local /24 and adjacent subnets. ARP-based discovery is stealthier and more reliable on the local segment than ICMP. Live hosts become the target list for subsequent port and service enumeration.

*Disproof:* No live hosts respond to ARP/ICMP, or host discovery is blocked by network segmentation and VLAN ACLs.

**When direct access is unavailable, a compromised host acts as a pivot point via SOCKS proxy or SSH tunnel to reach internal networks.**

Establish a SOCKS proxy with ssh -D or a tunnel through the compromised host, then route scanning tools via proxychains. This relays reconnaissance traffic into subnets not directly reachable from the attacker, enabling internal host and service discovery without deploying tools on the target.

*Disproof:* No egress path exists from the compromised host, or proxying is blocked by egress filtering.

**Service enumeration with nmap -sV and -sC identifies running services and their versions on discovered internal hosts.**

Run nmap -sV -sC -p- against live hosts to detect services and versions. Focus on domain controllers (88, 389, 445), databases (1433, 3306, 5432), and internal web apps. Version detection reveals patch levels and known vulnerabilities; NSE scripts extract additional metadata like SMB shares and LDAP naming contexts.

*Disproof:* All ports are filtered or closed, or service detection returns no version information.

**An internal service enumeration technique compares internal service responses against a baseline closed port to verify internal reconnaissance.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe internal services and compare against a closed-port baseline; verify only when the service banner returns. Replay the scan and compare the baseline.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates port scanning activity from actual internal service enumeration.

**Adversaries list other systems by address or hostname to prepare lateral movement, because the listing reveals which hosts are worth targeting next.**

Mechanism: discovery utilities enumerate neighboring systems, and the resulting list drives the choice of lateral movement targets. The hunter compares the discovered host list against the hosts actually reachable from the originating system. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the listing returns no other systems or every listed system is unreachable; then no movement target was discovered.

**An internal pivot reconnaissance technique verifies pivoting by comparing reachability to an internal host through the pivot against a direct baseline that fails.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the internal host directly for the baseline, then through the pivot, and compare; verify only when the pivot probe succeeds. Record the request response and replay.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates pivot capability from actual internal network reachability.

**Private address space is only unique within an enterprise, so addresses observed on an internal network carry local rather than global meaning and inference about host role is drawn from naming and addressing conventions rather than from any global registry.**

RFC 1918 states the consequence directly: addresses in private space are unique only within the enterprise, or among cooperating enterprises, so a private address identifies a host only relative to a vantage point inside the same space. That is the reason internal recon is inference: a DHCP-assigned address in a segment that conventionally serves a particular role is evidence about what runs there, and the reverse mapping — the address you can reach, the name you can resolve — is what turns reachability into a map. Two operational rules follow. First, private addresses must not be propagated across inter-enterprise links, so a private address appearing in external DNS records or leaked logs is itself an information disclosure. Second, because renumbering is costly, address-to-role mappings are stable, which is exactly what makes them predictive and worth enumerating deliberately rather than by opportunistic scanning.

*Disproof:* If the internal network assigns addresses with no role convention and no name service correlates them, then there is no predictive mapping to exploit and host role must be determined by direct service identification instead.

## Variations

**Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing.**

A clean process-creation log is therefore not exculpatory, and a hunter who greps command-line telemetry for enumeration arguments will find nothing. Detection has to move to network-side RPC traffic and to the proxy process itself rather than to the command line the operator never typed. The claim is falsified if Sysmon or EDR process telemetry still captures the full argument string for the proxied invocation, which would mean the proxy does not actually strip it from process creation events.

*Disproof:* If Sysmon or EDR process telemetry still captures the full rpcclient argument string when invoked through a socks proxy, the claim would be refuted.

**An active scanning variant of internal reconnaissance probes victim infrastructure via network traffic, because the scanner sends direct network probes to gather targeting information instead of passive observation.**

Test procedure: record the network traffic for a passive observation period as the baseline, then run an active scan against a single host and compare the probe traffic and returned banners against the baseline and against a no-scan control period.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Probe traffic that elicits banners from the target but not during the passive baseline shows the active variant.

*Disproof:* Refuted when an active scan produces no probe traffic and no banners beyond the passive baseline, so no direct interaction occurred. The distinguishing check is the scan traffic versus the passive baseline.

**A network device CLI variant of internal reconnaissance uses Network Device CLI commands to gather detailed information about systems within a network, because device interfaces expose configuration and host data.**

Test procedure: record the device configuration output for an authorized administrator as the baseline, then issue the same CLI discovery commands with a low-privilege account and compare the returned system details against the baseline and against an unknown command as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Detailed system information returned to a low-privilege CLI caller that matches the administrator baseline shows the CLI discovery variant.

*Disproof:* Refuted when low-privilege CLI commands return no system details while the administrator baseline succeeds, so the CLI did not disclose network information. The distinguishing check is the low-privilege CLI output versus the administrator baseline.

**A passive reconnaissance variant uses ARP discovery and DHCP monitoring to map internal hosts without sending scan probes, because passive traffic analysis reveals host addresses from existing network traffic.**

Test procedure: record the host list from a passive traffic capture as the baseline, then compare it against an ARP-based discovery sweep and against a capture with no traffic as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Hosts that appear in passive ARP and DHCP traffic but match the sweep list show passive discovery mapped the network.

*Disproof:* Refuted when passive ARP and DHCP monitoring yields no host addresses beyond the baseline capture, so passive discovery did not map hosts. The distinguishing check is the passive host list versus the sweep baseline.

**The interface introspection variant maps a network through device commands such as show cdp neighbors and show arp, because interface tables list every connected host.**

Mechanism: network devices record neighbor and ARP tables for their interfaces, so reading them enumerates connected hosts without sending probes. The hunter compares device table contents against a baseline of documented connections. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the device tables list only documented infrastructure connections; then no undocumented host was mapped through this variant.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `ad-enum-to-kerberoast-to-lateral-execution` — Directory enumeration to SPN enumeration to kerberoasted service account to lateral execution (goal: `domain_wide_lateral_movement`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a internal_recon finding until it is distinguished from the adjacent behaviour this class also covers. "A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never..." and "Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: A directory enumeration filtered to SPN-bearing accounts hands the next link exactly the input kerberoasting consumes, and the recovered service-account password is an authenticated remote-execution channel on hosts the enumeration never...

Adjacent behaviour that produces the same observable result: Routing rpcclient enumeration through a Cobalt Strike socks proxy causes the enumeration arguments to never appear in the host's process-creation command line, so command-line based detection of internal domain recon returns nothing.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Routing rpcclient enumeration through a Cobalt Strike socks proxy caus" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.**

Mechanism: the rejection rule resolves each listed name and compares the responding set against the list. Only live responses defeat the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
**Hypothesis:** A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.
- Invalidated by: Wrong if the listed hosts resolve and respond to probes; then the list did map the network and the rule does not apply.
- **Rejection rule:** A list of internal host names does not prove internal reconnaissance succeeded, because reconnaissance requires the hosts to actually respond to probes.

**Hypothesis:** A single native enumeration command observed on a host is evidence of attacker reconnaissance of the internal network.
- Invalidated by: The identical command is part of the documented administrative routine and appears on managed hosts under their own credentials; no enumerated name is referenced by any subsequent authentication event, so nothing downstream consumed the output.
- **Rejection rule:** One enumeration command is dual use. Before reporting reconnaissance, show the same command in the admin baseline and show a downstream consumer - an authentication event, a connection, or a file access - that references an enumerated name. Absent the consumer you have an unproven telemetry signal.

**Hypothesis:** Hosts responding to ping prove the internal network is mapped
- Invalidated by: only the hosts' public services responded and their internal services were unreachable, so ping did not map the internal network
- **Rejection rule:** ping reachability is not network mapping; require internal services to actually be reachable before claiming internal reconnaissance

**Hypothesis:** A list of internal host names proves internal reconnaissance succeeded
- Invalidated by: none of the names resolved and the hosts did not respond, so the list alone did not map the internal network
- **Rejection rule:** a host name list is not reconnaissance until the hosts actually respond; verify live responses, not just names

## Validation

**A mapping validation requires internal services to actually be reachable, because host reachability alone does not map the internal network.**

Mechanism: the validator probes internal services on each mapped host and compares the reachable set against a baseline host known to be isolated. Reachable internal services validate the mapping. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if internal services are unreachable on every mapped host; then the validation fails and no internal mapping is proven.

**Active reconnaissance scanning that gathers targeting information proves internal reconnaissance when scans from inside return internal hosts.**

Test procedure: record the visible hosts from outside as the baseline, then scan from inside and compare the hosts against the baseline and against a no-scan control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Internal hosts that appear only from inside scans show reconnaissance.

*Disproof:* Refuted when an inside scan returns no additional hosts beyond the outside baseline, so no internal reconnaissance occurred. The distinguishing check is the inside scan hosts versus the baseline.

**Internal reconnaissance that enumerates SMB, LDAP and Kerberos proves internal mapping when the enumeration returns internal services from inside.**

Test procedure: record the visible hosts from outside as the baseline, then enumerate from inside and compare the services against the baseline and against a no-enumeration control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. Internal services that appear only from inside enumeration show reconnaissance.

*Disproof:* Refuted when inside enumeration returns no services beyond the outside baseline, so no reconnaissance occurred. The distinguishing check is the inside enumeration versus the baseline.

**To decide this case, observe: erate domain controllers and trust status; the adversary reuses the binary rather than shipping a tool. The signal that distinguishes reconnaissance from administration is not the command but the temporal cluster: several of these commands inside a short window from a single process tree, a shape no administration workflow produces because an administrator queries one thing at**

Derived from internal_recon.fp_rule.admin_enumeration_command_is_dual_use, which states the false-positive boundary for this class. The observable above is what separates a real finding from the pattern that only looks like one. A hunter who cannot produce this observation in a request/response pair does not have a finding yet.

*Disproof:* This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (internal_recon.fp_rule.admin_enumeration_command_is_dual_use) states the full boundary.

**An internal network reconnaissance test verifies host discovery by comparing subnet probe responses against a baseline where no internal hosts respond.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the internal subnet and compare responses against a baseline range with no hosts; verify discovery only when the internal host responds and a replay confirms the same host. Record the request response differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a scanned subnet from actual internal host discovery.

**An internal reconnaissance test compares discovered hosts against hosts that actually respond, because a name that never resolves proves no reconnaissance succeeded.**

Mechanism: the test records the discovered host names, then probes each host and compares the responding set against the discovered set. Only responding hosts count as mapped. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if none of the discovered names resolve or respond; then the list alone mapped nothing and the test fails.

**Internal reconnaissance via ping sweep is proved by sweeping an internal subnet with ICMP requests and receiving replies from live hosts.**

Mechanism: internal reconnaissance with a ping sweep sends ICMP requests across an internal subnet, so replies from live hosts enumerate internal hosts. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the ping sweep returns no replies and the subnet hosts do not respond to ICMP, so no internal hosts are enumerated.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/active-directory-powerview>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/tactics/TA0043/>
  - <https://attack.mitre.org/techniques/T1018/>
- **charlesreid1.com** (practitioner)
  - <https://charlesreid1.com/wiki/Nmap/Short_Course/Lecture_8>
- **elastic.co** (research)
  - <https://www.elastic.co/security-labs/blog/hunting-for-lateral-movement-using-event-query-language>
- **hackersmanifest.com** (cheatsheet)
  - <https://hackersmanifest.com/internal-pentest/02-reconnaissance>
- **iana.org** (standard)
  - <https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml>
- **ired.team** (docs)
  - <https://www.ired.team/offensive-security/enumeration-and-discovery/enumerating-windows-domains-using-rpcclient-through-socksproxy-bypassing-command-line-logging.md>
  - <https://www.ired.team/offensive-security/enumeration-and-discovery/t1087-account-discovery.md>
- **nmap.org** (docs)
  - <https://nmap.org/book/man-briefoptions.html>
- **redcanary.com** (research)
  - <https://redcanary.com/threat-detection-report/techniques/domain-trust-discovery/>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc1918.html>
- **securelist.com** (research)
  - <https://securelist.com/tr/network-anomaly-detection-in-kata/120892/>
  - <https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/infra/pivoting/port-forwarding>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
