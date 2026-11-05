# Methodology — Windows Privilege Escalation via Load-Path Hijacking

> Derived from 25 verified items. Regenerate with `python -m wks.methodgen --class windows_privesc_hijack --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.

**References.** CWE-427 · A08:2021

## 1. Preconditions

_Nothing below is reachable until these hold. Confirm each against the target before spending time on the technique._

**A writable directory proves nothing until a privileged process is shown to search it, because an unsearched directory is never consulted by the loader.**

Mechanism: the prerequisite traces the privileged process's search order for the target DLL and records each directory consulted. Only a writable directory appearing in that order advances to a hijack probe. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the privileged process's search order excludes the writable directory; then the directory is not a hijack path and the claim must be withdrawn.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1574/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

**For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.**

For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.

HackTricks reference: writable sys path dll hijacking privesc (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

- *Disproof:* The target is a packaged application using redirection or API sets, so the system PATH is never reached.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/427.html); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

**The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.**

The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.

HackTricks reference: writable sys path dll hijacking privesc (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

- *Disproof:* The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/427.html); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

## 2. Reconnaissance signals

_What to look for while mapping the surface, and where each signal tells you the rest of the procedure is worth running._

**A privileged process loading a DLL from a user-writable directory is the signal of hijack exposure, because the loader trusted a location the attacker controls.**

Mechanism: module load telemetry records the path each DLL was loaded from, and a load from a writable directory by a privileged process stands out against system-location loads. The signal compares load paths against a baseline of system directories. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if every DLL loaded by privileged processes comes from protected system locations; then no writable load path exists and the signal does not fire.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1574/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

## 3. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**DLL search order hijacking executes attacker code by planting a trojan DLL in a directory the loader checks before the legitimate library's location.**

Mechanism: Windows searches a sequence of special and standard locations when loading a DLL, and a planted library in an earlier location is loaded instead of the legitimate one. The hunter traces which directories a privileged process searches and checks each for writability. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if no privileged process searches a writable directory, or the legitimate library is found in an earlier location; then the planted DLL is never loaded and no hijack occurs.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1574/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

**Adversaries split loader functions across multiple DLLs to hinder analysis, because each DLL alone contains only part of the payload chain.**

Mechanism: a main DLL loads separated export functions from secondary DLLs, so collecting only one file misses the chain. The hunter collects every DLL the process loads and compares the full chain against a baseline of legitimate loads. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the process loads only a single legitimate DLL with no secondary loads; then there is no split chain to analyse.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1574/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

**A COM hijacking technique verifies load path abuse by comparing the COM object registry load path against a baseline writable directory entry.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the COM object load path and compare against a baseline writable directory; verify only when the registry points into a user-writable location. Replay the probe and compare the baseline response.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a registered COM object from a hijackable load path.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

**A phantom DLL technique verifies binary planting by comparing a missing DLL load response against a baseline where the DLL already exists in the application directory.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the load and compare against a baseline where the DLL exists; verify only when the missing DLL triggers a search in a writable directory. Record the payload and replay the probe.

- *Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a missing DLL from a phantom DLL that can be planted.
- *Evidence:* high_confidence — [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order); [raw.githubusercontent.com](https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

**A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.**

Services like IKEEXT load wlbsctrl.dll which does not exist by default. If a writable directory is in the system or user PATH, the attacker places a malicious wlbsctrl.dll there. When the service starts or restarts, it loads the attacker DLL and executes it as SYSTEM.

- *Disproof:* The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.
- *Evidence:* high_confidence — [datafield.dev](https://datafield.dev/ethical-hacking/part-03/chapter-16/); [sec-consult.com](https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/)

**Windows resolves DLLs in a fixed search order, so a writable directory earlier in the order can be abused to hijack a privileged process.**

The standard DLL search order is: application directory, System32, System, Windows, current directory, then PATH directories. If an attacker can write to a directory that appears before the legitimate DLL location, placing a malicious DLL there causes it to load into a privileged process, yielding code execution as that process.

- *Disproof:* All directories in the search order are non-writable by the attacker, or DLL Safe Search / KnownDLLs prevents the hijack.
- *Evidence:* high_confidence — [github.com](https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md); [sec-consult.com](https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/)

## 4. Validation

_How to prove the finding rather than infer it. A technique that cannot be validated must not be reported._

**A hijack validation plants a probe library and verifies the privileged service executes it, because only execution proves the search order reaches the writable location.**

Mechanism: the validator plants a probe DLL that records its execution, restarts or triggers the service, and compares the probe record against a baseline run without the planted library. Execution of the probe validates the hijack. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if the service starts without loading the planted library or the probe never executes; then the validation fails and no hijack is proven.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1574/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

## 5. False-positive rejection

_The checks that eliminate the most common non-findings. Run these BEFORE reporting, not after a rejection._

**A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.**

Mechanism: the rejection rule traces the privileged process's search order and compares it against a process that does not use the directory. Only a privileged search including the writable directory defeats the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

- *Disproof:* Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1574/001/); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

**Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail...

Adjacent behaviour that produces the same observable result: Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/427.html); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)

**Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.

Adjacent behaviour that produces the same observable result: The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

- *Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- *Evidence:* high_confidence — [cwe.mitre.org](https://cwe.mitre.org/data/definitions/427.html); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)

## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
