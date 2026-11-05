<!-- GENERATED from db/wks.db — do not edit -->
# Windows Privilege Escalation via Load-Path Hijacking

## Definition

A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.

- **CWE:** CWE-427
- **OWASP:** A08:2021
- **Surface:** ad
- **Aliases:** []

Canonical home for `windows_privesc_hijack`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

## Root Cause

Not yet researched.

## Preconditions

**A writable directory proves nothing until a privileged process is shown to search it, because an unsearched directory is never consulted by the loader.**

Mechanism: the prerequisite traces the privileged process's search order for the target DLL and records each directory consulted. Only a writable directory appearing in that order advances to a hijack probe. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the privileged process's search order excludes the writable directory; then the directory is not a hijack path and the claim must be withdrawn.

**For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.**

For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.

HackTricks reference: writable sys path dll hijacking privesc (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

*Disproof:* The target is a packaged application using redirection or API sets, so the system PATH is never reached.

**The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.**

The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.

HackTricks reference: writable sys path dll hijacking privesc (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

*Disproof:* The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.

## Attack Surface

Surface: **ad**.

The entry points and enabling conditions for this surface are enumerated under **Preconditions**; the observable signals are under **Detection**.

## Detection

**A privileged process loading a DLL from a user-writable directory is the signal of hijack exposure, because the loader trusted a location the attacker controls.**

Mechanism: module load telemetry records the path each DLL was loaded from, and a load from a writable directory by a privileged process stands out against system-location loads. The signal compares load paths against a baseline of system directories. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if every DLL loaded by privileged processes comes from protected system locations; then no writable load path exists and the signal does not fire.

## Exploitation

**Windows resolves DLLs in a fixed search order, so a writable directory earlier in the order can be abused to hijack a privileged process.**

The standard DLL search order is: application directory, System32, System, Windows, current directory, then PATH directories. If an attacker can write to a directory that appears before the legitimate DLL location, placing a malicious DLL there causes it to load into a privileged process, yielding code execution as that process.

*Disproof:* All directories in the search order are non-writable by the attacker, or DLL Safe Search / KnownDLLs prevents the hijack.

**A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.**

Services like IKEEXT load wlbsctrl.dll which does not exist by default. If a writable directory is in the system or user PATH, the attacker places a malicious wlbsctrl.dll there. When the service starts or restarts, it loads the attacker DLL and executes it as SYSTEM.

*Disproof:* The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.

**A COM hijacking technique verifies load path abuse by comparing the COM object registry load path against a baseline writable directory entry.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the COM object load path and compare against a baseline writable directory; verify only when the registry points into a user-writable location. Replay the probe and compare the baseline response.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a registered COM object from a hijackable load path.

**DLL search order hijacking executes attacker code by planting a trojan DLL in a directory the loader checks before the legitimate library's location.**

Mechanism: Windows searches a sequence of special and standard locations when loading a DLL, and a planted library in an earlier location is loaded instead of the legitimate one. The hunter traces which directories a privileged process searches and checks each for writability. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if no privileged process searches a writable directory, or the legitimate library is found in an earlier location; then the planted DLL is never loaded and no hijack occurs.

**Adversaries split loader functions across multiple DLLs to hinder analysis, because each DLL alone contains only part of the payload chain.**

Mechanism: a main DLL loads separated export functions from secondary DLLs, so collecting only one file misses the chain. The hunter collects every DLL the process loads and compares the full chain against a baseline of legitimate loads. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the process loads only a single legitimate DLL with no secondary loads; then there is no split chain to analyse.

**A phantom DLL technique verifies binary planting by comparing a missing DLL load response against a baseline where the DLL already exists in the application directory.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the load and compare against a baseline where the DLL exists; verify only when the missing DLL triggers a search in a writable directory. Record the payload and replay the probe.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a missing DLL from a phantom DLL that can be planted.

## Variations

**A fixed search path with a location under unintended actor control creates a hijacking variant where an attacker plants a resource in that directory and the loader picks it up.**

Test procedure: record the resource the product loads as the baseline, then place a test resource in the uncontrolled search-path location and compare which resource loads against the baseline and against a locked directory as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A planted resource that loads instead of the legitimate one shows the path is controlled.

*Disproof:* Refuted when the product loads the legitimate resource and ignores a planted resource in the uncontrolled location, so the search path is not attacker-controlled. The distinguishing check is the loaded resource identity with the planted resource versus the baseline.

**A DLL substitution variant replaces an existing valid DLL with a malicious DLL of the same name and location, because the search order finds the substituted file first.**

Test procedure: record the application load result with the original DLL as the baseline, then substitute a test DLL with the same name and compare the load result against the baseline and against an unmatched filename as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A substituted DLL that loads instead of the original shows the substitution variant on the uncontrolled search path.

*Disproof:* Refuted when the substituted DLL does not load and the result matches the original-DLL baseline, so substitution did not hijack execution. The distinguishing check is the substituted load versus the baseline.

**A phantom DLL hijacking variant targets references to non-existent DLL files and plants a malicious DLL with the correct name, because the missing module location is searched at load time.**

Test procedure: record the application load result with the legitimate DLL present as the baseline, then remove the DLL and plant a test DLL with the same name and compare the load result against the baseline and against a different filename as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A planted DLL that loads in place of the missing module shows the phantom hijacking variant.

*Disproof:* Refuted when the planted DLL does not load and the application result matches the baseline with the legitimate DLL, so phantom hijacking did not occur. The distinguishing check is the planted-DLL load versus the baseline.

**DLL hijacking is a Windows privilege escalation variant where a privileged program loads a DLL from a writable directory that an attacker can plant.**

Mechanism: DLL hijacking exploits a privileged program that searches a writable directory for a DLL, so planting that DLL in the writable directory hijacks the load. Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply.

*Disproof:* Refuted when the privileged program loads the DLL only from system directories and a planted DLL in the writable directory is ignored.

**The sideloading variant hijacks a legitimate application that loads a DLL from its own directory, because planting the DLL beside the application makes the application execute the payload.**

Mechanism: side-loading plants a payload DLL next to a legitimate application and invokes the application, which loads the planted library. The hunter compares the application's loaded modules against a baseline run without the planted library. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the application loads the DLL from a protected system location or the planted library is ignored; then sideloading does not execute the payload.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.windows_privesc_hijack.auto.01` — windows_privesc_hijack: observe, exercise, confirm (goal: `Establish, exercise and confirm a windows_privesc_hijack condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail...

Adjacent behaviour that produces the same observable result: Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**

Hypothesis under test: Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.

Adjacent behaviour that produces the same observable result: The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.

Why this is worth checking before reporting: both are recorded in this class as gated knowledge, so a tester who stops at the first match will report one of them. The two differ in what the server actually did with the input, and that difference is observable in the response rather than in the request.

Required before treating this as a finding: capture the response that demonstrates the first behaviour specifically, and confirm the second is not what was observed.

*Disproof:* This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.

**A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.**

Mechanism: the rejection rule traces the privileged process's search order and compares it against a process that does not use the directory. Only a privileged search including the writable directory defeats the rule. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
**Hypothesis:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
- Invalidated by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- **Rejection rule:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.

**Hypothesis:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
- Invalidated by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
- **Rejection rule:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.

**Hypothesis:** A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.
- Invalidated by: Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
- **Rejection rule:** A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.

**Hypothesis:** A writable directory in the PATH proves DLL hijacking
- Invalidated by: no privileged process loaded from the directory and the search order did not include it, so no hijacking path existed
- **Rejection rule:** a writable directory is not hijacking until a privileged process actually searches it; trace the privileged process's search order

**Hypothesis:** A service with a writable binary path proves service hijacking
- Invalidated by: the service ran a different binary by absolute path and never executed the writable file, so the writable file was not a hijack path
- **Rejection rule:** a writable file near a service is not hijacking; require the service to actually execute the writable path

## Validation

**A hijack validation plants a probe library and verifies the privileged service executes it, because only execution proves the search order reaches the writable location.**

Mechanism: the validator plants a probe DLL that records its execution, restarts or triggers the service, and compares the probe record against a baseline run without the planted library. Execution of the probe validates the hijack. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the service starts without loading the planted library or the probe never executes; then the validation fails and no hijack is proven.

**DLL sideloading that executes a malicious payload by side-loading a DLL alongside a victim application proves hijacking when the loader resolves the attacker library from a writable directory.**

Test procedure: record the modules loaded by the victim application as the baseline, then place a test library beside the application and compare the loaded module path against the baseline and against a missing-library control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A test library that loads from the planted directory shows the search order was hijacked.

*Disproof:* Refuted when the victim application loads its library from the legitimate path and the planted library beside it is ignored, so sideloading did not occur. The distinguishing check is the loaded module path with the planted library versus the baseline without it.

**A Windows drive root or subdirectory with weak permissions that the product searches proves a hijacking path when a test file placed there is loaded by the application.**

Test procedure: record the location the application searches as the baseline, then place a test resource in the drive root and compare the loaded path against the baseline and against a non-search directory as the control.  Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. A drive-root resource that loads shows the application searches that weak location.

*Disproof:* Refuted when a resource in the drive root is never loaded and the application loads from its expected location, so the root is not on its search path. The distinguishing check is the loaded path with the root-placed resource versus the baseline.

**A DLL hijacking test verifies search order abuse by comparing the DLL load path against a baseline where the system directory is not writable.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the DLL search order and compare the load path against a baseline application directory; verify hijacking only when the loader searches a writable directory and a replayed load returns the planted DLL response. Record the request response differential.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a DLL search order that exists from one that actually loads from a writable path.

**A hijack test compares a privileged process's library search against a process that does not use the writable directory, because only the privileged search reaching the writable location proves hijackability.**

Mechanism: the test records which directories the privileged process searches for a given DLL, attempts to plant a probe library in the writable directory, and compares the loaded module against a baseline process. Loading the probe proves the search order reaches the writable location. Probe procedure: run the baseline request from a legitimate caller and record the response status, relevant header and parameter values, then replay the identical probe from the test context and compare the response against the baseline; verify whether the protected behaviour occurred and record the differential. A second replay with the control value confirms the endpoint, not the probe, produced the difference.

*Disproof:* Wrong if the privileged process never searches the writable directory or loads the legitimate library; then no hijack path exists for that process.

**Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.**

Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.

HackTricks reference: writable sys path dll hijacking privesc (https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md)

*Disproof:* No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.

**A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.**

Probe the baseline first: compare the observed request response against a known-good baseline, then verify with a second independent probe and replay the differential. Record the payload, endpoint and parameter values so the test can be repeated. Probe the Machine PATH and compare against a User PATH baseline; verify only when the writable entry is in the system-wide PATH and a second probe confirms the service inherits it. Replay the load probe to confirm.

*Disproof:* Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1574/001/>
- **cwe.mitre.org** (cwe)
  - <https://cwe.mitre.org/data/definitions/427.html>
- **datafield.dev** (practitioner)
  - <https://datafield.dev/ethical-hacking/part-03/chapter-16/>
- **github.com** (practitioner)
  - <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
  - <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
- **raw.githubusercontent.com** (cheatsheet)
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
  - <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
- **sec-consult.com** (practitioner)
  - <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
