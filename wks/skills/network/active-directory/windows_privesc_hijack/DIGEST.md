<!-- GENERATED from db/wks.db — do not edit -->
# Windows Privilege Escalation via Load-Path Hijacking

> surface: `ad` · CWE: CWE-427 · OWASP: A08:2021
> maturity: **mature** — 25 items, 25 supported, 8 FP rules, 1 chains

A writable directory on the executable search path lets an attacker-controlled binary load in place of a trusted one, so a normal program launch becomes privileged code execution.

## Prerequisite

- **A writable directory proves nothing until a privileged process is shown to search it, because an unsearched directory is never consulted by the loader.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the privileged process's search order excludes the writable directory; then the directory is not a hijack path and the claim must be withdrawn.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
- **For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail, which narrows hijack candidates to DLLs absent from every earlier location.**  
  `high_confidence` · score 0.83 · disproved by: The target is a packaged application using redirection or API sets, so the system PATH is never reached.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
- **The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH.**  
  `high_confidence` · score 0.83 · disproved by: The DLL resolves in an earlier search location, or the system PATH contains no user-writable directory.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>

## Signal

- **A privileged process loading a DLL from a user-writable directory is the signal of hijack exposure, because the loader trusted a location the attacker controls.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if every DLL loaded by privileged processes comes from protected system locations; then no writable load path exists and the signal does not fire.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>

## Technique

- **DLL search order hijacking executes attacker code by planting a trojan DLL in a directory the loader checks before the legitimate library's location.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if no privileged process searches a writable directory, or the legitimate library is found in an earlier location; then the planted DLL is never loaded and no hijack occurs.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
- **Adversaries split loader functions across multiple DLLs to hinder analysis, because each DLL alone contains only part of the payload chain.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the process loads only a single legitimate DLL with no secondary loads; then there is no split chain to analyse.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
- **A COM hijacking technique verifies load path abuse by comparing the COM object registry load path against a baseline writable directory entry.**  
  `high_confidence` · score 0.894 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a registered COM object from a hijackable load path.
  sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
- **A phantom DLL technique verifies binary planting by comparing a missing DLL load response against a baseline where the DLL already exists in the application directory.**  
  `high_confidence` · score 0.894 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a missing DLL from a phantom DLL that can be planted.
  sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
- **A privileged service loading a non-existent DLL from a writable PATH directory can be hijacked by placing a malicious DLL with the missing name.**  
  `high_confidence` · score 0.779 · disproved by: The missing DLL is loaded from an absolute path or a non-writable directory, or the service does not run as SYSTEM.
  sources: <https://datafield.dev/ethical-hacking/part-03/chapter-16/> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>
- **Windows resolves DLLs in a fixed search order, so a writable directory earlier in the order can be abused to hijack a privileged process.**  
  `high_confidence` · score 0.743 · disproved by: All directories in the search order are non-writable by the attacker, or DLL Safe Search / KnownDLLs prevents the hijack.
  sources: <https://github.com/yaklang/hack-skills/blob/main/skills/windows-privilege-escalation/SKILL.md> · <https://sec-consult.com/blog/detail/windows-privilege-escalation-an-approach-for-penetration-testers/>

## Test

- **A hijack test compares a privileged process's library search against a process that does not use the writable directory, because only the privileged search reaching the writable location proves hijackability.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the privileged process never searches the writable directory or loads the legitimate library; then no hijack path exists for that process.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
- **DLL sideloading that executes a malicious payload by side-loading a DLL alongside a victim application proves hijacking when the loader resolves the attacker library from a writable directory.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the victim application loads its library from the legitimate path and the planted library beside it is ignored, so sideloading did not occur. The distinguishing check is the loaded module path with the planted library versus the baseline without it.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
- **A Windows drive root or subdirectory with weak permissions that the product searches proves a hijacking path when a test file placed there is loaded by the application.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a resource in the drive root is never loaded and the application loads from its expected location, so the root is not on its search path. The distinguishing check is the loaded path with the root-placed resource versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
- **A DLL hijacking test verifies search order abuse by comparing the DLL load path against a baseline where the system directory is not writable.**  
  `high_confidence` · score 0.894 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a DLL search order that exists from one that actually loads from a writable path.
  sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
- **A writable service path test verifies DLL hijacking by comparing the Machine PATH entry against a baseline User PATH entry that does not affect the service.**  
  `high_confidence` · score 0.894 · disproved by: Wrong if the baseline comparison shows the same response for an authorised control host, or the replayed probe produces no differential response. That separates a user-writable PATH from a system-wide writable service path.
  sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>
- **Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition.**  
  `high_confidence` · score 0.83 · disproved by: No Machine PATH entry is user-writable, or no service attempts to load a DLL that is missing from all earlier search locations.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md>

## Validation

- **A hijack validation plants a probe library and verifies the privileged service executes it, because only execution proves the search order reaches the writable location.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the service starts without loading the planted library or the probe never executes; then the validation fails and no hijack is proven.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>

## Fp Rule

- **A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
- **Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.869 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
- **Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.869 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>

## Variant

- **The sideloading variant hijacks a legitimate application that loads a DLL from its own directory, because planting the DLL beside the application makes the application execute the payload.**  
  `high_confidence` · score 0.96 · disproved by: Wrong if the application loads the DLL from a protected system location or the planted library is ignored; then sideloading does not execute the payload.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa>
- **A fixed search path with a location under unintended actor control creates a hijacking variant where an attacker plants a resource in that directory and the loader picks it up.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the product loads the legitimate resource and ignores a planted resource in the uncontrolled location, so the search path is not attacker-controlled. The distinguishing check is the loaded resource identity with the planted resource versus the baseline.
  sources: <https://cwe.mitre.org/data/definitions/427.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>
- **A DLL substitution variant replaces an existing valid DLL with a malicious DLL of the same name and location, because the search order finds the substituted file first.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the substituted DLL does not load and the result matches the original-DLL baseline, so substitution did not hijack execution. The distinguishing check is the substituted load versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
- **A phantom DLL hijacking variant targets references to non-existent DLL files and plants a malicious DLL with the correct name, because the missing module location is searched at load time.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the planted DLL does not load and the application result matches the baseline with the legitimate DLL, so phantom hijacking did not occur. The distinguishing check is the planted-DLL load versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1574/001/> · <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order>
- **DLL hijacking is a Windows privilege escalation variant where a privileged program loads a DLL from a writable directory that an attacker can plant.**  
  `high_confidence` · score 0.894 · disproved by: Refuted when the privileged program loads the DLL only from system directories and a planted DLL in the writable directory is ignored.
  sources: <https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/windows-hardening/windows-local-privilege-escalation/dll-hijacking/README.md>

## False-positive rules

- **Hypothesis:** A writable directory in the PATH proves DLL hijacking
  - **Invalidated by:** no privileged process loaded from the directory and the search order did not include it, so no hijacking path existed
  - **Rule:** a writable directory is not hijacking until a privileged process actually searches it; trace the privileged process's search order

- **Hypothesis:** A service with a writable binary path proves service hijacking
  - **Invalidated by:** the service ran a different binary by absolute path and never executed the writable file, so the writable file was not a hijack path
  - **Rule:** a writable file near a service is not hijacking; require the service to actually execute the writable path

- **Hypothesis:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
  - **Invalidated by:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "Trace service startup with Procmon to catch DLLs that are tried and no" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  - **Rule:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "For an unpackaged application on the standard search order, the system PATH is consulted only after redirection, API sets, SxS, the loaded-module list, KnownDLLs, the application and Windows directories, and the current directory all fail..." and "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.

- **Hypothesis:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
  - **Invalidated by:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "The hijack condition is a more-privileged process failing to find a DL" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  - **Rule:** Reject a windows_privesc_hijack finding until it is distinguished from the adjacent behaviour this class also covers. "Trace service startup with Procmon to catch DLLs that are tried and not found, then check whether a user-writable directory sits in the Machine PATH; that pair is the hijack condition." and "The hijack condition is a more-privileged process failing to find a DLL in all its earlier search locations and then falling through to a writable directory in the system PATH." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.

- **Hypothesis:** A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.
  - **Invalidated by:** Wrong if a privileged process's search order includes the writable directory and loads from it; then the hijack path is real.
  - **Rule:** A writable directory in the search path does not prove DLL hijacking, because hijacking requires a privileged process to actually search that directory.
