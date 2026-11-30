# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-10-02 15:57 — 1 diff lines
- items: 13 (supported 13), FP rules 2, chains 1, state mature

```diff
(initial generation, 2026-10-02)
```

## 2026-10-02 16:07 — 8 diff lines
- items: 13 (supported 13), FP rules 2, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -67,4 +67,4 @@
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
 
 ---
-Full class document: `domains/web/misconfig/EVIDENCE.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
+Full class document: `domains/web/misconfig/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
```

## 2026-10-02 19:37 — 102 diff lines
- items: 13 (supported 4), FP rules 2, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 13 items, 13 supported, 2 FP rules, 1 chains
+> evidence: 13 items, 4 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -20,51 +20,57 @@
 
 ## Recon signals (where to look)
 
-- Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.
+- Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical. _(unverified)_
   - **Disproof:** If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
-## Techniques (what to change)
+## Tests
 
-- It does not indicate successful exploitation on patched devices.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- It does not indicate successful exploitation on patched devices.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "It does not indicate successful exploitation on patched devices.".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The grep -q guard prevents duplicate injection if the persistence mechanism is run again.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The grep -q guard prevents duplicate injection if the persistence mechanism is run again.".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler device, which processes the malicious packet.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "In this exploit chain, the attacker sends crafted DTLS traffic to a vulnerable NetScaler d".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "They should be seen as general hunting guidance until more is known about the exploitation".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
-- The attacker sends an HTTP request to the NetScaler device with a dropper command encoded as Base64 text in the User-Agent string.
-  - **Disproof:** This is refuted if an authoritative source shows the described behaviour does not occur, does not grant access, or is already prevented by default framework configuration: "The attacker sends an HTTP request to the NetScaler device with a dropper command encoded ".
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeti _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_version_banner_alone_is_information_disclosure_not_rce) states the full boundary.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
+- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.validation.prove_host_namespace_sharing_rather_than_assuming_from_the_manifest) states the full boundary.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when t _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_default_permissive_policy_is_not_a_vulnerability_when_it_is_the_documented_default) states the full boundary.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the soc _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.bypass.a_docker_socket_mount_is_the_control_bypass_for_every_other_hardening) states the full boundary.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it _(unverified)_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.exposed_container_api_is_not_rce_until_a_privileged_primitive_is_shown) states the full boundary.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+
+## Validation bar (how to prove it)
+
+- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.
+  - **Disproof:** The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
 ## False-positive rules (when to reject it)
 
-- Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.
+- A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.
+  - **Disproof:** It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+- A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable. _(unverified)_
+  - **Disproof:** It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
+- Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible. _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "They should be seen as general hunting guidance until more is known ab" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+- Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact. _(unverified)_
+  - **Disproof:** It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 - A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.
   - **Disproof:** The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
 
+## Defence bypasses
+
+- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.
+  - **Disproof:** It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+
 ---
 Full class document: `domains/web/misconfig/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
```

## 2026-10-03 01:46 — 63 diff lines
- items: 15 (supported 10), FP rules 2, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 13 items, 4 supported, 2 FP rules, 1 chains
+> evidence: 15 items, 10 supported, 2 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -24,21 +24,27 @@
   - **Disproof:** If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
+## Techniques (what to change)
+
+- A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.
+  - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
+
 ## Tests
 
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeti _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_version_banner_alone_is_information_disclosure_not_rce) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
-- To decide this case, observe: eat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.validation.prove_host_namespace_sharing_rather_than_assuming_from_the_manifest) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when t _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_default_permissive_policy_is_not_a_vulnerability_when_it_is_the_documented_default) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: : treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the soc _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.bypass.a_docker_socket_mount_is_the_control_bypass_for_every_other_hardening) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable. Boundary of the rule: It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it _(unverified)_
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.exposed_container_api_is_not_rce_until_a_privileged_primitive_is_shown) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
@@ -58,13 +64,17 @@
   - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
 - Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible. _(unverified)_
   - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "They should be seen as general hunting guidance until more is known ab" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 - Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact. _(unverified)_
   - **Disproof:** It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 - A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.
   - **Disproof:** The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
   - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
 
 ## Defence bypasses
 
```

## 2026-10-03 05:00 — 26 diff lines
- items: 15 (supported 10), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 15 items, 10 supported, 2 FP rules, 1 chains
+> evidence: 15 items, 10 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -82,5 +82,14 @@
   - **Disproof:** It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
+## Rejected before you report
+
+- **Every path on the API host returns an internal server error, therefore the service is misconfigured**
+  - Killed by: All paths return the same development fallback response regardless of the path. Nothing is being processed server-side, so there is no error condition to trigger
+  - Rule: A uniform 500 across every path is an application-shell fallback, not a processing error. Probe paths that do not exist: if the response is identical, there is no handler running and nothing to exploit
+- **Hosts return HTTP 000 and are therefore misconfigured**
+  - Killed by: The addresses are excluded by edge protection or geo policy from the testing egress. No service responded on the port from anywhere reachable, so there is no running service to be misconfigured
+  - Rule: HTTP 000 means the connection never completed - it is an egress or edge-policy block, not a finding about the service. Record it as untested and re-probe from a different egress before making any claim
+
 ---
 Full class document: `domains/web/misconfig/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
```

## 2026-10-04 00:43 — 110 diff lines
- items: 15 (supported 10), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -20,65 +20,59 @@
 
 ## Recon signals (where to look)
 
-- Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical. _(unverified)_
+- Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** If the appliance version is demonstrably patched, or no exploitation of the product has been published, patch state is not the deciding factor for this asset.
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
 ## Techniques (what to change)
 
-- A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.
+- A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
 
 ## Tests
 
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_version_banner_alone_is_information_disclosure_not_rce) states the full boundary.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.validation.prove_host_namespace_sharing_rather_than_assuming_from_the_manifest) states the full boundary.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_default_permissive_policy_is_not_a_vulnerability_when_it_is_the_documented_default) states the full boundary.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
+- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
   - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.bypass.a_docker_socket_mount_is_the_control_bypass_for_every_other_hardening) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.exposed_container_api_is_not_rce_until_a_privileged_primitive_is_shown) states the full boundary.
+- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 3 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_default_permissive_policy_is_not_a_vulnerability_when_it_is_the_documented_default) states the full boundary.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
+- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.validation.prove_host_namespace_sharing_rather_than_assuming_from_the_manifest) states the full boundary.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
 ## Validation bar (how to prove it)
 
-- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.
+- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.  _(merged 1 duplicate row(s))_
   - **Disproof:** The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
 ## False-positive rules (when to reject it)
 
-- A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.
+- A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
+- A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
+- A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.  _(merged 1 duplicate row(s))_
   - **Disproof:** It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- A full product and version banner in a response header is an information-disclosure finding of low severity, not an exploit, because the header alone confers no capability unless a specific matching vulnerability is shown to be reachable. _(unverified)_
-  - **Disproof:** It escalates when the disclosed version identifies a component with a demonstrated, reachable, unpatched vulnerability on the same host, which turns the banner into a targeting aid rather than the finding itself; it stays informational when no such path is demonstrated and the only effect is that an attacker learns what they are facing.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html>
-- Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible. _(unverified)_
-  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "They should be seen as general hunting guidance until more is known ab" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
-- Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact. _(unverified)_
+- Reaching a container provisioning API is only container escape rather than a mere access-control gap once the request can be shown to start a container with a host filesystem mount or privileged mode, since the sharing feature is what converts API access into host impact.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** It IS host compromise when a request creates a container that shares the host root or mounts the host directory, because the container can then alter the host filesystem; it is NOT escape when the API only permits listing or starting unprivileged isolated containers, where the impact stays inside the container boundary and the correct finding is unauthorised API access.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.
-  - **Disproof:** The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
-  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2025-2163> · <https://www.helpnetsecurity.com/2025/02/24/misconfig-mapper-open-source-tool-uncover-security-misconfigurations/>
+- Reject a misconfig finding until it is distinguished from the adjacent behaviour this class also covers. "Unpatched internet-facing appliances are exploited at scale, and published exploitation of a vendor edge product confirms the vulnerability class is actively used against exposed infrastructure rather than theoretical." and "They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "They should be seen as general hunting guidance until more is known ab" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory. _(unverified)_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
 
 ## Defence bypasses
 
-- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.
+- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.  _(merged 1 duplicate row(s))_
   - **Disproof:** It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
@@ -91,5 +85,20 @@
   - Killed by: The addresses are excluded by edge protection or geo policy from the testing egress. No service responded on the port from anywhere reachable, so there is no running service to be misconfigured
   - Rule: HTTP 000 means the connection never completed - it is an egress or edge-policy block, not a finding about the service. Record it as untested and re-probe from a different egress before making any claim
 
+
+## Hunt procedure
+
+1. Enumerate the surface before probing: collect every endpoint, parameter and object id the class could plausibly sit on.
+2. Establish a CONTROLLED BASELINE first — one unauthenticated and one authenticated low-privilege request per candidate — and diff against the probe. A difference with no baseline proves nothing.
+3. Change exactly ONE variable per probe. Two changes produce a difference you cannot attribute.
+4. Record raw request and response pairs verbatim, including headers, before you interpret anything.
+
+### What counts as proof
+
+- Two responses that differ in a way the CONTROL did not, produced by a single changed variable.
+- An invariant the application is supposed to hold, observed broken.
+- A second independent confirmation, or an explicit statement that this is single-account evidence only.
+
+> Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/misconfig/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
```

## 2026-10-04 13:16 — 21 diff lines
- items: 16 (supported 11), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 15 items, 10 supported, 4 FP rules, 1 chains
+> evidence: 16 items, 11 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -29,6 +29,9 @@
 - A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
+- Public writeup evidence for misconfig: AI-driven infra-wide key discovery.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html> · <https://brutecat.com/articles/hacking-google-with-ai/>
 
 ## Tests
 
```

## 2026-10-04 19:46 — 9 diff lines
- items: 16 (supported 11), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -105,6 +105,3 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `domains/web/misconfig/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
-
----
-Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-10-28 14:45 — 35 diff lines
- items: 10 (supported 5), FP rules 4, chains 1, state researching
- still missing: items

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 16 items, 11 supported, 4 FP rules, 1 chains
-> maturity: **mature**
+> evidence: 10 items, 5 supported, 4 FP rules, 1 chains
+> maturity: **researching** — missing: items
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
 
@@ -29,21 +29,6 @@
 - A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
-- Public writeup evidence for misconfig: AI-driven infra-wide key discovery.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted if the fetched page no longer contains this exact span, or if the described behaviour is corrected or withdrawn by the publisher.
-  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html> · <https://brutecat.com/articles/hacking-google-with-ai/>
-
-## Tests
-
-- To decide this case, observe: How to apply it in the field: treat this as the bypass it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.bypass.a_docker_socket_mount_is_the_control_bypass_for_every_other_hardening) states the full boundary.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: How to apply it in the field: treat this as the fp_rule it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 3 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.fp_rule.a_default_permissive_policy_is_not_a_vulnerability_when_it_is_the_documented_default) states the full boundary.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://httpd.apache.org/docs/2.4/mod/core.html> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
-- To decide this case, observe: How to apply it in the field: treat this as the validation it is — a hunter must be able to state the concrete observation that demonstrates it, with a request and response in hand, before the finding is reportable.  _(merged 1 duplicate row(s))_
-  - **Disproof:** This test does not apply where the surrounding behaviour is unobservable -- for example when the response is identical in every case, or when the only evidence is server-side and not reflected to the requester. The originating rule (misconfig.validation.prove_host_namespace_sharing_rather_than_assuming_from_the_manifest) states the full boundary.
-  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
 ## Validation bar (how to prove it)
 
```

## 2026-10-28 21:26 — 42 diff lines
- items: 14 (supported 7), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,8 +10,8 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 10 items, 5 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: items
+> evidence: 14 items, 7 supported, 4 FP rules, 1 chains
+> maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
 
@@ -29,6 +29,15 @@
 - A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
+- Default credentials, leftover sample applications, and skipped hardening turn a correctly written application into a vulnerable one even when the code is clean.  _(merged 1 duplicate row(s))_
+  - **Disproof:** A hardened deployment with generic error pages, no default accounts, debug features disabled, sample applications removed, a minimal platform, and a repeatable automated hardening process is not vulnerable to this class. The risk is specifically the configuration that shipped, not the code.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- Exposed .git, .env and backup files, enabled directory listing, dangerous HTTP methods, and public cloud storage buckets give attackers direct reads and writes to secrets and application data.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** The exposure depends entirely on the actual ACL state: a bucket or file path with explicit deny settings, signed URLs, and anonymous read disabled does not allow anonymous reads or writes, and a server without autoindex and with restricted static-file serving is not vulnerable to directory listing. A finding must state what specific misconfiguration exposes which data, not merely name the class.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://github.com/harshdhamaniya/web-application-security/blob/main/24-misconfiguration/README.md> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- Misconfigured reverse proxies or CDNs that exclude attacker-controlled headers from the cache key, such as a Host header whose port is unkeyed, allow web cache poisoning and cache-deception attacks that redirect or poison responses for all users.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If the proxy includes all attacker-influenced headers in the cache key and the backend deduplicates or validates them, the poisoning surface is closed. The attack also only succeeds when the application both reflects attacker input into a cacheable response and serves shared content to multiple users, so cache poisoning is not possible on personalized or non-cacheable pages.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws>
 
 ## Validation bar (how to prove it)
 
@@ -57,6 +66,12 @@
 
 - A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
+
+## Variants
+
+- Reflecting the request Origin in Access-Control-Allow-Origin without validation, or using prefix or suffix whitelist matching, allows any attacker-controlled origin to read credentials-bearing responses when Access-Control-Allow-Credentials is true.  _(merged 1 duplicate row(s))_ _(unverified)_
+  - **Disproof:** CORS is never a replacement for server-side protection of sensitive data; the API must still apply authentication and server-side access control. If the API enforces authorization on the resource, a CORS misconfiguration alone does not leak data to an attacker origin. Wildcard origins and Access-Control-Allow-Origin: null should also be avoided.
+  - Sources: <https://www.w3.org/TR/cors/> · <https://portswigger.net/web-security/cors>
 
 ## Defence bypasses
 
```

## 2026-10-28 21:46 — 11 diff lines
- items: 15 (supported 8), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 14 items, 7 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 8 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
```

## 2026-10-31 06:41 — 29 diff lines
- items: 15 (supported 6), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 15 items, 8 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 6 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -41,7 +41,7 @@
 
 ## Validation bar (how to prove it)
 
-- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.  _(merged 1 duplicate row(s))_
+- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
@@ -75,7 +75,7 @@
 
 ## Defence bypasses
 
-- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.  _(merged 1 duplicate row(s))_
+- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.  _(merged 1 duplicate row(s))_ _(unverified)_
   - **Disproof:** It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
   - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 
```

## 2026-10-31 08:22 — 22 diff lines
- items: 15 (supported 7), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -10,7 +10,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 15 items, 6 supported, 4 FP rules, 1 chains
+> evidence: 15 items, 7 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -64,8 +64,9 @@
 
 ## Evidence requirements
 
-- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_ _(unverified)_
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
 
 ## Variants
 
```

## 2026-11-02 23:13 — 11 diff lines
- items: 15 (supported 7), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -105,7 +105,7 @@
 
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
-Full class document: `domains/web/misconfig/knowledge/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
+Full class document: `skills/web/misconfig/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id misconfig`
 
 ---
 Runbook: [`HUNT.md`](HUNT.md) — every promoted technique mapped to an executable procedure with the observables to record.
```

## 2026-11-02 23:31 — 12 diff lines
- items: 15 (supported 7), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -5,7 +5,8 @@
 
 # Security Misconfiguration — hunting skill
 
-<!-- GENERATED from db/wks.db by wks/skillgen.py. DO NOT HAND-EDIT.
+<!-- GENERATED from db/wks.db — do not edit -->
+<!-- Generated by wks/skillgen.py. DO NOT HAND-EDIT.
      Edit the rows (or ingest better research) and re-run:
      python -m wks.skillgen -->
 
```

## 2026-11-04 00:36 — 43 diff lines
- items: 18 (supported 10), FP rules 4, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 15 items, 7 supported, 4 FP rules, 1 chains
+> evidence: 18 items, 10 supported, 4 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -31,6 +31,18 @@
   - **Disproof:** If the proxy includes all attacker-influenced headers in the cache key and the backend deduplicates or validates them, the poisoning surface is closed. The attack also only succeeds when the application both reflects attacker input into a cacheable response and serves shared content to multiple users, so cache poisoning is not possible on personalized or non-cacheable pages.
   - Sources: <https://www.rfc-editor.org/rfc/rfc9111.html> · <https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws>
 
+## Tests
+
+- A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+
+## Validation bar (how to prove it)
+
+- A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose The distinguishing check is the error response text for the triggered error versus a generic failure response from a hardened endpoint If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+
 ## False-positive rules (when to reject it)
 
 - A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.  _(merged 1 duplicate row(s))_
@@ -45,6 +57,12 @@
 - A convincing observation for this class is: Adjacent behaviour that produces the same observable result: They should be seen as general hunting guidance until more is known about the exploitation activity identified by Citrix in their advisory.  _(merged 1 duplicate row(s))_
   - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (misconfig.fp_rule.auto.derived) states the full boundary.
   - Sources: <https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design/> · <https://unit42.paloaltonetworks.com/netscaler-zero-days-exploited/>
+
+## Variants
+
+- A security misconfiguration variant is proven when a system that was secure by default drifts to an insecure configuration after manual setup, because the default was not enforced by the configuration process.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the manual setup steps leave every security-relevant setting at least as restrictive as the default, so setup does not undo the secure default The distinguishing check is the security-relevant settings after manual setup versus the settings in the default deployment baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
 
 ## Rejected before you report
 
```

## 2026-11-04 00:37 — 21 diff lines
- items: 18 (supported 10), FP rules 5, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 18 items, 10 supported, 4 FP rules, 1 chains
+> evidence: 18 items, 10 supported, 5 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -72,6 +72,9 @@
 - **Hosts return HTTP 000 and are therefore misconfigured**
   - Killed by: The addresses are excluded by edge protection or geo policy from the testing egress. No service responded on the port from anywhere reachable, so there is no running service to be misconfigured
   - Rule: HTTP 000 means the connection never completed - it is an egress or edge-policy block, not a finding about the service. Record it as untested and re-probe from a different egress before making any claim
+- **A verbose error page with a stack trace means the server is misconfigured**
+  - Killed by: one endpoint returned a trace but the other returned a generic error, and both traces were from the framework error page with no application paths
+  - Rule: a stack trace is not a finding until it is shown to disclose application paths or internals beyond the framework default
 
 
 ## Hunt procedure
```

## 2026-11-04 00:37 — 21 diff lines
- items: 18 (supported 10), FP rules 6, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 18 items, 10 supported, 5 FP rules, 1 chains
+> evidence: 18 items, 10 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -75,6 +75,9 @@
 - **A verbose error page with a stack trace means the server is misconfigured**
   - Killed by: one endpoint returned a trace but the other returned a generic error, and both traces were from the framework error page with no application paths
   - Rule: a stack trace is not a finding until it is shown to disclose application paths or internals beyond the framework default
+- **An exposed admin console at a well-known path means the app is misconfigured**
+  - Killed by: the path returned a login page and default credentials were rejected, so the console is deployed but authenticated with changed credentials
+  - Rule: a reachable admin console is not a finding until it is shown to be accessible with default or no credentials
 
 
 ## Hunt procedure
```

## 2026-11-04 00:53 — 21 diff lines
- items: 19 (supported 11), FP rules 6, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 18 items, 10 supported, 6 FP rules, 1 chains
+> evidence: 19 items, 11 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -60,6 +60,9 @@
 
 ## Variants
 
+- A misconfiguration variant ships with insecure defaults, so a fresh deployment exposes administrative or diagnostic functionality that only a manual configuration change would disable.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the default deployment denies the diagnostic endpoint and matches the hardened baseline, showing it is secure by default.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
 - A security misconfiguration variant is proven when a system that was secure by default drifts to an insecure configuration after manual setup, because the default was not enforced by the configuration process.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the manual setup steps leave every security-relevant setting at least as restrictive as the default, so setup does not undo the secure default The distinguishing check is the security-relevant settings after manual setup versus the settings in the default deployment baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
```

## 2026-11-04 03:58 — 71 diff lines
- items: 26 (supported 18), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 19 items, 11 supported, 6 FP rules, 1 chains
+> evidence: 26 items, 18 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -33,15 +33,27 @@
 
 ## Tests
 
+- A default configuration verbose error page is proved when a probe request that triggers a server error returns a stack trace absent from the benign baseline response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe response returns a generic error page identical to the baseline with no stack frames or paths, or verbose output appears only in server logs the requester cannot see: no response disclosure means no verbose error finding.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
 - A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- Security misconfiguration is proved by a test request that logs in with the default credential on an exposed admin endpoint and returns an authenticated session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe request returns the same unauthenticated response as the baseline, or the default credential is rejected and a forced password change is required before any session is issued: no authenticated session means no default configuration finding.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
 
 ## Validation bar (how to prove it)
 
+- A hardening validation confirms missing security configuration only when a redeployed environment built from the current configuration reproduces the exposed default install behavior.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the rebuilt instance from the captured configuration behaves like the hardened baseline with no exposed endpoint, or the vulnerable behavior does not reproduce without the original code change: the defect is not the current configuration.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
 - A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose The distinguishing check is the error response text for the triggered error versus a generic failure response from a hardened endpoint If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- Cloud storage misconfiguration validates only when an unauthenticated probe request to the bucket or object endpoint returns sensitive data the hardened baseline denies.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe request returns 403 for both object access and listing, matching the hardened baseline: authenticated-only access means the cloud permissions are not misconfigured.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
 
 ## False-positive rules (when to reject it)
 
@@ -66,6 +78,18 @@
 - A security misconfiguration variant is proven when a system that was secure by default drifts to an insecure configuration after manual setup, because the default was not enforced by the configuration process.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the manual setup steps leave every security-relevant setting at least as restrictive as the default, so setup does not undo the secure default The distinguishing check is the security-relevant settings after manual setup versus the settings in the default deployment baseline If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html>
+- The debug-diagnostic variant of misconfiguration leaves debugging features enabled in production, exposing diagnostic endpoints the hardened configuration disables.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when every diagnostic probe returns 404 or a generic page identical to the baseline, or the diagnostic content is also returned on the hardened configuration: no production-only diagnostic exposure means no debug variant.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
+- The secure-by-default drift variant of misconfiguration occurs when a system shipped secure by default is later relaxed by a manual configuration change that re-exposes the admin interface.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the drifted instance and the vendor default return identical responses for the admin endpoint, or the exposure reproduces on a fresh default install without any manual change: that is an insecure default at install, not drift.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
+
+## Defence bypasses
+
+- Partial hardening bypasses detection when one stack layer is locked down but a default configuration on another layer still exposes the same admin function.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when all layers return the hardened baseline response to the same probe set, with no layer exposing admin data or listings: comprehensive hardening closes the bypass for this service.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
 
 ## Rejected before you report
 
@@ -81,6 +105,12 @@
 - **An exposed admin console at a well-known path means the app is misconfigured**
   - Killed by: the path returned a login page and default credentials were rejected, so the console is deployed but authenticated with changed credentials
   - Rule: a reachable admin console is not a finding until it is shown to be accessible with default or no credentials
+- **A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.**
+  - Killed by: It IS a finding when the permissive profile applies to a workload reachable by untrusted input, for example one exposed through an application API; it is NOT a finding when the workload is genuinely infrastructure managed by privileged trusted operators, in which case the permissive profile is the documented intent and reporting it is noise.
+  - Rule: A workload running under the open-ended permissive security profile is not a defect on its own, because that profile is defined as entirely unrestricted and is intended for infrastructure workloads managed by trusted users; the report must identify what the openness actually exposes.
+- **A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.**
+  - Killed by: The device's setup flow or provisioning record shows an administrator credential was previously configured and later removed, or the interface accepts a credential that no provisioning system ever issued, which makes the unauthenticated state a change rather than a default.
+  - Rule: A consumer device web interface reachable with no credential on a freshly imaged host is the documented factory default, not evidence that an attacker disabled authentication; the discriminator is whether the setup wizard ever prompts for a portal credential.
 
 
 ## Hunt procedure
```

## 2026-11-04 16:26 — 21 diff lines
- items: 29 (supported 17), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 26 items, 18 supported, 8 FP rules, 1 chains
+> evidence: 29 items, 17 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -39,9 +39,6 @@
 - A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
-- Security misconfiguration is proved by a test request that logs in with the default credential on an exposed admin endpoint and returns an authenticated session.  _(merged 1 duplicate row(s))_
-  - **Disproof:** Refuted when the probe request returns the same unauthenticated response as the baseline, or the default credential is rejected and a forced password change is required before any session is issued: no authenticated session means no default configuration finding.
-  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
 
 ## Validation bar (how to prove it)
 
```

## 2026-11-04 18:31 — 11 diff lines
- items: 30 (supported 17), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 29 items, 17 supported, 8 FP rules, 1 chains
+> evidence: 30 items, 17 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
```

## 2026-11-05 00:27 — 24 diff lines
- items: 30 (supported 19), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 30 items, 17 supported, 8 FP rules, 1 chains
+> evidence: 30 items, 19 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -21,6 +21,12 @@
 
 ## Techniques (what to change)
 
+- 1% of S3 buckets are effectively public (plateaued), 17% of orgs have IaC granting `s3:GetObject` to anyone, and 93% of K8s envs have an overprivileged service account (Orca 2025) — the misconfig is in code (IaC), not just console drift, so scanner-only checks on live buckets miss it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** IaC scan shows no public grant and the live bucket returns 403 to unauthenticated probes; K8s service accounts are scoped and cannot escalate.
+  - Sources: <https://orca.security/wp-content/uploads/2025/06/2025-State-of-Cloud-Security-Report-v2.pdf> · <https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/>
+- 38% of GCP-hosted assets vs 15% AWS / 27% Azure had at least one easily-exploitable vuln/misconfig (CyCognito, ~5M assets, May 2025) — provider defaults and customer configuration jointly determine exposure, so a finding must be reported per-provider, not as generic "cloud misconfig."  _(merged 1 duplicate row(s))_
+  - **Disproof:** ** The asset returns hardened-baseline responses (403/denied) across providers and no easily-exploitable probe succeeds.
+  - Sources: <https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h2-2025> · <https://www.cycognito.com/news/press-releases/cycognito-report-reveals-1-in-3-easily-exploitable-vulnerabilities-found-on-cloud-assets.php>
 - A permissive sudoers entry, a world-writable service unit, or an over-permissive file permission yields root without any kernel or software vulnerability.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the permission model forbids the escalation -- no unsafe sudoers entry, no writable unit or script the service runs, and no permissive capabilities -- leaving no configuration path to root.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/06.%20Post-Exploitation/32.%20Linux%20Privilege%20Escalation/Linux%20Privilege%20Escalation.md> · <https://raw.githubusercontent.com/ajcriado/htb-writeups/main/Academy/CPTS/Content%20Summary/02.%20Getting%20Started.md>
```

## 2026-11-05 12:34 — 41 diff lines
- items: 30 (supported 22), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 30 items, 19 supported, 8 FP rules, 1 chains
+> evidence: 30 items, 22 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -45,6 +45,9 @@
 - A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- Security misconfiguration is proved by a test request that logs in with the default credential on an exposed admin endpoint and returns an authenticated session.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the probe request returns the same unauthenticated response as the baseline, or the default credential is rejected and a forced password change is required before any session is issued: no authenticated session means no default configuration finding.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
 
 ## Validation bar (how to prove it)
 
@@ -54,6 +57,9 @@
 - A security misconfiguration is proven when an application error returns a stack trace or other overly informative error message to the user instead of a generic failure.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when error responses are generic and identical across endpoints with no class names, paths, or stack frames, so error handling is not verbose The distinguishing check is the error response text for the triggered error versus a generic failure response from a hardened endpoint If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- A workload misconfiguration finding must be proved by the effective runtime configuration, not by the manifest alone, because whether host namespaces are actually shared is what the control is stated to disallow.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The finding holds when the effective spec sets the host-namespace flags or a privileged container context and that is what runs; it is void when the manifest requests it but a policy or admission controller rewrites the effective spec before it runs, in which case the observable configuration is compliant and the manifest alone proves nothing.
+  - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
 - Cloud storage misconfiguration validates only when an unauthenticated probe request to the bucket or object endpoint returns sensitive data the hardened baseline denies.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the probe request returns 403 for both object access and listing, matching the hardened baseline: authenticated-only access means the cloud permissions are not misconfigured.
   - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
@@ -90,6 +96,9 @@
 
 ## Defence bypasses
 
+- Mounting the container runtime control socket into an application container nullifies the rest of the hardening around it, because the socket grants the same authority as the daemon and the shared-directory primitive is reachable through it.  _(merged 1 duplicate row(s))_
+  - **Disproof:** It is a genuine bypass when the application process can reach the socket and issue provisioning calls, since that restores daemon-equivalent privilege; it is not when the socket is present but unreachable to the untrusted process, the runtime runs rootless, or a proxy mediates the API with its own authorisation — in those cases the daemon privilege is not actually delegated.
+  - Sources: <https://docs.docker.com/engine/security/> · <https://kubernetes.io/docs/concepts/security/pod-security-standards/> · <https://raesene.github.io/blog/2016/03/06/The-Dangers-Of-Docker.sock/>
 - Partial hardening bypasses detection when one stack layer is locked down but a default configuration on another layer still exposes the same admin function.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when all layers return the hardened baseline response to the same probe set, with no layer exposing admin data or listings: comprehensive hardening closes the bypass for this service.
   - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html> · <https://portswigger.net/web-security/information-disclosure>
```

## 2026-11-05 14:14 — 21 diff lines
- items: 30 (supported 23), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 30 items, 22 supported, 8 FP rules, 1 chains
+> evidence: 30 items, 23 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
@@ -45,6 +45,9 @@
 - A security misconfiguration is proven when default accounts with unchanged default passwords remain enabled on the application and accept those credentials.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the default credentials are rejected and the response matches the random-password control, so default accounts are disabled or their passwords changed The distinguishing check is the authentication result for the default credentials versus the authentication result for a random password of the same length If that check shows the protected behaviour did not occur for the probe request, the claim does not hold for this endpoint.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/index.html>
+- IaC public-storage test: reviewing Terraform/CloudFormation for public ACL or bucket policy grants and confirming anonymous read access with a signed-out request proves public storage exposure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when anonymous request returns 403/404 and policy shows no public grant.
+  - Sources: <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>
 - Security misconfiguration is proved by a test request that logs in with the default credential on an exposed admin endpoint and returns an authenticated session.  _(merged 1 duplicate row(s))_
   - **Disproof:** Refuted when the probe request returns the same unauthenticated response as the baseline, or the default credential is rejected and a forced password change is required before any session is issued: no authenticated session means no default configuration finding.
   - Sources: <https://cwe.mitre.org/data/definitions/16.html> · <https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/> · <https://portswigger.net/web-security/information-disclosure>
```

## 2026-11-05 14:27 — 11 diff lines
- items: 27 (supported 23), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 30 items, 23 supported, 8 FP rules, 1 chains
+> evidence: 27 items, 23 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
```

## 2026-11-05 15:22 — 11 diff lines
- items: 23 (supported 23), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -11,7 +11,7 @@
      python -m wks.skillgen -->
 
 > surface `web` · CWE 16 · OWASP A05:2021
-> evidence: 27 items, 23 supported, 8 FP rules, 1 chains
+> evidence: 23 items, 23 supported, 8 FP rules, 1 chains
 > maturity: **mature**
 
 A deployable default or an absent hardening control leaves a capability the design assumed was closed.
```

## 2026-11-29 04:15 — 11 diff lines
- items: 23 (supported 23), FP rules 8, chains 1, state mature

```diff
--- misconfig@current
+++ misconfig@new
@@ -1,6 +1,8 @@
 ---
 name: misconfig-hunting
 description: Use when hunting Security Misconfiguration in a web target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
+# A skill is METHODOLOGY, never authority. These are invariants, not defaults
+# a generator may infer from a target or a grant.
 can_authorize: false
 execution_allowed: false
 ---
```
