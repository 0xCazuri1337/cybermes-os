<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory Certificate Services Abuse

## Definition

A certificate template that will issue an authenticating certificate to a low-privilege principal converts domain public key into a credential.

- **CWE:** CWE-295
- **OWASP:** None
- **Surface:** ad
- **Aliases:** ["ad cs", "adcs", "certificate template", "certificate enrollment", "cert template", "esc1", "esc4", "esc6", "enrollment agent"]

Canonical home for `adcs_abuse`. Rendered from `db/wks.db` by `tools/taxonomy/build_taxonomy.py` — edit the rows, not this file.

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

**PKI enables digital signatures, encryption, and authentication of electronic documents, email messages, and other forms of online communication.**

attention will be on exploring the fundamental concepts and terminology related to ADCS. Following this, we'll delve into how to enumerate and attack misconfigured ADCS services. 
 
 Public Key Infrastructure (PKI) 
 Public Key Infrastructure (PKI) is a system that uses digital certificates and public key cryptography to provide secure communication over unsecured networks, such as the Internet. PKI enables digital signatures, encryption, and authentication of electronic documents, email messages, and other forms of online communication. 
 A digital certificate is an electronic document that binds a public key to a person, organization, device, or service. It is issued and signed by a trusted Certificate Authority (CA) , which verifies the identity of the certificate holder and the integrity of the public key. The certificate includes the public key, the name of the subject, the name of the issuer, the validity period, and other

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“PKI enables digital signatures, encryption, and authentication of electronic doc”) does not occur under a test that isolates that control.

**Templates allowing user and machine authentication with weak configurations should be addressed.**

request certificates from sensitive templates. 
 Restrict Enrolment Permissions: Ensure that only authorized users or service accounts can request certificates using the Enrol and AutoEnrol permissions. 
 Review the CERTSVC_DCOM_ACCESS group to ensure that only legitimate users and computers have access to the certificate authority (CA).  
 
 Disable Unused or Vulnerable Certificate Templates 
 
 Templates allowing user and machine authentication with weak configurations should be addressed. 
 Use PowerShell or the Certification Authority MMC to disable templates no longer needed.  
 
 Implement Strong Key Protection 
 
 Use Hardware Security Modules (HSMs) for the storage of sensitive private keys, especially those belonging to CAs. 
 Ensure that certificates issued to users or services have strong key protection enabled, such as non-exportable keys or protected with Trusted Platfor

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Templates allowing user and machine authentication with weak configurations shou”) does not occur under a test that isolates that control.

**These permissions permit any domain user to modify any property in the template, making the template vulnerable.**

ESC4 is possible when templates are misconfigured at the access control level. Should Access Control Entries (ACEs) allow unintended, or unprivileged Active Directory users to edit security settings in the template it can result in unintended users being granted one of the following template security permissions: 
 
 Owner 
 WriteOwnerPrincipals 
 WriteDaclPrincipals 
 WritePropertyPrincipals 
 
 These permissions permit any domain user to modify any property in the template, making the template vulnerable. 
 ESC5 - Vulnerable PKI Object Access Control 
 This is a post-exploitation attack that can only be performed once an attacker gains access as a local admin on the Certificate Authority (CA) server. The following must be met: 
   
 Certificate Authority Server as part of the Domain Local Admin access on the CA server Low Privileged Domain User 
 Once access is gained an attacker can exploit this

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“These permissions permit any domain user to modify any property in the template,”) does not occur under a test that isolates that control.

**This allows an intruder to enroll through any template set up for domain authentication, specifically those open to unprivileged user enrollment, like the standard User template resulting in an attacker being able to authenticate as a domain administrator or any other active entity within the domain.**

s which can be achieved by allowing SAN request attributes to be provided (+EDITF_ATTRIBUTESUBJECTALTNAME2 flag set on CA). 
 The EDITF_ATTRIBUTESUBJECTALTNAME2 flag applies to the entire CA and therefore every single certificate template which allows less privileged user enrollment can be misused to issue certificates with a Domain / Enterprise Admin as an additional User Principal Name (UPN). 
 This allows an intruder to enroll through any template set up for domain authentication, specifically those open to unprivileged user enrollment, like the standard User template resulting in an attacker being able to authenticate as a domain administrator or any other active entity within the domain. 
 ESC7 - Vulnerable Certificate Authority Access Control 
 A certificate authority has permissions that secure various CA actions, this can be accessed through certsrv.msc. The key permissions for such attacks are: ManageCA and ManageCertificates. 
 ManageCA grants a principal the right to perform administrative actions on a Certificate Authority (CA). This provides control over the EDITF_ATTRIBU

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This allows an intruder to enroll through any template set up for domain authent”) does not occur under a test that isolates that control.

**This attack requires a victim account to authenticate to an attacker-controlled machine.**

ing conditions: 
 
 Web Enrollment: Enabled 
 Request Disposition: Issue  
 
 The attack process for this technique can be summarized as follows: 
 
 Victim machine authenticates to an attacker-controlled host.  
 Hash from the victim to the ADCS HTTP endpoint.  
 Request a certificate in the name of the forced machine account.  
 Authenticate to collect the NTLM hash of the victim machine.   
 
 This attack requires a victim account to authenticate to an attacker-controlled machine. 
 ESC9 – No Security Extension 
 To understand this misconfiguration, it is necessary to refer to the concept of certificate mapping. It can be implicit or explicit, and weak or strong. Implicit mapping uses information in the certificate’s Subject Alternative Name (SAN) to match a user or machine account, while explicit mapping requires the certificate to be explicitly linked to an account’s alt

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This attack requires a victim account to authenticate to an attacker-controlled ”) does not occur under a test that isolates that control.

**This provides control over the EDITF_ATTRIBUTESUBJECTALTNAME2 flag, enabling any principal with ManageCA rights to exploit ESC6 using the Enable-PolicyModuleFlag cmdlet in PSPKI.**

r any other active entity within the domain. 
 ESC7 - Vulnerable Certificate Authority Access Control 
 A certificate authority has permissions that secure various CA actions, this can be accessed through certsrv.msc. The key permissions for such attacks are: ManageCA and ManageCertificates. 
 ManageCA grants a principal the right to perform administrative actions on a Certificate Authority (CA). This provides control over the EDITF_ATTRIBUTESUBJECTALTNAME2 flag, enabling any principal with ManageCA rights to exploit ESC6 using the Enable-PolicyModuleFlag cmdlet in PSPKI. 
 The ManageCertificates permission allows a principal to approve pending certificate requests, bypassing any issuance requirement. While this permission alone cannot compromise the domain, it can be used to circumvent certain protections. 
 ESC8 – NTLM Relay to AD CS HTTP Endpoints 
 ESC8 leverages the web enrolment interface of Active Directory Certificate Services (AD CS). The web enrolment in

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“This provides control over the EDITF_ATTRIBUTESUBJECTALTNAME2 flag, enabling any”) does not occur under a test that isolates that control.

**Misconfiguration of ESC9 permits an attacker the opportunity to obtain unauthorised admin access.**

d, meaning that even with StrongCertificateBindingEnforcement set to 1, the mapping will be performed similarly as a value of 0 in the registry key. 
 When the setting for StrongCertificateBindingEnforcement is set to the default setting of 1 and the CT_FLAG_NO_SECURITY_EXTENSION flag is applied, weaker certificate mappings are allowed. This becomes a problem when someone can modify an account. 
 Misconfiguration of ESC9 permits an attacker the opportunity to obtain unauthorised admin access. 
 ESC10 - Weak certificate mapping 
 ESC10 is a variation of the same Domain compromise technique as ESC9. ESC9 uses an account that the current principal has GenericWrite permissions over to compromise any account in the Domain, including Domain Administrators. The main difference between ESC9 and ESC10 is that ESC9 is limited to a specific certificate template, whereas ESC10 has no restriction.

*Disproof:* Refuted when: the action is unreachable for the lower-privileged identity tested, i.e. the same request returns an authorisation failure rather than the elevated result. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Misconfiguration of ESC9 permits an attacker the opportunity to obtain unauthori”) does not occur under a test that isolates that control.

**PKI enables digital signatures, encryption, and authentication of electronic documents, email messages, and other forms of online communication.**

attention will be on exploring the fundamental concepts and terminology related to ADCS. Following this, we'll delve into how to enumerate and attack misconfigured ADCS services. 
 
 Public Key Infrastructure (PKI) 
 Public Key Infrastructure (PKI) is a system that uses digital certificates and public key cryptography to provide secure communication over unsecured networks, such as the Internet. PKI enables digital signatures, encryption, and authentication of electronic documents, email messages, and other forms of online communication. 
 A digital certificate is an electronic document that binds a public key to a person, organization, device, or service. It is issued and signed by a trusted Certificate Authority (CA) , which verifies the identity of the certificate holder and the integrity of the public key. The certificate includes the public key, the name of the subject, the name of the issuer, the validity period, and other

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“PKI enables digital signatures, encryption, and authentication of electronic doc”) does not occur under a test that isolates that control.

**Furthermore, if the Certificate Authority (CA) has a published certificate template that supports client authentication and domain computer enrolment, which is very common, it can be exploited.**

nterface of Active Directory Certificate Services (AD CS). The web enrolment interface is an optional feature alongside AD CS which is often utilised. Due to authentication web enrolment endpoints are particularly vulnerable to NTLM relay attacks. 
 A key vulnerability arises because not all of the AD CS web interfaces enforce HTTPS, which is essential for safeguarding against NTLM relay attacks. Furthermore, if the Certificate Authority (CA) has a published certificate template that supports client authentication and domain computer enrolment, which is very common, it can be exploited. 
 ESC8 can be directed at any domain machine, including domain controllers, making these web enrolment endpoints attractive targets. NTLM relay attacks often result in the attacker gaining privilege escalation by relaying the authentication to a service with higher privileges, allowing the attacker to further the attack. 
 AD CA’s that are vulnerable to ESC8 meet the following conditions: 
 
 Web

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Furthermore, if the Certificate Authority (CA) has a published certificate templ”) does not occur under a test that isolates that control.

**Attackers exploit misconfigured certificate templates that grant excessive permissions.**

icates across an enterprise environment by specifying the key properties, permissions, and usage scenarios for certificates. 
 Additionally for query certificate templates or request certificates, a valid account is needed, often the misconfigurations rely on low privileged accounts being allowed to request certificates for high privileged ones. 
 ESC1 - Certificate Template Vulnerability Abuse 
 Attackers exploit misconfigured certificate templates that grant excessive permissions. These templates allow low privilege users to request certificates that impersonate high-privileged accounts, such as domain administrators leading to privilege escalation because attackers can request certificates that allow them to authenticate with elevated privileges. 
 Templates vulnerable to ESC1 have the following configurations: 
 
 Client Authentication: True 
 Enabled: True 
 Enrolee Sup

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Attackers exploit misconfigured certificate templates that grant excessive permi”) does not occur under a test that isolates that control.

**The ManageCertificates permission allows a principal to approve pending certificate requests, bypassing any issuance requirement.**

can be accessed through certsrv.msc. The key permissions for such attacks are: ManageCA and ManageCertificates. 
 ManageCA grants a principal the right to perform administrative actions on a Certificate Authority (CA). This provides control over the EDITF_ATTRIBUTESUBJECTALTNAME2 flag, enabling any principal with ManageCA rights to exploit ESC6 using the Enable-PolicyModuleFlag cmdlet in PSPKI. 
 The ManageCertificates permission allows a principal to approve pending certificate requests, bypassing any issuance requirement. While this permission alone cannot compromise the domain, it can be used to circumvent certain protections. 
 ESC8 – NTLM Relay to AD CS HTTP Endpoints 
 ESC8 leverages the web enrolment interface of Active Directory Certificate Services (AD CS). The web enrolment interface is an optional feature alongside AD CS which is often utilised. Due to authentication web enrolment endpoints are particular

*Disproof:* Refuted when: the payload is rejected when the same check runs with the defensive control ENABLED (a strict allowlist, a normalisation pass, or a WAF rule) rather than disabled. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“The ManageCertificates permission allows a principal to approve pending certific”) does not occur under a test that isolates that control.

**If present the attacker needs to identify the Certificate Authority (CA) Server.**

ices (AD CS) typically follows a sequence of steps, targeting weaknesses in the ESC configuration and processes, focusing on compromising certificates for privilege escalation and lateral movement. Typical steps include: 
 
 Identify AD CS infrastructure: the attacker identifies if AD CS is present in the environment by enumerating domain controllers and checking for certificate-related services. If present the attacker needs to identify the Certificate Authority (CA) Server. 
 Enumerate and discover Vulnerable Certificate Templates: the attacker looks for misconfigurations in certificate templates, such as:
 
 Weak or non-restrictive security descriptors (ACLs). 
 Templates allowing Client Authentication or Enrollment for low-privileged users. 
 Templates that allow certificates to be issued without subject name constraints. 
 
 
 
 This activity can be done either u

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If present the attacker needs to identify the Certificate Authority (CA) Server.”) does not occur under a test that isolates that control.

**Like other ESC vulnerabilities, ESC13 requires conditions such as client authentication and certificate enrolment permissions.**

s-DS-OIDToGroup-Link attribute links an issuance policy to a specific Active Directory group. If a certificate template is configured with the necessary enrolment rights for a particular user or computer, and the issuance policy for that template has an OID group link, the user or computer can request a certificate that effectively grants access to the resources as a member of the linked group. 
 Like other ESC vulnerabilities, ESC13 requires conditions such as client authentication and certificate enrolment permissions. However, it also has additional requirements, including:  
 
 The certificate template must have an issuance policy extension. 
 The issuance policy must link to a specific AD group through an OID group link.  
 
 The impact of ESC13 largely depends on which AD group the OID group link connects to. If the link is to a high-privilege group, such as the Domain Admin group, it could enable full priv

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Like other ESC vulnerabilities, ESC13 requires conditions such as client authent”) does not occur under a test that isolates that control.

**Key vulnerabilities demonstrate that misconfigurations in certificate templates, permissions, and registry settings can be exploited to compromise domain security.**

ty Event ID 4688 (Process Creation with command-line auditing). This will capture suspicious PowerShell commands or the use of tools like Certutil and Certify. 
 Conclusions 
 AD CS is a critical component in managing and securing digital identities within an organization, enabling secure authentication, encryption, and digital signatures. Its complexity, however often leads to misconfigurations. Key vulnerabilities demonstrate that misconfigurations in certificate templates, permissions, and registry settings can be exploited to compromise domain security. Attackers can abuse poorly secured CA’s, weak certificate mapping, or misconfigured templates to escalate privileges or even achieve full domain compromise. 
 To mitigate these risks, it is vital for organizations to implement strong policies, enforce the use of security extensions, conduct regular auditing and protect sensitive data such as private keys and authentication credentials. Properly s

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“Key vulnerabilities demonstrate that misconfigurations in certificate templates,”) does not occur under a test that isolates that control.

**If enabled in the certificate template it can be easier to exploit weak mappings.**

Weak and strong mappings influence the authentication process. 
 Certificate attributes, defined in certificate templates, determine how the Subject Name and SAN fields are populated. Some attributes are mandatory, and missing attributes can prevent certificate enrolment. 
 ESC9 refers to a setting that stops the security extension szOID_NTDS_CA_SECURITY_EXT from being included in a certificate. If enabled in the certificate template it can be easier to exploit weak mappings. 
 If the certificate attribute msPKI-Enrollment-Flag contains the flag CT_FLAG_NO_SECURITY_EXTENSION, the szOID_NTDS_CA_SECURITY_EXT extension will not be embedded, meaning that even with StrongCertificateBindingEnforcement set to 1, the mapping will be performed similarly as a value of 0 in the registry key. 
 When the setting for StrongCertificateBindingEnforcement is set to the default setting

*Disproof:* Refuted when: the same behaviour is absent when the single named control in the claim is present, and the control is shown to be present rather than assumed. Settle it by running the identical request with and without that one control and diffing the response -- if the difference the claim predicts does not appear, the claim is false. Specifically, this is refuted if the behaviour described (“If enabled in the certificate template it can be easier to exploit weak mappings”) does not occur under a test that isolates that control.

**A certificate template that authenticates and can be enrolled by a low-privilege principal issues a credential whose subject name is attacker-chosen, so enrollment becomes domain authentication with no password involved.**

AD CS turns certificate issuance into an authentication path. If a template's extended key usage permits authentication and its subject alternative name is supplied by the enrolling principal, the issued certificate is a credential for whatever identity the requester named. Enrollment is often gated only by an 'Authenticated Users' or low-privilege group membership rather than by enrollment rights on the template, which means ordinary domain users qualify. The enumeration procedure is specific: list templates, check eku for client authentication, check who holds Enroll rights, and check whether the SAN comes from the request. All three conditions must hold; any one of them failing breaks the chain. The persisted consequence is what makes this class worth the hunt: a forged or over-privileged certificate survives a password reset for its validity period, so containment has to include revocation rather than relying on credential rotation.

*Disproof:* If no enrolled template combines an authentication EKU with requester-controlled subject names and enrollment open to a low-privilege principal, then no certificate can be obtained that authenticates as another identity.

## Variations

**An AD CS variant abuses certificate enrollment rights, so a user or machine with appropriate enrollment rights can request or renew certificates from an enterprise certificate authority and forge authentication certificates.**

The sub-form is enrollment-rights abuse: with appropriate enrollment rights, users and machines within a domain can request and manually renew certificates from enterprise certificate authorities, and authentication certificates can be both stolen and forged. The probe requests a certificate with a low-privilege account and compares the certificate issued with a baseline account without enrollment rights, verifying the variant when the low-privilege account receives a usable authentication certificate. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the low-privilege request is denied and no certificate is issued, matching the no-rights baseline, showing enrollment rights are not overly permissive.

**An AD CS variant impersonates privileged accounts through a certificate template, so an overly permissive certificate template lets a user obtain a certificate whose SAN identity assumes a privileged account.**

The sub-form is template SAN impersonation: certificate-related misconfigurations may allow users to impersonate or assume privileged accounts via the identities associated with a certificate, and the certificate's SAN values define the certificate owner's alternate names. The probe requests a certificate from the permissive template and compares the SAN identity issued with a baseline template, verifying the variant when the issued certificate carries a privileged SAN. Probe procedure: send a baseline request for an object the caller owns and record the response, then replay the same endpoint with one parameter changed and compare the response bodies, status codes and headers against the baseline. A differential that returns another identity's data on the changed request but not on the baseline verifies the variant; a response that matches the baseline refutes it for that endpoint. Verify each candidate with a second account so the comparison is between two real principals, not between a request and an assumption.

*Disproof:* Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the permissive template issues only the requester's own SAN and matches the baseline, showing the template does not allow impersonation.

**An ADCS variant forges a certificate from enrollment rights and uses the forged certificate to authenticate as a privileged account.**

Variant behavior: An ADCS variant forges a certificate from enrollment rights and uses the forged certificate to authenticate as a privileged account. Probe the request, compare the response against a baseline request that lacks the target condition, and verify the outcome before relying on it. Record the request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.

**An ADCS variant relays an authentication to certificate enrollment and captures the issued certificate for later authentication.**

Variant behavior: An ADCS variant relays an authentication to certificate enrollment and captures the issued certificate for later authentication. Probe the request, compare the response against a baseline request that lacks the target condition, and verify the outcome before relying on it. Record the request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.

**An ADCS variant requests a certificate with a subject alternative name for a target principal and impersonates that principal with the issued certificate.**

Variant behavior: An ADCS variant requests a certificate with a subject alternative name for a target principal and impersonates that principal with the issued certificate. Probe the request, compare the response against a baseline request that lacks the target condition, and verify the outcome before relying on it. Record the request result as a differential against the baseline.

*Disproof:* Wrong if the baseline request without the target condition produces the same outcome as the target request, leaving nothing to compare between accounts. That separates a real weakness from an ordinary service outcome.

## Technology / Framework Considerations

Not yet researched.

## API Considerations

Not yet researched.

## Attack Chains

- `chain.adcs_abuse.auto.01` — adcs_abuse: observe, exercise, confirm (goal: `Establish, exercise and confirm a adcs_abuse condition on an authorised target without relying on anyone else's data.`)

## Real-World Examples

Not yet researched.

## Common False Positives

**A certificate template with Client Authentication enabled is not ESC1 unless enrollee-supplied subject, no manager approval and zero authorised signatures also hold.**

Discard when the only evidence is the Client Authentication EKU on a template: the ESC1 precondition list requires the template enabled, enrollee supplies subject, requires management approval false and authorised signatures required zero. It survives when all of those were confirmed and a certificate was issued with an arbitrary UPN.

*Disproof:* Would be wrong for templates where an enrolment agent restriction or a published CRL effectively blocks use of the issued certificate.

**ESC8 exposure requires the AD CS web enrolment role to be installed and reachable over plain HTTP; a CA without it is not ESC8-vulnerable.**

Discard when the CA was found but the finding was written up from the CA existing alone: the Rapid7 advisory scopes the attack to domains running the Certificate Authority Web Enrollment or Certificate Enrollment Web Service, and the NCC guide ties the weakness to interfaces that do not enforce HTTPS. It survives when an unauthenticated or relayable HTTP enrolment endpoint answered on the CA.

*Disproof:* Would be wrong where the enrolment role is installed but EPA plus Require SSL is correctly configured, because then the relay fails at authentication.
**Hypothesis:** An HTTP listener reachable from the CA network proves relay to web enrollment
- Invalidated by: the relayed request was rejected by extended protection and only direct requests were issued, so the listener did not enable relay
- **Rejection rule:** an HTTP endpoint near the CA is not a relay; require a relayed enrolment to actually obtain a certificate before reporting AD CS relay abuse

**Hypothesis:** A certificate template with Client Authentication enabled is not ESC1 unless enrollee-supplied subject, no manager approval and zero authorised signatures also hold.
- Invalidated by: Would be wrong for templates where an enrolment agent restriction or a published CRL effectively blocks use of the issued certificate.
- **Rejection rule:** A certificate template with Client Authentication enabled is not ESC1 unless enrollee-supplied subject, no manager approval and zero authorised signatures also hold.

**Hypothesis:** A certificate authority that issues certificates proves AD CS abuse
- Invalidated by: the privileged template request was denied and only ordinary templates were issued, so no abuse path was available
- **Rejection rule:** a certificate authority issuing certificates is not abuse; require a privileged template to actually be issued before reporting AD CS abuse

**Hypothesis:** A template that allows requesters to supply a subject proves certificate forgery
- Invalidated by: the authority ignored the supplied subject and issued the certificate under the requester's own identity, so no forgery occurred
- **Rejection rule:** a template option is not forgery until a certificate is issued under a subject the requester does not own; compare issued and requested subjects

## Validation

**A custom AD CS certificate template is only an abuse finding when its enrollee rights and flags diverge from the shipped standard templates, since custom templates are an intended feature.**

AD CS deliberately supports administrator-defined templates for specific business requirements alongside the shipped standards, and certificate enrolment is a routine operation in which the requester's identity is verified before issuance. So 'a custom template exists' is never the finding. The discriminating test is a diff: enumerate every template's enrollee rights and flags (ENROLLEE_SUPPLY_SUBJECT, ENROLLEE_NO_VALIDATION, PRIVATE_KEY_EXPORTABLE, ANY_APPLICATION_PURPOSE, and whether the template is published to Request Clients) and compare against what the shipped Web Server / Code Signing / User Authentication templates grant. Abuse shows up as a template that grants a low-priv or domain-user group an issuance right the standard templates withhold, or that disables requester validation. Absent that divergence, a custom template is configuration, not abuse.

*Disproof:* If the template's enrollee rights and flags are identical to, or a strict subset of, the shipped standard templates and the issuing right maps to a documented business owner, then the template is legitimate customisation and the ADCS abuse claim does not hold.

**An ADCS test verifies certificate authority reachability by comparing an enrollment probe against a baseline probe of an unreachable authority endpoint.**

Probe procedure: compare certificate authority enrollment reachability by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same certificate issuance from the target authority and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An ADCS test verifies certificate enrollment abuse by comparing an enrollment request against a baseline request for a template with no enrollment rights.**

Probe procedure: compare certificate enrollment and template rights by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same certificate enrollment for the target template and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An ADCS test verifies PKINIT authentication by comparing a certificate login against a baseline name and password login for the same account.**

Probe procedure: compare PKINIT certificate authentication by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same certificate authentication without the password and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An ADCS test verifies SAN impersonation through enrollment by comparing a certificate with a target subject alternative name against a baseline valid certificate.**

Probe procedure: compare certificate subject alternative name enrollment by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same a certificate that carries a foreign subject alternative name and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

**An ADCS test verifies a certificate template misconfiguration by comparing enrollment behavior across a custom template against a baseline shipped template.**

Probe procedure: compare certificate template configuration and enrollment behavior by issuing the target request and comparing the response with a baseline request that lacks the target condition. Verify the response fields from the probe output before concluding. A differential result between the target and the baseline separates a real vulnerability from a legitimate configuration. Reproduce the request with the same account and record the response compare outcome.

*Disproof:* Wrong if the baseline request shows the same enrollment that differs from the baseline template and the probe response carries no distinct outcome to compare, or the comparison is identical across accounts. That separates a genuine weakness from an ordinary service outcome.

## Impact

Not yet researched.

## Related Bug Classes

Not yet researched.

## References

- **academy.hackthebox.com** (docs)
  - <https://academy.hackthebox.com/course/preview/adcs-attacks>
- **attack.mitre.org** (taxonomy)
  - <https://attack.mitre.org/techniques/T1649/>
- **learn.microsoft.com** (docs)
  - <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/>
- **nccgroup.com** (research)
  - <https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-fortifying-active-directory-certificate-services-adcs-against-exploitation/>
- **rapid7.com** (writeup)
  - <https://www.rapid7.com/blog/post/2021/08/03/petitpotam-novel-attack-chain-can-fully-compromise-windows-domains-running-ad-cs/>
- **rfc-editor.org** (standard)
  - <https://www.rfc-editor.org/rfc/rfc5280.html>
- **securelist.com** (research)
  - <https://securelist.com/tr/payload-ransomware-via-group-policy/121335/>
- **thehacker.recipes** (cheatsheet)
  - <https://www.thehacker.recipes/ad/movement/adcs/certificate-templates>

Every item above is gated on >= 2 distinct publisher hosts (`wks/quality.py`, rule R1). Publisher diversity, not citation count, is what makes these corroborated.
