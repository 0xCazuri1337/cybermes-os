# Methodology — Active Directory Certificate Services Abuse

> Derived from 13 verified items. Regenerate with `python -m wks.methodgen --class adcs_abuse --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A certificate template that will issue an authenticating certificate to a low-privilege principal converts domain public key into a credential.

**References.** CWE-295

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**ESC11 vulnerability: Certificate renewal with vulnerable template allows SAN modification during renewal for privilege escalation**

ESC11 targets certificate renewal process. Conditions: (1) Valid certificate issued from template with Client Authentication EKU, (2) Template allows renewal (Renewal Period > 0), (3) CA has EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6) OR template allows Enrollee Supplies Subject, (4) Requester has Enrollment Rights on template. Attack: (1) Attacker has valid cert (or coerces user to renew), (2) Renew certificate with target user SAN, (3) CA issues renewed cert with new SAN, (4) Use for PKINIT as target user. Tools: Certipy (esc11 module), Certify. Detection: Event ID 4887 (renewal) with SAN change. Mitigation: Disable EDITF_ATTRIBUTESUBJECTALTNAME2, set ENROLLEE_SUPPLIES_SUBJECT=0, monitor renewals for SAN changes.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-renewal-monitoring](local://adcs-renewal-monitoring); [certify-esc11](local://certify-esc11); [certipy-esc11](local://certipy-esc11)

**ESC1 vulnerability: Certificate template with Enrollment Rights for low-privilege users and Client Authentication EKU enables domain escalation**

ESC1 is the most fundamental AD CS vulnerability. Conditions: (1) Certificate template grants Enrollment Rights to low-privilege users/groups (Domain Users, Authenticated Users), (2) Template includes Client Authentication EKU (1.3.6.1.5.5.7.3.2) or Smart Card Logon EKU, (3) Template does NOT require manager approval, (4) Authorized Signatures = 0 (no CA manager approval). Attack: (1) Low-priv user requests cert from vulnerable template, (2) Specify Subject Alternative Name (SAN) as target user (e.g., Domain Admin), (3) CA issues cert with SAN of target, (4) Use cert for Client Auth (Kerberos PKINIT) to get TGT as target user. Tools: Certify.exe (find vulnerable templates, request certs), Certipy (Linux/macOS AD CS toolkit), PKINITtools (gettgtpkinit.py). Detection: Event ID 4886 (certificate request), 4887 (certificate issued) with SAN mismatch. Mitigation: Remove Enrollment Rights from low-priv groups, require Manager Approval, disable SAN in templates (Enrollee Supplies Subject = false), monitor for cert requests with SAN.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [certify-github](local://certify-github); [certipy-github](local://certipy-github); [ms-adcs-hardening](local://ms-adcs-hardening)

**ESC2 vulnerability: Certificate template with Any Purpose EKU (or no EKU) allows authentication as any user via Kerberos PKINIT**

ESC2 exploits templates with overly permissive EKUs. Conditions: (1) Template grants Enrollment Rights to low-priv users, (2) Template has Any Purpose EKU (2.5.29.37.0) OR no EKU defined (treated as any purpose), (3) No Manager Approval required. Any Purpose EKU means cert valid for ALL purposes including Client Authentication, Smart Card Logon, Code Signing, etc. Attack same as ESC1: request cert with target user SAN, use for PKINIT. Tools: Certify, Certipy. Detection: Same as ESC1 (Event 4886/4887 with SAN). Mitigation: Remove Any Purpose EKU, explicitly define required EKUs only, require Manager Approval, restrict Enrollment Rights.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-best-practices](local://adcs-best-practices); [certify-esc2](local://certify-esc2); [certipy-esc2](local://certipy-esc2)

**ESC3 vulnerability: Certificate Request Agent template allows requesting certificates on behalf of other users**

ESC3 targets Certificate Request Agent templates (OID 1.3.6.1.4.1.311.20.2.1). Conditions: (1) Template is Certificate Request Agent type, (2) Enrollment Rights granted to low-priv users, (3) No Manager Approval. Attack: (1) Request Certificate Request Agent cert, (2) Use cert to request additional certs ON BEHALF OF other users (including Domain Admins), (3) Specify target user in certificate request, (4) CA issues cert to target user. Tools: Certify (request agent cert, then request on behalf of), Certipy (esc3 module). Detection: Event ID 4886/4887 with Requester != Subject. Mitigation: Restrict Enrollment Rights on Request Agent templates, require Manager Approval, monitor for cross-user cert requests.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-monitoring](local://adcs-monitoring); [certify-esc3](local://certify-esc3); [certipy-esc3](local://certipy-esc3)

**ESC5 vulnerability: Low-priv users with ManageCA/ManageCertificates on CA can approve pending requests or enable ESC1/ESC2**

ESC5 targets CA (Certification Authority) object permissions. Conditions: (1) Low-priv user/group has ManageCA (FullControl on CA object) or ManageCertificates (Issue/Manage Certificates), (2) With ManageCA: enable ESC1/ESC2 on templates, disable Manager Approval, (3) With ManageCertificates: approve pending requests (including attacker's ESC1/ESC2 request). Attack: (1) Enumerate CA permissions, (2) If ManageCA: modify template/CA config to enable ESC1/ESC2, (3) If ManageCertificates: submit ESC1 request, approve own request, (4) Obtain cert with target user SAN. Tools: Certify, Certipy (esc5 module), pkiview.msc. Detection: Event ID 4886/4887 (cert issued), 4884/4885 (CA config changes). Mitigation: Restrict ManageCA/ManageCertificates to PKI admins only, audit CA permissions.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-audit](local://adcs-audit); [certify-esc5](local://certify-esc5); [certipy-esc5](local://certipy-esc5)

**ESC6 vulnerability: EDITF_ATTRIBUTESUBJECTALTNAME2 flag on CA allows requester to specify SAN in any certificate request**

ESC6 exploits the CA configuration flag EDITF_ATTRIBUTESUBJECTALTNAME2 (0x100000). Conditions: (1) CA has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled (allows requester to specify SAN), (2) Any template with Enrollment Rights for low-priv users (even without Client Auth EKU). Attack: (1) Request cert from any template with Enrollment Rights, (2) Include SAN of target user in request, (3) CA honors SAN due to EDITF flag, (4) Use cert for PKINIT if template has Client Auth EKU, or chain to ESC1/ESC2. Tools: Certipy (esc6 module checks flag), Certify, pkiview.msc. Detection: CA configuration audit, Event ID 4886/4887 with SAN. Mitigation: Disable EDITF_ATTRIBUTESUBJECTALTNAME2 on CA (certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2), enforce template-level SAN control.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [certify-esc6](local://certify-esc6); [certipy-esc6](local://certipy-esc6); [certutil-editflags](local://certutil-editflags)

**ESC8 vulnerability: NTLM relay to AD CS HTTP enrollment endpoints (CertSrv, AD CS Web Enrollment) for certificate theft**

ESC8 combines NTLM relay with AD CS web enrollment. Conditions: (1) AD CS Web Enrollment (CertSrv) or Certificate Enrollment Web Service (CES) enabled, (2) HTTP/HTTPS endpoints accessible, (3) NTLM authentication supported (no EPA/channel binding), (4) Attacker can coerce/relay auth to web enrollment. Attack: (1) Coerce victim (DC, admin) to authenticate to attacker via PetitPotam/PrinterBug, (2) Relay NTLM to AD CS web enrollment endpoint (/certsrv/ or /ces/), (3) Enroll certificate as victim user, (4) Use cert for PKINIT/domain access. Tools: Certipy (esc8 module with ntlmrelayx), PetitPotam, ntlmrelayx.py. Detection: Web enrollment logs, NTLM relay detection (Event 4624 type 3 from unusual source). Mitigation: Enable EPA on IIS for CertSrv/CES, require HTTPS, disable NTLM on web enrollment, use Kerberos only, network segmentation.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [certipy-esc8](local://certipy-esc8); [ms-web-enrollment-epa](local://ms-web-enrollment-epa); [ntlmrelay-web-enrollment](local://ntlmrelay-web-enrollment)

**ESC13 vulnerability: CA Web Enrollment (CertSrv) with NTLM and no EPA allows relay for certificate enrollment**

ESC13 is similar to ESC8 but specifically targets the CA Web Enrollment interface (/certsrv/). Conditions: (1) CertSrv (AD CS Web Enrollment) installed and accessible via HTTP/HTTPS, (2) NTLM authentication enabled (Negotiate/NTLM), (3) No Extended Protection for Authentication (EPA) on IIS, (4) Attacker can relay NTLM to /certsrv/. Attack: (1) Coerce victim auth via PetitPotam/PrinterBug, (2) Relay to /certsrv/certfnsh.asp or enrollment pages, (3) Complete enrollment as victim, (4) Obtain certificate for PKINIT. Tools: Certipy (esc13 module), ntlmrelayx.py, PetitPotam. Detection: IIS logs for /certsrv/, NTLM relay detection. Mitigation: Enable EPA on IIS for CertSrv, require Kerberos/Client Cert auth, disable NTLM, restrict network access to /certsrv/.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [certify-esc13](local://certify-esc13); [certipy-esc13](local://certipy-esc13); [iis-epa-certsrv](local://iis-epa-certsrv)

**ESC14 vulnerability: Certificate template comparison/confusion allows enrollment with unintended template settings**

ESC14 exploits template comparison logic in enrollment process. Conditions: (1) Multiple templates with similar names/OIDs, (2) Enrollment request processed against wrong template due to comparison bug, (3) Target template has weaker settings (Client Auth EKU, Enrollee Supplies Subject). Attack: (1) Craft enrollment request referencing template A, (2) CA processes against template B due to comparison confusion, (3) Cert issued with template B's weaker settings. Tools: Certipy (esc14 module), Certify. Detection: Template mismatch in enrollment logs. Mitigation: Unique template names/OIDs, audit template configurations, update AD CS to patched versions.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-patch-management](local://adcs-patch-management); [certify-esc14](local://certify-esc14); [certipy-esc14](local://certipy-esc14)

**ESC4 vulnerability: Low-priv users with Write/Owner/FullControl on certificate template can modify it to enable ESC1/ESC2**

ESC4 exploits excessive permissions on certificate template objects in AD. Conditions: (1) Low-priv user/group has WriteDacl, WriteOwner, or FullControl on template object, (2) Attacker modifies template to add Client Authentication EKU, enable Enrollee Supplies Subject, remove Manager Approval, (3) Template becomes ESC1/ESC2 vulnerable. Attack: (1) Enumerate template permissions (Certify, Certipy), (2) Modify template security descriptor, (3) Request cert from now-vulnerable template, (4) Revert template changes (optional). Tools: Certify (find/modify templates), Certipy (esc4 module), PowerShell (Set-DACL). Detection: Event ID 5136 (directory service changes) on template objects. Mitigation: Audit template permissions, remove Write/Owner from low-priv groups, enable AD object auditing.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [ad-object-auditing](local://ad-object-auditing); [ad-template-perms](local://ad-template-perms); [certify-esc4](local://certify-esc4)

**ESC7 vulnerability: Certificate template v1 with Enrollment Rights for low-priv users and no EKU restrictions (legacy template behavior)**

ESC7 targets legacy Version 1 certificate templates. Conditions: (1) Template is Version 1 (Schema Version 1), (2) Enrollment Rights granted to low-priv users, (3) V1 templates have no EKU restrictions by default (treated as Any Purpose), (4) No Manager Approval. V1 templates predate EKU enforcement and are inherently vulnerable if enrollable by low-priv users. Attack: Request cert from V1 template with target user SAN, use for PKINIT. Tools: Certify, Certipy (esc7 module). Detection: Template version enumeration, Event 4886/4887. Mitigation: Upgrade V1 templates to V2/V3, restrict Enrollment Rights, add explicit EKUs, require Manager Approval.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-template-upgrade](local://adcs-template-upgrade); [certify-esc7](local://certify-esc7); [certipy-esc7](local://certipy-esc7)

**ESC9 vulnerability: Certificate template lacks msPKI-Certificate-Name-Flag (Enrollee Supplies Subject) control allowing SAN injection**

ESC9 targets templates where the msPKI-Certificate-Name-Flag does NOT include ENROLLEE_SUPPLIES_SUBJECT (0x1). Conditions: (1) Template has Enrollment Rights for low-priv users, (2) Client Authentication EKU present, (3) msPKI-Certificate-Name-Flag missing ENROLLEE_SUPPLIES_SUBJECT bit, (4) CA has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled (ESC6). Without the flag, template doesn't explicitly control SAN; CA flag (ESC6) determines behavior. Attack: Combine with ESC6 - request cert with target SAN. Tools: Certipy (esc9 module), Certify. Detection: Template flag audit, CA flag audit. Mitigation: Set msPKI-Certificate-Name-Flag to include ENROLLEE_SUPPLIES_SUBJECT=0 (CA controls SAN), disable EDITF_ATTRIBUTESUBJECTALTNAME2 on CA.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [adcs-flag-audit](local://adcs-flag-audit); [certify-esc9](local://certify-esc9); [certipy-esc9](local://certipy-esc9)

**ESC10 vulnerability: Weak certificate mapping (StrongCertificateBindingEnforcement=0) allows certificate reuse across users**

ESC10 exploits weak certificate-to-account mapping in AD. Conditions: (1) Domain has StrongCertificateBindingEnforcement=0 (default in older domains), (2) Certificate issued to User A can authenticate as User B if cert Subject/SAN matches User B, (3) No strict 1:1 mapping between cert and account. Attack: (1) Obtain valid cert for User A (via ESC1-ESC9), (2) Use cert to authenticate as User B (Domain Admin) via PKINIT, (3) AD accepts cert because mapping not strictly enforced. Tools: Certipy (esc10 module), PKINITtools. Detection: PKINIT auth with cert Subject != account. Mitigation: Set StrongCertificateBindingEnforcement=1 (via AD schema update or registry), enforce 1:1 cert-to-account mapping, monitor PKINIT for Subject/account mismatch.

- *Disproof:* ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
- *Evidence:* high_confidence — [certipy-esc10](local://certipy-esc10); [ms-cert-mapping](local://ms-cert-mapping); [pkininit-cross-user](local://pkininit-cross-user)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
