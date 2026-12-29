<!-- GENERATED from db/wks.db — do not edit -->
# Active Directory Certificate Services Abuse

> surface: `ad` · CWE: CWE-295 · OWASP: —
> maturity: **researching** — 13 items, 13 supported, 0 FP rules, 0 chains

A certificate template that will issue an authenticating certificate to a low-privilege principal converts domain public key into a credential.

**Aliases:** ad cs, adcs, certificate template, certificate enrollment, cert template, esc1, esc4, esc6, enrollment agent

## Technique

- **ESC11 vulnerability: Certificate renewal with vulnerable template allows SAN modification during renewal for privilege escalation**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-renewal-monitoring> · <local://certify-esc11> · <local://certipy-esc11> · <local://specterops-esc11> · <local://tobyjackson-esc11>
- **ESC1 vulnerability: Certificate template with Enrollment Rights for low-privilege users and Client Authentication EKU enables domain escalation**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://certify-github> · <local://certipy-github> · <local://ms-adcs-hardening> · <local://pkinittools-github> · <local://specterops-esc1>
- **ESC2 vulnerability: Certificate template with Any Purpose EKU (or no EKU) allows authentication as any user via Kerberos PKINIT**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-best-practices> · <local://certify-esc2> · <local://certipy-esc2> · <local://ms-eku-guidance> · <local://specterops-esc2>
- **ESC3 vulnerability: Certificate Request Agent template allows requesting certificates on behalf of other users**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-monitoring> · <local://certify-esc3> · <local://certipy-esc3> · <local://ms-cert-request-agent> · <local://specterops-esc3>
- **ESC5 vulnerability: Low-priv users with ManageCA/ManageCertificates on CA can approve pending requests or enable ESC1/ESC2**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-audit> · <local://certify-esc5> · <local://certipy-esc5> · <local://ms-ca-permissions> · <local://specterops-esc5>
- **ESC6 vulnerability: EDITF_ATTRIBUTESUBJECTALTNAME2 flag on CA allows requester to specify SAN in any certificate request**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://certify-esc6> · <local://certipy-esc6> · <local://certutil-editflags> · <local://ms-editf-flags> · <local://specterops-esc6>
- **ESC8 vulnerability: NTLM relay to AD CS HTTP enrollment endpoints (CertSrv, AD CS Web Enrollment) for certificate theft**  
  `high_confidence` · score 0.8625 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://certipy-esc8> · <local://ms-web-enrollment-epa> · <local://ntlmrelay-web-enrollment> · <local://petitpotam-adcs> · <local://specterops-esc8>
- **ESC13 vulnerability: CA Web Enrollment (CertSrv) with NTLM and no EPA allows relay for certificate enrollment**  
  `high_confidence` · score 0.835 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://certify-esc13> · <local://certipy-esc13> · <local://iis-epa-certsrv> · <local://ms-certsrv-security> · <local://specterops-esc13>
- **ESC14 vulnerability: Certificate template comparison/confusion allows enrollment with unintended template settings**  
  `high_confidence` · score 0.8265 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-patch-management> · <local://certify-esc14> · <local://certipy-esc14> · <local://specterops-esc14> · <local://template-config-audit>
- **ESC4 vulnerability: Low-priv users with Write/Owner/FullControl on certificate template can modify it to enable ESC1/ESC2**  
  `high_confidence` · score 0.8265 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://ad-object-auditing> · <local://ad-template-perms> · <local://certify-esc4> · <local://certipy-esc4> · <local://specterops-esc4>
- **ESC7 vulnerability: Certificate template v1 with Enrollment Rights for low-priv users and no EKU restrictions (legacy template behavior)**  
  `high_confidence` · score 0.8265 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-template-upgrade> · <local://certify-esc7> · <local://certipy-esc7> · <local://ms-template-versions> · <local://specterops-esc7>
- **ESC9 vulnerability: Certificate template lacks msPKI-Certificate-Name-Flag (Enrollee Supplies Subject) control allowing SAN injection**  
  `high_confidence` · score 0.8265 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://adcs-flag-audit> · <local://certify-esc9> · <local://certipy-esc9> · <local://mspki-cert-name-flag> · <local://specterops-esc9>
- **ESC10 vulnerability: Weak certificate mapping (StrongCertificateBindingEnforcement=0) allows certificate reuse across users**  
  `high_confidence` · score 0.799 · disproved by: ESC templates hardened, strong mapping enforced, enrollment agent restricted, AD CS monitoring deployed
  sources: <local://certipy-esc10> · <local://ms-cert-mapping> · <local://pkininit-cross-user> · <local://specterops-esc10> · <local://strong-cert-binding>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
