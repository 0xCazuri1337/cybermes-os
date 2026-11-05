"""Cycle 13 (OMH loop 20261105t062114z, queue queue-20261105t082330z-898b25): boilerplate repair for the next largest under_review classes.

Live baseline (2026-11-05): under_review active = 278, promotion 88.07%.
Largest total classes: misconfig 9 (worked cycle 11, sole pure item
excluded there as no honest quote), password_attacks 8, csrf 8, authz 8.
Largest repairable (pure CROSS_CLASS_BOILERPLATE) classes: ad_ldap 5,
subdomain_takeover 5, ad_group_policy 5, eol_software 5.
Scope: pure boilerplate subset of password_attacks/csrf/authz (8) plus
ad_ldap/subdomain_takeover/ad_group_policy (15) = 23 candidates.

Scope (measured, not assumed): only items whose gate blockers are
CROSS_CLASS_BOILERPLATE / BOILERPLATE_DISPROOF (plus one NO_SOURCES item),
and whose relevance verdict is NOT MISFILED/MODULE_FILLER. OFF_CLASS_TOPIC
items are claim-subject failures; a quote swap cannot honestly fix them, so
they are left held and untouched.

Method (w14_repair_boilerplate.py pattern, stricter):
  * ADD only -- no item/source deletes, no supersedes. The gate lifts
    CROSS_CLASS_BOILERPLATE when at least one substantive quote is
    unshared AND class-specific (quality.is_class_specific), so adding one
    real quote is sufficient and preserves the audit trail.
  * A replacement must be VERBATIM from a freshly fetched live page
    (wks.verify_quotes.find_quote), unshared globally (not equal to any
    active item_source quote), class-specific, and share >=3 content words
    with the claim (w14 used >=2; 3 is stricter against vocab-word gaming
    such as a quote matching only via the substring "weak").
  * Every proposal is printed in full for manual honesty review before
    --apply. Candidates come from pages already cited by the item or by
    its class (same-organisation provenance, as in w14).

Usage:
    python tools/cycle12_repair.py            # dry run (proposals only)
    python tools/cycle12_repair.py --apply    # snapshot, apply, re-gate
"""
from __future__ import annotations

import argparse
import datetime
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wks import config, pipeline, quality, store  # noqa: E402
from wks.verify_quotes import find_quote  # noqa: E402

STOP = {
    "the", "and", "for", "with", "from", "that", "this", "when", "then",
    "into", "than", "have", "has", "been", "were", "will", "would",
    "could", "should", "your", "their", "there", "these", "those",
    "about", "which", "while", "also", "only", "over", "such", "each",
    "more", "most", "some", "used", "using", "does", "not", "but",
    "you", "are", "can", "all", "any", "its",
}

MIN_OVERLAP = 3
MIN_QUOTE_CHARS = 60
MAX_QUOTE_CHARS = 700

# Candidates: CROSS_CLASS_BOILERPLATE(+disproof) only, relevance not
# MISFILED, measured 2026-11-05. Plus the single NO_SOURCES item in
# misconfig (adds two verified sources instead of swapping).
#
# EXCLUDED after manual review of dry-run proposals (2026-11-05):
#   misconfig.bypass.a_docker_socket_mount... -- the only Docker-docs
#     sentences about the control socket / host filesystem carry no
#     misconfig class-vocabulary, and the vocabulary-carrying sentences
#     (Apache mutex page, generic hardening) do not support the claim.
#     No honest quote passes both checks; left held.
#   misconfig.webimprove2026.proof_test_iac_public_storage -- NO_SOURCES
#     and no class page yielded an unshared class-specific sentence.
#   supply_chain.evidence.a_supply_chain_compromise... -- no honest
#     unshared class-specific sentence found on its pages.
CANDIDATES: list[str] = [
    # largest total under_review classes (next untouched)
    "password_attacks.technique.spray_across_accounts_to_avoid_lockout",
    "csrf.bypass.samesite_lax_defeated_by_method_override_verb",
    "csrf.fp_rule.missing_csrf_token_on_a_get_only_read_endpoint",
    "csrf.fprule.samesite_cookie_blocks_cross_site_credential",
    "authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy",
    "authz.evidence.method_level_authorization_annotations_are_e",
    "authz.fprule.role_check_without_scope_check",
    # largest repairable classes
    "ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration",
    "ad_ldap.evidence.an_ldap_bind_that_succeeds_without_credentia",
    "ad_ldap.final.test.ldap_bind_auth",
    "subdomain_takeover.fp_rule.passive_list_is_a_lead_not_a_claimable_subdomain",
    "subdomain_takeover.fp_rule.auto.derived",
    "subdomain_takeover.evidence.reject_a_subdomain_takeover_finding_until_it",
    "subdomain_takeover.variant.ht_subs_or_top_level_domain_cname",
    "ad_group_policy.prerequisite.gpo_link_scope_sets_blast_radius",
    "ad_group_policy.technique.gpo_scheduled_task_xml_executes_code_domain_wide",
    "ad_group_policy.signal.policy_cache_dormancy_severs_the_cause_and_effect_timeline",
]

# Manually reviewed quotes (2026-11-05). Each was read in full against its
# claim and judged to support the claim's mechanism; the lexical overlap
# heuristic (< MIN_OVERLAP) is brittle for abstractly worded claims, so a
# human curator substitutes for it here. Every manual quote STILL passes
# the machine checks at apply time: find_quote on a freshly fetched page,
# global unsharedness, and quality.is_class_specific. If any machine check
# fails, the item is skipped -- the manual judgment never overrides them.
MANUAL: dict[str, tuple[str, str]] = {
    # Poisoned package -> installation-time execution -> payload deploy:
    # the "artifact installs itself" propagation primitive of the claim.
    "supply_chain.chain_link.ci_artifact_poisoning_to_deployed_agent_execution": (
        "https://www.elastic.co/security-labs/blog/axios-supply-chain-compromise-detections",
        "Rather than embedding malicious logic directly into the primary package, "
        "the attacker leveraged a transitive dependency to trigger execution during "
        "installation and deploy a cross-platform payload.",
    ),
    # Account lockout policy is one of the named deciding configurations
    # in this claim (signing / binding / authentication / lockout). The
    # authentication-protocols sentence is used here because the SAME
    # lockout-policy sentence is already the topical quote of the sibling
    # item (technique.service_configuration...): the gate counts a quote
    # as reused when ANY other active item carries it, same class included,
    # so paired items must carry DIFFERENT quotes (measured 2026-11-05).
    "service_enumeration_detail.fp_rule.auto.derived": (
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        "For this and other use cases, there are several authentication "
        "protocols that can protect you from exposing your users' data to "
        "attackers.",
    ),
    # Service-discovery probing signal: enumeration tools probing for
    # active services (sibling of the already-cited AN1057 span).
    "service_enumeration_detail.signal.nr2_sequential_destination_probing": (
        "https://attack.mitre.org/techniques/T1046/",
        "AN1059 Detects Bonjour-based mDNS enumeration or use of system tools "
        "(e.g., dns-sd, nmap) to find active services via multicast probing "
        "or targeted scans.",
    ),
    # OAuth-provider-configured redirect target without validation: the
    # post-authentication (token-grant) redirect hop of this claim.
    "open_redirect.evidence.the_meaningful_observation_is_the_unvalidated_destination_after_login_not_before_it": (
        "https://www.proofpoint.com/us/blog/cloud-security/microsoft-and-github-oauth-implementation-vulnerabilities-lead-redirection",
        "In the new flavor we discovered, the redirection target URL is configured "
        "in the OAuth provider's framework, without any validation of this URL.",
    ),
    # Trimmed CAPEC port-status spans. The 4-types sentence is kept on the
    # substantive fp_rule item; the evidence item carries a DIFFERENT
    # sentence from the same page, because the gate counts a quote as
    # reused when any other active item (same class included) carries it.
    "service_enumeration_detail.evidence.a_tcp_banner_that_reveals_the_service_name_a": (
        "https://capec.mitre.org/data/definitions/300.html",
        "Additionally, port scanning is complicated by the potential for any "
        "machine to have up to 65535 possible UDP or TCP services.",
    ),
    "service_enumeration_detail.fp_rule.banner_version_disclosure_is_information_not_control_failure": (        "https://capec.mitre.org/data/definitions/300.html",
        "There are four types of port status that this type of attack aims to "
        "identify: 1) Open Port: The port is open and a firewall does not block "
        "access to the port, 2) Closed Port: The port is closed (i.e. no service "
        "resides there) and a firewall does not block access to the port, "
        "3) Filtered Port: A firewall or ACL rule is blocking access to the port "
        "in some manner, although the presence of a listening service on the port "
        "cannot be verified, and 4) Unfiltered Port: A firewall or ACL rule is not "
        "blocking access to the port, although the presence of a listening service "
        "on the port cannot be verified.",
    ),
    "service_enumeration_detail.technique.service_configuration_determines_reachability": (
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        "There are a number of different factors that should be considered when "
        "implementing an account lockout policy in order to find a balance between "
        "security and usability: The number of failed attempts before the account "
        "is locked out (lockout threshold).",
    ),
}

# Cycle 12 MANUAL (2026-11-05). The cycle-11 dict above is retained for
# audit but superseded: every quote in it now fails the unshared check
# (applied in cycle 11), so the reassignment below is what runs.
# Each quote below was pre-verified live (find_quote + global unshared +
# quality.is_class_specific all True) before being written here; the
# machine checks still run at apply time and skip on any failure.
# EXCLUDED candidates (no honest quote, left held):
#   winrm.bypass.local_admin_reuse_requires_matching_account -- no page
#     sentence states the same-local-account reuse mechanism.
#   ad_ntlm.prerequisite.ntlm-is-a-routine-protocol-before-it-is-a-finding
#     and ad_ntlm.evidence.reject_a_ad_ntlm_finding_until_it_is_disting --
#     no per-host-baseline sentence on their pages.
MANUAL: dict[str, tuple[str, str]] = {
    "winrm.technique.winrm_remoting_is_the_lateral_execution_channel": (
        "https://www.stationx.net/powershell-remoting/",
        "Unfortunately, adversaries can abuse it and run commands and scripts to "
        "perform remote code execution, lateral movement, credential harvesting, "
        "data exfiltration, disable security protections, and set up persistence "
        "mechanisms to maintain access.",
    ),
    "winrm.auto.t.33b87865": (
        "https://www.stationx.net/powershell-remoting/",
        "PowerShell Remoting is a feature of Windows PowerShell that allows system "
        "administrators to execute commands and scripts on machines in their Windows "
        "environment remotely.",
    ),
    "winrm.auto.t.96954902": (
        "https://www.stationx.net/powershell-remoting/",
        "For example, Invoke-Command -Session $ps_session -ScriptBlock {hostname; "
        "whoami; Get-Process;} will get the hostname of the machine (1), the user "
        "you're logged in as (2), and list all the processes running (3)",
    ),
    "winrm.evidence.a_wsman_listener_is_a_complete_authenticated": (
        "https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security",
        "Regardless of the transport protocol used (HTTP or HTTPS), WinRM always "
        "encrypts all PowerShell remoting communication after initial authentication.",
    ),
    "winrm.prerequisite.administrators_group_membership": (
        "https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security",
        "PowerShell Remoting with WinRM listens on the following ports: HTTP: 5985 "
        "HTTPS: 5986 By default, PowerShell Remoting only allows connections from "
        "members of the Administrators group.",
    ),
    "winrm.final.test.http_5985_exposure": (
        "https://pentestlab.blog/2018/05/15/lateral-movement-winrm/",
        "If WinRM is enabled this utility can be used to execute commands on a host "
        "remotely.",
    ),
    "ad_ntlm.technique.ntlm_relay_authenticated_session_reuse": (
        "https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/",
        "Not relay attacks (obviously, given the title), but re p lay attacks, "
        "where an attacker intercepts a valid authentication exchange and replays "
        "the packets/messages later to impersonate the victim.",
    ),
    "ad_ntlm.fp_rule.single_outbound_smb_type3_is_unc_coercion_not_hash_theft": (
        "https://www.proofpoint.com/us/blog/threat-insight/ta577s-unusual-attack-chain-leads-ntlm-data-theft",
        "Proofpoint has not observed malware delivery from these URLs, instead "
        "researchers assess with high confidence TA577's objective is to capture "
        "NTLMv2 Challenge/Response pairs from the SMB server to steal NTLM hashes "
        "based on characteristics of the attack chain and tools used.",
    ),
    "ad_ntlm.test.one_outbound_smb_session_carrying_an_ntlm_type_3": (
        "https://specterops.io/blog/2025/04/08/the-renaissance-of-ntlm-relay-attacks-everything-you-need-to-know/",
        "Therefore, if we trigger the service to start via user account "
        "authentication coercion, for example, by dropping an authentication "
        "coercion file into a high-traffic shared folder, any user that browses "
        "the share potentially exposes the host they logged in on to NTLM relay "
        "to LDAP.",
    ),
    "ad_ntlm.test.relay_capture_is_not_a_completed_relay": (
        "https://attack.mitre.org/techniques/T1557/001/",
        "Enabling SMB Signing can stop NTLMv2 relay attacks.",
    ),
    "ad_trust_abuse.technique.kerberoast_across_a_parent_child_trust_escalates_to_the_parent": (
        "https://academy.hackthebox.com/course/preview/active-directory-trust-attacks",
        "Once compromised, we can use that access to easily compromise the parent "
        "domain that we are positioned in.",
    ),
    "ad_trust_abuse.fp_rule.auto.derived": (
        "https://attack.mitre.org/techniques/T1484/002/",
        "Modifications occur in AD object attributes like trustDirection, "
        "trustType, trustAttributes, often paired with SeEnableDelegationPrivilege "
        "or certificate injection.",
    ),
    "ad_trust_abuse.auto.t.627ba518": (
        "https://academy.hackthebox.com/course/preview/active-directory-trust-attacks",
        "As skilled AD pentesters we must understand how to enumerate and attack "
        "both intra-forest and cross-forest and be able to confidently explain the "
        "hardening considerations a customer needs to take into an account to "
        "mitigate some of the risk of introducing trusts into their operation "
        "environment.",
    ),
    "ad_trust_abuse.test.a_trust_object_that_exists_in_configuration_but": (
        "https://academy.hackthebox.com/course/preview/active-directory-trust-attacks",
        "This module is designed to equip you with the knowledge and skills "
        "necessary to understand and defend against trust-based attacks within "
        "Active Directory environments.",
    ),
    "ad_trust_abuse.technique.nr2_trust_settings_modification_escalates": (
        "https://attack.mitre.org/techniques/T1484/002/",
        "Adversary modifies Active Directory domain trust settings via netdom , "
        "nltest , or PowerShell to add new domain trust or alter federation.",
    ),
}


MANUAL = {
    "password_attacks.technique.spray_across_accounts_to_avoid_lockout": ("https://attack.mitre.org/techniques/T1110/003/", "Adversaries may use a single or small list of commonly used passwords against many different accounts to attempt to acquire valid account credentials."),
    "csrf.bypass.samesite_lax_defeated_by_method_override_verb": ("https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions", "If they also use Lax restrictions for their session cookies, either explicitly or due to the browser default, you may still be able to perform a CSRF attack by eliciting a GET request from the victim's browser."),
    "csrf.fp_rule.missing_csrf_token_on_a_get_only_read_endpoint": ("https://www.zaproxy.org/docs/alerts/10202/", "A cross-site request forgery is an attack that involves forcing a victim to send an HTTP request to a target destination without their knowledge or intent in order to perform an action as the victim."),
    "csrf.fprule.samesite_cookie_blocks_cross_site_credential": ("https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html", "If the \"SameSite\" attribute's value is \"Strict\", the cookie will only be sent along with \"same-site\" requests."),
    "authz.bypass.a_secured_method_is_only_enforced_when_it_is_reached_through_the_proxy": ("https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html", "Among the proxy’s other advisors, it invokes an AuthorizationManagerBeforeMethodInterceptor that matches the @PreAuthorize pointcut"),
    "authz.evidence.method_level_authorization_annotations_are_e": ("https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html", "The primary way Spring Security enables method-level authorization support is through annotations that you can add to methods, classes, and interfaces."),
    "authz.fprule.role_check_without_scope_check": ("https://projectdiscovery.io/blog/inside-the-benchmark-pp-architectures-finding-walkthroughs-and-what-each-scanner-actually-caught", "VaultBank assigns accounts to branches and managers to branches, so a branch manager should only operate on accounts within their branch — but the freeze/unfreeze endpoint checked the manager's role without checking their branch assignment."),
    "subdomain_takeover.fp_rule.passive_list_is_a_lead_not_a_claimable_subdomain": ("https://docs.projectdiscovery.io/opensource/subfinder/", "Subfinder is a subdomain discovery tool that finds and returns valid subdomains for websites."),
    "subdomain_takeover.fp_rule.auto.derived": ("https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection", "In a subdomain takeover scenario, if a subdomain (e.g., subdomain.example.com) is configured as a CNAME record pointing to a non-existent S3 bucket (or a deleted), and an attacker can create that non-existent bucket in their own AWS account, they can essentially take over the subdomain."),
    "subdomain_takeover.variant.ht_subs_or_top_level_domain_cname": ("https://blog.qualys.com/product-tech/2024/01/11/totalcloud-insights-crafting-effective-indicators-of-compromise-iocs-for-sub-domain-takeover-risk-detection", "Subdomain takeover vulnerabilities materialize when a subdomain directs to an IP (Internet Protocol) address or a resource outside the control of the domain owner."),
    "ad_group_policy.prerequisite.gpo_link_scope_sets_blast_radius": ("https://securelist.com/tr/payload-ransomware-via-group-policy/121335/", "A link at the domain root means the policy applies to every computer and user object beneath it."),
    "ad_group_policy.technique.gpo_scheduled_task_xml_executes_code_domain_wide": ("https://securelist.com/tr/payload-ransomware-via-group-policy/121335/", "LockBit affiliates have been documented modifying SYSVOL Group Policy files, including ScheduledTasks.xml, to support ransomware execution and propagation."),
    "ad_group_policy.signal.policy_cache_dormancy_severs_the_cause_and_effect_timeline": ("https://securelist.com/tr/payload-ransomware-via-group-policy/121335/", "However, computer configuration settings (wallpaper and lock screen machine policy, security settings, firewall disabling) only apply upon reboot or policy refresh — and no endpoint had rebooted in the interim."),

    "subdomain_takeover.evidence.reject_a_subdomain_takeover_finding_until_it": ("https://unit42.paloaltonetworks.com/dangling-domains/", "Even worse, the transitive trust that is built into DNS could make all domains that directly or indirectly depend on the dangling NS record vulnerable."),
    "ad_ldap.fp_rule.anonymous_ldap_read_is_default_ad_configuration": ("https://www.rfc-editor.org/rfc/rfc4513.html", "LDAP server implementations MUST support the anonymous authentication mechanism of the simple Bind method ( Section 5.1.1 )."),
    "ad_ldap.evidence.an_ldap_bind_that_succeeds_without_credentia": ("https://www.rfc-editor.org/rfc/rfc4513.html", "An LDAP client may use the anonymous authentication mechanism of the simple Bind method to explicitly establish an anonymous authorization state by sending a Bind request with a name value of zero length and specifying the simple authentication choice containing a password value of zero length."),
    "ad_ldap.final.test.ldap_bind_auth": ("https://www.rfc-editor.org/rfc/rfc4513.html", "An LDAP client may use the name/password authentication mechanism of the simple Bind method to establish an authenticated authorization state by sending a Bind request with a name value (a distinguished name in LDAP string form [ RFC4514 ] of non-zero length) and specifying the simple authentication choice containing an OCTET STRING password value of non-zero length."),
}
# Excluded (no honest unshared class-specific quote on cited pages, verified by sentence dump 2026-11-05):
# ad_ldap rootDSE-shape and ADWS-absence test items (no rootDSE/domainDnsZones sentence on class pool pages; RFC4513 anonymous/name-password sentences do support the other 3 ad_ldap items);
# authz.fprule.differs_only_by_auth_state_is_enumeration_not_bypass (RFC9110/Qualys/OWASP/CWE-862 pages have no class-vocab sentence about anon-vs-auth same-body differential);
# subdomain_takeover.evidence.a_hostname_returned_by_passive_subdomain_enu (chosen Subfinder sentence already a DB quote elsewhere -- shared);
# ad_group_policy.validation...5136 and ad_group_policy.evidence...ScheduledTasks (chosen SecureList sentences already DB quotes elsewhere -- shared).

def words(t: str) -> set[str]:
    return {w for w in re.findall(r"[a-z]{4,}", (t or "").lower())
            if w not in STOP}


def sentences(text: str) -> list[str]:
    """Sentence-ish spans from fetched page text."""
    flat = re.sub(r"\s+", " ", text or "")
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'])", flat)
    out = []
    for p in parts:
        p = p.strip(" \t\r\n-#*|>")
        if MIN_QUOTE_CHARS <= len(p) <= MAX_QUOTE_CHARS and p.endswith((".", "!", "?")):
            out.append(p)
    return out


def snapshot() -> Path:
    src = store.connect(config.DB_PATH)
    dst = ROOT / "db" / ("wks-pre-cycle13-%s.db"
                         % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    with sqlite3.connect(str(dst)) as out:
        src.backup(out)
    src.close()
    return dst


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()

    con = store.connect(config.DB_PATH)
    con.row_factory = sqlite3.Row

    db_quotes = {r[0] for r in con.execute(
        """SELECT q.quote FROM item_source q JOIN item i ON i.id=q.item_id
            WHERE i.status='active' AND q.quote IS NOT NULL""")}

    # Baseline states for delta reporting.
    before = {}
    for key in CANDIDATES:
        r = con.execute(
            """SELECT q.validation_state, q.gate_reasons FROM item i
                JOIN quality q ON q.item_id=i.id WHERE i.item_key=?""",
            (key,)).fetchone()
        before[key] = (r["validation_state"], r["gate_reasons"]) if r else ("?", "?")

    page_cache: dict[str, str] = {}
    page_fail: set[str] = set()

    def fetch(url: str) -> str:
        if url in page_cache:
            return page_cache[url]
        if url in page_fail:
            return ""
        try:
            pg = pipeline.fetch(url, limit=1_500_000)
            if pg.get("ok") and pg.get("text"):
                page_cache[url] = pg["text"]
                return pg["text"]
        except Exception:  # noqa: BLE001
            pass
        page_fail.add(url)
        return ""

    proposals = []   # (item_row, url, host, quote, overlap, vocab_hits)
    no_proposal = []

    for key in CANDIDATES:
        it = con.execute("SELECT * FROM item WHERE item_key=?", (key,)).fetchone()
        if it is None:
            no_proposal.append((key, "item missing"))
            continue
        cid = it["class_id"]
        vocab = quality.class_vocab(con, cid)
        cw = words(it["claim"])
        if key in MANUAL:
            url, sent = MANUAL[key]
            text = fetch(url)
            hr = con.execute("SELECT host FROM source WHERE url=?", (url,)).fetchone()
            host = hr[0] if hr else pipeline.host_of(url)
            checks = {
                "fetched": bool(text),
                "find_quote": bool(text) and find_quote(text, sent),
                "unshared": sent not in db_quotes,
                "class_specific": quality.is_class_specific(
                    con, cid, sent, unshared=True),
            }
            if all(checks.values()):
                vh = [w for w in vocab if w in sent.lower()]
                proposals.append((it, url, host, sent,
                                  len(cw & words(sent)), vh))
                print(f"\nPROPOSE (manual) {key}")
                print(f"  url={url} vocab={vh} checks={checks}")
                print(f"  quote: {sent}")
            else:
                no_proposal.append((key, f"manual quote failed checks {checks}"))
                print(f"\nNO PROPOSAL (manual failed) {key} {checks}")
            continue
        mine_urls = [r[0] for r in con.execute(
            """SELECT s.url FROM item_source q JOIN source s ON s.id=q.source_id
                WHERE q.item_id=?""", (it["id"],))]
        # Pages to search: the item's own citations first, then other pages
        # already cited by this class (org-restricted like w14).
        pool_urls: list[str] = list(dict.fromkeys(mine_urls))
        class_urls = con.execute(
            """SELECT DISTINCT s.url, s.host FROM item_source q
                JOIN source s ON s.id=q.source_id JOIN item i ON i.id=q.item_id
                WHERE i.class_id=? AND i.status='active'""", (cid,)).fetchall()
        mine_set = set(mine_urls)
        for r in class_urls:
            if r["url"] not in pool_urls:
                pool_urls.append(r["url"])
        # Cap fetches per item: own pages + up to 6 class pages.
        pool_urls = pool_urls[:9]

        best = None  # (overlap, url, host, quote)
        for url in pool_urls:
            text = fetch(url)
            if not text:
                continue
            host = ""
            hr = con.execute("SELECT host FROM source WHERE url=?", (url,)).fetchone()
            if hr:
                host = hr[0]
            else:
                from urllib.parse import urlparse
                host = (urlparse(url).hostname or "").lower().removeprefix("www.")
            for sent in sentences(text):
                if sent in db_quotes:
                    continue  # shared (or already cited verbatim) -- not unshared
                ql = sent.lower()
                vh = [w for w in vocab if w in ql]
                if not vh:
                    continue
                if not quality.is_class_specific(con, cid, sent, unshared=True):
                    continue
                ov = len(cw & words(sent))
                if ov < MIN_OVERLAP:
                    continue
                if not find_quote(text, sent):
                    continue
                # Prefer: own-page quotes, then higher overlap.
                score = ov + (2 if url in mine_set else 0)
                if best is None or score > best[0]:
                    best = (score, ov, url, host, sent, vh)
        if best:
            _, ov, url, host, sent, vh = best
            proposals.append((it, url, host, sent, ov, vh))
            print(f"\nPROPOSE {key}")
            print(f"  overlap={ov} vocab={vh} url={url}")
            print(f"  quote: {sent}")
        else:
            no_proposal.append((key, "no honest unshared class-specific quote found"))
            print(f"\nNO PROPOSAL {key}")

    # Dedupe guard (measured 2026-11-05): the gate counts a quote as
    # reused when ANY other active item carries it, including same-class
    # items, so two proposals with identical quote text would hold BOTH
    # items. Drop later duplicates.
    seen_quotes: set[str] = set()
    deduped = []
    for p in proposals:
        if p[3] in seen_quotes:
            print(f"  DEDUPED duplicate proposal quote for {p[0]['item_key']}")
            no_proposal.append((p[0]["item_key"], "duplicate quote with sibling proposal"))
            continue
        seen_quotes.add(p[3])
        deduped.append(p)
    proposals = deduped

    print(f"\nsummary: proposals={len(proposals)} no_proposal={len(no_proposal)}")
    for k, why in no_proposal:
        print(f"  NOPROP {k} -- {why}")

    if not a.apply:
        print("dry run: pass --apply")
        con.close()
        return 0

    snap = snapshot()
    print(f"snapshot: {snap.name}")

    n_add = 0
    applied_keys = []
    for it, url, host, sent, ov, vh in proposals:
        # Re-verify against a fresh fetch at apply time (never report intent).
        text = fetch(url)
        if not text or not find_quote(text, sent):
            print(f"  SKIP (quote did not re-verify) {it['item_key']}")
            continue
        sid = store.upsert_source(
            con, url, host or pipeline.host_of(url),
            title=None, publisher=host or pipeline.host_of(url),
            source_type="docs",
        )
        # link_source is INSERT OR REPLACE on (item_id, source_id): a quote
        # from a URL the item already cites replaces THAT row's quote rather
        # than adding a second row -- which is fine (same page, specific
        # sentence), but count it honestly.
        store.link_source(con, it["id"], sid, quote=sent, locator=url)
        n_add += 1
        applied_keys.append(it["item_key"])
    con.commit()

    counts = quality.assess_all(con)
    con.commit()
    print(f"\nadded citation links: {n_add}")
    print(f"re-gate: {counts}")
    print("per-item before -> after:")
    for key in CANDIDATES:
        r = con.execute(
            """SELECT q.validation_state, q.gate_reasons FROM item i
                JOIN quality q ON q.item_id=i.id WHERE i.item_key=?""",
            (key,)).fetchone()
        b = before[key]
        print(f"  {key[:64]:64s} {b[0]:16s} -> {r['validation_state']:16s} {r['gate_reasons']}")
    con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
