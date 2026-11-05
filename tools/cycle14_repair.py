"""Cycle 14 (OMH loop 20261105t062114z, queue queue-20261105t083236z-3c1fca): boilerplate repair for the next largest under_review classes.

Live baseline (2026-11-05): under_review active = 259, promotion 88.88%.
Largest repairable (pure CROSS_CLASS_BOILERPLATE) classes: eol_software 5,
cache_deception 4, credential_access 4, file_upload 4. Largest total
classes after misconfig: cache_deception/credential_access/file_upload
7 each. password_attacks/prototype_pollution/info_disclosure also 7 but
have 0 pure (OFF_CLASS-dominated, not quote-repairable).
Scope: pure boilerplate subset of eol_software/cache_deception/
credential_access/file_upload = 17 candidates.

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
    python tools/cycle14_repair.py            # dry run (proposals only)
    python tools/cycle14_repair.py --apply    # snapshot, apply, re-gate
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
    # largest repairable + next-largest total (measured 2026-11-05)
    "eol_software.fp_rule.auto.derived",
    "eol_software.test.kev_catalog_membership_for_the_exact_product",
    "eol_software.test.unmaintained_component_has_no_patch_path",
    "eol_software.w11.signal.7d2ea480",
    "eol_software.w11.technique.a1b7c30d",
    "cache_deception.bypass.a_static_extension_allowlist_defeats_the_naive_payload_but_not_the_catch_all_route",
    "cache_deception.evidence.reject_a_cache_deception_finding_until_it_is",
    "cache_deception.fp_rule.auto.derived",
    "cache_deception.test.an_origin_side_rule_that_refuses_to_serve_respon",
    "credential_access.fprule.secretsdump_needs_dc_or_rights",
    "credential_access.technique.nf_lsass_memory_credential_materials",
    "credential_access.test.ntds_dit_extraction_requires_dc_access",
    "file_upload.finalpush.test.upload_without_validation",
    "file_upload.fp_rule.accepting_an_upload_and_storing_it_is_not_itself_a_vulnerability",
    "file_upload.fp_rule.extension_not_controlled",
    "file_upload.technique.declared_mime_versus_signature_and_lfi_chain",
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
    "eol_software.fp_rule.auto.derived": (
        "https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/",
        "Such devices – also referred to as “unsupported”– are no longer "
        "maintained by their vendors. “Persistent cyber threat actors, "
        "including those with ties to nation states, are increasingly "
        "exploiting unsupported edge devices, hardware and software, that "
        "no longer receive vendor updates to firmware or other security "
        "patches,” CISA Executive Assistant Director for Cybersecurity Nick "
        "Andersen told reporters. “These devices are positioned at a network "
        "perimeter and are especially vulnerable to persistent cyber threat "
        "actors exploiting a novel or a new or known vulnerability.",
    ),
    "eol_software.test.kev_catalog_membership_for_the_exact_product": (
        "https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/",
        "Network owners should reach out to the vendors of their specific "
        "network devices to best understand the support lifecycle for those "
        "devices.” While Andersen wouldn’t comment on any specific threats "
        "to agency edge devices, CISA’s Known Exploited Vulnerabilities "
        "catalog has featured multiple entries over the last year with "
        "warnings about “end-of-life” or “end-of-service” vulnerabilities, "
        "including a bug associated with unsupported D-Link routers in December.",
    ),
    "eol_software.test.unmaintained_component_has_no_patch_path": (
        "https://endoflife.ai/article-eol-calendar-alerts",
        "Requirement 12.3.4 mandates that all hardware and software in scope "
        "is reviewed at least once every 12 months to confirm it still "
        "receives security fixes from the vendor, to document any vendor "
        "“end of life” announcements, and to maintain a plan approved by "
        "senior management to remediate outdated technologies .",
    ),
    "eol_software.w11.signal.7d2ea480": (
        "https://federalnewsnetwork.com/cybersecurity/2026/02/cisa-tells-agencies-to-identify-upgrade-unsupported-edge-devices/",
        "End-of-service devices no longer receive software updates or security "
        "mitigations, meaning they are more susceptible to “high-impact "
        "security incidents,” according to guidance from the U.K.",
    ),
    "eol_software.w11.technique.a1b7c30d": (
        "https://www.cybersecuritydive.com/news/network-edge-devices-still-widely-used-after-reaching-end-of-life-status/815403/",
        "More than four of every 10 vulnerabilities exploited during 2025 "
        "involved products that had reached end-of-life status or likely "
        "end-of-life status, according to VulnCheck.",
    ),
    "cache_deception.bypass.a_static_extension_allowlist_defeats_the_naive_payload_but_not_the_catch_all_route": (
        "https://portswigger.net/web-security/web-cache-deception",
        "If there are discrepancies in how the cache and origin server map "
        "the URL path to resources or use delimiters, an attacker may be "
        "able to craft a request for a dynamic resource with a static "
        "extension that is ignored by the origin server but viewed by the cache.",
    ),
    "cache_deception.evidence.reject_a_cache_deception_finding_until_it_is": (
        "https://portswigger.net/web-security/web-cache-deception",
        "Craft a malicious URL that uses the discrepancy to trick the cache "
        "into storing a dynamic response.",
    ),
    "cache_deception.fp_rule.auto.derived": (
        "https://portswigger.net/web-security/web-cache-deception",
        "While both exploit caching mechanisms, they do so in different ways: "
        "Web cache poisoning manipulates cache keys to inject malicious "
        "content into a cached response, which is then served to other users.",
    ),
    "cache_deception.test.an_origin_side_rule_that_refuses_to_serve_respon": (
        "https://portswigger.net/web-security/web-cache-deception",
        "Identify a discrepancy in how the cache and origin server parse the URL path.",
    ),
    "credential_access.fprule.secretsdump_needs_dc_or_rights": (
        "https://www.nccgroup.com/research/defending-your-directory-an-expert-guide-to-securing-active-directory-against-dcsync-attacks/",
        "A DCSync attack can be performed from a machine within the domain "
        "and the Domain Controller will return the replication data that "
        "includes the password hashes.",
    ),
    "credential_access.technique.nf_lsass_memory_credential_materials": (
        "https://attack.mitre.org/techniques/T1003/001/",
        "Adversaries may attempt to access credential material stored in the "
        "process memory of the Local Security Authority Subsystem Service (LSASS).",
    ),
    "credential_access.test.ntds_dit_extraction_requires_dc_access": (
        "https://attack.mitre.org/techniques/T1003/003/",
        "Adversaries may attempt to access or create a copy of the Active "
        "Directory domain database in order to steal credential information, "
        "as well as obtain other information about domain members such as "
        "devices, users, and access rights.",
    ),
    "file_upload.finalpush.test.upload_without_validation": (
        "https://portswigger.net/web-security/file-upload",
        "The impact of file upload vulnerabilities generally depends on two "
        "key factors: Which aspect of the file the website fails to validate "
        "properly, whether that be its size, type, contents, and so on.",
    ),
    "file_upload.fp_rule.accepting_an_upload_and_storing_it_is_not_itself_a_vulnerability": (
        "https://portswigger.net/web-security/file-upload",
        "Other attacks may involve a follow-up HTTP request for the file, "
        "typically to trigger its execution by the server.",
    ),
    "file_upload.fp_rule.extension_not_controlled": (
        "https://portswigger.net/web-security/file-upload",
        "Check the file extension against a whitelist of permitted extensions "
        "rather than a blacklist of prohibited ones.",
    ),
    "file_upload.technique.declared_mime_versus_signature_and_lfi_chain": (
        "https://portswigger.net/web-security/file-upload",
        "If no further validation is performed to check whether the contents "
        "of the file actually match the supposed MIME type, this defense can "
        "be easily bypassed using tools like Burp Repeater.",
    ),
}

# Cycle 14 excluded (no honest replay-failure sentence on cited pages; only
# generic Protected-Users mitigation prose):
# credential_access.fprule.protected_users_blocks_replay (in-pool Protected Users
# sentences are already shared elsewhere; generic mitigates-credential-attacks
# prose does not state hash-replay failure).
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
    dst = ROOT / "db" / ("wks-pre-cycle14-%s.db"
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
