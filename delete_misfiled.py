"""Delete the 16 MISFILED under_review items (OFF_CLASS_TOPIC confirmed by relevance.assess)."""
from __future__ import annotations

from wks import store

MISFILED = [
    "ad_acl_abuse.fp_rule.bloodhound-edge-is-capability-not-exploitation",
    "cache_deception.webimprove2026.cd_1_wildcard_cache_deception_via_encode",
    "deser.4",
    "exposed_services.technique.control_cve_2019_11043",
    "exposed_services.technique.tentacle_cve_2020_7247",
    "exposed_services.technique.time_cve_2019_12384",
    "graphql.signal.node_global_ids",
    "host_header.auto.06",
    "idor.webimprove2026.cross_tenant_cache_key_confusion_2024_20",
    "info_disclosure.impact.exposed_ot_protocol_reach_to_disruption",
    "open_redirect.evidence.a_server_must_generate_a_content_length_fiel",
    "path_traversal.webimprove2026.8_2_attacker_controlled_metadata_fields_",
    "race.fp.verify_concurrency_reached_origin",
    "supply_chain.evidence.a_cve_recorded_against_a_third_party_library",
    "supply_chain.test.artifact_carries_a_live_credential_requires_the_secret_to_work_from_inside_the_published_artifact",
    "xxe.auto.t.165a1687",
]


def delete_item(con, item_key: str) -> None:
    row = con.execute("SELECT id FROM item WHERE item_key=?", (item_key,)).fetchone()
    if not row:
        print(f"  (not found) {item_key}")
        return
    item_id = int(row["id"])
    # Child tables reference item via ON DELETE CASCADE, but FK enforcement is
    # on, so delete children explicitly to be safe across connection settings.
    for table in ("item_source", "quality", "dedup_fingerprint", "item_group", "chain_step", "evidence"):
        con.execute(f"DELETE FROM {table} WHERE item_id=?", (item_id,))
    con.execute("DELETE FROM conflict WHERE item_a=? OR item_b=?", (item_id, item_id))
    con.execute("DELETE FROM item WHERE id=?", (item_id,))
    print(f"  DELETED {item_key} (id={item_id})")


def main():
    con = store.open_db(unrestricted=True)
    print(f"=== Deleting {len(MISFILED)} MISFILED items ===")
    for key in MISFILED:
        delete_item(con, key)
    con.commit()
    con.close()
    print("\nDone.")


if __name__ == "__main__":
    main()
