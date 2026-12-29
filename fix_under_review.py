"""Fix under_review items in db/v3_wks.db.

Phase 1: delete items that cannot be promoted:
- LEAD_ONLY (claims = "Public writeup evidence for ...", no mechanism)
- CVE template-claim items (template-generated, not evidence)
"""
from __future__ import annotations

from pathlib import Path

from wks import store

LEAD_ONLY = [
    "authz.lead.bbd_bobdahacker.com",
    "exposed_services.lead.bbd_silentsignal.eu",
    "mass_assign.lead.bbd_varonis.com",
    "misconfig.lead.bbd_brutecat.com",
    "smuggling.lead.bbd_ctbb.show",
    "supply_chain.lead.bbd_flatt.tech",
    "xss.lead.bbd_jorianwoltjer.com",
    "xss.lead.bbd_zere.es",
]

CVE_TEMPLATE = [
    "exposed_services.technique.remote_cve_2019_18988",
    "exposed_services.technique.openkeys_cve_2019_19520",
    "exposed_services.technique.passage_cve_2019_11447",
    "exposed_services.technique.ready_cve_2018_19571",
    "exposed_services.technique.schooled_cve_2020_14321",
    "exposed_services.technique.pit_cve_2019_12744",
    "exposed_services.technique.horizontall_cve_2019_18818",
    "exposed_services.technique.devzat_cve_2019_20933",
    "exposed_services.technique.meta_cve_2020_29599",
    "exposed_services.technique.carpediem_cve_2022_0492",
    "exposed_services.technique.shared_cve_2022_0543",
    "exposed_services.technique.ariekei_cve_2016_3714",
    "exposed_services.technique.legacy_cve_2008_4250",
    "exposed_services.technique.routerspace_cve_2021_3156",
    "linux_privesc.technique.compromised_cve_2018_12256",
    "linux_privesc.technique.academy_cve_2018_15133",
    "linux_privesc.technique.paper_cve_2019_17671",
    "windows_privesc_service.technique.helpline_cve_2017_9362",
]


def delete_item(con, item_key: str) -> None:
    row = con.execute("SELECT id FROM item WHERE item_key=?", (item_key,)).fetchone()
    if not row:
        print(f"  (not found) {item_key}")
        return
    item_id = int(row["id"])
    con.execute("DELETE FROM item WHERE id=?", (item_id,))
    print(f"  DELETED {item_key} (id={item_id})")


def main():
    con = store.open_db(unrestricted=True)

    print("=== LEAD_ONLY items (DELETE) ===")
    for key in LEAD_ONLY:
        delete_item(con, key)

    print("\n=== CVE template-claim items (DELETE) ===")
    for key in CVE_TEMPLATE:
        delete_item(con, key)

    con.commit()
    con.close()
    print("\nDone with deletions.")


if __name__ == "__main__":
    main()
