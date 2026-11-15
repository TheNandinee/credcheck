# 0008 Tracker ingest (2026-11-15)
- Archived: Stingrai (3 posts), VulnCheck Glasswing Nov update, Berkeley map index,
  AISLE /cve-discoveries (paginated), Securin repo, tecunningham ai-discovery-data
  (problems/cyber-osv-cves only). Repo commits recorded in data/raw/trackers/_repos/*.commit.
- Method: regex CVE extraction + 120-char snippets; trackers are candidate SEEDS, not
  ground truth (pages also cite counter-examples, e.g. Stingrai's Redis CVE-2026-23479).
- Raw HTML is NOT redistributed in the public dataset; only CVE IDs, URLs, retrieval dates.
- AISLE: now a Researcher CNA (third-party scope) beyond the pilot; its public headline count
  differs across page snapshots (231 / 261 / 287 in HoF-Bench) -> claims ledger row.
- Codebook edge case: AISLE curl CVEs presented as AI discoveries but "reported and disclosed
  by Joshua Rogers of the AISLE Research Team" (named human) -> code claimed vs supported.
