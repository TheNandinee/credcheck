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

## Corrections (2026-11-15, after diagnostics)
- AISLE /cve-discoveries embeds the full list on page 1; ?page=N returns identical content.
  Fetch loop now stops when a page adds no new IDs. AISLE tracker = 664 distinct CVEs.
- Stingrai CVEs absent from CVE List V5: depthfirst FFmpeg cluster CVE-2026-39210..39218
  (+ controls 39209, 39219). Announced early Aug 2026; still no published record at snapshot.
  -> claims ledger: "announced IDs without published records".
- Berkeley map is a client-side React app; data source to be located in its JS bundle.
