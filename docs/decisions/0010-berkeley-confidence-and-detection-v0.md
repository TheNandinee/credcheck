# 0010 Berkeley confidence semantics + candidate detection v0 (2026-11-15)
- Berkeley atlas (generated 2026-11-02): 2,049 rows, 33 orgs, 103 detail files.
  confidence = provenance {curated_source 1346, rule 654, manual_curated 49};
  entity_kind = organization/agent_system/model/supporting. No autonomy field.
  -> Claim 1 confirmed as: first open dataset coding discovery AUTONOMY (claimed vs supported)
     with tested reliability. New validation target: Berkeley's 654 rule-based attributions.
- Tracker union 2,459 distinct CVEs; credits-only keyword catches 886 (36%).
- Detection v0 signals: credit, tool_credit, description (only with a discovery cue before the
  term: excludes AI products as *affected* software), ref_domain, osv_credit, pilot_cna.
  Trackers are seeds, never own detections. Ambiguous terms need a 2nd signal or tool credit.
- Vocabulary: codebook/vocab/ai_entities.yaml v0.1 (hash in manifest).
