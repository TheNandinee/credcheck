# 0009 Berkeley atlas: evidence-bearing tracker (2026-11-15)
- Data: https://vuln.cs.berkeley.edu/data/atlas.json(.gz) + data/details/index.json -> detail files.
- Per-CVE detail records include attribution.confidence and evidence[] with evidence_class
  (manual/blog/other=live/record), entity_kind (organization/agent_system/model/supporting),
  matched_text, rule_key, source_url, external_check.
- Overlap: this is per-CVE AI-attribution EVIDENCE, produced largely by rule matching.
  Do not claim to be first with evidence-backed attribution.
- Our differentiation (to confirm after inspecting details): (a) discovery AUTONOMY level,
  claimed vs supported (GCVE ai_level vocabulary), not only AI linkage; (b) published human
  codebook with kappa; (c) NEW: validate Berkeley's automated attribution/confidence against
  reliability-tested human labels (agreement, precision by confidence tier).
- Use: candidate seeds + comparison only. Cite; ask authors before redistributing any of it.
