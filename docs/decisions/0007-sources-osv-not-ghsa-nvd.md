# 0007 Source scope for Phase 2 (2026-11-15)
- OSV all.zip ingested (records, aliases, credits, fix_events, refs). It already contains
  GitHub-reviewed advisories (GHSA) in OSV format, so no separate GHSA clone.
- GHSA credits are absent from GitHub's OSV/CVE exports (arXiv 2609.33099); fetch them via the
  GitHub REST API for candidate records only (Phase 3/4).
- NVD not ingested: API 2.0 has no credits field; CVSS available from CNA/ADP containers.
- Blinding: GIT `fixed` commits are eligibility variables (allowed now). `related`, reverts and
  follow-up advisories are outcome data: stored, NOT queried until labels-v1.0 is tagged.

## Snapshot results (OSV last-modified 2026-11-15 13:33:54 GMT)
- 2,400,208 OSV records, 0 parse errors; 453,176 GIT range events.
- Rough AI-keyword CVEs (credits only): 1,209 -> 779 in OSV (64%) -> 644 with GIT fixed commit (53%).
- RQ2 exposed ceiling ~644 before eligibility window and false-positive removal.
- 430 (36%) AI-keyword CVEs absent from OSV: report as feed-coverage limitation of RQ2.
