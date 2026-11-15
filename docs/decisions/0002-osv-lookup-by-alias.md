# 0002 OSV lookup must use aliases (2026-11-15)
- Observed: CVE-2026-4747 (FreeBSD, credit "Nicholas Carlini using Claude, Anthropic")
  returns HTTP 404 from api.osv.dev/v1/vulns/<CVE-ID>.
- Decision: Phase 2 ingests the full OSV dump and joins on `aliases`; per-record
  OSV presence is recorded as a coverage field, not treated as an error.
