# 0013 Coding sample design (2026-11-15)
- Frame: candidates_v1 in window (2,968). Strata: S1 RQ2-provisional (417), S2 strong (1,162),
  S3 weak (241), S4 tracker-only (1,148); S2/S4 split by Berkeley confidence='rule' (r) vs other (o).
- Draw (seed 20261115): S1 census 417; S2r 50/309; S2o 100/853; S3 80/241; S4r 50/112;
  S4o 100/1,036 -> 797. Weight = N_h / n_h. Coding order randomised across strata.
- Reliability subset: 100 (S1 50, S2 20, S3 10, S4 20) -> second coder (blind) and
  primary-coder test-retest after >= 14 days.
- Calibration: 15 records OUTSIDE the sample (S2o 10, S4o 5); practice only, never analysed.
- Second coder receives a coding kit (codebook + packets + tool), never repository access,
  so primary labels stay invisible to them.
- Effort ~4 min/record (~55 h). Fallback if needed before 2026-12-01: S2o and S4o to 60 each.
