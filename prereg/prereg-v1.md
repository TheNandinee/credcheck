# CredCheck pre-registration v1 (2026-11-15)

## Study
Attribution validity, fix durability and claim reconciliation for AI-credited CVEs.

## RQ2 (confirmatory): fix durability
H1: Among CVEs with a resolvable upstream fix commit, the 90-day composite fix-failure rate
differs between AI-credited CVEs and matched human-credited CVEs (two-sided).

Exposure: AI-credited = attribution class A1, A2 or A3 with evidence level >= E2.
Sensitivity analyses: (a) evidence >= E4 only; (b) A1 only; (c) excluding the largest vendor.
Controls: human-credited CVEs (no AI involvement at any evidence level).

Matching (up to 1:3, without replacement): same repository; CVE published within +/-6 months;
same CVSS severity band where available; same CWE top-level family where possible.
Unmatched exposed records are reported, not dropped silently.

Outcomes, measured within 90 days of the fix commit's committer date:
- O1 revert: a commit reverting the fix (git revert trailer or message naming the fix SHA).
- O2 follow-up: a CVE/GHSA whose description or references name the original CVE as an
  incomplete/insufficient fix, or whose fix commit touches the same function and whose text
  says incomplete/bypass/regression (manually verified).
- O3 bypass advisory: a vendor advisory stating the original fix was bypassed.
- Primary outcome: composite O = O1 or O2 or O3.

Eligibility window: fix commits dated 2025-01-01 through 2026-08-15 (so every record has a
complete 90-day window at the 2026-11-15 snapshot).

Blinding: attribution labels are frozen and git-tagged (labels-v1.0) BEFORE any outcome
extraction code is run on exposed or control records.

Analysis: conditional logistic regression on matched sets; report OR with 95% CI.
If total events < 20, use exact conditional logistic regression and report it as primary.
alpha = 0.05 two-sided. No other confirmatory tests.

Power statement: with a base rate of ~2% and ~500 exposed records at 1:3, only large effects
(OR >= ~2.5) are detectable. A null result will be reported as "no large effect", with the CI.

## RQ1 (descriptive): attribution validity
Codebook v0.1 (classes A1-A5, evidence E0-E5, flags). 100 records double-coded by an
independent second coder; Cohen's kappa per field, target >= 0.6. Blind test-retest by the
primary coder after >= 14 days. Max two codebook revisions; if kappa < 0.6 after the second,
report it and restrict claims to fields that pass.

## RQ3 (descriptive): claims and duplicates
For each public vendor claim: claimed count, resolvable CVE IDs, unresolvable IDs, duplicates.
For each Anthropic SHA3-224 commitment: revealed (Y/N), hash verified (Y/N), mapped CVE(s),
reveal date vs stated window.

## Deviations
Any deviation is logged in docs/decisions/ with a date and reason, and reported in the paper.
