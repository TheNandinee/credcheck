# Coding pattern log (coder A)
Decide once; apply consistently; promote to a codebook anchor at >= 10 records.

| Date | Family (how to recognise it) | Decision | Example CVE |
|---|---|---|---|
| 2026-12-10 | Credit "<human> (AISLE Research)" or AISLE handle; claim only on aisle.com | F2 generated / finder_disclosure; F4 unverifiable; E2; ai_vendor_affiliation | CVE-2026-125249 |
| 2026-12-10 | Credit "Amy Burnett of OpenAI" (Mozilla); check Bugzilla keywords | ai-involved -> F4 unspecified, E3; restricted/no tag -> F4 unverifiable, E1 (Securin only) | CVE-2026-74937 |
| 2026-12-10 | Kernel description "Discovered by XBOW, triaged by <human>" | generated/generated, E3, F7 partial, kernel_trailer; check patch author for F10 | CVE-2026-80971 |
| 2026-12-10 | Only AI link = Nebula Security buglist (bare ID) | F1 unclear, unspecified, finder_disclosure, unverifiable, E2 | CVE-2026-46102 |
| 2026-12-10 | AI only in fix (Assisted-by: AGENT:MODEL) | F9 assisted_patch; never discovery evidence | CVE-2026-68433 |
| 2026-12-10 | Credit names AI company/program, no method (e.g. "Anthropic OSS program") | yes / unspecified / cve_record / unspecified / E5 | CVE-2026-116323 |
