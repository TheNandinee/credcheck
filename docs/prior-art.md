# Prior art and positioning (locked 2026-11-15)

## Closest work and what it does NOT do
| Work | What it does | Gap we fill |
|---|---|---|
| Stingrai verified-credit tracker (Jul 2026) | 5 hand-verified records, 3 credit buckets | No codebook, no reliability stats, small N |
| Stingrai "Who found the bug?" (Aug 2026) | 6 records, 6 credit conventions | Qualitative; no dataset |
| VulnCheck H1-2026 / Glasswing ledger | 1,061 AI-assisted vulns; exploitation rates | Exploitation only; labels not open |
| Securin AI-CVE tracker + CWE analysis | ~185 CVEs; CWE + exploit signals | Takes attribution as given |
| Berkeley Agentic Vulnerability Coverage Map | Capability map by agent | Takes attribution as given |
| Syed, "Never Emitted" (arXiv 2609.33099) | Credits dropped GitHub->CVE->NVD | Propagation, not validity |
| Terra Security (Oct 2026) | Broken-fix rate 0.2% -> 2.3% (90 days) | Not split by AI vs human finder |
| 1Password Off-by-1 / FLAWED (Aug 2026) | AI-WRITTEN patches fail ~74% | Patch author, not bug finder |
| Sonatype "AI Vulnerability Storm" | Public vs embargoed counts | No per-claim reconciliation |
| AISLE HoF-Bench (arXiv 2607.27030) | 95 AISLE CVEs as benchmark | Vendor-built; rediscovery task |
| Gecko re-attribution post | Vendor corrected duplicate credits | Single-vendor anecdote |

## Our claims (only these)
1. First OPEN, codebook-based, reliability-tested (kappa) AI-attribution dataset with archived evidence per label.
2. First matched-cohort test of fix durability for AI-credited vs human-credited CVEs.
3. First audit of public AI-vendor claims, incl. Anthropic SHA3-224 commitment reveals.
4. First machine-readable credit convention tested against every observed case, filed before the pilot review.

## Sources
- https://www.stingrai.io/blog/ai-attributed-cve-tracker-2026-verified-credits
- https://www.stingrai.io/blog/cve-credit-ai-attribution-gap-2026
- https://www.stingrai.io/blog/verify-ai-vulnerability-discovery-claims
- https://www.vulncheck.com/blog/anthropic-glasswing-november-update
- https://www.securin.io/articles/don-t-judge-an-ai-discovered-cve-by-its-category
- https://www.emergentmind.com/papers/2609.33099
- https://www.theregister.com/patches/2026/10/19/security-patches-need-patches-now-that-attackers-have-ai/5303927
- https://www.helpnetsecurity.com/?p=380492
- https://sonatype.com/resources/research/ai-vulnerability-storm
- https://arxiv.org/abs/2607.27030
- https://www.gecko.security/blog/updated-cve-attributions
- https://www.anthropic.com/research/mythos-preview
- https://www.cve.org/Resources/Roles/Cnas/FrontierAiResearcherCNAsPilot.pdf
- https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-vulnerability-disclosure-policy-reform/

## Added 2026-11-15 (after issue review)
| GCVE BCP-05-X-01 v1.2 (2026-06-14) | AI provenance for record creation/enrichment | No discovery scope; we extend it |
| Pilot issue #1 (RWG) | Requests measurable pilot metrics | Unanswered; our scorecard answers it |
- https://gcve.eu/bcp/extension/gcve-bcp-05-x-01/
- https://github.com/CVEProject/frontier-ai-researcher-cnas-pilot/issues/1
- https://github.com/CVEProject/cve-schema/issues/451
