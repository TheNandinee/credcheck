# 0011 Vocabulary v0.2 + detector v1 (2026-11-15)
## Evidence from v0 samples
- Credit signal: 12/12 sampled novel strong candidates were genuine AI involvement, incl.
  "OpenAI Codex Security (kylebot)" CVEs absent from all six trackers.
- Description signal: mostly false positives (AI products as affected software, "AI-powered"
  product names, weak cue words like "via"/"using").
## Changes
- Strict discovery cue (verb + by/using/with, or explicit credit phrase), window 60 chars.
- kind=supporting (generic AI phrases) counted only in credits, never in free text.
- New signal osv_details (OSV free text, same cue rule).
- `Assisted-by:` trailers recorded as other_signal `assisted_by_trailer` (AI in the FIX, not
  discovery); never counted as discovery. Codebook must separate discovery vs fix involvement.
- Vocab v0.2: Berkeley org/agent names added; firms also doing human research and generic names
  (Xint, Endor, Horizon3, Terra, Fluid Attacks, Cantina, Miggo) marked ambiguous.
## Codebook edge cases logged
- Xint Code: Berkeley lists as AI org; Stingrai reads Redis CVE-2026-23479 credit as humans.
- `tool` credits in AGENT:MODEL format (e.g. "Claude:claude-opus-4-6") may be patch assistance.

## v1 results (before/after OSV details)
- Without osv_details: recall_any 0.502, recall_strong 0.419, novel_strong 372; description 47
  (was 282 in v0). All sampled description-only hits are Linux kernel CVEs (commit-message
  trailers naming XBOW / ZeroPath / Claude) -> kernel descriptions are an attribution channel.
- assisted_by_trailer = 0; AGENT:MODEL tool credits = 2 (SUSE). Rare; still coded separately.
- Per-tracker recall (any): tecunningham-osv 0.94, securin 0.69, aisle 0.67, berkeley 0.43,
  stingrai 0.27.
