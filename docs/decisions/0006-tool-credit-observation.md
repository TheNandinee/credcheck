# 0006 `tool` credit type is now used for AI systems (2026-11-15)
- Snapshot d643f7b: 812 `tool` credits. AI-system values include "Claude Security" (56),
  "Claude Security Scans" (12), "Claude Code" (8), "openai/gpt-5.5-cyber-preview" (4),
  "Claude Opus 5 (1M context)" (3), "Codex (GPT-5.5)" (1), model-ID strings, and
  "Anthropic OSS-scanner (re-report, ANT-2026-X4QI9LP4)" (explicit re-report).
- Contrasts with Stingrai (Aug 2026): none of 6 records used `tool`. Report as a trend.
- Same model named in >=3 free-text forms -> motivates structured model field (BCP-05-X-01 style).
- Codebook rule needed: automated non-AI tooling (VulDB analyzers, OSS-Fuzz, scanners)
  is NOT AI discovery; code ai_level=none with a tooling flag.
- Pilot-CNA-assigned CVEs at snapshot: 12 (OAI 7, Anthropic 5), 0 REJECTED.
