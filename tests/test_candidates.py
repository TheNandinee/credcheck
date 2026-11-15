from pathlib import Path

from credcheck.detect.candidates import (
    assist_trailer_terms,
    host_hits,
    load_vocab,
    match,
    match_with_cue,
)

VOCAB = """
version: "t"
pilot_cnas: [OAI]
domains: [xbow.com]
entities:
  - {name: Claude Code, kind: agent_system, ambiguous: true, patterns: ['claude code']}
  - {name: Claude model, kind: model, patterns: ['claude[ :-]?(?:opus|sonnet)']}
  - {name: XBOW, kind: agent_system, patterns: ['xbow']}
  - {name: Generic AI phrase, kind: supporting, ambiguous: true, patterns: ['ai[- ]powered']}
"""


def _vocab(tmp_path: Path):
    p = tmp_path / "v.yaml"
    p.write_text(VOCAB)
    return load_vocab(p)


def test_affected_product_is_not_a_finder(tmp_path):
    v = _vocab(tmp_path)
    text = "Claude Code is an agentic coding tool. A flaw allows reading files via a symlink."
    assert match_with_cue(text, v) == []


def test_weak_words_like_via_do_not_count_as_cue(tmp_path):
    v = _vocab(tmp_path)
    assert match_with_cue("Attackers can inject commands via Claude Opus prompts.", v) == []


def test_generic_phrase_never_counts_in_free_text(tmp_path):
    v = _vocab(tmp_path)
    assert match_with_cue("Found by researchers in the Dokan AI Powered plugin.", v) == []


def test_strict_cue_matches(tmp_path):
    v = _vocab(tmp_path)
    hits = match_with_cue("This issue was discovered by XBOW during testing.", v)
    assert [e.name for e in hits] == ["XBOW"]


def test_assisted_by_trailer_is_fix_side_not_discovery(tmp_path):
    v = _vocab(tmp_path)
    text = "Fix the leak.\n\nAssisted-by: Claude:claude-opus-4-6\nSigned-off-by: Dev <d@x>"
    assert match_with_cue(text, v) == []
    assert assist_trailer_terms(text, v) == ["Claude model"]


def test_credit_match_keeps_ambiguity_flag(tmp_path):
    v = _vocab(tmp_path)
    ents = match("Nicholas Carlini using Claude Code", v)
    assert [(e.name, e.ambiguous) for e in ents] == [("Claude Code", True)]


def test_host_hits_matches_subdomains_only(tmp_path):
    v = _vocab(tmp_path)
    urls = ["https://blog.xbow.com/post", "https://notxbow.com/x", "https://xbow.com/a"]
    assert host_hits(urls, v) == ["xbow.com"]
