from credcheck.coding.form import normalise, parse_flags, parse_urls


def test_flags_validated():
    assert parse_flags("") == []
    assert parse_flags("kernel_trailer, re_credited") == ["kernel_trailer", "re_credited"]
    assert parse_flags("made_up_flag") is None


def test_urls_validated():
    assert parse_urls("https://a.org http://b.org") == ["https://a.org", "http://b.org"]
    assert parse_urls("not-a-url") is None
    assert parse_urls("") is None


def test_no_ai_link_blanks_discovery_fields():
    out = normalise({"F1_ai_linked": "no", "F9_fix_ai": "assisted_patch"})
    assert out["F2_claimed_level"] == "na" and out["F8_human_named_finder"] == "na"
    assert out["F9_fix_ai"] == "assisted_patch"


def test_unverifiable_support_forces_independence_na():
    out = normalise({"F1_ai_linked": "yes", "F4_supported_level": "unverifiable"})
    assert out["F6_support_independent"] == "na"


def test_v021_fields_present():
    from pathlib import Path

    from credcheck.coding import form

    assert "security_relevance_disputed" in form.FLAGS
    assert any(k == "F10b_fix_follows_proposal" for k, _, _ in form.FIX_FIELDS)
    assert form.codebook_version(Path("codebook/CODEBOOK.md")) == "0.2.1"
