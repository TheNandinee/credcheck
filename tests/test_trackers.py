from credcheck.ingest.trackers import extract, to_text


def test_to_text_strips_tags_scripts_and_entities():
    raw = "<p>A&amp;B</p><script>var x='CVE-2020-0001';</script><td>CVE-2026-4747</td>"
    assert to_text(raw) == "A&B CVE-2026-4747"


def test_extract_upper_cases_and_keeps_snippet():
    hits = extract("<li>Autonomous: cve-2026-21536 (XBOW)</li>")
    assert hits[0][0] == "CVE-2026-21536"
    assert "XBOW" in hits[0][1]
