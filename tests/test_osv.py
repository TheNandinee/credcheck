from credcheck.ingest.osv import parse_osv

REC = {
    "id": "GHSA-xxxx-yyyy-zzzz",
    "aliases": ["cve-2026-0001"],
    "related": ["CVE-2026-0002"],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "demo"},
            "ranges": [
                {
                    "type": "GIT",
                    "repo": "https://github.com/example/demo",
                    "events": [{"introduced": "0"}, {"fixed": "abc123"}],
                },
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]},
            ],
        }
    ],
    "credits": [{"name": "Alice", "type": "FINDER", "contact": ["https://example.org"]}],
    "references": [{"type": "FIX", "url": "https://github.com/example/demo/commit/abc123"}],
}


def test_parse_osv_tables():
    out = parse_osv(REC)
    assert out["records"][0]["aliases"] == ["CVE-2026-0001"]  # CVE aliases upper-cased
    assert {a["alias"] for a in out["aliases"]} == {"GHSA-xxxx-yyyy-zzzz", "CVE-2026-0001"}
    fixed = [e for e in out["fix_events"] if e["event"] == "fixed"]
    assert fixed == [
        {
            "osv_id": "GHSA-xxxx-yyyy-zzzz",
            "repo": "https://github.com/example/demo",
            "event": "fixed",
            "commit": "abc123",
        }
    ]  # ECOSYSTEM ranges ignored; only GIT commits kept
    assert out["credits"][0]["type"] == "FINDER"
    assert out["refs"][0]["type"] == "FIX"


def test_parse_osv_minimal():
    out = parse_osv({"id": "OSV-1"})
    assert out["records"][0]["n_credits"] == 0
    assert out["fix_events"] == []
