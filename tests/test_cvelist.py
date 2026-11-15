from credcheck.ingest.cvelist import parse_record

REC = {
    "cveMetadata": {
        "cveId": "CVE-2026-0001",
        "state": "PUBLISHED",
        "assignerShortName": "example",
        "datePublished": "2026-01-02T00:00:00.000Z",
    },
    "containers": {
        "cna": {
            "descriptions": [{"lang": "en", "value": "A bug."}],
            "credits": [
                {"lang": "en", "value": "Alice using Claude, Anthropic"},
                {"lang": "en", "type": "tool", "value": "Big Sleep"},
            ],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-787", "lang": "en"}]}],
            "references": [{"url": "https://example.org/fix", "tags": ["patch"]}],
            "metrics": [{"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH"}}],
        },
        "adp": [{"metrics": [{"cvssV3_1": {"baseScore": "9.8", "baseSeverity": "CRITICAL"}}]}],
    },
}


def test_parse_record_fields_and_credit_default_type():
    row, credits = parse_record(REC, "cves/2026/0xxx/CVE-2026-0001.json")
    assert row["cve_id"] == "CVE-2026-0001"
    assert row["cwes"] == ["CWE-787"]
    assert row["cna_cvss_score"] == 7.5
    assert row["adp_cvss_score"] == 9.8
    assert row["ref_tags"] == ["patch"]
    assert row["n_credits"] == 2
    assert credits[0]["type"] == "finder"  # absent type defaults to finder
    assert credits[1]["type"] == "tool"


def test_parse_record_tolerates_rejected_shape():
    row, credits = parse_record({"cveMetadata": {"cveId": "CVE-2026-9", "state": "REJECTED"}})
    assert row["state"] == "REJECTED"
    assert credits == []
