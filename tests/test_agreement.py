import json

from credcheck.coding.agreement import compare, gwet_ac1


def _write(path, rows):
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")


def test_compare_last_entry_wins(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write(
        a,
        [
            {"cve_id": "C1", "F1_ai_linked": "no"},
            {"cve_id": "C1", "F1_ai_linked": "yes"},
            {"cve_id": "C2", "F1_ai_linked": "no"},
        ],
    )
    _write(b, [{"cve_id": "C1", "F1_ai_linked": "yes"}, {"cve_id": "C2", "F1_ai_linked": "yes"}])
    summary, _ = compare(a, b)
    f1 = summary.filter(summary["field"] == "F1_ai_linked").row(0, named=True)
    assert f1["n"] == 2 and f1["pct_agree"] == 0.5


def test_ac1_robust_to_skew():
    from sklearn.metrics import cohen_kappa_score

    x = ["a"] * 95 + ["b"] * 3 + ["a"] * 2
    y = ["a"] * 95 + ["a"] * 3 + ["b"] * 2
    assert cohen_kappa_score(x, y) < 0.1 and gwet_ac1(x, y) > 0.9
