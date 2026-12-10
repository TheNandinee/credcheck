"""Inter-rater (A vs B) and test-retest (A vs A) agreement per codebook field."""

from __future__ import annotations

import json
import math
import random
from pathlib import Path
from typing import Any

import polars as pl
from sklearn.metrics import cohen_kappa_score

FIELDS = [
    "F1_ai_linked",
    "F2_claimed_level",
    "F3_claim_source",
    "F4_supported_level",
    "F5_evidence_level",
    "F6_support_independent",
    "F7_human_review",
    "F8_human_named_finder",
    "F9_fix_ai",
    "F10_fix_author_is_finder_org",
    "F10b_fix_follows_proposal",
]
KEY_FIELDS = {"F1_ai_linked", "F2_claimed_level", "F4_supported_level", "F5_evidence_level"}


def load(path: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            out[rec["cve_id"]] = rec  # last entry wins (--redo)
    return out


def _common(la: dict, lb: dict, ids: list[str] | None) -> list[str]:
    return sorted(set(la) & set(lb) & (set(ids) if ids else set(la) | set(lb)))


def compare(a: Path, b: Path, ids: list[str] | None = None) -> tuple[pl.DataFrame, pl.DataFrame]:
    la, lb = load(a), load(b)
    common = _common(la, lb, ids)
    summary, diffs = [], []
    for f in FIELDS:
        x = [str(la[c].get(f, "na")) for c in common]
        y = [str(lb[c].get(f, "na")) for c in common]
        n = len(common)
        pct = sum(i == j for i, j in zip(x, y, strict=True)) / n if n else float("nan")
        kappa = cohen_kappa_score(x, y) if n and len(set(x) | set(y)) > 1 else float("nan")
        summary.append(
            {
                "field": f,
                "key": f in KEY_FIELDS,
                "n": n,
                "pct_agree": round(pct, 3),
                "kappa": round(float(kappa), 3),
            }
        )
        diffs += [
            {"cve_id": c, "field": f, "a": i, "b": j}
            for c, i, j in zip(common, x, y, strict=True)
            if i != j
        ]
    schema = {"cve_id": pl.Utf8, "field": pl.Utf8, "a": pl.Utf8, "b": pl.Utf8}
    return pl.DataFrame(summary), pl.DataFrame(diffs, schema=schema)


def kappa_ci(
    x: list[str], y: list[str], b: int = 1000, seed: int = 20261115
) -> tuple[float, float]:
    rng, n, ks = random.Random(seed), len(x), []
    for _ in range(b):
        idx = [rng.randrange(n) for _ in range(n)]
        xs, ys = [x[i] for i in idx], [y[i] for i in idx]
        if len(set(xs) | set(ys)) > 1:
            k = float(cohen_kappa_score(xs, ys))
            if not math.isnan(k):
                ks.append(k)
    if not ks:
        return float("nan"), float("nan")
    ks.sort()
    return round(ks[int(0.025 * len(ks))], 3), round(ks[max(0, int(0.975 * len(ks)) - 1)], 3)


def gwet_ac1(x: list[str], y: list[str]) -> float:
    """Robust to skewed category prevalence (kappa paradox)."""
    cats = sorted(set(x) | set(y))
    n, q = len(x), len(cats)
    if n == 0 or q < 2:
        return float("nan")
    pa = sum(i == j for i, j in zip(x, y, strict=True)) / n
    pe = sum(p * (1 - p) for p in [(x.count(k) + y.count(k)) / (2 * n) for k in cats]) / (q - 1)
    return round((pa - pe) / (1 - pe), 3) if pe < 1 else float("nan")


def kripp_alpha(x: list[str], y: list[str]) -> float:
    try:
        import krippendorff
    except ImportError:
        return float("nan")
    cats = {c: i for i, c in enumerate(sorted(set(x) | set(y)))}
    if len(cats) < 2:
        return float("nan")
    data = [[cats[v] for v in x], [cats[v] for v in y]]
    return round(
        float(krippendorff.alpha(reliability_data=data, level_of_measurement="nominal")), 3
    )


def compare_full(a: Path, b: Path, ids: list[str] | None = None) -> pl.DataFrame:
    """kappa + bootstrap CI + Gwet AC1 + Krippendorff alpha + rarest category."""
    summary, _ = compare(a, b, ids)
    la, lb = load(a), load(b)
    common = _common(la, lb, ids)
    cols: dict[str, list] = {
        k: []
        for k in (
            "kappa_lo",
            "kappa_hi",
            "gwet_ac1",
            "kripp_alpha",
            "rarest_category",
            "rarest_category_n",
        )
    }
    for f in summary["field"].to_list():
        x = [str(la[c].get(f, "na")) for c in common]
        y = [str(lb[c].get(f, "na")) for c in common]
        lo, hi = kappa_ci(x, y) if common else (math.nan, math.nan)
        counts = {k: (x + y).count(k) / 2 for k in set(x) | set(y)}
        rare = min(counts, key=counts.get) if counts else ""
        for k, v in (
            ("kappa_lo", lo),
            ("kappa_hi", hi),
            ("gwet_ac1", gwet_ac1(x, y)),
            ("kripp_alpha", kripp_alpha(x, y)),
            ("rarest_category", rare),
            ("rarest_category_n", counts.get(rare, 0)),
        ):
            cols[k].append(v)
    return summary.with_columns([pl.Series(k, v) for k, v in cols.items()])
