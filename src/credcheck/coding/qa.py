"""Quality checks on a coder's label file."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import polars as pl
import yaml

from credcheck.coding.agreement import load

RANK = {
    "generated": 3,
    "augmented": 2,
    "assisted": 1,
    "unspecified": 1,
    "none": 0,
    "unverifiable": 0,
}


def vocab_names(path: Path = Path("codebook/vocab/ai_entities.yaml")) -> set[str]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {e["name"].lower() for e in raw["entities"]}


def check(labels: Path, sample_csv: Path) -> dict[str, Any]:
    lab = load(labels)
    smp = pl.read_csv(sample_csv)
    names = vocab_names()
    problems: list[str] = []
    for cve, r in lab.items():
        linked = r.get("F1_ai_linked") != "no"
        if linked and not r.get("F13_evidence_urls"):
            problems.append(f"{cve}: F1={r.get('F1_ai_linked')} but no evidence URLs")
        f2, f4 = r.get("F2_claimed_level"), r.get("F4_supported_level")
        if linked and f2 in RANK and f4 in RANK and RANK[f4] > RANK[f2]:
            problems.append(f"{cve}: supported ({f4}) exceeds claimed ({f2})")
        if r.get("F5_evidence_level") == "E0" and f4 in {"generated", "augmented", "assisted"}:
            problems.append(f"{cve}: E0 evidence but positive support ({f4})")
        if r.get("F1_ai_linked") == "yes" and not str(r.get("F12_entities") or "").strip():
            problems.append(f"{cve}: F1=yes but no F12 entity")
        for key in ("F12_entities", "F12b_fix_entities"):
            ents = [x.strip() for x in str(r.get(key) or "").split(",") if x.strip()]
            if unknown := [x for x in ents if x.lower() not in names]:
                problems.append(f"{cve}: {key} not in vocabulary: {unknown}")
    done = smp.with_columns(pl.col("cve_id").is_in(list(lab)).alias("done"))
    coverage = (
        done.group_by("substratum")
        .agg(pl.len().alias("n"), pl.col("done").sum().alias("coded"))
        .sort("substratum")
        .to_dicts()
        if "substratum" in smp.columns
        else []
    )
    secs = sorted(r.get("seconds", 0) for r in lab.values())
    return {
        "coded": len(lab),
        "of": smp.height,
        "coverage": coverage,
        "codebook_versions": sorted({str(r.get("codebook_version")) for r in lab.values()}),
        "median_seconds": secs[len(secs) // 2] if secs else None,
        "problems": problems,
    }
