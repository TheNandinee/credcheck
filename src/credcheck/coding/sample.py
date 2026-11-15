"""Phase 4.2: draw the stratified coding sample (deterministic, seed-fixed)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import duckdb
import polars as pl

SEED = 20261115
PLAN: dict[str, int | None] = {"S1": None, "S2r": 50, "S2o": 100, "S3": 80, "S4r": 50, "S4o": 100}
RELIABILITY = {"S1": 50, "S2": 20, "S3": 10, "S4": 20}
CALIBRATION = {"S2o": 10, "S4o": 5}
ELIGIBILITY_CUTOFF = "2026-08-15"


def frame(interim: Path) -> pl.DataFrame:
    sql = f"""
    WITH fx AS (
      SELECT DISTINCT a.alias AS cve_id
      FROM read_parquet('{interim}/osv/fix_events/*.parquet') f
      JOIN read_parquet('{interim}/osv/aliases/*.parquet') a USING (osv_id)
      WHERE f.event = 'fixed' AND a.alias LIKE 'CVE-%'),
    bk AS (
      SELECT column0 AS cve_id
      FROM read_csv('{interim}/trackers/berkeley_confidence.csv', header = false)
      WHERE column1 = 'rule'),
    c AS (
      SELECT * FROM read_parquet('{interim}/candidates/candidates_v1.parquet') WHERE in_window)
    SELECT cve_id,
      CASE WHEN own_detected AND cve_id IN (SELECT cve_id FROM fx)
                AND date_published <= '{ELIGIBILITY_CUTOFF}' THEN 'S1'
           WHEN strong THEN 'S2'
           WHEN own_detected THEN 'S3'
           ELSE 'S4' END AS stratum,
      cve_id IN (SELECT cve_id FROM bk) AS berkeley_rule
    FROM c ORDER BY cve_id
    """
    df = duckdb.sql(sql).pl()
    suffix = pl.when(pl.col("berkeley_rule")).then(pl.lit("r")).otherwise(pl.lit("o"))
    return df.with_columns(
        pl.when(pl.col("stratum").is_in(["S2", "S4"]))
        .then(pl.col("stratum") + suffix)
        .otherwise(pl.col("stratum"))
        .alias("substratum")
    )


def draw(interim: Path, out_sample: Path, out_calibration: Path) -> dict[str, Any]:
    fr = frame(interim)
    parts = []
    for sub, n in PLAN.items():
        pool = fr.filter(pl.col("substratum") == sub)
        take = pool if n is None or n >= pool.height else pool.sample(n=n, seed=SEED)
        parts.append(
            take.with_columns(pl.lit(pool.height).alias("N_h"), pl.lit(take.height).alias("n_h"))
        )
    smp = pl.concat(parts).with_columns((pl.col("N_h") / pl.col("n_h")).alias("weight"))
    smp = smp.sample(fraction=1.0, shuffle=True, seed=SEED).with_row_index("order", offset=1)

    rel: list[str] = []
    for stratum, k in RELIABILITY.items():
        pool = smp.filter(pl.col("stratum") == stratum)
        rel += pool.sample(n=min(k, pool.height), seed=SEED + 1)["cve_id"].to_list()
    smp = smp.with_columns(pl.col("cve_id").is_in(rel).alias("reliability"))

    rest = fr.join(smp.select("cve_id"), on="cve_id", how="anti")
    cal = pl.concat(
        [
            rest.filter(pl.col("substratum") == s).sample(n=k, seed=SEED + 2)
            for s, k in CALIBRATION.items()
        ]
    )

    out_sample.parent.mkdir(parents=True, exist_ok=True)
    smp.sort("order").write_csv(out_sample)
    cal.write_csv(out_calibration)
    counts = dict(smp.group_by("substratum").len().sort("substratum").iter_rows())
    return {
        "frame": fr.height,
        "sample": smp.height,
        "per_substratum": counts,
        "reliability": len(rel),
        "calibration": cal.height,
        "berkeley_rule_in_sample": int(smp["berkeley_rule"].sum()),
    }
