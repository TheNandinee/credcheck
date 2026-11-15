"""Flatten a CVE List V5 snapshot into records.parquet and credits.parquet."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import polars as pl

CVSS_KEYS = ("cvssV3_1", "cvssV4_0", "cvssV3_0", "cvssV2_0")

RECORD_SCHEMA = {
    "cve_id": pl.Utf8,
    "state": pl.Utf8,
    "assigner_short_name": pl.Utf8,
    "assigner_org_id": pl.Utf8,
    "date_reserved": pl.Utf8,
    "date_published": pl.Utf8,
    "date_updated": pl.Utf8,
    "date_rejected": pl.Utf8,
    "title": pl.Utf8,
    "description": pl.Utf8,
    "cwes": pl.List(pl.Utf8),
    "ref_urls": pl.List(pl.Utf8),
    "ref_tags": pl.List(pl.Utf8),
    "cna_cvss_version": pl.Utf8,
    "cna_cvss_score": pl.Float64,
    "cna_cvss_severity": pl.Utf8,
    "adp_cvss_score": pl.Float64,
    "adp_cvss_severity": pl.Utf8,
    "n_credits": pl.Int32,
    "has_adp": pl.Boolean,
    "source_file": pl.Utf8,
}

CREDIT_SCHEMA = {
    "cve_id": pl.Utf8,
    "idx": pl.Int32,
    "type": pl.Utf8,
    "lang": pl.Utf8,
    "value": pl.Utf8,
    "user": pl.Utf8,
}


def _to_float(x: Any) -> float | None:
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def _first_cvss(
    metrics: list[dict[str, Any]] | None,
) -> tuple[str | None, float | None, str | None]:
    for key in CVSS_KEYS:
        for m in metrics or []:
            v = m.get(key)
            if isinstance(v, dict):
                score = _to_float(v.get("baseScore"))
                if score is not None:
                    return key, score, v.get("baseSeverity")
    return None, None, None


def parse_record(
    rec: dict[str, Any], source_file: str = ""
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    meta = rec.get("cveMetadata") or {}
    containers = rec.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = containers.get("adp") or []
    cve_id = meta.get("cveId")

    desc = next(
        (
            d.get("value")
            for d in cna.get("descriptions") or []
            if str(d.get("lang", "")).lower().startswith("en")
        ),
        None,
    )
    refs = [r for r in cna.get("references") or [] if r.get("url")]
    cwes = sorted(
        {
            d["cweId"]
            for p in cna.get("problemTypes") or []
            for d in p.get("descriptions") or []
            if d.get("cweId")
        }
    )
    ver, score, sev = _first_cvss(cna.get("metrics"))
    adp_score, adp_sev = None, None
    for adp in adps:
        _, s, sv = _first_cvss(adp.get("metrics"))
        if s is not None:
            adp_score, adp_sev = s, sv
            break

    credits_raw = cna.get("credits") or []
    row = {
        "cve_id": cve_id,
        "state": meta.get("state"),
        "assigner_short_name": meta.get("assignerShortName"),
        "assigner_org_id": meta.get("assignerOrgId"),
        "date_reserved": meta.get("dateReserved"),
        "date_published": meta.get("datePublished"),
        "date_updated": meta.get("dateUpdated"),
        "date_rejected": meta.get("dateRejected"),
        "title": cna.get("title"),
        "description": desc,
        "cwes": cwes,
        "ref_urls": [r["url"] for r in refs],
        "ref_tags": ["|".join(r.get("tags") or []) for r in refs],
        "cna_cvss_version": ver,
        "cna_cvss_score": score,
        "cna_cvss_severity": sev,
        "adp_cvss_score": adp_score,
        "adp_cvss_severity": adp_sev,
        "n_credits": len(credits_raw),
        "has_adp": bool(adps),
        "source_file": source_file,
    }
    credits = [
        {
            "cve_id": cve_id,
            "idx": i,
            "type": c.get("type") or "finder",  # schema default when type is absent
            "lang": c.get("lang"),
            "value": c.get("value"),
            "user": c.get("user"),
        }
        for i, c in enumerate(credits_raw)
    ]
    return row, credits


def ingest(root: Path, out_dir: Path) -> dict[str, Any]:
    files = sorted((root / "cves").rglob("CVE-*.json"))
    rows: list[dict[str, Any]] = []
    credits: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for f in files:
        try:
            rec = json.loads(f.read_text(encoding="utf-8"))
            r, c = parse_record(rec, str(f.relative_to(root)))
        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError, TypeError) as e:
            errors.append({"file": str(f), "error": repr(e)})
            continue
        rows.append(r)
        credits.extend(c)

    out_dir.mkdir(parents=True, exist_ok=True)
    rec_path = out_dir / "records.parquet"
    cred_path = out_dir / "credits.parquet"
    pl.DataFrame(rows, schema=RECORD_SCHEMA).write_parquet(rec_path)
    pl.DataFrame(credits, schema=CREDIT_SCHEMA).write_parquet(cred_path)
    if errors:
        err_path = out_dir / "errors.jsonl"
        err_path.write_text("\n".join(json.dumps(e) for e in errors) + "\n", encoding="utf-8")

    return {
        "files_seen": len(files),
        "n_records": len(rows),
        "n_credits": len(credits),
        "n_errors": len(errors),
        "records_path": str(rec_path),
        "credits_path": str(cred_path),
    }
