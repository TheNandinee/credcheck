"""Flatten the OSV all.zip dump into chunked Parquet tables."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import polars as pl

S = pl.Utf8
TABLES: dict[str, dict[str, Any]] = {
    "records": {
        "osv_id": S,
        "published": S,
        "modified": S,
        "withdrawn": S,
        "summary": S,
        "aliases": pl.List(S),
        "related": pl.List(S),
        "ecosystems": pl.List(S),
        "packages": pl.List(S),
        "n_credits": pl.Int32,
    },
    "aliases": {"osv_id": S, "alias": S},
    "credits": {"osv_id": S, "idx": pl.Int32, "name": S, "type": S, "contact": pl.List(S)},
    "fix_events": {"osv_id": S, "repo": S, "event": S, "commit": S},
    "refs": {"osv_id": S, "type": S, "url": S},
}


def parse_osv(rec: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    oid = rec.get("id")
    affected = rec.get("affected") or []
    aliases = [
        str(a).upper() if str(a).upper().startswith("CVE-") else str(a)
        for a in rec.get("aliases") or []
    ]
    ecos = sorted({(a.get("package") or {}).get("ecosystem") for a in affected} - {None})
    pkgs = sorted(
        {f"{p.get('ecosystem')}:{p.get('name')}" for a in affected if (p := a.get("package"))}
    )
    credits_raw = rec.get("credits") or []

    out: dict[str, list[dict[str, Any]]] = {t: [] for t in TABLES}
    out["records"].append(
        {
            "osv_id": oid,
            "published": rec.get("published"),
            "modified": rec.get("modified"),
            "withdrawn": rec.get("withdrawn"),
            "summary": rec.get("summary"),
            "aliases": aliases,
            "related": [str(r) for r in rec.get("related") or []],
            "ecosystems": ecos,
            "packages": pkgs,
            "n_credits": len(credits_raw),
        }
    )
    for alias in [oid, *aliases]:
        out["aliases"].append({"osv_id": oid, "alias": alias})
    for i, c in enumerate(credits_raw):
        out["credits"].append(
            {
                "osv_id": oid,
                "idx": i,
                "name": c.get("name"),
                "type": c.get("type"),
                "contact": [str(x) for x in c.get("contact") or []],
            }
        )
    for a in affected:
        for r in a.get("ranges") or []:
            if r.get("type") != "GIT":
                continue
            for ev in r.get("events") or []:
                for event, commit in ev.items():
                    out["fix_events"].append(
                        {"osv_id": oid, "repo": r.get("repo"), "event": event, "commit": commit}
                    )
    for ref in rec.get("references") or []:
        if ref.get("url"):
            out["refs"].append({"osv_id": oid, "type": ref.get("type"), "url": ref["url"]})
    return out


def ingest(zip_path: Path, out_dir: Path, chunk: int = 50_000) -> dict[str, Any]:
    for t in TABLES:
        d = out_dir / t
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("part-*.parquet"):
            old.unlink()

    buf: dict[str, list[dict[str, Any]]] = {t: [] for t in TABLES}
    counts = dict.fromkeys(TABLES, 0)
    state = {"part": 0, "files": 0, "errors": 0}

    def flush() -> None:
        for t, schema in TABLES.items():
            if buf[t]:
                path = out_dir / t / f"part-{state['part']:05d}.parquet"
                pl.DataFrame(buf[t], schema=schema).write_parquet(path)
                counts[t] += len(buf[t])
                buf[t].clear()
        state["part"] += 1

    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            state["files"] += 1
            try:
                rows = parse_osv(json.loads(z.read(name)))
            except (json.JSONDecodeError, UnicodeDecodeError, AttributeError, TypeError):
                state["errors"] += 1
                continue
            for t in TABLES:
                buf[t].extend(rows[t])
            if state["files"] % chunk == 0:
                flush()
    flush()
    return {"files_seen": state["files"], "n_errors": state["errors"], **counts}


def extract_details(zip_path: Path, cve_ids: set[str], out_path: Path) -> dict[str, int]:
    """Keep OSV free-text `details` only for records aliasing a target CVE."""
    rows: list[dict[str, str]] = []
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            try:
                rec = json.loads(z.read(name))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            details = rec.get("details")
            ids = {str(a).upper() for a in [rec.get("id"), *(rec.get("aliases") or [])]}
            for cve in sorted(ids & cve_ids) if details else []:
                rows.append({"osv_id": rec.get("id"), "cve_id": cve, "details": details})
    schema = {"osv_id": pl.Utf8, "cve_id": pl.Utf8, "details": pl.Utf8}
    df = pl.DataFrame(rows, schema=schema)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.write_parquet(out_path)
    return {"rows": df.height, "cves": df["cve_id"].n_unique()}
