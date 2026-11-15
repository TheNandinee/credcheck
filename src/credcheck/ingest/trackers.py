"""Extract CVE IDs (with context snippets) from archived tracker artifacts."""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any

import polars as pl

from credcheck.ingest.manifest import file_sha256

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
TAG_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.DOTALL | re.IGNORECASE)
WS_RE = re.compile(r"\s+")
TEXT_SUFFIXES = {".html", ".htm", ".md", ".json", ".csv", ".tsv", ".txt", ".yml", ".yaml"}
SCHEMA = {"tracker": pl.Utf8, "cve_id": pl.Utf8, "source_file": pl.Utf8, "snippet": pl.Utf8}


def to_text(raw: str) -> str:
    return WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", raw))).strip()


def extract(raw: str, width: int = 120) -> list[tuple[str, str]]:
    text = to_text(raw)
    return [
        (m.group(0).upper(), text[max(0, m.start() - width) : m.end() + width])
        for m in CVE_RE.finditer(text)
    ]


def ingest(root: Path, out_path: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    for tdir in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_")):
        for f in sorted(tdir.rglob("*")):
            if not f.is_file() or f.suffix.lower() not in TEXT_SUFFIXES or ".git" in f.parts:
                continue
            hits = extract(f.read_text(encoding="utf-8", errors="replace"))
            files.append(
                {"tracker": tdir.name, "path": str(f), "sha256": file_sha256(f), "hits": len(hits)}
            )
            rows.extend(
                {"tracker": tdir.name, "cve_id": c, "source_file": str(f), "snippet": s}
                for c, s in hits
            )
    df = pl.DataFrame(rows, schema=SCHEMA).unique(subset=["tracker", "cve_id"], keep="first")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.write_parquet(out_path)
    per_tracker = dict(df.group_by("tracker").len().sort("tracker").iter_rows())
    return {"n_rows": df.height, "per_tracker": per_tracker, "files": files}
