"""Archive URLs in the Wayback Machine (polite, resumable)."""

from __future__ import annotations

import csv
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from credcheck.coding.agreement import load

AVAILABLE = "https://archive.org/wayback/available"
SAVE = "https://web.archive.org/save/"


def run_urls(urls: list[str], out_csv: Path, ua: str, pause: float = 8.0) -> dict[str, int]:
    urls = sorted(set(urls))
    done: set[str] = set()
    if out_csv.exists():
        with out_csv.open(encoding="utf-8") as fh:
            done = {row["url"] for row in csv.DictReader(fh) if row["archive_url"]}
    todo = [u for u in urls if u not in done]
    new_file = not out_csv.exists()
    stats = {"urls": len(urls), "already": len(done), "existing": 0, "saved": 0, "failed": 0}
    with (
        out_csv.open("a", newline="", encoding="utf-8") as fh,
        httpx.Client(timeout=90, headers={"User-Agent": ua}, follow_redirects=True) as client,
    ):
        w = csv.writer(fh)
        if new_file:
            w.writerow(["url", "archive_url", "how", "checked_at"])
        for u in todo:
            arch, how = "", "failed"
            try:
                closest = (
                    client.get(AVAILABLE, params={"url": u})
                    .json()
                    .get("archived_snapshots", {})
                    .get("closest", {})
                )
                if closest.get("available"):
                    arch, how = closest["url"], "existing"
                else:
                    r = client.get(SAVE + u)
                    if r.status_code < 400:
                        arch, how = str(r.url), "saved"
                    time.sleep(pause)
            except (httpx.HTTPError, ValueError):
                how = "failed"
            stats[how] += 1
            w.writerow([u, arch, how, datetime.now(UTC).isoformat()])
            fh.flush()
    return stats


def run(label_files: list[Path], out_csv: Path, ua: str, pause: float = 8.0) -> dict[str, int]:
    urls = [
        u
        for f in label_files
        if f.exists()
        for r in load(f).values()
        for u in r.get("F13_evidence_urls") or []
    ]
    return run_urls(urls, out_csv, ua, pause)
