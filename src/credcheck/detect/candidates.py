"""Phase 3: assemble AI-linked CVE candidates from independent signals."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import duckdb
import polars as pl
import yaml

OWN_SIGNALS = {
    "credit",
    "tool_credit",
    "description",
    "ref_domain",
    "osv_credit",
    "osv_details",
    "pilot_cna",
}
STRONG_ALONE = {"tool_credit", "ref_domain", "pilot_cna"}
STUDY_START = "2025-01-01"
# Strict cue: a discovery verb + preposition, or an explicit credit phrase, just before the term.
DISCOVERY_CUE = re.compile(
    r"(?:discovered|found|identified|reported|detected|uncovered)\s+(?:\w+\s+){0,3}?"
    r"(?:by|using|with)\b"
    r"|credit(?:s|ed)?\s+(?:to|goes)|thanks?\s+to|with the (?:help|assistance|support) of"
    r"|assisted by|reported-by:|credits?:",
    re.IGNORECASE,
)
# Kernel-style trailer marking AI help with the PATCH, not with discovery.
ASSIST_TRAILER = re.compile(r"assisted-by:\s*([^\n]+)", re.IGNORECASE)
SCHEMA = {
    "cve_id": pl.Utf8,
    "date_published": pl.Utf8,
    "assigner": pl.Utf8,
    "in_cve_list": pl.Boolean,
    "in_window": pl.Boolean,
    "own_signals": pl.List(pl.Utf8),
    "other_signals": pl.List(pl.Utf8),
    "terms": pl.List(pl.Utf8),
    "trackers": pl.List(pl.Utf8),
    "own_detected": pl.Boolean,
    "strong": pl.Boolean,
    "tracker_only": pl.Boolean,
}


@dataclass
class Entity:
    name: str
    kind: str
    ambiguous: bool
    rx: re.Pattern[str]


@dataclass
class Vocab:
    entities: list[Entity]
    domains: list[str]
    pilot_cnas: set[str]


@dataclass
class Cand:
    signals: set[str] = field(default_factory=set)
    terms: set[str] = field(default_factory=set)
    trackers: set[str] = field(default_factory=set)
    unambiguous: bool = False

    def add(self, signal: str, ents: list[Entity] | None = None, terms: list[str] | None = None):
        self.signals.add(signal)
        for e in ents or []:
            self.terms.add(e.name)
            self.unambiguous |= not e.ambiguous
        self.terms.update(terms or [])


def load_vocab(path: Path) -> Vocab:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    ents = [
        Entity(
            e["name"],
            e.get("kind", "organization"),
            bool(e.get("ambiguous", False)),
            re.compile(rf"\b(?:{p})\b", re.IGNORECASE),
        )
        for e in raw["entities"]
        for p in e["patterns"]
    ]
    pilots = {p.lower() for p in raw.get("pilot_cnas", [])}
    return Vocab(ents, [d.lower() for d in raw.get("domains", [])], pilots)


def match(text: str | None, vocab: Vocab) -> list[Entity]:
    return [e for e in vocab.entities if text and e.rx.search(text)]


def match_with_cue(text: str | None, vocab: Vocab, window: int = 60) -> list[Entity]:
    """Free-text match: needs a discovery cue just before the term; generic phrases excluded."""
    out: list[Entity] = []
    text = text or ""
    for e in vocab.entities:
        if e.kind == "supporting":
            continue
        for m in e.rx.finditer(text):
            if DISCOVERY_CUE.search(text[max(0, m.start() - window) : m.start()]):
                out.append(e)
                break
    return out


def assist_trailer_terms(text: str | None, vocab: Vocab) -> list[str]:
    return sorted({e.name for t in ASSIST_TRAILER.findall(text or "") for e in match(t, vocab)})


def host_hits(urls: list[str] | None, vocab: Vocab) -> list[str]:
    hits: set[str] = set()
    for u in urls or []:
        host = (urlparse(u).hostname or "").lower()
        hits.update(d for d in vocab.domains if host == d or host.endswith("." + d))
    return sorted(hits)


def _scan_text(cand_get, cve: str, text: str | None, signal: str, vocab: Vocab) -> None:
    if ents := match_with_cue(text, vocab):
        cand_get(cve).add(signal, ents)
    if trailer := assist_trailer_terms(text, vocab):
        cand_get(cve).add("assisted_by_trailer", terms=trailer)


def build(
    vocab_path: Path, interim: Path, out_path: Path, since: str = "2024-07-01"
) -> dict[str, Any]:
    vocab = load_vocab(vocab_path)
    cands: dict[str, Cand] = {}

    def get(cve: str) -> Cand:
        return cands.setdefault(cve, Cand())

    recs = pl.read_parquet(interim / "cvelist/records.parquet")
    meta = {
        r[0]: (r[1], r[2])
        for r in recs.select("cve_id", "date_published", "assigner_short_name").iter_rows()
    }
    scope = recs.filter(pl.col("date_published") >= since)
    scope_ids = set(scope["cve_id"].to_list())

    cred = pl.read_parquet(interim / "cvelist/credits.parquet")
    for cve, ctype, value in cred.select("cve_id", "type", "value").iter_rows():
        if cve in scope_ids and (ents := match(value, vocab)):
            get(cve).add("tool_credit" if ctype == "tool" else "credit", ents)

    cols = ("cve_id", "title", "description", "ref_urls", "assigner_short_name")
    for cve, title, desc, urls, assigner in scope.select(cols).iter_rows():
        _scan_text(get, cve, f"{title or ''}\n{desc or ''}", "description", vocab)
        if hosts := host_hits(urls, vocab):
            get(cve).add("ref_domain", terms=hosts)
        if assigner and assigner.lower() in vocab.pilot_cnas:
            get(cve).add("pilot_cna", terms=[assigner])

    osv_pairs = duckdb.sql(
        f"""SELECT DISTINCT a.alias, c.name
            FROM read_parquet('{interim}/osv/credits/*.parquet') c
            JOIN read_parquet('{interim}/osv/aliases/*.parquet') a USING (osv_id)
            WHERE a.alias LIKE 'CVE-%'"""
    ).fetchall()
    for cve, name in osv_pairs:
        if cve in scope_ids and (ents := match(name, vocab)):
            get(cve).add("osv_credit", ents)

    det_path = interim / "osv/details_scoped.parquet"
    if det_path.exists():
        for cve, text in pl.read_parquet(det_path).select("cve_id", "details").iter_rows():
            if cve in scope_ids:
                _scan_text(get, cve, text, "osv_details", vocab)

    trk = pl.read_parquet(interim / "trackers/tracker_cves.parquet")
    for tracker, cve in trk.select("tracker", "cve_id").iter_rows():
        get(cve).trackers.add(tracker)

    rows = []
    for cve, c in sorted(cands.items()):
        own = sorted(c.signals & OWN_SIGNALS)
        strong = bool(own) and (c.unambiguous or len(own) >= 2 or bool(STRONG_ALONE & set(own)))
        pub, assigner = meta.get(cve, (None, None))
        rows.append(
            {
                "cve_id": cve,
                "date_published": pub,
                "assigner": assigner,
                "in_cve_list": cve in meta,
                "in_window": bool(pub and pub >= STUDY_START),
                "own_signals": own,
                "other_signals": sorted(c.signals - OWN_SIGNALS),
                "terms": sorted(c.terms),
                "trackers": sorted(c.trackers),
                "own_detected": bool(own),
                "strong": strong,
                "tracker_only": not own and bool(c.trackers),
            }
        )
    df = pl.DataFrame(rows, schema=SCHEMA)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.write_parquet(out_path)
    return {
        "candidates": df.height,
        "own_detected": int(df["own_detected"].sum()),
        "strong": int(df["strong"].sum()),
        "tracker_only": int(df["tracker_only"].sum()),
        "in_window": int(df["in_window"].sum()),
        "assisted_by_trailer": int(df["other_signals"].list.contains("assisted_by_trailer").sum()),
    }
