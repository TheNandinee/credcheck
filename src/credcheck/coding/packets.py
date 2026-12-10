"""Phase 4.3: one evidence packet (markdown) per CVE, built from already-ingested data.

Packets show evidence, never verdicts: no stratum, weight, detector signals, or Berkeley
confidence label (Berkeley's cited sources ARE shown, as secondary evidence).
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import duckdb
import polars as pl

MAX_DESC = 2000
MAX_DETAILS = 1500


def _ids(id_files: list[Path]) -> list[str]:
    ids: set[str] = set()
    for p in id_files:
        ids |= set(pl.read_csv(p)["cve_id"].to_list())
    return sorted(ids)


def _group(rows: list[tuple], key: int = 0) -> dict[str, list[tuple]]:
    out: dict[str, list[tuple]] = defaultdict(list)
    for r in rows:
        out[r[key]].append(r)
    return out


def _berkeley(details_dir: Path) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in details_dir.rglob("*.json"):
        if f.name == "index.json":
            continue
        for rec in json.loads(f.read_text()).values():
            for ev in (rec.get("attribution") or {}).get("evidence") or []:
                out[rec.get("cve", "")].append(ev)
    return out


def _commit_link(repo: str | None, sha: str) -> str:
    if repo and "github.com" in repo:
        return f"{repo.rstrip('/').removesuffix('.git')}/commit/{sha}"
    return f"{repo} @ {sha}"


def _trim(text: str | None, n: int) -> str:
    text = (text or "").strip()
    return text if len(text) <= n else text[:n] + " […]"


def build(interim: Path, id_files: list[Path], out_dir: Path, bk_dir: Path) -> dict[str, int]:
    ids = _ids(id_files)
    con = duckdb.connect()
    con.register("ids", pl.DataFrame({"cve_id": ids}).to_arrow())

    def q(sql: str) -> list[tuple]:
        return con.sql(sql).fetchall()

    recs = {
        r[0]: r
        for r in q(
            f"""SELECT cve_id, date_published, assigner_short_name, state, title, description,
                       ref_urls, ref_tags
                FROM read_parquet('{interim}/cvelist/records.parquet')
                WHERE cve_id IN (SELECT cve_id FROM ids)"""
        )
    }
    creds = _group(
        q(
            f"""SELECT cve_id, type, value FROM read_parquet('{interim}/cvelist/credits.parquet')
                WHERE cve_id IN (SELECT cve_id FROM ids) ORDER BY cve_id, idx"""
        )
    )
    alias_rows = q(
        f"""SELECT alias, osv_id FROM read_parquet('{interim}/osv/aliases/*.parquet')
            WHERE alias IN (SELECT cve_id FROM ids)"""
    )
    osv_of = _group(alias_rows)
    con.register("oids", pl.DataFrame({"osv_id": [r[1] for r in alias_rows] or [""]}).to_arrow())
    ocreds = _group(
        q(
            f"""SELECT osv_id, type, name FROM read_parquet('{interim}/osv/credits/*.parquet')
                WHERE osv_id IN (SELECT osv_id FROM oids)"""
        )
    )
    fixes = _group(
        q(
            f"""SELECT DISTINCT osv_id, repo, commit
                FROM read_parquet('{interim}/osv/fix_events/*.parquet')
                WHERE event = 'fixed' AND osv_id IN (SELECT osv_id FROM oids)"""
        )
    )
    details = _group(
        q(
            f"""SELECT cve_id, osv_id, details
                FROM read_parquet('{interim}/osv/details_scoped.parquet')
                WHERE cve_id IN (SELECT cve_id FROM ids)"""
        )
    )
    trk = _group(
        q(
            f"""SELECT cve_id, tracker, snippet
                FROM read_parquet('{interim}/trackers/tracker_cves.parquet')
                WHERE cve_id IN (SELECT cve_id FROM ids)"""
        )
    )
    bk = _berkeley(bk_dir)

    out_dir.mkdir(parents=True, exist_ok=True)
    for cve in ids:
        r = recs.get(cve)
        osv_ids = sorted({o for _, o in osv_of.get(cve, [])})
        lines = [f"# {cve}"]
        if r:
            lines.append(f"Published {r[1]} · Assigner **{r[2]}** · State {r[3]}")
        else:
            lines.append("**Not in CVE List V5 snapshot** (reserved, unpublished, or invalid ID)")
        links = [
            f"[cve.org](https://www.cve.org/CVERecord?id={cve})",
            f"[NVD](https://nvd.nist.gov/vuln/detail/{cve})",
        ] + [f"[{o}](https://osv.dev/vulnerability/{o})" for o in osv_ids]
        lines += ["Links: " + " · ".join(links), "", "## S1 CVE record"]
        if r:
            lines.append(f"**Title:** {r[4] or '—'}")
            lines.append("\n**Credits:**\n")
            lines += [f"- [{t}] {v}" for _, t, v in creds.get(cve, [])] or ["- (none)"]
            lines += [
                "\n**Description:**\n",
                "",
                "> " + _trim(r[5], MAX_DESC).replace("\n", "\n> "),
            ]
            lines.append("\n**References:**\n")
            lines += [f"- {u}  `{t}`" if t else f"- {u}" for u, t in zip(r[6] or [], r[7] or [])]
        lines += ["", "## OSV"]
        oc = [c for o in osv_ids for c in ocreds.get(o, [])]
        lines.append("\n**OSV credits:**\n")
        lines += [f"- [{t}] {n}" for _, t, n in oc] or ["- (none)"]
        fx = [f for o in osv_ids for f in fixes.get(o, [])]
        lines.append("\n**Fix commits (OSV GIT `fixed`):**\n")
        lines += [f"- {_commit_link(repo, sha)}" for _, repo, sha in fx] or ["- (none)"]
        for _, oid, text in details.get(cve, [])[:2]:
            lines += [
                f"**OSV details ({oid}):**",
                "",
                "> " + _trim(text, MAX_DETAILS).replace("\n", "\n> "),
            ]
        lines += ["", "## S5 Secondary sources"]
        lines += [f"- **{t}**: …{s}…" for _, t, s in trk.get(cve, [])] or [
            "- (no tracker lists it)"
        ]
        for ev in bk.get(cve, [])[:6]:
            src = ev.get("source_url") or ev.get("source_name", "")
            lines.append(f"- **berkeley-cited** ({ev.get('source_kind', '?')}): {src}")
        (out_dir / f"{cve}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"packets": len(ids), "missing_from_cve_list": sum(1 for c in ids if c not in recs)}
