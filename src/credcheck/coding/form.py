"""Phase 4.4: terminal coding form. Only codebook values accepted; one JSONL line per record.

Blind by construction: reads ONLY the current coder's own label file.
"""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path

import polars as pl
from rich.console import Console
from rich.markdown import Markdown
from rich.prompt import Prompt

LEVELS = ["generated", "augmented", "assisted", "unspecified"]
FLAGS = {
    "duplicate_or_rediscovery",
    "re_credited",
    "record_advisory_inconsistent",
    "reserved_or_unpublished",
    "disputed_or_rejected",
    "automated_non_ai_tool",
    "kernel_trailer",
    "ai_vendor_affiliation",
    "security_relevance_disputed",
}
# (key, prompt, choices); choices=None means free text
DISCOVERY_FIELDS = [
    ("F2_claimed_level", "F2 claimed level", LEVELS),
    (
        "F3_claim_source",
        "F3 claim source",
        ["cve_record", "advisory", "commit", "finder_disclosure", "secondary"],
    ),
    ("F4_supported_level", "F4 supported level", [*LEVELS, "none", "unverifiable"]),
    ("F5_evidence_level", "F5 evidence level", ["E5", "E4", "E3", "E2", "E1", "E0"]),
    ("F6_support_independent", "F6 support independent", ["yes", "no", "na"]),
    ("F7_human_review", "F7 human review stated", ["full", "partial", "none", "unstated"]),
    ("F8_human_named_finder", "F8 human named finder", ["yes", "no"]),
]
FIX_FIELDS = [
    ("F9_fix_ai", "F9 AI in fix", ["none", "assisted_patch", "ai_generated_patch", "unknown"]),
    ("F10_fix_author_is_finder_org", "F10 fix author = finder org", ["yes", "no", "unknown"]),
    ("F10b_fix_follows_proposal", "F10b fix follows finder proposal", ["yes", "no", "unknown"]),
]
SETS = {
    "calibration": ("labels/calibration_v1.csv", None),
    "sample": ("labels/sample_v1.csv", None),
    "reliability": ("labels/sample_v1.csv", "reliability"),
    "retest": ("labels/sample_v1.csv", "reliability"),
}


def codebook_version(path: Path = Path("codebook/CODEBOOK.md")) -> str:
    m = re.search(r"v(\d+\.\d+(?:\.\d+)?)", path.read_text(encoding="utf-8").splitlines()[0])
    return m.group(1) if m else "unknown"


def parse_flags(raw: str) -> list[str] | None:
    flags = sorted({f.strip() for f in raw.split(",") if f.strip()})
    return flags if set(flags) <= FLAGS else None


def parse_urls(raw: str) -> list[str] | None:
    urls = raw.split()
    return urls if urls and all(u.startswith(("http://", "https://")) for u in urls) else None


def normalise(labels: dict[str, object]) -> dict[str, object]:
    """Apply codebook skip/consistency rules."""
    out = dict(labels)
    if out.get("F1_ai_linked") == "no":
        for key, _, _ in DISCOVERY_FIELDS:
            out[key] = "na"
    if out.get("F4_supported_level") in {"none", "unverifiable"}:
        out["F6_support_independent"] = "na"
    return out


def load_set(name: str) -> list[str]:
    path, flag = SETS[name]
    df = pl.read_csv(path)
    if flag:
        df = df.filter(pl.col(flag))
    if "order" in df.columns:
        df = df.sort("order")
    if name == "sample" and "reliability" in df.columns:
        df = df.sort("reliability", descending=True, maintain_order=True)
    return df["cve_id"].to_list()


def _ask_all(con: Console) -> dict[str, object]:
    labels: dict[str, object] = {}
    labels["F1_ai_linked"] = Prompt.ask(
        "F1 AI linked to DISCOVERY", choices=["yes", "no", "unclear"]
    )
    if labels["F1_ai_linked"] != "no":
        for key, text, choices in DISCOVERY_FIELDS:
            if key == "F6_support_independent" and labels.get("F4_supported_level") in {
                "none",
                "unverifiable",
            }:
                continue
            labels[key] = Prompt.ask(text, choices=choices)
    for key, text, choices in FIX_FIELDS:
        labels[key] = Prompt.ask(text, choices=choices)
    while (
        flags := parse_flags(Prompt.ask("F11 flags (comma-separated, blank = none)", default=""))
    ) is None:
        con.print(f"[red]Unknown flag. Allowed: {', '.join(sorted(FLAGS))}[/red]")
    labels["F11_flags"] = flags
    labels["F12_entities"] = Prompt.ask(
        "F12 DISCOVERY entities (vocab names, comma-separated)", default=""
    )
    labels["F12b_fix_entities"] = Prompt.ask(
        "F12b FIX entities (vocab names, blank = none)", default=""
    )
    if labels["F1_ai_linked"] != "no":
        while (urls := parse_urls(Prompt.ask("F13 evidence URLs (space-separated)"))) is None:
            con.print("[red]Need >=1 URL starting with http(s)://[/red]")
    else:
        urls = parse_urls(Prompt.ask("F13 evidence URLs (optional)", default="")) or []
    labels["F13_evidence_urls"] = urls
    labels["F14_notes"] = Prompt.ask("F14 notes", default="")
    return normalise(labels)


def run(coder: str, set_name: str, packets_dir: Path, redo: list[str] | None = None) -> None:
    con = Console()
    ids = load_set(set_name)
    out = Path(f"labels/coder_{coder}/{set_name}.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    done = (
        {json.loads(line)["cve_id"] for line in out.read_text().splitlines() if line.strip()}
        if out.exists()
        else set()
    )
    todo = redo or [c for c in ids if c not in done]
    version = codebook_version()
    con.print(f"[bold]{set_name}[/bold]: {len(done)} done, {len(todo)} to go (codebook v{version})")
    for i, cve in enumerate(todo, start=1):
        con.rule(f"{cve}  ({len(done) + i}/{len(ids)})")
        pkt = packets_dir / f"{cve}.md"
        con.print(Markdown(pkt.read_text()) if pkt.exists() else "[red]No packet found[/red]")
        t0 = time.monotonic()
        try:
            labels = _ask_all(con)
        except (KeyboardInterrupt, EOFError):
            con.print("\n[yellow]Stopped. Current record not saved.[/yellow]")
            return
        rec = {
            "cve_id": cve,
            "coder": coder,
            "set": set_name,
            "codebook_version": version,
            "coded_at": datetime.now(UTC).isoformat(),
            "seconds": round(time.monotonic() - t0, 1),
            **labels,
        }
        with out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
    con.print("[green]Set complete.[/green]")
