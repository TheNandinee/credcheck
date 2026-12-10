import os
import subprocess
from pathlib import Path
from typing import Annotated

import httpx
import typer
from dotenv import load_dotenv
from rich import print

from credcheck.ingest import cvelist, manifest

load_dotenv()
app = typer.Typer(no_args_is_help=True)
ingest_app = typer.Typer(no_args_is_help=True, help="Ingest raw sources into Parquet.")
app.add_typer(ingest_app, name="ingest")

UA = f"credcheck/0.0.1 (+{os.getenv('CREDCHECK_CONTACT_EMAIL', 'unset')})"
CVE_API = "https://cveawg.mitre.org/api/cve/{}"
OSV_API = "https://api.osv.dev/v1/vulns/{}"


@app.command()
def hello(
    cve_id: Annotated[str, typer.Argument(help="CVE ID to look up")] = "CVE-2025-59734",
) -> None:
    """Smoke test: show CNA credits for one CVE and whether OSV has it."""
    with httpx.Client(timeout=30, headers={"User-Agent": UA}) as c:
        r = c.get(CVE_API.format(cve_id))
        r.raise_for_status()
        credits = r.json().get("containers", {}).get("cna", {}).get("credits", [])
        print(f"[bold]{cve_id}[/bold] CNA credits:", credits or "none")
        o = c.get(OSV_API.format(cve_id))
        print("OSV:", "found" if o.status_code == 200 else f"HTTP {o.status_code}")


@app.command()
def version() -> None:
    print("credcheck 0.0.1")


@ingest_app.command("cvelist")
def ingest_cvelist(
    root: Annotated[Path, typer.Option(help="cvelistV5 clone")] = Path("data/raw/cvelistV5"),
    out: Annotated[Path, typer.Option(help="output directory")] = Path("data/interim/cvelist"),
) -> None:
    """Flatten CVE List V5 into records.parquet + credits.parquet and log to the manifest."""
    commit = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    stats = cvelist.ingest(root, out)
    for key in ("records", "credits"):
        p = Path(stats[f"{key}_path"])
        manifest.append(
            {
                "source": "cvelistV5",
                "upstream_commit": commit,
                "path": str(p),
                "sha256": manifest.file_sha256(p),
                "rows": stats[f"n_{key}"],
            }
        )
    print(stats)


@ingest_app.command("osv")
def ingest_osv(
    zip_path: Annotated[Path, typer.Option(help="OSV all.zip")] = Path("data/raw/osv/all.zip"),
    out: Annotated[Path, typer.Option(help="output directory")] = Path("data/interim/osv"),
) -> None:
    """Flatten the OSV dump into records/aliases/credits/fix_events/refs Parquet parts."""
    from credcheck.ingest import osv

    headers = zip_path.with_suffix(".zip.headers")
    stats = osv.ingest(zip_path, out)
    manifest.append(
        {
            "source": "osv-all.zip",
            "input_path": str(zip_path),
            "input_sha256": manifest.file_sha256(zip_path),
            "input_headers": headers.read_text() if headers.exists() else None,
            "out_dir": str(out),
            **stats,
        }
    )
    print(stats)


@ingest_app.command("trackers")
def ingest_trackers(
    root: Annotated[Path, typer.Option(help="archived trackers")] = Path("data/raw/trackers"),
    out: Annotated[Path, typer.Option(help="output parquet")] = Path(
        "data/interim/trackers/tracker_cves.parquet"
    ),
) -> None:
    """Extract CVE IDs + snippets from archived tracker pages/repos; log hashes to manifest."""
    from credcheck.ingest import trackers

    stats = trackers.ingest(root, out)
    commits = {p.stem: p.read_text().strip() for p in (root / "_repos").glob("*.commit")}
    manifest.append({"source": "trackers", "out": str(out), "repo_commits": commits, **stats})
    print({k: v for k, v in stats.items() if k != "files"})


detect_app = typer.Typer(no_args_is_help=True, help="Assemble AI-linked CVE candidates.")
app.add_typer(detect_app, name="detect")


@detect_app.command("candidates")
def detect_candidates(
    vocab: Annotated[Path, typer.Option(help="entity vocabulary")] = Path(
        "codebook/vocab/ai_entities.yaml"
    ),
    out: Annotated[Path, typer.Option(help="output parquet")] = Path(
        "data/interim/candidates/candidates_v0.parquet"
    ),
) -> None:
    """Combine credit/description/reference/OSV/pilot/tracker signals into candidates."""
    from credcheck.detect import candidates

    stats = candidates.build(vocab, Path("data/interim"), out)
    manifest.append(
        {
            "source": "detect.candidates",
            "vocab": str(vocab),
            "vocab_sha256": manifest.file_sha256(vocab),
            "out": str(out),
            "sha256": manifest.file_sha256(out),
            **stats,
        }
    )
    print(stats)


@ingest_app.command("osv-details")
def ingest_osv_details(
    zip_path: Annotated[Path, typer.Option(help="OSV all.zip")] = Path("data/raw/osv/all.zip"),
    out: Annotated[Path, typer.Option(help="output parquet")] = Path(
        "data/interim/osv/details_scoped.parquet"
    ),
    since: Annotated[str, typer.Option(help="CVE published on/after")] = "2024-07-01",
) -> None:
    """Extract OSV `details` text for in-scope CVEs and all tracker CVEs."""
    import polars as pl

    from credcheck.ingest import osv

    recs = pl.read_parquet("data/interim/cvelist/records.parquet")
    scope = set(recs.filter(pl.col("date_published") >= since)["cve_id"].to_list())
    trk = set(pl.read_parquet("data/interim/trackers/tracker_cves.parquet")["cve_id"].to_list())
    stats = osv.extract_details(zip_path, scope | trk, out)
    manifest.append(
        {"source": "osv-details", "out": str(out), "sha256": manifest.file_sha256(out), **stats}
    )
    print(stats)


coding_app = typer.Typer(no_args_is_help=True, help="Coding sample, evidence packets, coding.")
app.add_typer(coding_app, name="coding")


@coding_app.command("sample")
def coding_sample(
    out: Annotated[Path, typer.Option(help="sample CSV")] = Path("labels/sample_v1.csv"),
    cal: Annotated[Path, typer.Option(help="calibration CSV")] = Path("labels/calibration_v1.csv"),
) -> None:
    """Draw the stratified, seed-fixed coding sample + reliability and calibration sets."""
    from credcheck.coding import sample

    stats = sample.draw(Path("data/interim"), out, cal)
    manifest.append(
        {
            "source": "coding.sample",
            "seed": sample.SEED,
            "plan": sample.PLAN,
            "sample_sha256": manifest.file_sha256(out),
            "calibration_sha256": manifest.file_sha256(cal),
            **stats,
        }
    )
    print(stats)


@coding_app.command("packets")
def coding_packets(
    out: Annotated[Path, typer.Option(help="packet dir")] = Path("data/interim/packets"),
) -> None:
    """Build one evidence packet per CVE in the sample and calibration sets."""
    from credcheck.coding import packets

    stats = packets.build(
        Path("data/interim"),
        [Path("labels/sample_v1.csv"), Path("labels/calibration_v1.csv")],
        out,
        Path("data/raw/trackers/_berkeley_details"),
    )
    print(stats)


@coding_app.command("code")
def coding_code(
    coder: Annotated[str, typer.Option(help="coder id, e.g. A or B")],
    set_name: Annotated[
        str, typer.Option("--set", help="calibration|sample|reliability|retest")
    ] = "calibration",
    packets_dir: Annotated[Path, typer.Option(help="packet dir")] = Path("data/interim/packets"),
    redo: Annotated[list[str] | None, typer.Option(help="re-code these CVE IDs")] = None,
) -> None:
    """Code records one by one. Ctrl-C to stop; re-run to resume."""
    from credcheck.coding import form

    form.run(coder, set_name, packets_dir, redo)
