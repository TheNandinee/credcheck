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
