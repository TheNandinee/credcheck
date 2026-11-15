import os

import httpx
import typer
from dotenv import load_dotenv
from rich import print

load_dotenv()
app = typer.Typer(no_args_is_help=True)
UA = f"credcheck/0.0.1 (+{os.getenv('CREDCHECK_CONTACT_EMAIL', 'unset')})"
CVE_API = "https://cveawg.mitre.org/api/cve/{}"
OSV_API = "https://api.osv.dev/v1/vulns/{}"


@app.command()
def hello(
    cve_id: str = typer.Argument("CVE-2025-59734", help="CVE ID to look up"),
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
