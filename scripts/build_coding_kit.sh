#!/usr/bin/env bash
# Second-coder kit: wheel + codebook + protocol + vocab + packets (calibration + reliability).
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(head -1 codebook/CODEBOOK.md | grep -oE 'v[0-9]+\.[0-9]+(\.[0-9]+)?')
KIT="dist/credcheck-coding-kit-$VER"
rm -rf "$KIT" "$KIT.zip"
mkdir -p "$KIT/labels" "$KIT/codebook/vocab" "$KIT/data/interim/packets" "$KIT/wheel"
uv build --wheel -o "$KIT/wheel" -q
cp codebook/CODEBOOK.md "$KIT/codebook/"
cp codebook/vocab/ai_entities.yaml "$KIT/codebook/vocab/"
cp docs/coding-kit/README-coder-B.md "$KIT/README.md"
cp docs/coding-kit/CODING-PROTOCOL.md "$KIT/"
uv run python - "$KIT" <<'PY'
import sys
from pathlib import Path
import polars as pl
kit = Path(sys.argv[1])
smp = pl.read_csv("labels/sample_v1.csv").filter(pl.col("reliability"))
smp.select("order", "cve_id", "reliability").write_csv(kit / "labels/sample_v1.csv")
cal = pl.read_csv("labels/calibration_v1.csv").select("cve_id")
cal.write_csv(kit / "labels/calibration_v1.csv")
ids = smp["cve_id"].to_list() + cal["cve_id"].to_list()
for c in ids:
    (kit / f"data/interim/packets/{c}.md").write_text(
        Path(f"data/interim/packets/{c}.md").read_text(encoding="utf-8"), encoding="utf-8")
print(f"packets: {len(ids)}  (reliability {smp.height}, calibration {cal.height})")
PY
(cd dist && zip -qr "$(basename "$KIT").zip" "$(basename "$KIT")")
shasum -a 256 "$KIT.zip"
echo "kit: $KIT.zip"
