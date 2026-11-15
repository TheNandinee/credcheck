#!/usr/bin/env bash
# Archive public AI-CVE trackers. Polite: one pass, 2 s between requests, identified UA.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f .env ]; then set -a; . ./.env; set +a; fi
D=$(date -u +%Y-%m-%d)
UA="credcheck/0.0.1 (academic research; contact: ${CREDCHECK_CONTACT_EMAIL:-unset})"
R=data/raw/trackers

fetch() {  # name url outfile
  mkdir -p "$R/$1"
  curl -sSL --fail -A "$UA" -o "$R/$1/$3" "$2" && sleep 2
}

clone() {  # name repo_url
  local dir="$R/_repos/$1"
  if [ -d "$dir/.git" ]; then git -C "$dir" pull --ff-only -q; else
    git clone -q --depth 1 "$2" "$dir"; fi
  git -C "$dir" rev-parse HEAD > "$R/_repos/$1.commit"
}

# Blog/page trackers
fetch stingrai  "https://www.stingrai.io/blog/ai-attributed-cve-tracker-2026-verified-credits" "$D-tracker.html"
fetch stingrai  "https://www.stingrai.io/blog/cve-credit-ai-attribution-gap-2026"              "$D-credit-gap.html"
fetch stingrai  "https://www.stingrai.io/blog/verify-ai-vulnerability-discovery-claims"        "$D-verify.html"
fetch vulncheck "https://www.vulncheck.com/blog/anthropic-glasswing-november-update"           "$D-glasswing-nov.html"
fetch berkeley  "https://vuln.cs.berkeley.edu/"                                                "$D-index.html"

# AISLE: paginated; stop when a page adds no new CVE IDs (hard cap 300)
rm -f "$R"/aisle/*.html
seen=$(mktemp); page=$(mktemp)
for p in $(seq 1 300); do
  out="$D-cve-discoveries-p$p.html"
  fetch aisle "https://aisle.com/cve-discoveries?page=$p" "$out" || break
  grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}' "$R/aisle/$out" | sort -u > "$page"
  if [ "$(comm -23 "$page" "$seen" | wc -l)" -eq 0 ]; then rm "$R/aisle/$out"; break; fi
  sort -u "$page" "$seen" -o "$seen"
done
echo "aisle pages kept: $(ls "$R"/aisle/*.html | wc -l)"

# Repo trackers (only the relevant subtree is copied into the tracker dir)
clone securin      "https://github.com/securin-public/frontier-ai-cve-tracker"
clone tecunningham "https://github.com/tecunningham/ai-discovery-data"
mkdir -p "$R/securin" "$R/tecunningham-osv"
rsync -a --delete --exclude .git "$R/_repos/securin/" "$R/securin/repo/"
rsync -a --delete "$R/_repos/tecunningham/problems/cyber-osv-cves/" "$R/tecunningham-osv/repo/"

echo "done: $(find $R -type f -not -path '*/_repos/*' | wc -l) files"
