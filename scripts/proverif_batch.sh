#!/bin/sh
# Runs inside the koenyskout/proverif:version2.05 container (started by docker-compose).
# Runs ProVerif on each committed scenario (.pv) and writes one raw log to /w/out/proverif/.
# The .pv files are the committed output of gen.py (kept for provenance); this batch runs
# them directly so the container needs no Python.
set -u
OUT=/w/out/proverif
mkdir -p "$OUT"
TMO=${TMO:-600}
MODELS="M_PtP_base M_PtP_hgetoff \
M_O2M_pi2off_leaveB M_O2M_pi2off_joinC M_O2M_pi2on_leaveB M_O2M_pi2on_joinC \
M_GIKEv2_base M_GIKEv2_mu1 M_GIKEv2_implicit M_GIKEv2_alpha M_GIKEv2_past \
M_GIKEv2_join_pi2off M_GIKEv2_join_pi2on"

for M in $MODELS; do
  log="$OUT/$M.log"
  start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  timeout "$TMO" proverif "$M.pv" > "$log" 2>&1
  rc=$?
  end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  {
    echo "# model=$M.pv start=$start end=$end rc=$rc"
    echo "# tool=proverif 2.05 (docker koenyskout/proverif:version2.05)"
  } >> "$log"
  echo "== $M (rc=$rc)"; grep -E '^RESULT' "$log" || true
done
echo "== ProVerif batch done; logs in out/proverif/ =="
