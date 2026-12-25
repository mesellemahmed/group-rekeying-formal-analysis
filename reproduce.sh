#!/bin/sh
# One-command reproduction. Requires Docker + the Compose plugin on the host (nothing else).
#
#   ./reproduce.sh            run ProVerif + the terminating Tamarin set, then verify
#   HEAVY=1 ./reproduce.sh    also attempt the declared non-terminating Tamarin lemmas
#
# Fresh logs are written to out/ (git-ignored) and checked against the committed
# reference logs in expected/. The script exits non-zero if any verdict differs.
set -eu
cd "$(dirname "$0")"
mkdir -p out/tamarin out/proverif

echo "[1/3] ProVerif ..."
docker compose run --rm proverif

echo "[2/3] Tamarin (terminating set; set HEAVY=1 to also attempt the non-terminating lemmas) ..."
docker compose run --rm tamarin

echo "[3/3] Verifying reproduced verdicts against expected/ ..."
docker compose run --rm verify

echo "Done."
