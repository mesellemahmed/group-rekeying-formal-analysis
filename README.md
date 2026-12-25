# Mechanized analysis of IETF group key management under member compromise

A self-contained, reproducible artifact of a formal analysis of the group-rekeying
machinery of three IETF texts — the ACE group-communication framework (RFC 9594), its
Group OSCORE profile, and G-IKEv2 (RFC 9838). In a single adversary model it asks which
history-relative security properties each mechanism guarantees when a current or former
member is compromised. The analysis is carried by two mechanized models:

- a **Tamarin** model (`models/tamarin/M_PtP.spthy`) for authentication (P1), authorization
  after eviction (P4'), and rejoin-after-capture (P-Rejoin), plus auxiliary and
  sanity (`exists-trace`) lemmas, proved for an unbounded number of sessions;
- a family of **ProVerif** scenarios (`models/proverif/*.pv`) for the epoch-secrecy
  properties (backward/forward/past secrecy) and for the one-to-many and G-IKEv2
  mechanisms, under fixed membership scenarios.

This repository lets anyone re-run both tools and check that the verdicts match the
committed reference verdicts, using **Docker only** — no local install of Tamarin,
ProVerif or Python is required.

## Requirements

- Docker (Engine 20.10+).
- The Docker **Compose** plugin (`docker compose version`).
- Disk/RAM: the ProVerif scenarios are light (minutes, ~1 GB). The Tamarin terminating
  set runs on a few GB; a handful of lemmas benefit from more memory, so the
  `tamarin` service requests up to 12 GB by default (override with `TAMARIN_MEM`).

The two prover images are pulled from public registries on first run:
`koenyskout/proverif:version2.05` and `lmandrelli/tamarin-prover:1.10.0`.

## One-command reproduction

```sh
./reproduce.sh
```

This runs the ProVerif scenarios, then the terminating Tamarin lemmas, writes fresh raw
logs to `out/`, and verifies them against the committed reference logs in `expected/`.
On success it prints:

```
RESULT: PASS — all terminating reference verdicts reproduced.
```

Equivalently, step by step:

```sh
docker compose run --rm proverif    # -> out/proverif/*.log
docker compose run --rm tamarin     # -> out/tamarin/*.log
docker compose run --rm verify      # compares out/ against expected/
```

### The declared non-terminating lemmas

Nine Tamarin lemmas (the full epoch-secrecy statements `P2_*`, the ordering statement
`P3_order`, the stale-acceptance statement `P5_no_stale_accept`, and the `V8` witness) do
**not** terminate within the budget; they are reported as non-results, and the secrecy
questions they state are answered instead by the ProVerif scenarios. They are skipped by
default. To attempt them anyway (expect the time/memory budget to be hit):

```sh
HEAVY=1 ./reproduce.sh
```

`verify.py` never depends on these: it checks only the runs that terminated in the
reference set.

## What the verifier checks

`scripts/verify.py` compares, for every reference run that terminated (`rc=0`):

- **Tamarin** — the `lemma (all-traces|exists-trace): verified|falsified` verdict line;
- **ProVerif** — the full set of `RESULT ...` lines.

A single differing verdict makes the run fail (non-zero exit). The committed reference
logs under `expected/` also carry per-run provenance (flags, timestamps, return code,
tool version) and `SHA256SUMS` manifests.

## Repository layout

```
models/tamarin/         M_PtP.spthy (the Tamarin model)
models/proverif/        15 scenario files (*.pv) and gen.py (the generator, kept for provenance)
expected/tamarin/       38 reference logs + SHA256SUMS
expected/proverif/      15 reference logs + SHA256SUMS
scripts/                tamarin_batch.sh, proverif_batch.sh (run inside the containers), verify.py
docker-compose.yml      the three services: proverif, tamarin, verify
reproduce.sh            the one-command entry point
out/                    fresh logs produced by a run (git-ignored)
```

## Regenerating the ProVerif scenarios

The ProVerif `.pv` files are the committed output of `models/proverif/gen.py`; the batch
runs them directly, so the container needs no Python. To regenerate them you need a local
Python 3: `python3 models/proverif/gen.py`.

## Third-party components

Tamarin prover and ProVerif are third-party tools; the Docker images above are published
by their respective maintainers on Docker Hub. See `LICENSE` for the terms covering the
material authored for this artifact.
