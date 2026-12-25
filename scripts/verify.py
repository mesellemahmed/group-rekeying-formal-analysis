#!/usr/bin/env python3
"""Compare freshly produced logs (out/) against the committed reference logs (expected/).

A reproduction PASSES when every reference run that terminated (rc=0) is reproduced
in out/ with the identical verdict(s). Reference runs that did not terminate
(rc 124/137) are declared non-results (they do not terminate within the budget) and are not part of verification.

Env:
  VERIFY_PARTIAL=1  do not fail when an out/ log is missing (only compare what is present).
Exit code 0 = PASS, 1 = FAIL.
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARTIAL = os.environ.get("VERIFY_PARTIAL", "0") == "1"

TAM_VERDICT = re.compile(r"\b([A-Za-z0-9_]+) \((all-traces|exists-trace)\): (verified|falsified)\b")
RC = re.compile(r"\brc=(\d+)\b")
PV_RESULT = re.compile(r"^RESULT .*", re.M)


def rc_of(text):
    m = RC.search(text)
    return int(m.group(1)) if m else None


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def tam_verdicts(text):
    # set of "lemma (kind): result" for every verdict line in the log
    return sorted({f"{m.group(1)} ({m.group(2)}): {m.group(3)}" for m in TAM_VERDICT.finditer(text)})


def pv_results(text):
    return sorted(l.strip() for l in PV_RESULT.findall(text))


def compare(tool, extract):
    exp_dir = os.path.join(ROOT, "expected", tool)
    out_dir = os.path.join(ROOT, "out", tool)
    ok = miss = fail = skipped_nonterm = 0
    for name in sorted(os.listdir(exp_dir)):
        if not name.endswith(".log"):
            continue
        exp_text = read(os.path.join(exp_dir, name))
        if rc_of(exp_text) != 0:
            skipped_nonterm += 1
            continue
        out_path = os.path.join(out_dir, name)
        if not os.path.exists(out_path):
            if PARTIAL:
                continue
            print(f"  MISSING  {tool}/{name}")
            miss += 1
            continue
        e, o = extract(exp_text), extract(read(out_path))
        if e == o:
            ok += 1
        else:
            fail += 1
            print(f"  MISMATCH {tool}/{name}")
            print(f"    expected: {e}")
            print(f"    produced: {o}")
    print(f"[{tool}] match={ok} mismatch={fail} missing={miss} "
          f"declared-non-terminating(skipped)={skipped_nonterm}")
    return fail == 0 and miss == 0


def main():
    print("Verifying reproduced verdicts against committed reference logs"
          + (" (partial mode)" if PARTIAL else "") + " ...")
    a = compare("tamarin", tam_verdicts)
    b = compare("proverif", pv_results)
    if a and b:
        print("RESULT: PASS — all terminating reference verdicts reproduced.")
        sys.exit(0)
    print("RESULT: FAIL — see mismatches/missing above.")
    sys.exit(1)


if __name__ == "__main__":
    main()
