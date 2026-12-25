#!/bin/sh
# Runs inside the lmandrelli/tamarin-prover:1.10.0 container (started by docker-compose).
# Proves each lemma of M_PtP.spthy and writes one raw log per run to /w/out/tamarin/.
# The default set is the one that terminates within the budget. HEAVY=1 additionally
# attempts the lemmas that do NOT terminate (expected: time/memory budget exhausted);
# those are declared non-results (they do not terminate within the budget), not verdicts.
set -u
MODEL=M_PtP.spthy
OUT=/w/out/tamarin
mkdir -p "$OUT"
TMO=${TMO:-1800}

run() { # variant  lemma  [flags...]
  variant=$1; lemma=$2; shift 2
  log="$OUT/M_PtP__${variant}.log"
  start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  timeout "$TMO" tamarin-prover --prove="$lemma" "$@" "$MODEL" > "$log" 2>&1
  rc=$?
  end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  {
    echo "# model=$MODEL variant=$variant flags=--prove=$lemma $* timeout_s=$TMO start=$start end=$end rc=$rc"
    echo "# tool=tamarin-prover 1.10.0 (docker lmandrelli/tamarin-prover:1.10.0)"
  } >> "$log"
  verdict=$(grep -oE '\((all-traces|exists-trace)\): (verified|falsified)' "$log" | head -1)
  echo "  $variant (rc=$rc) $verdict"
}

echo "== Tamarin: terminating set =="
run P1_auth                              P1_auth
run P1_agree                             P1_agree
run ctx_origin_req                       ctx_origin_req
run pop_secret                           pop_secret
run ctx_secret                           ctx_secret
run holds_from_install                   holds_from_install
run key_secret_honest                    key_secret_honest
run resp_sources                         resp_sources
run rekey_sources                        rekey_sources
run Z_join                               Z_join
run V1_join_leave_install                V1_join_leave_install
run V3_leave_rejoin                      V3_leave_rejoin
run V5_catchup                           V5_catchup
run V9_leave_capture_rejoin              V9_leave_capture_rejoin
run V9_leave_capture_rejoin_AUTHZ_REVOKED V9_leave_capture_rejoin -D=AUTHZ_REVOKED
run V10_evict_capture_rejoin             V10_evict_capture_rejoin
run V10_evict_capture_rejoin_AUTHZ_REVOKED V10_evict_capture_rejoin -D=AUTHZ_REVOKED
run V_connectivity                       V_connectivity
run P2_secret_HGET_OFF                   P2_secret -D=HGET_OFF
run P4p_evict                            P4p_evict
run P4p_evict_AUTHZ_REVOKED              P4p_evict -D=AUTHZ_REVOKED
run P4p_evict_TOK_FORGET_EVICT           P4p_evict -D=TOK_FORGET_EVICT
run P4p_adv                              P4p_adv
run P4p_adv_AUTHZ_REVOKED                P4p_adv -D=AUTHZ_REVOKED
run P4p_adv_TOK_FORGET_EVICT             P4p_adv -D=TOK_FORGET_EVICT
run P_Rejoin                             P_Rejoin
run P_Rejoin_AUTHZ_REVOKED               P_Rejoin -D=AUTHZ_REVOKED
run P_Rejoin_TOK_FORGET_LEAVE            P_Rejoin -D=TOK_FORGET_LEAVE

if [ "${HEAVY:-0}" = "1" ]; then
  echo "== Tamarin: declared non-terminating set (expected to hit the budget) =="
  run P2_secret                          P2_secret
  run P2_BS                              P2_BS
  run P2_FS                              P2_FS
  run P2_Past                            P2_Past
  run P3_order                           P3_order
  run P3_order_PI1_OFF                   P3_order -D=PI1_OFF
  run P5_no_stale_accept                 P5_no_stale_accept
  run P5_no_stale_accept_RETAIN          P5_no_stale_accept -D=RETAIN
  run V8_past_premises                   V8_past_premises
fi
echo "== Tamarin batch done; logs in out/tamarin/ =="
