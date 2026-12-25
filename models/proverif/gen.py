# gen.py -- generates the ProVerif scenario models for the P2 family (M-PtP, M-O2M, M-GIKEv2).
# Scenarios are fixed KDC programs (declared bound); adversary, replays and member loops are unbounded.
# Usage: python gen.py  -> writes *.pv next to this file.
import pathlib
HERE = pathlib.Path(__file__).parent

COMMON = r"""
free c: channel.
type key.  type skey.  type pkey.
fun senc(bitstring, key): bitstring.
reduc forall m: bitstring, k: key; sdec(senc(m, k), k) = m.
fun pk(skey): pkey.
fun sign(bitstring, skey): bitstring.
reduc forall m: bitstring, k: skey; checksign(sign(m, k), pk(k)) = m.
fun h(key, bitstring): key.            (* clé de réponse liée à la requête (OSCORE) *)
const tJoin, tNode, tRoot, tRekey: bitstring.
free e1, e2, e3, e4, e5: bitstring.    (* numéros d'époque, publics *)
"""

# ---------------------------------------------------------------- M-PtP
def ptp(hget_off: bool) -> str:
    extra = "  out(c, senc((tRekey, e3, K3), ctxB));   (* H-GET off : rattrapage servi sans contrôle d'appartenance *)\n" if hget_off else ""
    return COMMON + r"""
(* M-PtP, RFC 9594 §6.1 + Group OSCORE profile : associations bilatérales statiques ctxA, ctxB.
   Scénario : A adhère (e1) ; B adhère (e2, remise à A) ; B part (e3 à A) ; renouvellement (e4 à A).
   Compromissions : état de B après son départ (ctxB, K2) en phase 0 ;
   état de A (ctxA, K4) en phase 1, après que A a effacé K1..K3 (P2-Past). *)
free K1, K2, K3, K4: key [private].
free ctxA, ctxB: key [private].
free nA, nB: bitstring.                (* nonces de requête, publics *)
event InstallA(bitstring, key).
event InstallB(bitstring, key).

(* P2-BS : B n'a jamais été membre de e1 ; P2-FS : B parti avant e3, e4.  Attendu : secrets. *)
query attacker(K1) phase 0.
query attacker(K3) phase 0.
query attacker(K4) phase 0.
(* sanité : K2 est légitimement connu via l'état de B *)
query attacker(K2) phase 0.
(* P2-Past : après effacement par A, la capture de A rend-elle K1, K2, K3 ? Attendu : oui (contexte statique). *)
query attacker(K1) phase 1.
query attacker(K2) phase 1.
query attacker(K3) phase 1.
(* vacuité : A installe e4 *)
query event(InstallA(e4, K4)).

let A =
  in(c, m: bitstring);
  let (=tJoin, =e1, k1: key) = sdec(m, h(ctxA, nA)) in
  event InstallA(e1, k1);
  ! ( in(c, m2: bitstring);
      let (=tRekey, e: bitstring, k: key) = sdec(m2, ctxA) in
      event InstallA(e, k) ).

let B =
  in(c, m: bitstring);
  let (=tJoin, =e2, k2: key) = sdec(m, h(ctxB, nB)) in
  event InstallB(e2, k2).

let KDC =
  out(c, senc((tJoin, e1, K1), h(ctxA, nA)));
  out(c, senc((tJoin, e2, K2), h(ctxB, nB)));
  out(c, senc((tRekey, e2, K2), ctxA));
  (* départ de B *)
  out(c, senc((tRekey, e3, K3), ctxA));
""" + extra + r"""  (* renouvellement périodique *)
  out(c, senc((tRekey, e4, K4), ctxA)).

let RevealB = out(c, ctxB); out(c, K2).
let RevealA = phase 1; out(c, ctxA); out(c, K4).

process KDC | A | B | RevealB | RevealA
"""

# ---------------------------------------------------------------- M-O2M
def o2m(pi2_on: bool, reveal: str) -> str:
    """reveal = 'leaveB' (état de B à son départ, phase 0 ; état de A en phase 1 : P2-Past)
       ou 'joinC' (état de C à son adhésion, phase 0 ; aucune autre compromission : P2-BS, H3)."""
    if pi2_on:
        steps = r"""
  (* 2. B adhère (soeur de A sous n1), pi2 = on : clés de chemin fraîches k1b, krb *)
  out(c, senc((tJoin, e2, k1b, krb, K2), h(ctxB, nB)));
  out(c, sgn(senc((tNode, k1b), ctxA)));
  out(c, sgn(senc((tRoot, krb), k1b)));
  out(c, sgn(senc((tRekey, e2, K2), krb)));
  (* 3. C adhère (sous n2), pi2 = on : clés fraîches k2c, krc *)
  out(c, senc((tJoin, e3, k2c, krc, K3), h(ctxC, nC)));
  out(c, sgn(senc((tRoot, krc), k1b)));
  out(c, sgn(senc((tRekey, e3, K3), krc)));
  (* 4. départ de B : rollover du chemin de B (§6.2) *)
  out(c, sgn(senc((tNode, k1d), ctxA)));
  out(c, sgn(senc((tRoot, krd), k1d)));
  out(c, sgn(senc((tRoot, krd), k2c)));
  out(c, sgn(senc((tRekey, e4, K4), krd)));
"""
        stB = "out(c, ctxB); out(c, k1b); out(c, krc); out(c, K3)"
        stC = "out(c, ctxC); out(c, k2c); out(c, krc); out(c, K3)"
    else:
        steps = r"""
  (* 2. B adhère (soeur de A sous n1), lecture littérale : B reçoit k1 et la racine existantes *)
  out(c, senc((tJoin, e2, k1, kr, K2), h(ctxB, nB)));
  out(c, sgn(senc((tRekey, e2, K2), kr)));
  (* 3. C adhère (sous n2), lecture littérale *)
  out(c, senc((tJoin, e3, k2, kr, K3), h(ctxC, nC)));
  out(c, sgn(senc((tRekey, e3, K3), kr)));
  (* 4. départ de B : rollover du chemin de B (§6.2) *)
  out(c, sgn(senc((tNode, k1d), ctxA)));
  out(c, sgn(senc((tRoot, krd), k1d)));
  out(c, sgn(senc((tRoot, krd), k2)));
  out(c, sgn(senc((tRekey, e4, K4), krd)));
"""
        stB = "out(c, ctxB); out(c, k1); out(c, kr); out(c, K3)"
        stC = "out(c, ctxC); out(c, k2); out(c, kr); out(c, K3)"
    if reveal == "leaveB":
        queries = r"""
(* P2-FS : B parti avant e4, e5 : attendu secret *)
query attacker(K4) phase 0.
query attacker(K5) phase 0.
(* K1 : jamais diffusé (Join Response de A seule) : attendu secret ; K3 : sanité (état de B) *)
query attacker(K1) phase 0.
query attacker(K3) phase 0.
(* P2-Past : capture de A en phase 1 après effacement de K1..K4 *)
query attacker(K1) phase 1.
query attacker(K2) phase 1.
query attacker(K4) phase 1.
(* vacuité *)
query event(InstallA(e5, K5)).
query event(InstallC(e5, K5))."""
        reveals = f"let RevealB = {stB}.   (* état de B à son départ *)\n" \
                  "let RevealA = phase 1; out(c, ctxA); out(c, k1d); out(c, krd); out(c, K5).\n" \
                  "process KDC | Member(ctxA, nA, tNode) | Member(ctxC, nC, tRoot) | RevealB | RevealA"
    else:
        queries = r"""
(* P2-BS (H3) : C adhère en e3 ; K2 (époque antérieure, diffusée à A sous la racine) :
   attendu exposé si pi2 = off (C reçoit la racine existante), secret si pi2 = on *)
query attacker(K2) phase 0.
(* K1 : jamais diffusé : attendu secret ; K3 : sanité *)
query attacker(K1) phase 0.
query attacker(K3) phase 0.
(* vacuité *)
query event(InstallA(e5, K5)).
query event(InstallC(e5, K5))."""
        reveals = f"let RevealC = {stC}.   (* état de C à son adhésion *)\n" \
                  "process KDC | Member(ctxA, nA, tNode) | Member(ctxC, nC, tRoot) | RevealC"
    return COMMON + r"""
(* M-O2M, RFC 9594 §6.2 (LKH, RFC 2627) : feuilles A, B sous n1 ; C sous n2 ; racine.
   Messages de renouvellement chiffrés sous une clé de noeud et contre-signés (RFC 9338 §3.3).
   Scénario : A adhère (e1 : Join Response seule, aucun autre membre) ; B adhère (e2) ; C adhère (e3) ;
   B part (e4) ; renouvellement (e5).  Variante : pi2 = """ + ("on" if pi2_on else "off") + ", révélation = " + reveal + r""". *)
free K1, K2, K3, K4, K5: key [private].
free ctxA, ctxB, ctxC: key [private].
free k1, k2, kr, k1b, krb, k2c, krc, k1d, krd: key [private].
free skK: skey [private].
free nA, nB, nC: bitstring.
letfun sgn(m: bitstring) = (m, sign(m, skK)).
event InstallA(bitstring, key).
event InstallC(bitstring, key).
""" + queries + r"""

let Member(ctx: key, n: bitstring, pos: bitstring) =
  in(c, m: bitstring);
  let (=tJoin, e0: bitstring, kn0: key, kr0: key, K0: key) = sdec(m, h(ctx, n)) in
  (* état mutable : une boucle par type de message ; ProVerif n'ordonne pas les installations *)
  ! ( in(c, (m1: bitstring, s1: bitstring));
      if checksign(s1, pk(skK)) = m1 then
      let (=tNode, kn: key) = sdec(m1, ctx) in
      ! ( in(c, (m2: bitstring, s2: bitstring));
          if checksign(s2, pk(skK)) = m2 then
          let (=tRoot, krx: key) = sdec(m2, kn) in
          ! ( in(c, (m3: bitstring, s3: bitstring));
              if checksign(s3, pk(skK)) = m3 then
              let (=tRekey, e: bitstring, K: key) = sdec(m3, krx) in
              if pos = tNode then event InstallA(e, K) else event InstallC(e, K) ) ) )
  | ! ( in(c, (m2: bitstring, s2: bitstring));
        if checksign(s2, pk(skK)) = m2 then
        let (=tRoot, krx: key) = sdec(m2, kn0) in
        ! ( in(c, (m3: bitstring, s3: bitstring));
            if checksign(s3, pk(skK)) = m3 then
            let (=tRekey, e: bitstring, K: key) = sdec(m3, krx) in
            if pos = tNode then event InstallA(e, K) else event InstallC(e, K) ) )
  | ! ( in(c, (m3: bitstring, s3: bitstring));
        if checksign(s3, pk(skK)) = m3 then
        let (=tRekey, e: bitstring, K: key) = sdec(m3, kr0) in
        if pos = tNode then event InstallA(e, K) else event InstallC(e, K) ).

let KDC =
  out(c, pk(skK));
  (* 1. A adhère : clés de chemin existantes, nouvelle clé de groupe ; aucun autre membre, aucune diffusion *)
  out(c, senc((tJoin, e1, k1, kr, K1), h(ctxA, nA)));
""" + steps + r"""  (* 5. renouvellement périodique *)
  out(c, sgn(senc((tRekey, e5, K5), krd))).

""" + reveals + "\n"

# ---------------------------------------------------------------- M-O2M repopulation (F1)
def repop(pi2_on: bool) -> str:
    """Sous-arbre vidé puis repeuplé (le cas de (F1)/pi2 du Theoreme 1).
       Meme histoire dans les deux variantes ; seule la procedure d'adhesion de E differe.
       B adhere sous le noeud interne n1 (cle de noeud gn1), puis part : n1 est vide.
       E repeuple n1. pi2 off : E recoit la cle de noeud gn1 existante (que B connait) ;
       pi2 on : cle de noeud fraiche gn1e. La cle de groupe K4 de l'epoque d'adhesion de E
       est livree le long du chemin de E. Attendu : K4 expose si pi2 off, secret si pi2 on."""
    if pi2_on:
        e4 = r"""  (* e4 : E repeuple n1, pi2 = on : cle de noeud fraiche gn1e *)
  out(c, senc((tJoin, e4, gn1e, kr4, K4), h(ctxE, nE)));
  out(c, sgn(senc((tRoot, kr4), gn1e)));
  out(c, sgn(senc((tRoot, kr4), k2)));
  out(c, sgn(senc((tRekey, e4, K4), kr4)))"""
    else:
        e4 = r"""  (* e4 : E repeuple n1, lecture litterale : E recoit la cle de noeud gn1 existante (que B connait) *)
  out(c, senc((tJoin, e4, gn1, kr4, K4), h(ctxE, nE)));
  out(c, sgn(senc((tRoot, kr4), gn1)));
  out(c, sgn(senc((tRoot, kr4), k2)));
  out(c, sgn(senc((tRekey, e4, K4), kr4)))"""
    return COMMON + r"""
(* M-O2M, RFC 9594 §6.2 : noeud interne n1 (feuilles de B, puis de E) ; C sous n2 ; racine.
   Scenario : e1 C adhere sous n2 ; e2 B adhere sous n1 (cle de noeud gn1) ; e3 B part (n1 vide,
   racine renouvelee) ; e4 E repeuple n1.  Variante : pi2 = """ + ("on" if pi2_on else "off") + r""".
   Compromission : etat de B a son depart (ctxB, gn1, kr2, K2), phase 0 ; aucune autre. *)
free K1, K2, K3, K4: key [private].
free ctxB, ctxC, ctxE: key [private].
free gn1, gn1e, k2, kr1, kr2, kr3, kr4: key [private].
free skK: skey [private].
free nB, nC, nE: bitstring.
letfun sgn(m: bitstring) = (m, sign(m, skK)).
event InstallE(bitstring, key).

(* F1 : K4, cle de groupe de l'epoque d'adhesion de E, livree le long du chemin de E.
   pi2 off : E reutilise gn1 -> K4 expose ; pi2 on : cle de noeud fraiche -> K4 secret. *)
query attacker(K4) phase 0.
(* sanite : B connait K2 (son epoque) *)
query attacker(K2) phase 0.
(* vacuite : E installe K4 *)
query event(InstallE(e4, K4)).

let E =
  in(c, m: bitstring);
  let (=tJoin, =e4, gn: key, kr: key, K: key) = sdec(m, h(ctxE, nE)) in
  event InstallE(e4, K).

let RevealB = out(c, ctxB); out(c, gn1); out(c, kr2); out(c, K2).

let KDC =
  out(c, pk(skK));
  (* e1 : C adhere sous n2 *)
  out(c, senc((tJoin, e1, k2, kr1, K1), h(ctxC, nC)));
  (* e2 : B adhere sous n1 (cle de noeud gn1, racine kr2, groupe K2) *)
  out(c, senc((tJoin, e2, gn1, kr2, K2), h(ctxB, nB)));
  out(c, sgn(senc((tRoot, kr2), k2)));
  out(c, sgn(senc((tRekey, e2, K2), kr2)));
  (* e3 : B part -> n1 vide ; racine kr3, groupe K3 *)
  out(c, sgn(senc((tRoot, kr3), k2)));
  out(c, sgn(senc((tRekey, e3, K3), kr3)));
""" + e4 + r""".

process KDC | E | RevealB
"""

# ---------------------------------------------------------------- M-GIKEv2
def gikev2(variant: str) -> str:
    """variant in: base (mu=2, pi2G=off, gamma=sig, alpha=revoked ; RevealF phase 0),
    mu1, implicit, alpha (= base + ré-inscription de F servie), past (RevealA seul, phase 1),
    join_pi2off / join_pi2on (RevealD seul, phase 0)."""
    sig = variant != "implicit"
    mu1 = variant == "mu1"
    pi2on = variant == "join_pi2on"
    alpha = variant == "alpha"
    joinv = variant.startswith("join")
    SG = (lambda x: f"sgn({x})") if sig else (lambda x: x)
    if sig:
        rcv = lambda m: f"in(c, ({m}: bitstring, s_{m}: bitstring)); if checksign(s_{m}, pk(skG)) = {m} then"
    else:
        rcv = lambda m: f"in(c, {m}: bitstring);"
    tek3 = "w(Ksa2)" if mu1 else "w(Ksa3)"
    if pi2on:
        join = f"""  out(c, senc((tReg, e4, k10, k4n, k1n, Ksa4, TEK4), kD));
  out(c, {SG("senc((tNode, k1n), k3)")});
  out(c, {SG("senc((tNode, k4n), k9)")});
  out(c, {SG("senc((tNode, k1n), k4n)")});
  out(c, {SG("senc((tSA, e4, Ksa4), k1n)")});
  out(c, {SG("senc((tSA, e4, Ksa4), k15)")});
  event SendG(e4, TEK4); out(c, {SG("senc((tTEK, e4, TEK4), w(Ksa4))")})."""
        revealD = "let RevealD = out(c, k10); out(c, k4n); out(c, k1n); out(c, Ksa4); out(c, TEK4)."
    else:
        join = f"""  out(c, senc((tReg, e4, k10, k4, k1, Ksa4, TEK4), kD));
  event SendG(e4, TEK4); out(c, {SG("senc((tRekey, e4, Ksa4, TEK4), w(Ksa3))")})."""
        revealD = "let RevealD = out(c, k10); out(c, k4); out(c, k1); out(c, Ksa4); out(c, TEK4)."
    reg = ""
    if alpha:
        reg = """
(* alpha = maintained : le GCKS sert une ré-inscription de F (IKE_AUTH avec skF ; clé de session choisie par
   l'initiateur authentifié) ; F reçoit une feuille fraîche k17 sous 16, 15 *)
let Reg = in(c, (s: bitstring, kreq: key)); let (=idF, =kreq) = checksign(s, pk(skF)) in
  out(c, senc((tReg, e4, k17, k16, k15, Ksa4, TEK4), kreq)).
"""
    if joinv:
        queries = """
(* P2-BS (H4) : D adhère en e4 ; obtient-il TEK3 (époque d'exclusion, antérieure à son adhésion) ?
   attendu : exposé si pi2-G = off (clés 1, 4 existantes), secret si pi2-G = on *)
query attacker(TEK3) phase 0.
query attacker(Ksa3) phase 0.
(* époques livrées par IKE SA ou sous w(Ksa1) : attendu secret *)
query attacker(TEK1) phase 0.
query attacker(TEK2) phase 0.
(* sanité *)
query attacker(TEK4) phase 0.
query event(InstallD(e4, TEK4)).
query event(InstallA(e4, TEK4))."""
        reveals = revealD + "\nprocess GCKS | A | D | RevealD"
    elif variant == "past":
        queries = """
(* P2-Past : capture de A en phase 1, après effacement de kA, Ksa1..3, TEK1..3 ; aucune autre compromission *)
query attacker(TEK1) phase 1.    (* livré par IKE SA : attendu secret *)
query attacker(TEK2) phase 1.    (* sous w(Ksa1), Ksa1 par IKE SA : attendu secret *)
query attacker(TEK3) phase 1.    (* Ksa3 sous la clé de noeud 1 encore détenue : attendu exposé *)
query attacker(TEK4) phase 1.    (* sanité *)
query event(InstallA(e4, TEK4))."""
        reveals = "let RevealA = phase 1; out(c, k7); out(c, k3); out(c, k1); out(c, Ksa4); out(c, TEK4).\nprocess GCKS | A | D | RevealA"
    else:
        queries = """
(* P2-FS : F exclu en e3 ; état de F (k12, k5, k2, Ksa2, TEK2, skF) révélé en phase 0.
   attendu : TEK3 secret si mu = 2, exposé si mu = 1 ; TEK4 secret si alpha = revoked, exposé si maintained *)
query attacker(TEK3) phase 0.
query attacker(TEK4) phase 0.
query attacker(Ksa3) phase 0.
(* sanité *)
query attacker(TEK2) phase 0.
(* P1 : toute installation de A correspond à un envoi du GCKS.  attendu : vrai si gamma = sig, faux si implicit *)
query e: bitstring, t: key; event(InstallA(e, t)) ==> event(SendG(e, t)).
query event(InstallA(e4, TEK4)).
query event(InstallD(e4, TEK4))."""
        reveals = "let RevealF = out(c, k12); out(c, k5); out(c, k2); out(c, Ksa2); out(c, TEK2); out(c, skF).\n" + \
                  "process GCKS | A | D | RevealF" + (" | !Reg" if alpha else "")
    return COMMON + f"""
(* M-GIKEv2, RFC 9838 annexe A, arbre complet de la Fig. 22 : A(7), B(8) sous 3 ; C(9), D(10) sous 4 ; 3, 4 sous 1 ;
   E(11), F(12) sous 5 ; G(13), H(14) sous 6 ; 5, 6 sous 2 ; racine = Rekey SA (K_sa).
   Inscription (GSA_AUTH, Fig. 23) : clés du chemin + K_sa + TEK sous la clé de l'IKE SA (fraîche, PFS ; fermée ensuite).
   GSA_REKEY : sous une clé de noeud ou sous GSK_w = w(K_sa) (§3.1.1, §3.4), {"signé (gamma = sig)" if sig else "SANS signature (gamma = implicit, §2.4.1 NOT RECOMMENDED)"}.
   Scénario : e1 création, inscription de A, B, C, E, F, G, H ; e2 rekey simple (A.3, Fig. 25) ; e3 exclusion de F
   (A.4, Fig. 27 : 1{{K_sa3}}, 15{{K_sa3}}, 6{{15}}, 16{{15}}, 11{{16}}), TEK3 {"dans le même message, sous w(Ksa2) (mu = 1)" if mu1 else "dans un second message, sous w(Ksa3) (mu = 2)"} ;
   e4 adhésion tardive de D (feuille 10 sous 4), rho_rk = on, {"pi2-G = on : clés 1, 4 renouvelées" if pi2on else "pi2-G = off : D reçoit les clés 1, 4 existantes (lecture de A.2 : le texte ne décrit que l'inscription initiale)"}.
   Variante : {variant}. *)
free Ksa1, Ksa2, Ksa3, Ksa4, TEK1, TEK2, TEK3, TEK4: key [private].
free k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k17, k1n, k4n: key [private].
free kA, kB, kC, kD, kE, kF, kG, kH: key [private].   (* clés des IKE SA d'inscription *)
free skG, skF: skey [private].
const tReg, tSA, tTEK, cW, idF: bitstring.
letfun w(ks: key) = h(ks, cW).            (* GSK_w de la Rekey SA, dérivé de KEYMAT *)
letfun sgn(m: bitstring) = (m, sign(m, skG)).
free stN, stR, stS: channel [private].    (* état de A : clé de noeud, clé de chemin, K_sa courante *)
event InstallA(bitstring, key).
event InstallD(bitstring, key).
event SendG(bitstring, key).
{queries}

let A =
  in(c, m: bitstring);
  let (=tReg, =e1, kl: key, kn: key, kr: key, ksa: key, tek: key) = sdec(m, kA) in
  event InstallA(e1, tek);
  ( out(stN, kn) | out(stR, kr) | out(stS, ksa)
  | ! ( in(stN, kn1: key); {rcv("m1")}
        let (=tNode, krx: key) = sdec(m1, kn1) in ( out(stN, kn1) | out(stR, krx) ) )
  | ! ( in(stR, kr1: key); {rcv("m2")}
        let (=tSA, e: bitstring, ksx: key) = sdec(m2, kr1) in ( out(stR, kr1) | out(stS, ksx) ) )
  | ! ( in(stS, ks1: key); {rcv("m3")}
        let (=tTEK, e: bitstring, t: key) = sdec(m3, w(ks1)) in event InstallA(e, t); out(stS, ks1) )
  | ! ( in(stS, ks1: key); {rcv("m4")}
        let (=tRekey, e: bitstring, ksx: key, t: key) = sdec(m4, w(ks1)) in event InstallA(e, t); ( out(stS, ks1) | out(stS, ksx) ) ) ).

let D =
  in(c, m: bitstring);
  let (=tReg, =e4, kl: key, kn: key, kr: key, ksa: key, tek: key) = sdec(m, kD) in
  event InstallD(e4, tek).

let GCKS =
  out(c, pk(skG)); out(c, pk(skF));
  (* e1 : création ; inscriptions (A.2, Fig. 23-24) *)
  event SendG(e1, TEK1);
  out(c, senc((tReg, e1, k7, k3, k1, Ksa1, TEK1), kA));
  out(c, senc((tReg, e1, k8, k3, k1, Ksa1, TEK1), kB));
  out(c, senc((tReg, e1, k9, k4, k1, Ksa1, TEK1), kC));
  out(c, senc((tReg, e1, k11, k5, k2, Ksa1, TEK1), kE));
  out(c, senc((tReg, e1, k12, k5, k2, Ksa1, TEK1), kF));
  out(c, senc((tReg, e1, k13, k6, k2, Ksa1, TEK1), kG));
  out(c, senc((tReg, e1, k14, k6, k2, Ksa1, TEK1), kH));
  (* e2 : rekey simple (A.3) *)
  event SendG(e2, TEK2); out(c, {SG("senc((tRekey, e2, Ksa2, TEK2), w(Ksa1))")});
  (* e3 : exclusion de F (A.4, Fig. 27) *)
  out(c, {SG("senc((tSA, e3, Ksa3), k1)")});
  out(c, {SG("senc((tSA, e3, Ksa3), k15)")});
  out(c, {SG("senc((tNode, k15), k6)")});
  out(c, {SG("senc((tNode, k15), k16)")});
  out(c, {SG("senc((tNode, k16), k11)")});
  event SendG(e3, TEK3); out(c, {SG(f"senc((tTEK, e3, TEK3), {tek3})")});
  (* e4 : adhésion tardive de D *)
{join}
{reg}
{reveals}
"""

GIKEV2_VARIANTS = ["base", "mu1", "implicit", "alpha", "past", "join_pi2off", "join_pi2on"]
for v in GIKEV2_VARIANTS:
    (HERE / f"M_GIKEv2_{v}.pv").write_text(gikev2(v), encoding="utf-8", newline="\n")

(HERE / "M_PtP_base.pv").write_text(ptp(False), encoding="utf-8", newline="\n")
(HERE / "M_PtP_hgetoff.pv").write_text(ptp(True), encoding="utf-8", newline="\n")
for on in (False, True):
    for rv in ("leaveB", "joinC"):
        (HERE / f"M_O2M_pi2{'on' if on else 'off'}_{rv}.pv").write_text(o2m(on, rv), encoding="utf-8", newline="\n")
for on in (False, True):
    (HERE / f"M_O2M_repop_pi2{'on' if on else 'off'}.pv").write_text(repop(on), encoding="utf-8", newline="\n")
print("ok")
