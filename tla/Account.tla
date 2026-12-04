------------------------------- MODULE Account -------------------------------
(***************************************************************************)
(* On-chain PQAA account, docs/protocol-spec.md §4-§6, with an explicit    *)
(* adversarial environment.  Section numbers refer to that document.       *)
(*                                                                         *)
(* Modelled                                                                *)
(*  - account state (§4): epoch, masterKeyId, used[keyId][n], grants,      *)
(*    approvals; operations Execute / ApproveTyped / Grant / Revoke /      *)
(*    Rotate / Invalidate (§6, §6.3) with the common checks of §6.1 and    *)
(*    chain validity                                                       *)
(*    and consumption of §6.2; ERC-1271 bind-then-verify (§6.4).           *)
(*  - the chain as a sequence of blocks (one transaction per block, so     *)
(*    "same transaction" = "same block" = "same step"); every block stores *)
(*    the account state after it, so a reorg of depth <= MaxReorgDepth    *)
(*    simply drops the last blocks; their transactions stay known to the  *)
(*    adversary and can be re-included on the new fork.                   *)
(*  - time (block.timestamp) ticks up to MaxTime; deadlines, validity      *)
(*    windows and approval expiry depend on it.                            *)
(*  - honest signers (master, honest agent) that sign intents with fresh   *)
(*    leaves; keys in DoubleSign have a broken signer store (A-MONO        *)
(*    violated, see KeyStore.tla) that can re-sign an already used leaf.   *)
(*  - the adversary = compromised relayer + adversarial agents:            *)
(*      * learns every released signature; withholds, reorders, replays    *)
(*        any of them, at any time, on any fork;                           *)
(*      * chooses the unsigned parts of a transaction: gas (Execute) and   *)
(*        the inner call outcome where the target may fail;                *)
(*      * signs anything with a Compromised key (adversarial agents),      *)
(*        constructing ops from AdvIntents with any nonce;                 *)
(*      * forges ANY message for (key, leaf) iff two distinct messages     *)
(*        were released on that leaf (idealised OTS security, RFC 8554);  *)
(*      * forges any message under the weak algorithm id 2 for any public  *)
(*        key (downgrade attempts, §3.1 / P7) when AdvDowngradeOn.         *)
(*                                                                         *)
(* Abstractions (see README): signatures are records, verification is      *)
(* exact match (idealised crypto, collision-free hashes and Merkle trees,  *)
(* so a scope proof exists iff the item is in the grant's scope set);      *)
(* one transaction per block; values/uses/time/grant counts are tiny;     *)
(* two "domains" stand for (account, chainId) pairs (P3); account balance  *)
(* is folded into the nondeterministic inner-call outcome.                 *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Master0,          \* initial master public key
    Keys,             \* all public keys (honest and adversarial)
    Compromised,      \* keys the adversary holds outright (adversarial agents)
    DoubleSign,       \* keys whose signer store may re-sign a used leaf
    NL,               \* leaves per key: nonces 0..NL-1
    SelfDom,          \* EIP-712 domain (chainId, verifyingContract) of the modelled account
    Msgs,             \* counterparty EIP-712 messages that may be approved (§6.3 ApproveTyped)
    MaxTime, MaxDepth, MaxGrants, MaxChain, MaxReorgDepth, MaxReorgs,
    InitGrants,       \* grants that exist at genesis (a sequence of grant records)
    HonestIntents,    \* set of [key, t]: op templates (nonce filled at signing) honest signers sign
    AdvIntents,       \* op templates the adversary may instantiate with forgeable keys
    AdvDowngradeOn,   \* adversary tries weak-algorithm (alg 2) signatures
    GasGrief,         \* relayer may submit Execute with gas < callGas + callGas/63 + 10000
    TargetsMayFail,   \* the inner call of Execute may fail
    ApproveRule,      \* "SPEC": approvals[D] must be absent or expired (§6.3 text)
                      \* "IMPL": approvals[D] must not currently be valid (contract before
                      \*         replacement was allowed)
                      \* "REPLACE": as IMPL, but a valid approval may be replaced through its
                      \*         own grant or a grant above it; the master is above every grant
                      \*         (contract)
    \* Deliberately broken variants (all FALSE = the protocol as specified):
    BugView1271,          \* isValidSignature verifies a PQ signature in a view, no consumption
    BugConsumeOnSuccess,  \* used[k][n] set only if the inner call succeeds
    BugNoAncestorCheck,   \* authorised()/live() look at the grant itself only
    BugNoAlgCommit,       \* keyId = H(publicKey); algorithm taken from the envelope
    BugNoDomain,          \* digest does not bind chainId/verifyingContract
    BugNoGasCheck,        \* no callGas check: under-funded inner call fails, tx succeeds
    BugInvalidateAnyKey   \* Invalidate burns the leaves of the key the op names, not the signer's

ASSUME ApproveRule \in {"SPEC", "IMPL", "REPLACE"}

Nonces   == 0 .. NL-1
ALG_LMS  == 1
ALG_WEAK == 2
KeyId(pk) == <<ALG_LMS, pk>>                     \* §3.1 keyId = keccak(u8(alg) ‖ pk)
Range(s) == {s[i] : i \in DOMAIN s}

(* ------------------------- operations (§6) --------------------------- *)
NoGP == [scope |-> {}, maxPer |-> 0, budget |-> 0, uses |-> 0, va |-> 0, vu |-> 0]
Op(type, dom, gid) ==
    [type |-> type, dom |-> dom, gid |-> gid, nonce |-> 0, target |-> "none",
     value |-> 0, msg |-> "none", aexp |-> 0, dkey |-> "none", gp |-> NoGP,
     rtarget |-> 0, newKey |-> "none", inv |-> {}, ikey |-> "none", deadline |-> MaxTime]
ExecT(dom, gid, tgt, v, dl) == [Op("Execute", dom, gid) EXCEPT !.target = tgt, !.value = v, !.deadline = dl]
ApproveT(dom, gid, m, aexp, dl) == [Op("ApproveTyped", dom, gid) EXCEPT !.msg = m, !.aexp = aexp, !.deadline = dl]
GrantT(dom, gid, dk, gp, dl) == [Op("Grant", dom, gid) EXCEPT !.dkey = dk, !.gp = gp, !.deadline = dl]
RevokeT(dom, gid, rt, dl) == [Op("Revoke", dom, gid) EXCEPT !.rtarget = rt, !.deadline = dl]
RotateT(dom, nk, dl) == [Op("Rotate", dom, 0) EXCEPT !.newKey = nk, !.deadline = dl]
\* §6.3 Invalidate: burn leaves ns.  ik names a key; only BugInvalidateAnyKey uses it
\* (the contract burns the signing key's leaves, whatever the op names).
InvalidateT(dom, gid, ns, dl, ik) ==
    [Op("Invalidate", dom, gid) EXCEPT !.inv = ns, !.deadline = dl, !.ikey = ik]
\* Signature over a counterparty digest, used only by the broken view-1271 variant.
Sig1271T(gid, m) == [Op("Sig1271", SelfDom, gid) EXCEPT !.msg = m]

\* §5 scope items
ItemOf(op) == CASE op.type = "Execute"      -> <<"call", op.target>>
                [] op.type = "ApproveTyped" -> <<"approve", op.msg>>
                [] op.type = "Sig1271"      -> <<"approve", op.msg>>
                [] OTHER                    -> <<"delegate">>

(* --------------------------- grants (§4) ----------------------------- *)
\* budget0/uses0/moved/count are ghost fields used only to state P4.
MkGrant(parent, pk, gp, depth, epoch) ==
    [parent |-> parent, key |-> KeyId(pk), scope |-> gp.scope, maxPer |-> gp.maxPer,
     budget |-> gp.budget, uses |-> gp.uses, va |-> gp.va, vu |-> gp.vu,
     epoch |-> epoch, depth |-> depth, revoked |-> FALSE,
     budget0 |-> gp.budget, uses0 |-> gp.uses, moved |-> 0, count |-> 0]

NoAppr == [gid |-> 0, epoch |-> 0, exp |-> 0, key |-> <<0, "none">>, leaf |-> 0]

Genesis == [epoch |-> 0, master |-> KeyId(Master0), used |-> {},
            grants |-> InitGrants, appr |-> [m \in Msgs |-> NoAppr]]

\* g and all its ancestors, g first (§6.2 "the chain from g up to the master")
RECURSIVE ChainOf(_, _)
ChainOf(gs, g) == IF g = 0 THEN <<>> ELSE <<g>> \o ChainOf(gs, gs[g].parent)

\* §6.2 live(g), for one grant on the chain
LiveOne(s, t, x) == /\ ~s.grants[x].revoked
                    /\ s.grants[x].epoch = s.epoch
                    /\ s.grants[x].va <= t /\ t <= s.grants[x].vu
CheckSet(s, g) == IF BugNoAncestorCheck THEN {g} ELSE Range(ChainOf(s.grants, g))
Live(s, t, g) == \A x \in CheckSet(s, g) : LiveOne(s, t, x)

\* §6.2 authorised(g, item, value) over a given set of grants on the chain
AuthOver(s, t, xs, item, v) ==
    \A x \in xs : /\ LiveOne(s, t, x)
                  /\ s.grants[x].uses > 0
                  /\ v <= s.grants[x].maxPer /\ v <= s.grants[x].budget
                  /\ item \in s.grants[x].scope

\* §6.4 isValidSignature (bind-then-verify)
ApprValid(s, t, m) ==
    LET a == s.appr[m]
    IN  /\ a.exp # 0 /\ t <= a.exp /\ a.epoch = s.epoch
        /\ (a.gid = 0 \/ Live(s, t, a.gid))

\* §6.3 ApproveTyped: grant g may replace the approval of m if g is the master
\* (0), the approval's own grant, or one of its ancestors.
CanReplace(s, g, m) == g = 0 \/ g \in Range(ChainOf(s.grants, s.appr[m].gid))

(* ---------------- transaction processing (§6.1 - §6.3) ---------------- *)
(* tx = [op, pk (Auth.publicKey), alg (algorithm the signature bytes are  *)
(* for), gasOk (relayer forwarded enough gas), innerOk (inner call does   *)
(* not fail on its own)].  The signature itself is [pk, alg, leaf=nonce,  *)
(* msg=op]; the submit actions only build transactions whose signature    *)
(* the submitter actually has, so verification reduces to the checks     *)
(* below.  Returns [ok, post, ev]; ok = FALSE means the tx reverts.       *)
Process(s, t, tx) ==
    LET op   == tx.op
        g    == op.gid
        gidOK == g = 0 \/ g \in 1 .. Len(s.grants)
        expected == IF g = 0 THEN s.master
                    ELSE IF gidOK THEN s.grants[g].key ELSE <<0, "none">>
        \* §6.1.2: keyId recomputed with ALG_LMS fixed (commits to the algorithm).
        keyMatch == IF BugNoAlgCommit THEN expected[2] = tx.pk
                    ELSE KeyId(tx.pk) = expected
        kid  == expected
        \* §6.1.4: verify under LMS over D_op (domain = SelfDom).
        sigOK == /\ (BugNoAlgCommit \/ tx.alg = ALG_LMS)
                 /\ (BugNoDomain \/ op.dom = SelfDom)
        authOK == /\ op.type # "Sig1271"
                  /\ t <= op.deadline                     \* §6.1.1
                  /\ gidOK /\ keyMatch                    \* §6.1.2
                  /\ <<kid, op.nonce>> \notin s.used      \* §6.1.3
                  /\ sigOK                                \* §6.1.4
        isExec == op.type = "Execute"
        \* §6.3 Execute: revert unless callGas can be forwarded.
        gasRevert == isExec /\ ~tx.gasOk /\ ~BugNoGasCheck
        success == isExec => (tx.innerOk /\ tx.gasOk)
        needsAuthz == op.type \in {"Execute", "ApproveTyped", "Grant"} /\ g # 0
        v    == IF isExec THEN op.value ELSE 0
        item == ItemOf(op)
        ch   == IF needsAuthz /\ gidOK THEN ChainOf(s.grants, g) ELSE <<>>
        xs   == IF needsAuthz /\ gidOK THEN CheckSet(s, g) ELSE {}
        authzOK == ~needsAuthz \/ AuthOver(s, t, xs, item, v)
        m    == op.msg
        newDepth == IF g = 0 THEN 1 ELSE IF gidOK THEN s.grants[g].depth + 1 ELSE 99
        typeOK ==
            CASE op.type = "Execute" -> TRUE
              [] op.type = "ApproveTyped" ->
                    /\ op.aexp > t
                    /\ CASE ApproveRule = "SPEC" ->
                              s.appr[m].exp = 0 \/ s.appr[m].exp < t    \* absent or expired
                         [] ApproveRule = "IMPL" ->
                              ~ApprValid(s, t, m)                        \* not currently valid
                         [] ApproveRule = "REPLACE" ->
                              ~ApprValid(s, t, m) \/ CanReplace(s, g, m) \* or replaceable by g
              [] op.type = "Grant" ->
                    /\ op.gp.va < op.gp.vu /\ op.gp.uses > 0 /\ newDepth <= MaxDepth
                    /\ Len(s.grants) < MaxGrants                         \* model bound
              [] op.type = "Revoke" ->
                    /\ op.rtarget \in 1 .. Len(s.grants)
                    /\ (g = 0 \/ g \in Range(ChainOf(s.grants, op.rtarget)))
              [] op.type = "Rotate" -> g = 0
              [] op.type = "Invalidate" -> op.inv # {}       \* no scope item, no liveness
              [] OTHER -> FALSE
        ok == authOK /\ ~gasRevert /\ authzOK /\ typeOK
        \* §6.1.5 consumption (BugConsumeOnSuccess: only when the call succeeded)
        consume == ~(BugConsumeOnSuccess /\ ~success)
        used1 == IF consume THEN s.used \cup {<<kid, op.nonce>>} ELSE s.used
        \* §6.3 Invalidate: the leaves it marks used (already-used ones are a no-op).
        bkid  == IF BugInvalidateAnyKey THEN KeyId(op.ikey) ELSE kid
        burnt == IF op.type = "Invalidate" THEN {<<bkid, n>> : n \in op.inv} ELSE {}
        \* §6.2 consumption: usesLeft-1 on every checked grant; value only on success.
        \* Ghost moved/count are charged to the whole chain regardless of bugs.
        gs1 == [i \in 1 .. Len(s.grants) |->
                  LET gr == s.grants[i] IN
                  [gr EXCEPT
                     !.uses   = IF i \in xs THEN @ - 1 ELSE @,
                     !.budget = IF i \in xs /\ success THEN @ - v ELSE @,
                     !.count  = IF i \in Range(ch) THEN @ + 1 ELSE @,
                     !.moved  = IF i \in Range(ch) /\ success THEN @ + v ELSE @]]
        post ==
            CASE op.type = "Execute" -> [s EXCEPT !.used = used1, !.grants = gs1]
              [] op.type = "ApproveTyped" ->
                    [s EXCEPT !.used = used1, !.grants = gs1,
                              !.appr[m] = [gid |-> g, epoch |-> s.epoch, exp |-> op.aexp,
                                           key |-> kid, leaf |-> op.nonce]]
              [] op.type = "Grant" ->
                    [s EXCEPT !.used = used1,
                              !.grants = Append(gs1, MkGrant(g, op.dkey, op.gp, newDepth, s.epoch))]
              [] op.type = "Revoke" ->
                    [s EXCEPT !.used = used1, !.grants[op.rtarget].revoked = TRUE]
              [] op.type = "Rotate" ->
                    [s EXCEPT !.used = used1, !.master = KeyId(op.newKey), !.epoch = @ + 1]
              [] op.type = "Invalidate" ->
                    [s EXCEPT !.used = used1 \cup burnt]
    IN  [ok |-> ok,
         post |-> IF ok THEN post ELSE s,
         ev |-> [op |-> op, kid |-> kid, leaf |-> op.nonce, alg |-> tx.alg,
                 chain |-> ch,                                     \* authorised through
                 ach |-> IF gidOK THEN ChainOf(s.grants, g) ELSE <<>>, \* authoriser's chain
                 success |-> success, consumed |-> consume, item |-> item, v |-> v,
                 burnt |-> burnt]]

(* ------------------------------ state ---------------------------------- *)
VARIABLES
    chain,     \* canonical chain: Seq of [ev, post, ts, src]
    now,       \* wall clock = timestamp of the next block
    released,  \* signatures released by honest signers: [pk, alg, leaf, msg]
    hnext,     \* honest signer cursor per key
    signed,    \* honest intents already signed
    reorgs     \* number of reorgs so far

vars == <<chain, now, released, hnext, signed, reorgs>>

Tip == IF chain = <<>> THEN Genesis ELSE chain[Len(chain)].post
Pre(i) == IF i = 1 THEN Genesis ELSE chain[i-1].post

Init ==
    /\ chain = <<>> /\ now = 0 /\ released = {}
    /\ hnext = [k \in Keys |-> 0] /\ signed = {} /\ reorgs = 0

\* Two distinct messages released on one leaf => anything can be forged on it.
Forgeable(pk, n) ==
    \/ pk \in Compromised
    \/ Cardinality({s.msg : s \in {x \in released : x.pk = pk /\ x.leaf = n}}) >= 2

Instantiate(t, n) == [t EXCEPT !.nonce = n]

(* ------------------------- honest signers ------------------------------ *)
\* An honest signer signs an intent on its next fresh leaf (P1 holds for it).
HonestSign(i) ==
    /\ i \notin signed /\ hnext[i.key] < NL
    /\ released' = released \cup
         {[pk |-> i.key, alg |-> ALG_LMS, leaf |-> hnext[i.key], msg |-> Instantiate(i.t, hnext[i.key])]}
    /\ hnext' = [hnext EXCEPT ![i.key] = @ + 1]
    /\ signed' = signed \cup {i}
    /\ UNCHANGED <<chain, now, reorgs>>

\* A signer whose store was rolled back (A-MONO violated) re-signs leaf n.
DoubleSignStep(i, n) ==
    /\ i.key \in DoubleSign /\ i \notin signed /\ n < hnext[i.key]
    /\ released' = released \cup
         {[pk |-> i.key, alg |-> ALG_LMS, leaf |-> n, msg |-> Instantiate(i.t, n)]}
    /\ signed' = signed \cup {i}
    /\ UNCHANGED <<chain, now, reorgs, hnext>>

(* ---------------------------- submission ------------------------------- *)
SubmitAny(tx, src) ==
    /\ LET r == Process(Tip, now, tx)
       IN  /\ r.ok
           /\ chain' = Append(chain, [ev |-> r.ev, post |-> r.post, ts |-> now, src |-> src])
    /\ UNCHANGED <<now, released, hnext, signed, reorgs>>

\* MaxChain bounds adversarial/relayer submissions only.  Honest inclusion
\* (HonestInclude) is never cut by the bound, so the fairness assumption of
\* P9 is not defeated by the model bound; the chain stays finite anyway
\* because every block consumes a distinct (keyId, leaf) (P2).
Submit(tx, src) ==
    /\ Len(chain) < MaxChain
    /\ SubmitAny(tx, src)

GasChoices == IF GasGrief THEN BOOLEAN ELSE {TRUE}
InnerChoices(op) == IF op.type = "Execute" /\ TargetsMayFail THEN BOOLEAN ELSE {TRUE}

\* Compromised relayer: replays/reorders/withholds released signatures and
\* chooses gas and (where the target can fail) the inner-call outcome.
RelayerSubmit ==
    \E s \in released, gas \in GasChoices :
      \E inner \in InnerChoices(s.msg) :
        Submit([op |-> s.msg, pk |-> s.pk, alg |-> s.alg, gasOk |-> gas, innerOk |-> inner], "released")

\* Adversarial agents / forgers: any AdvIntent on any nonce of a forgeable key.
AdvSubmit ==
    \E t \in AdvIntents, pk \in Keys, n \in Nonces, gas \in GasChoices :
      \E inner \in InnerChoices(t) :
        /\ Forgeable(pk, n)
        /\ Submit([op |-> Instantiate(t, n), pk |-> pk, alg |-> ALG_LMS, gasOk |-> gas, innerOk |-> inner],
                  IF pk \in Compromised THEN "compromised" ELSE "forged")

\* Downgrade attempt: a weak-algorithm signature that anyone can produce.
AdvDowngrade ==
    /\ AdvDowngradeOn
    /\ \E t \in AdvIntents, pk \in Keys, n \in Nonces :
         Submit([op |-> Instantiate(t, n), pk |-> pk, alg |-> ALG_WEAK, gasOk |-> TRUE, innerOk |-> TRUE],
                "downgrade")

\* Honest inclusion path (used for fairness in P9): full gas, honest target.
HonestInclude(s) ==
    /\ s \in released
    /\ SubmitAny([op |-> s.msg, pk |-> s.pk, alg |-> s.alg, gasOk |-> TRUE, innerOk |-> TRUE], "released")

Reorg(k) ==
    /\ reorgs < MaxReorgs /\ 1 <= k /\ k <= MaxReorgDepth /\ k <= Len(chain)
    /\ chain' = SubSeq(chain, 1, Len(chain) - k)
    /\ reorgs' = reorgs + 1
    /\ UNCHANGED <<now, released, hnext, signed>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<chain, released, hnext, signed, reorgs>>

Next ==
    \/ \E i \in HonestIntents : HonestSign(i)
    \/ \E i \in HonestIntents, n \in Nonces : DoubleSignStep(i, n)
    \/ RelayerSubmit \/ AdvSubmit \/ AdvDowngrade
    \/ \E k \in 1 .. MaxReorgDepth : Reorg(k)
    \/ Tick

Spec == Init /\ [][Next]_vars

(* ================================ Properties ============================= *)
Idx == 1 .. Len(chain)
Ev(i) == chain[i].ev

\* ---- broken view-1271 variant: what isValidSignature would accept now ----
Sig1271Candidates ==
    {s \in released : s.msg.type = "Sig1271"} \cup
    {[pk |-> pk, alg |-> ALG_LMS, leaf |-> n, msg |-> Instantiate(t, n)] :
        t \in {x \in AdvIntents : x.type = "Sig1271"}, pk \in {k \in Keys : \E n2 \in Nonces : Forgeable(k, n2)},
        n \in Nonces}
ViewAccepts ==
    IF ~BugView1271 THEN {}
    ELSE {s \in Sig1271Candidates :
            LET h == Tip  g == s.msg.gid
            IN  /\ Forgeable(s.pk, s.leaf) \/ s \in released
                /\ (g = 0 /\ KeyId(s.pk) = h.master)
                   \/ (g \in 1 .. Len(h.grants) /\ KeyId(s.pk) = h.grants[g].key
                       /\ Live(h, now, g) /\ \A x \in CheckSet(h, g) : ItemOf(s.msg) \in h.grants[x].scope)}

\* All "acceptances" of a (keyId, leaf): on-chain operations and (in the
\* view variant) signature-based ERC-1271 acceptances.
Acceptances ==
    {[kid |-> Ev(i).kid, leaf |-> Ev(i).leaf, msg |-> Ev(i).op] : i \in Idx} \cup
    {[kid |-> KeyId(s.pk), leaf |-> s.leaf, msg |-> s.msg] : s \in ViewAccepts}

\* P2 on-chain single use: for every (keyId, n) at most one operation is
\* accepted - checked on every reachable chain history (incl. after reorgs).
P2 == /\ \A i, j \in Idx : (Ev(i).kid = Ev(j).kid /\ Ev(i).leaf = Ev(j).leaf) => i = j
      /\ \A a, b \in Acceptances : (a.kid = b.kid /\ a.leaf = b.leaf) => a.msg = b.msg

\* P3 replay resistance: an accepted signature is never accepted again on
\* this account, and a signature made for another (account, chainId) domain
\* is never accepted here.
P3 == /\ \A i, j \in Idx : Ev(i).op = Ev(j).op => i = j
      /\ \A i \in Idx : Ev(i).op.dom = SelfDom

\* P4 bounded execution: value moved through g and its descendants
\* <= g's initial valueBudget, number of uses <= maxUses.
P4 == \A x \in 1 .. Len(Tip.grants) :
        /\ Tip.grants[x].moved <= Tip.grants[x].budget0
        /\ Tip.grants[x].count <= Tip.grants[x].uses0

\* P5 revocation: on the canonical chain no op authorised through a grant
\* succeeds in a block after one revoking that grant or an ancestor; and
\* isValidSignature rejects approvals made through a revoked chain.
RevokedBefore(i, x) == \E j \in 1 .. (i-1) : Ev(j).op.type = "Revoke" /\ Ev(j).op.rtarget = x
P5 == /\ \A i \in Idx : \A x \in Range(Ev(i).chain) : ~RevokedBefore(i, x)
      /\ \A m \in Msgs : ApprValid(Tip, now, m) /\ Tip.appr[m].gid # 0 =>
            \A x \in Range(ChainOf(Tip.grants, Tip.appr[m].gid)) : ~Tip.grants[x].revoked
      /\ \A s \in ViewAccepts : s.msg.gid # 0 =>
            \A x \in Range(ChainOf(Tip.grants, s.msg.gid)) : ~Tip.grants[x].revoked
\* The literal §8 wording ("no operation authorised through g ... succeeds")
\* also covers Revoke, which §6.3 lets a non-live authoriser perform.
P5Literal == \A i \in Idx : \A x \in Range(Ev(i).ach) : ~RevokedBefore(i, x)

\* P6 delegation monotonicity, semantic form: whatever a child grant was
\* able to do (at the block where it did it), its parent chain alone was
\* also authorised to do (same item, same value, same time, same state).
P6 == \A i \in Idx :
        Len(Ev(i).chain) >= 2 =>
          AuthOver(Pre(i), chain[i].ts, Range(Tail(Ev(i).chain)), Ev(i).item, Ev(i).v)

\* P7 downgrade resistance: every accepted signature was verified under
\* the algorithm its keyId commits to (LMS); and, more generally, every
\* accepted op was signed by its key's holder or forged on a double-signed leaf.
P7 == \A i \in Idx : Ev(i).alg = ALG_LMS /\ chain[i].src # "downgrade"
Authentic == \A i \in Idx : chain[i].src \in {"released", "compromised", "forged"}
Forged == \A i \in Idx : chain[i].src = "forged" =>
            Cardinality({s.msg : s \in {x \in released : KeyId(x.pk) = Ev(i).kid /\ x.leaf = Ev(i).leaf}}) >= 2

\* P8 atomic consumption: a block's leaf is consumed in exactly the block
\* (= transaction) that applies the op's effect, and nothing else is
\* consumed; and every currently honoured ERC-1271 approval's leaf is consumed.
\* The one exception (§8 P8): an Invalidate also consumes the leaves it names, all of
\* them its own key's, with no effect of their own.
P8 == /\ \A i \in Idx :
          /\ <<Ev(i).kid, Ev(i).leaf>> \notin Pre(i).used
          /\ chain[i].post.used = Pre(i).used \cup {<<Ev(i).kid, Ev(i).leaf>>} \cup Ev(i).burnt
          /\ \A b \in Ev(i).burnt : b[1] = Ev(i).kid
      /\ \A m \in Msgs : ApprValid(Tip, now, m) => <<Tip.appr[m].key, Tip.appr[m].leaf>> \in Tip.used
      /\ \A s \in ViewAccepts : <<KeyId(s.pk), s.leaf>> \in Tip.used

\* Withdrawal (§6.3 Invalidate): once a block has burnt (keyId, n), no later block on
\* the same chain accepts an operation on (keyId, n).
Withdrawn == \A i, j \in Idx : i < j => <<Ev(j).kid, Ev(j).leaf>> \notin Ev(i).burnt

(* ------------------------------ P9 liveness ---------------------------- *)
HonestSigUniverse ==
    {[pk |-> i.key, alg |-> ALG_LMS, leaf |-> n, msg |-> Instantiate(i.t, n)] :
        i \in HonestIntents, n \in Nonces}
OnChain(op) == \E i \in Idx : Ev(i).op = op
OnChainOk(op) == \E i \in Idx : Ev(i).op = op /\ Ev(i).success

\* The preconditions P9 names: honest, non-revoked delegate (whole chain
\* live), leaves left (its nonce unused), budget/uses left, op in scope and
\* within its deadline; plus the op being well-formed.
\* The leaf counts as used up only if an operation on it landed or its own key
\* invalidated it (§8 P9).  A leaf burnt by another key's Invalidate does not excuse
\* the operation, so a broken Invalidate that burns foreign leaves violates P9.
ForeignBurnt(s) ==
    \E i \in Idx : <<KeyId(s.pk), s.msg.nonce>> \in Ev(i).burnt /\ Ev(i).kid # KeyId(s.pk)
SpecViable(s) ==
    LET h == Tip  op == s.msg  g == op.gid
        v == IF op.type = "Execute" THEN op.value ELSE 0
    IN  /\ op.dom = SelfDom /\ now <= op.deadline
        /\ (<<KeyId(s.pk), op.nonce>> \notin h.used \/ ForeignBurnt(s))
        /\ \/ g = 0 /\ KeyId(s.pk) = h.master
           \/ g \in 1 .. Len(h.grants) /\ KeyId(s.pk) = h.grants[g].key
        /\ \/ g = 0
           \/ op.type = "Invalidate"
           \/ AuthOver(h, now, Range(ChainOf(h.grants, g)), ItemOf(op), v)
        /\ op.type = "ApproveTyped" => op.aexp > now
        /\ op.type = "Invalidate" => op.inv # {}

\* Fairness (stated assumptions): every released honest operation that stays
\* includable is eventually included by some honest path with full gas
\* (weak fairness); reorgs are bounded (MaxReorgs); nothing else is fair -
\* the adversary may act or idle, time may stop.
Fairness == \A s \in HonestSigUniverse : WF_vars(HonestInclude(s))
LiveSpec == Init /\ [][Next \/ \E s \in HonestSigUniverse : HonestInclude(s)]_vars /\ Fairness

\* P9: eventually, for good, every released honest op is on chain or no
\* longer satisfies P9's preconditions.
P9 == \A s \in HonestSigUniverse :
        <>[](s \notin released \/ OnChain(s.msg) \/ ~SpecViable(s))
\* P9 refined: an ApproveTyped is also excused while an approval of the
\* same digest D is currently valid and the op's grant g cannot replace it
\* (the approval was made through a grant that is neither g nor below g).
SpecViableR(s) == SpecViable(s) /\
    (s.msg.type = "ApproveTyped" =>
        ~ApprValid(Tip, now, s.msg.msg) \/ CanReplace(Tip, s.msg.gid, s.msg.msg))
P9R == \A s \in HonestSigUniverse :
        <>[](s \notin released \/ OnChain(s.msg) \/ ~SpecViableR(s))
\* P9 for effects: the op is on chain with its inner call succeeding
\* (the honest target never fails in the liveness configurations).  An op
\* that is on chain with a failed inner call is NOT excused, even though its
\* own consumption has made it non-viable.
P9Effect == \A s \in HonestSigUniverse :
        <>[](s \notin released \/ OnChainOk(s.msg) \/ (~OnChain(s.msg) /\ ~SpecViableR(s)))
=============================================================================
