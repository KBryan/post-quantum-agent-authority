--------------------------- MODULE ProofReplacement ---------------------------
(***************************************************************************)
(* Phase 9 (docs/phase9-proof-replacement.md): a stateful one-time signer   *)
(* shared by several agents, when a relayer may replace a proof and the     *)
(* wallet-facing transaction identifier may or may not cover the proof.     *)
(*                                                                          *)
(* Abstraction. A payload p = [n |-> nonce, c |-> content, f |-> fee]. The  *)
(* message the LMS key signs is Msg(p): the signature hash (all of p) under *)
(* the canonical strategy "A", or [n, c] under the fee-agnostic strategy    *)
(* "B". A proof is [q |-> leaf, d |-> message]; with a deterministic       *)
(* randomiser C (PQAA spec 3.3) its bytes are a function of (q, d), so a    *)
(* proof IS the pair. A proof is valid for p iff its message is Msg(p) and  *)
(* its leaf lies in Window(p.n) (designs A and D bind floor(q / K) = n).    *)
(*                                                                          *)
(* Identities. Signature hash = p. Full hash = <<p, proof>>.               *)
(*   Profile "M"  (EIP-8141 d2bd6d42): RPC id = <<p, proof>> (the witness  *)
(*                 hash binds the proof).                                   *)
(*   Profile "74" (EIPs #12974, and Ben Adams's SSZ proposal): RPC id = p.  *)
(*                                                                          *)
(* Signers.                                                                 *)
(*   "Safe": keyed by the message. A durable record of consumed leaves and *)
(*            of every signature made, written before a signature leaves    *)
(*            the signer; a request for a message already signed is served  *)
(*            from that record (retransmission, P6). Never releases a leaf. *)
(*   "Rpc":   the weakened signer. Idempotency and consumption are decided  *)
(*            by the RPC id: it dedups requests by RPC id (possible before *)
(*            signing only under "74"), and when the nonce of one of its    *)
(*            submissions is used on chain but a lookup of that submission's*)
(*            RPC id finds nothing, it concludes its authority was never    *)
(*            used and returns the leaf to the pool. On a successful lookup *)
(*            it records which proof it believes was included (P9).        *)
(*                                                                          *)
(* Chain: nonce = number of included transactions; bounded reorgs, a        *)
(* finality marker. Relayer: may replace a pending transaction's proof with *)
(* any other published proof valid for the same payload. Builder: includes *)
(* any valid pending transaction.                                           *)
(*                                                                          *)
(* Bounded model checking only: every result holds within the constants of *)
(* its .cfg file.                                                           *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Agents,          \* agents sharing one LMS key
    NumNonces,       \* nonces 0 .. NumNonces - 1
    K,               \* leaves per nonce window
    Contents,        \* what an agent may ask to sign (stands for frames, targets, values)
    MaxFee,          \* fees 1 .. MaxFee (MaxFee = 1: no fee replacement)
    Profile,         \* "M" or "74"
    Signer,          \* "Safe" or "Rpc"
    Strategy,        \* "A" or "B"
    AllowReplace,    \* relayer proof replacement
    MaxReorgs,       \* reorgs allowed in a behaviour
    RestoreMode,     \* "none", "naive" (backup restored as is) or "monotone" (A-MONO: refused)
    RetryFreshLeaf,  \* TRUE: the Safe signer may also re-sign a message it already signed on a fresh leaf
    ReleaseFirst,    \* TRUE: the Safe signer releases a signature before persisting (negative control)
    MaxRequests      \* bound on signing requests in a behaviour

Nonces   == 0 .. NumNonces - 1
Leaves   == 0 .. NumNonces * K - 1
Fees     == 1 .. MaxFee
Window(n) == { q \in Leaves : q \div K = n }
Payloads == [n : Nonces, c : Contents, f : Fees]
Msg(p)   == IF Strategy = "A" THEN p ELSE [n |-> p.n, c |-> p.c]
Proof(q, d) == [q |-> q, d |-> d]
ValidFor(pi, p) == pi.d = Msg(p) /\ pi.q \in Window(p.n)
RpcId(p, pi) == IF Profile = "M" THEN <<p, pi>> ELSE p
None == [none |-> TRUE]

VARIABLES
    used,        \* durable: leaves consumed (Safe) / reserved (Rpc)
    sigs,        \* durable: signatures made, by message (Safe's retransmission record)
    pending,     \* Safe with ReleaseFirst: signature released, consumption not yet written
    published,   \* ghost: every proof that ever left the signer
    subs,        \* Rpc: its submissions [a, p, pi, id]; volatile bookkeeping
    belief,      \* ghost for P9: [agent -> proof it believes was included, or None]
    pool,        \* pending transactions [p, pi]
    chain,       \* included transactions, in nonce order
    fin,         \* number of finalized blocks
    backup,      \* a snapshot of (used, sigs), or None
    wrongMiss,   \* ghost for payload inference: a miss was taken while the payload was on chain
    swapped,     \* ghost: transactions a relayer produced by replacing a proof
    reorgs, requests

vars == <<used, sigs, pending, published, subs, belief, pool, chain, fin, backup, swapped, wrongMiss, reorgs, requests>>

Init ==
    /\ used = {} /\ sigs = {} /\ pending = {} /\ published = {} /\ subs = {}
    /\ belief = [a \in Agents |-> None]
    /\ pool = {} /\ chain = << >> /\ fin = 0 /\ backup = None
    /\ swapped = {} /\ wrongMiss = FALSE /\ reorgs = 0 /\ requests = 0

Included(i) == chain[i]
OnChain(id) == \E i \in 1 .. Len(chain) : RpcId(chain[i].p, chain[i].pi) = id
ChainNonce == Len(chain)

(* ---------------- signing ---------------- *)

\* Safe: serve a message already signed from the durable record, else consume a fresh leaf.
SafeSign(a, p) ==
    \/ /\ \E s \in sigs : s.d = Msg(p) /\ s.q \in Window(p.n)
       /\ LET s == CHOOSE s \in sigs : s.d = Msg(p) /\ s.q \in Window(p.n) IN
          pool' = pool \cup {[p |-> p, pi |-> s]}
       /\ UNCHANGED <<used, sigs, pending, published>>
    \/ /\ (RetryFreshLeaf \/ ~ \E s \in sigs : s.d = Msg(p) /\ s.q \in Window(p.n))
       /\ \E q \in Window(p.n) \ used :
            LET pi == Proof(q, Msg(p)) IN
            /\ published' = published \cup {pi}
            /\ pool' = pool \cup {[p |-> p, pi |-> pi]}
            /\ IF ReleaseFirst
                 THEN /\ pending' = pending \cup {pi}       \* persisted later (PersistPending)
                      /\ UNCHANGED <<used, sigs>>
                 ELSE /\ used' = used \cup {q}
                      /\ sigs' = sigs \cup {pi}
                      /\ UNCHANGED pending

\* Rpc: dedup by RPC id where it can be computed before signing ("74"), else sign afresh.
RpcSign(a, p) ==
    \/ /\ Profile = "74"
       /\ \E e \in subs : e.id = p
       /\ LET e == CHOOSE e \in subs : e.id = p IN
          pool' = pool \cup {[p |-> p, pi |-> e.pi]}
       /\ UNCHANGED <<used, published, subs>>
    \/ /\ (Profile = "M" \/ ~ \E e \in subs : e.id = p)
       /\ \E q \in Window(p.n) \ used :
            LET pi == Proof(q, Msg(p)) IN
            /\ used' = used \cup {q}
            /\ published' = published \cup {pi}
            /\ subs' = subs \cup {[a |-> a, p |-> p, pi |-> pi, id |-> RpcId(p, pi)]}
            /\ pool' = pool \cup {[p |-> p, pi |-> pi]}

Request(a, p) ==
    /\ requests < MaxRequests
    /\ requests' = requests + 1
    /\ IF Signer = "Safe" THEN SafeSign(a, p) /\ UNCHANGED subs
                          ELSE RpcSign(a, p) /\ UNCHANGED <<sigs, pending>>
    /\ UNCHANGED <<belief, chain, fin, backup, reorgs, swapped, wrongMiss>>

PersistPending(pi) ==
    /\ pi \in pending
    /\ used' = used \cup {pi.q} /\ sigs' = sigs \cup {pi} /\ pending' = pending \ {pi}
    /\ UNCHANGED <<published, subs, belief, pool, chain, fin, backup, reorgs, requests, swapped, wrongMiss>>

\* A crash loses whatever was not yet persisted.
Crash ==
    /\ pending # {}
    /\ pending' = {}
    /\ UNCHANGED <<used, sigs, published, subs, belief, pool, chain, fin, backup, reorgs, requests, swapped, wrongMiss>>

Backup ==
    /\ RestoreMode # "none" /\ backup = None
    /\ backup' = [used |-> used, sigs |-> sigs]
    /\ UNCHANGED <<used, sigs, pending, published, subs, belief, pool, chain, fin, reorgs, requests, swapped, wrongMiss>>

\* "monotone": A-MONO refuses a backup that lacks a consumed leaf, so only a current backup restores.
Restore ==
    /\ backup # None
    /\ RestoreMode = "naive" \/ (RestoreMode = "monotone" /\ used \subseteq backup.used)
    /\ used' = backup.used /\ sigs' = backup.sigs /\ pending' = {}
    /\ UNCHANGED <<published, subs, belief, pool, chain, fin, backup, reorgs, requests, swapped, wrongMiss>>

(* ---------------- Rpc signer: decisions from RPC lookups ---------------- *)

RpcObserve(e) ==
    /\ Signer = "Rpc"
    /\ e \in subs
    /\ ChainNonce > e.p.n
    /\ IF OnChain(e.id)
         THEN /\ belief' = [belief EXCEPT ![e.a] = e.pi]      \* "my proof was included"
              /\ subs' = subs \ {e}
              /\ UNCHANGED <<used, wrongMiss>>
         ELSE /\ used' = used \ {e.pi.q}                       \* "my authority was never used"
              /\ subs' = subs \ {e}
              /\ wrongMiss' = (wrongMiss \/ \E i \in 1 .. Len(chain) : chain[i].p = e.p)
              /\ UNCHANGED belief
    /\ UNCHANGED <<sigs, pending, published, pool, chain, fin, backup, reorgs, requests, swapped>>

(* ---------------- network and chain ---------------- *)

Replace(t, pi2) ==
    /\ AllowReplace
    /\ t \in pool /\ pi2 \in published /\ pi2 # t.pi /\ ValidFor(pi2, t.p)
    /\ pool' = (pool \ {t}) \cup {[p |-> t.p, pi |-> pi2]}
    /\ swapped' = swapped \cup {[p |-> t.p, pi |-> pi2]}
    /\ UNCHANGED <<used, sigs, pending, published, subs, belief, chain, fin, backup, reorgs, requests, wrongMiss>>

Include(t) ==
    /\ t \in pool /\ t.p.n = ChainNonce /\ ValidFor(t.pi, t.p)
    /\ chain' = Append(chain, t)
    /\ pool' = pool \ {t}
    /\ UNCHANGED <<used, sigs, pending, published, subs, belief, fin, backup, reorgs, requests, swapped, wrongMiss>>

Finalize ==
    /\ fin < Len(chain)
    /\ fin' = fin + 1
    /\ UNCHANGED <<used, sigs, pending, published, subs, belief, pool, chain, backup, reorgs, requests, swapped, wrongMiss>>

Reorg ==
    /\ reorgs < MaxReorgs /\ Len(chain) > fin
    /\ chain' = SubSeq(chain, 1, Len(chain) - 1)
    /\ pool' = pool \cup {chain[Len(chain)]}
    /\ reorgs' = reorgs + 1
    /\ UNCHANGED <<used, sigs, pending, published, subs, belief, fin, backup, requests, swapped, wrongMiss>>

Next ==
    \/ \E a \in Agents, p \in Payloads : Request(a, p)
    \/ \E pi \in pending : PersistPending(pi)
    \/ Crash \/ Backup \/ Restore
    \/ \E e \in subs : RpcObserve(e)
    \/ \E t \in pool, pi2 \in published : Replace(t, pi2)
    \/ \E t \in pool : Include(t)
    \/ Finalize \/ Reorg

Spec == Init /\ [][Next]_vars

(* ---------------- properties ---------------- *)

TypeOK ==
    /\ used \subseteq Leaves /\ fin \in 0 .. Len(chain)
    /\ \A t \in pool : t.p \in Payloads

\* P1/P5: a leaf never signs two messages (with deterministic C, the LM-OTS digest is a function
\* of (q, d), so this is "one LM-OTS digest per leaf").
OneTimeUse == \A x, y \in published : x.q = y.q => x.d = y.d

\* P4: everything on chain carries a proof of its own message, in its own window.
AuthBinding == \A i \in 1 .. Len(chain) : ValidFor(chain[i].pi, chain[i].p) /\ chain[i].p.n = i - 1

\* P9: the proof an agent believes was included at a nonce is the proof included there.
ProofInference ==
    \A a \in Agents : belief[a] # None =>
        LET n == belief[a].q \div K IN (n < Len(chain) => chain[n + 1].pi = belief[a])

\* Canary: a window can be exhausted while its nonce is still open (expected reachable under A
\* with fee replacement).
\* Payload inference: an RPC-id miss means the agent's payload was not included.
PayloadInference == ~ wrongMiss

NoExhaustion == \A n \in Nonces : (n >= ChainNonce) => (Window(n) \ used # {})

\* Canary: a transaction whose proof a relayer replaced is never included (expected reachable).
NoSwapIncluded == ~ \E i \in 1 .. Len(chain) : chain[i] \in swapped
=============================================================================
