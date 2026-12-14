----------------------------- MODULE FrameSigner -----------------------------
(***************************************************************************)
(* Stateful (LMS) signers authenticating EIP-8141 frame transactions with  *)
(* nonce-bound one-time keys.  Companion to KeyStore.tla (signer-side      *)
(* durability) and Account.tla (the ERC-1271 / 4337 path).                 *)
(*                                                                         *)
(* Two state machines and an adversary:                                    *)
(*  - the SIGNER: durable consumed set U, volatile set vol (only used by   *)
(*    the broken modes), optional backups; it signs only for the nonce it  *)
(*    sees on the canonical chain, on the lowest free leaf of that nonce's *)
(*    range [K(n - n0), K(n - n0) + K);                                    *)
(*  - the CHAIN of each domain (one (chainId, account) pair per domain):   *)
(*    one frame transaction per block, nonce = position, reorgs of bounded *)
(*    depth, a base fee that moves, and rotation transactions authorised   *)
(*    by a separate recovery key;                                          *)
(*  - the ADVERSARY: knows every signature ever released (also those in    *)
(*    orphaned blocks), builds blocks, includes any admissible transaction *)
(*    it can construct, and withholds anything.                            *)
(*                                                                         *)
(* Cryptographic assumptions (abstracted, not proved):                     *)
(*  C1  A one-time leaf that signed one message cannot be used to sign     *)
(*      another.  If a leaf signed two different messages, the adversary   *)
(*      can sign ANY message on it (Forgeable; idealised, RFC 8554 §5.4.1  *)
(*      says "could potentially").                                         *)
(*  C2  Signatures on different trees are independent (distinct I values).*)
(*  C3  The recovery key is safe: rotation authorisations are never forged.*)
(*  C4  The signed message is the digest Msg(tx); the verifier checks it.  *)
(*  Leaked: the adversary learns a retired tree's secret (compromise is the*)
(*  usual reason to rotate) and can then sign anything on it.              *)
(*                                                                         *)
(* EIP-8141 facts used (dc5d5fa6): the nonce must equal the account nonce  *)
(* at inclusion and is consumed once per included transaction (Behavior,   *)
(* APPROVE); a reverting VERIFY frame makes the transaction invalid; the   *)
(* canonical signature hash covers chain_id, nonce, frames and both fees.  *)
(* Mempool policy is NOT modelled as a constraint: a builder may include   *)
(* any valid transaction, so safety must not depend on it.                 *)
(*                                                                         *)
(* Proof frames (EIP-8141 2a8d5a46; specs/proof-frame-strategy-b.md §9):   *)
(* a transaction also carries a declared proof-frame limit pl and a SENDER *)
(* frame limit sl.  Each released signature has a need: the claim holds    *)
(* only if pl >= need (a verifier that runs out of gas does not assert the *)
(* claim).  The signer cannot choose need; it is fixed by the signature.   *)
(* Gas is otherwise abstracted: the model shows whether pl is part of what *)
(* the signer authorises, not what a limit costs.  Under A the canonical   *)
(* hash commits pl and sl.  Under B, Msg commits pl only if                *)
(* DigestCommitsProofLimit and sl only if DigestCommitsSenderLimit; a      *)
(* field left out of Msg is the builder's to pick.  The intent covers sl   *)
(* (part of the execution the signer authorises), never pl.  With the      *)
(* default singletons ProofLimits = SenderLimits = {1} every earlier       *)
(* configuration keeps its state space.                                    *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Domains,            \* e.g. {"A"} or {"A", "B"}: (chainId, account) pairs
    K,                  \* leaves per nonce
    NPT,                \* nonces per tree; the tree has K * NPT leaves
    MaxTrees,           \* trees available (rotations = MaxTrees - 1)
    MaxNonce,           \* chain length bound per domain
    Frames,             \* execution the signer may authorise
    Fees,               \* fee levels (also the base-fee levels)
    MaxReorgs, MaxDepth, MaxCrashes, MaxRestores,
    Strategy,           \* "A": sign the canonical sig hash (fee included)
                        \* "B": fee-agnostic digest with a signed fee cap
    DigestCommitsFrames,\* B only: digest covers the SENDER frames
    CapCheck,           \* B only: verifier enforces fee <= signed cap
    RangeCheck,         \* verifier rejects q outside the nonce's range
    RotKeepsOld,        \* BUG: verifier still accepts retired trees
    RotationOn,         \* recovery key may authorise rotations
    RotateWhenExhausted,\* ... only once the active tree has no leaves for the nonce
    SignerMode,         \* "CORRECT" | "RELEASE_FIRST" | "CHAIN_DERIVED"
                        \* | "UNCONSUME_ON_REORG" | "RESTORE" | "REUSE_OLD"
    SharedStore,        \* one consumed set across all domains (vs one per domain)
    CompromiseRetired,  \* adversary may learn retired trees' secrets
    LeakNeedsFinality,  \* ... only once the rotation is deeper than MaxDepth
    ProofLimits,        \* declared proof-frame limits (and signature needs)
    SenderLimits,       \* SENDER frame execution limits
    DigestCommitsProofLimit,  \* B only: Msg covers pl (A: always)
    DigestCommitsSenderLimit  \* B only: Msg covers sl (A: always)

ASSUME Strategy \in {"A", "B"}
ASSUME SignerMode \in {"CORRECT", "RELEASE_FIRST", "CHAIN_DERIVED",
                       "UNCONSUME_ON_REORG", "RESTORE", "REUSE_OLD"}
ASSUME K >= 1 /\ NPT >= 1 /\ MaxTrees >= 1 /\ MaxNonce >= 1

Leaves == 0 .. K * NPT - 1
Trees  == 0 .. MaxTrees - 1
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
Min(S) == CHOOSE x \in S : \A y \in S : x <= y
MaxFee == Max(Fees)
Caps   == IF Strategy = "A" THEN {0} ELSE Fees
CommitsPL == Strategy = "A" \/ DigestCommitsProofLimit
CommitsSL == Strategy = "A" \/ DigestCommitsSenderLimit
\* The proof limits a signer picks before signing: only when Msg commits pl.
SignPLs == IF CommitsPL THEN ProofLimits ELSE {Min(ProofLimits)}

VARIABLES
    chain,      \* [Domains -> Seq(Tx)]   canonical chain per domain
    base,       \* current base fee
    U,          \* durable consumed set of store keys (signer, persistent)
    vol,        \* volatile consumed set (signer, lost on crash)
    backups,    \* snapshots of U
    released,   \* every signature the signer released: [t, q, m, need]
    intents,    \* what the signer meant to authorise: [d, n, fr, sl, bound]
    rotAuth,    \* rotations authorised by the recovery key: [d, n]
    leaked,     \* trees whose secret the adversary has
    reorgs, crashes, restores

vars == <<chain, base, U, vol, backups, released, intents, rotAuth, leaked,
          reorgs, crashes, restores>>

----------------------------------------------------------------------------
(* Chain-derived account state *)
Nonce(d)        == Len(chain[d])
RotPos(d)       == {i \in 1 .. Len(chain[d]) : chain[d][i].rot}
ActiveTree(d)   == Cardinality(RotPos(d))
\* A rotation at position i has nonce i - 1, so the new tree starts at nonce i.
N0(d)           == IF RotPos(d) = {} THEN 0 ELSE Max(RotPos(d))
InRange(d, n, q) == K * (n - N0(d)) <= q /\ q < K * (n - N0(d) + 1)

\* Store key of a leaf: a shared store keys by (tree, leaf) only.
SK(d, t, q) == IF SharedStore THEN <<"*", t, q>> ELSE <<d, t, q>>
Used == U \cup vol

Msg(d, n, fr, fee, cap, pl, sl) ==
    LET pls == IF CommitsPL THEN <<pl>> ELSE <<>>
        sls == IF CommitsSL THEN <<sl>> ELSE <<>>
    IN IF Strategy = "A" THEN <<d, n, fr, fee>> \o pls \o sls
       ELSE IF DigestCommitsFrames THEN <<d, n, fr, cap>> \o pls \o sls
       ELSE <<d, n, cap>> \o pls

Forgeable(t, q) ==
    \E s1, s2 \in released : s1.t = t /\ s2.t = t /\ s1.q = q /\ s2.q = q
                             /\ s1.m # s2.m

SigOK(tx) ==
    \/ \E s \in released : /\ s.t = tx.t /\ s.q = tx.q
                          /\ s.m = Msg(tx.d, tx.n, tx.fr, tx.fee, tx.cap, tx.pl, tx.sl)
                          /\ tx.pl >= s.need
    \/ Forgeable(tx.t, tx.q)
    \/ tx.t \in leaked

\* The account's VERIFY frame (op) or the recovery key's (rot), plus the
\* protocol nonce rule and the fee the block requires.
Admissible(d, tx) ==
    /\ tx.d = d /\ tx.n = Nonce(d) /\ Nonce(d) < MaxNonce
    /\ tx.fee >= base
    /\ IF tx.rot
         THEN [d |-> d, n |-> tx.n] \in rotAuth /\ ActiveTree(d) + 1 < MaxTrees
         ELSE /\ \/ tx.t = ActiveTree(d)
                 \/ RotKeepsOld /\ tx.t < ActiveTree(d)
              /\ RangeCheck => InRange(d, tx.n, tx.q)
              /\ (Strategy = "B" /\ CapCheck) => tx.fee <= tx.cap
              /\ SigOK(tx)

OpTxs(d) == [d : {d}, n : {Nonce(d)}, rot : {FALSE}, t : Trees, q : Leaves,
             fr : Frames, fee : Fees, cap : Caps, pl : ProofLimits, sl : SenderLimits]
RotTx(d) == [d |-> d, n |-> Nonce(d), rot |-> TRUE, t |-> 0, q |-> 0,
             fr |-> "rot", fee |-> MaxFee, cap |-> 0,
             pl |-> Min(ProofLimits), sl |-> Min(SenderLimits)]

----------------------------------------------------------------------------
Init ==
    /\ chain = [d \in Domains |-> <<>>]
    /\ base \in Fees
    /\ U = {} /\ vol = {} /\ backups = {{}}
    /\ released = {} /\ intents = {} /\ rotAuth = {} /\ leaked = {}
    /\ reorgs = 0 /\ crashes = 0 /\ restores = 0

\* Builder (adversarial): include any admissible transaction it can build.
Include(d) ==
    /\ \E tx \in OpTxs(d) \cup {RotTx(d)} :
         /\ Admissible(d, tx)
         /\ chain' = [chain EXCEPT ![d] = Append(@, tx)]
    /\ UNCHANGED <<base, U, vol, backups, released, intents, rotAuth, leaked,
                   reorgs, crashes, restores>>

\* Honest wallet: sign a new variant for the nonce it sees, on the lowest
\* free leaf of that nonce's range.  A variant is new if its message is new.
Sign(d) ==
    LET n == Nonce(d)
        t == ActiveTree(d)
        free == {q \in Leaves : InRange(d, n, q) /\ SK(d, t, q) \notin Used}
    IN /\ n < MaxNonce /\ free # {}
       /\ \E fr \in Frames, f \in Fees, c \in Caps, p \in SignPLs, sl \in SenderLimits,
             nd \in ProofLimits :
            LET q == Min(free)
                m == Msg(d, n, fr, f, c, p, sl)
            IN /\ ~\E s \in released : s.m = m /\ s.t = t
               /\ released' = released \cup {[t |-> t, q |-> q, m |-> m, need |-> nd]}
               /\ intents' = intents \cup
                    {[d |-> d, n |-> n, fr |-> fr, sl |-> sl,
                      bound |-> IF Strategy = "A" THEN f ELSE c]}
               /\ IF SignerMode \in {"RELEASE_FIRST", "CHAIN_DERIVED"}
                    THEN vol' = vol \cup {SK(d, t, q)} /\ UNCHANGED U
                    ELSE U' = U \cup {SK(d, t, q)} /\ UNCHANGED vol
       /\ UNCHANGED <<chain, base, backups, rotAuth, leaked, reorgs, crashes, restores>>

\* RELEASE_FIRST: the consumption is persisted only after the release.
Persist ==
    /\ SignerMode = "RELEASE_FIRST"
    /\ \E x \in vol : U' = U \cup {x} /\ vol' = vol \ {x}
    /\ UNCHANGED <<chain, base, backups, released, intents, rotAuth, leaked,
                   reorgs, crashes, restores>>

Crash ==
    /\ crashes < MaxCrashes /\ vol # {}
    /\ vol' = {} /\ crashes' = crashes + 1
    /\ UNCHANGED <<chain, base, U, backups, released, intents, rotAuth, leaked,
                   reorgs, restores>>

\* RESTORE: the durable store is replaced by an older snapshot.
Backup ==
    /\ SignerMode = "RESTORE" /\ U \notin backups /\ Cardinality(backups) < 3
    /\ backups' = backups \cup {U}
    /\ UNCHANGED <<chain, base, U, vol, released, intents, rotAuth, leaked,
                   reorgs, crashes, restores>>
Restore ==
    /\ SignerMode = "RESTORE" /\ restores < MaxRestores
    /\ \E b \in backups : b # U /\ U' = b
    /\ restores' = restores + 1
    /\ UNCHANGED <<chain, base, vol, backups, released, intents, rotAuth, leaked,
                   reorgs, crashes>>

\* REUSE_OLD: a stale signer (e.g. sequential allocation from a restored
\* counter) signs the current nonce's message on a leaf it already used for
\* an earlier nonce of the active tree.
ReuseOld(d) ==
    LET n == Nonce(d)
        t == ActiveTree(d)
    IN /\ SignerMode = "REUSE_OLD" /\ restores < MaxRestores /\ n < MaxNonce
       /\ \E q \in Leaves, fr \in Frames, f \in Fees, c \in Caps, p \in SignPLs,
             sl \in SenderLimits, nd \in ProofLimits :
            /\ SK(d, t, q) \in U /\ q < K * (n - N0(d))
            /\ released' = released \cup
                 {[t |-> t, q |-> q, m |-> Msg(d, n, fr, f, c, p, sl), need |-> nd]}
            /\ intents' = intents \cup
                 {[d |-> d, n |-> n, fr |-> fr, sl |-> sl,
                   bound |-> IF Strategy = "A" THEN f ELSE c]}
       /\ restores' = restores + 1
       /\ UNCHANGED <<chain, base, U, vol, backups, rotAuth, leaked, reorgs, crashes>>

Reorg(d) ==
    /\ reorgs < MaxReorgs
    /\ \E k \in 1 .. MaxDepth :
         /\ k <= Len(chain[d])
         /\ LET kept    == SubSeq(chain[d], 1, Len(chain[d]) - k)
                dropped == {chain[d][i] : i \in Len(chain[d]) - k + 1 .. Len(chain[d])}
            IN /\ chain' = [chain EXCEPT ![d] = kept]
               /\ IF SignerMode = "UNCONSUME_ON_REORG"
                    THEN U' = U \ {SK(d, tx.t, tx.q) : tx \in {x \in dropped : ~x.rot}}
                    ELSE UNCHANGED U
    /\ reorgs' = reorgs + 1
    /\ UNCHANGED <<base, vol, backups, released, intents, rotAuth, leaked,
                   crashes, restores>>

\* Recovery key authorises a rotation to the next tree at the current nonce.
RotateAuth(d) ==
    /\ RotationOn /\ ActiveTree(d) + 1 < MaxTrees /\ Nonce(d) < MaxNonce
    /\ RotateWhenExhausted => Nonce(d) - N0(d) >= NPT
    /\ [d |-> d, n |-> Nonce(d)] \notin rotAuth
    /\ rotAuth' = rotAuth \cup {[d |-> d, n |-> Nonce(d)]}
    /\ UNCHANGED <<chain, base, U, vol, backups, released, intents, leaked,
                   reorgs, crashes, restores>>

\* The adversary learns the secret of a tree retired on chain d.
Leak(d) ==
    /\ CompromiseRetired
    /\ \E i \in RotPos(d) :
         LET t == Cardinality({j \in RotPos(d) : j < i})   \* tree retired at i
         IN /\ t \notin leaked
            /\ LeakNeedsFinality => i <= Len(chain[d]) - MaxDepth
            /\ leaked' = leaked \cup {t}
    /\ UNCHANGED <<chain, base, U, vol, backups, released, intents, rotAuth,
                   reorgs, crashes, restores>>

Tick ==
    /\ \E b \in Fees \ {base} : base' = b
    /\ UNCHANGED <<chain, U, vol, backups, released, intents, rotAuth, leaked,
                   reorgs, crashes, restores>>

Next ==
    \/ \E d \in Domains : Include(d) \/ Sign(d) \/ ReuseOld(d) \/ Reorg(d)
                          \/ RotateAuth(d) \/ Leak(d)
    \/ Persist \/ Crash \/ Backup \/ Restore \/ Tick

Spec == Init /\ [][Next]_vars

\* Liveness: honest signing, inclusion of what is admissible, rotation when
\* needed, and a base fee that is low infinitely often.
TickLow ==
    /\ base # Min(Fees) /\ base' = Min(Fees)
    /\ UNCHANGED <<chain, U, vol, backups, released, intents, rotAuth, leaked,
                   reorgs, crashes, restores>>
Fairness ==
    \* SF on inclusion: a transaction that is includable infinitely often (the
    \* base fee keeps returning below its fee) is eventually included.
    /\ \A d \in Domains : SF_vars(Include(d)) /\ WF_vars(Sign(d)) /\ WF_vars(RotateAuth(d))
FeeFairness == WF_vars(TickLow)
LiveSpec    == Spec /\ Fairness /\ FeeFairness
LiveSpecNoFeeFairness == Spec /\ Fairness

----------------------------------------------------------------------------
(* Properties *)

\* I-02: no leaf ever signed two different messages.
NoDoubleSign == \A t \in Trees, q \in Leaves : ~Forgeable(t, q)

\* I-03 / I-06 / I-07: every included op on every chain history is something
\* the signer meant for that domain and nonce: same execution (frames and
\* SENDER limit), fee within the signed bound.  The proof limit is not part
\* of the intent: it changes only whether the claim holds.
Authentic ==
    \A d \in Domains : \A i \in 1 .. Len(chain[d]) :
        LET tx == chain[d][i] IN
        tx.rot \/ \E it \in intents : /\ it.d = d /\ it.n = tx.n
                                      /\ it.fr = tx.fr /\ it.sl = tx.sl
                                      /\ tx.fee <= it.bound

\* Canary (must be violated where ProofLimits has two values): a signature
\* that needs the higher limit is included.  Shows need constrains inclusion
\* and is not vacuous.
NoHighNeedIncluded ==
    \A d \in Domains : \A i \in 1 .. Len(chain[d]) :
        LET tx == chain[d][i] IN
        tx.rot \/ ~\E s \in released : /\ s.t = tx.t /\ s.q = tx.q
                                       /\ s.need = Max(ProofLimits)
                                       /\ s.need > Min(ProofLimits)

\* I-01: the durable consumed set never shrinks.
ConsumedMonotone == [][U \subseteq U']_vars

\* Progress: every domain eventually uses all MaxNonce nonces.
Progress == <>(\A d \in Domains : Nonce(d) = MaxNonce)

TypeOK ==
    /\ base \in Fees
    /\ \A d \in Domains : Nonce(d) <= MaxNonce
    /\ reorgs <= MaxReorgs /\ crashes <= MaxCrashes /\ restores <= MaxRestores
=============================================================================
