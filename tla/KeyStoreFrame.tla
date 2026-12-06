---------------------------- MODULE KeyStoreFrame ----------------------------
(***************************************************************************)
(* The key store of KeyStore.tla driven by the EIP-8141 frame allocator    *)
(* (rust/src/keystore.rs: frame_sign, frame_sync).                         *)
(*                                                                         *)
(* A frame key gives account nonce w the leaf window [K*w, K*w + K)        *)
(* (n0 = 0 here; n0 only shifts w).  frame_sign(w, D):                     *)
(*   - a leaf of the window already Bound(D): sign it again (retry);       *)
(*   - else next := max(next, K*w) (leaves skipped become burnt) and hand  *)
(*     out next if it is still inside the window, else refuse.            *)
(* frame_sync(a): next := max(next, K*a); reserved leaves below burnt.     *)
(*                                                                         *)
(* Adversarial on purpose:                                                 *)
(*  - every request asks for ANY nonce, in any order, again and again      *)
(*    (stale or reorged nonces, a buggy wallet, a hostile caller);         *)
(*  - frame_sync is called with ANY account nonce (unfinalised, wrong);    *)
(*  - key.json is not authenticated: while the store is down the operator  *)
(*    may change K to any value in KSet (TamperK);                         *)
(*  - everything of KeyStore.tla: crashes at every step, concurrent        *)
(*    requests, replica outages, backups and restores (RollbackMode),      *)
(*    repair on open, a relayer that keeps every released signature.       *)
(*                                                                         *)
(* The claim: the window decides only WHICH leaf next is moved to, so P1,  *)
(* P1Bound, CrashWaste and MonoNext of KeyStore.tla still hold, and every *)
(* leaf handed out lies in the window it was asked for (InWindow).         *)
(*                                                                         *)
(* Abstraction: the Rust code reserves and binds in ONE durable write; the *)
(* model keeps KeyStore.tla's two writes (reserve, then bind), which has   *)
(* strictly more crash points.  The ERC-1271 actions (Reserve, the        *)
(* leaf-based ChainSync) are not in NextF: a frame key refuses them.       *)
(*                                                                         *)
(* BugLowerNext (negative control): allocate the first unbound leaf of the *)
(* window and set next := leaf + 1 even if that LOWERS next.               *)
(***************************************************************************)
EXTENDS KeyStore

CONSTANTS
    K0,            \* K at key generation
    KSet,          \* values the operator may write into key.json
    TamperOn,      \* TRUE: TamperK is enabled
    BugLowerNext   \* TRUE: the broken allocator (negative control)

ASSUME K0 \in KSet /\ \A k \in KSet : k \in Nat \ {0}

VARIABLES
    kk,        \* K the running store read from key.json
    asked,     \* ghost: [Ops -> <<lo, hi>>], the window of each request's last FrameReserve
    handed     \* ghost: <<leaf, lo, hi>> for every ACKNOWLEDGED allocation: the
               \* reservation reached every replica (wrsv -> bind).  An allocation lost in
               \* a crash before that was never durable and nothing was signed with it,
               \* so handing the leaf out again is correct (KeyStore.tla, CrashWaste).

fvars == <<vars, kk, asked, handed>>

Nonces == 0 .. N    \* windows past the tree are asked for too (and refused)

FInit == Init /\ kk = K0 /\ asked = [o \in Ops |-> <<0, 0>>] /\ handed = {}

FrameReserve(o, w) ==
    /\ Ready /\ req[o].pc = "idle"
    /\ LET lo == kk * w
           hi == kk * w + kk
           mine == {n \in Leaves : lo <= n /\ n < hi /\ n < mem.next /\ mem.bound[n] = o}
       IN
       /\ hi <= N                                  \* window inside the tree
       /\ IF mine # {}
          THEN \* retry / retransmission of the digest bound in this window.  Like
               \* KeyStore.tla's Reserve, the retry first writes the (merged) state
               \* durably and only then signs: the Rust frame_sign signs through
               \* sign(), which rewrites the state to every replica before signing,
               \* so a binding left only in memory by a failed write is never signed.
               /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "wbind", !.leaf = CHOOSE n \in mine : TRUE]]
               /\ UNCHANGED <<mem, skipped, asked>>
          ELSE IF BugLowerNext
          THEN LET free == {n \in lo .. hi - 1 : mem.bound[n] = NoOp}
                   s == CHOOSE n \in free : \A m \in free : n <= m
               IN /\ free # {}
                  /\ mem' = [mem EXCEPT !.next = s + 1]
                  /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "wrsv", !.leaf = s]]
                  /\ asked' = [asked EXCEPT ![o] = <<lo, hi>>]
                  /\ UNCHANGED skipped
          ELSE LET s == IF mem.next > lo THEN mem.next ELSE lo
               IN /\ s < hi                         \* else NonceWindowExhausted
                  /\ mem' = [mem EXCEPT !.next = s + 1]
                  /\ skipped' = skipped \cup {n \in Leaves : mem.next <= n /\ n < lo}
                  /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "wrsv", !.leaf = s]]
                  /\ asked' = [asked EXCEPT ![o] = <<lo, hi>>]
    /\ UNCHANGED <<up, halted, wb, lock, env, counts, lost, jumped, everBound,
                   rollbackDetected, everRestored, kk, handed, withdrawn>>

\* frame_sync(a) with any account nonce a; persisted by the next durable write.
FrameSync(a) ==
    /\ Ready
    /\ LET t == IF kk * a < N THEN kk * a ELSE N IN
       /\ t > mem.floor
       /\ mem' = [mem EXCEPT !.next = IF t > @ THEN t ELSE @, !.floor = t]
       /\ skipped' = skipped \cup {n \in Leaves : n < t /\ mem.bound[n] = NoOp}
    /\ UNCHANGED <<up, halted, wb, req, lock, env, counts, lost, jumped, everBound,
                   rollbackDetected, everRestored, kk, asked, handed, withdrawn>>

\* key.json edited while the process is down.
TamperK(k) ==
    /\ TamperOn /\ ~up /\ k # kk
    /\ kk' = k
    /\ UNCHANGED <<vars, asked, handed>>

NextF ==
    \/ \E o \in Ops, w \in Nonces : FrameReserve(o, w)
    \/ \E a \in Nonces : FrameSync(a)
    \/ \E k \in KSet : TamperK(k)
    \/ \E o \in Ops, r \in Replicas :
          /\ WriteReplica(o, r)
          /\ handed' = IF req[o].pc = "wrsv" /\ req'[o].pc = "bind"
                       THEN handed \cup {<<req[o].leaf, asked[o][1], asked[o][2]>>}
                       ELSE handed
          /\ UNCHANGED <<kk, asked>>
    \/ /\ UNCHANGED <<kk, asked, handed>>
       /\ \/ \E o \in Ops : Bind(o) \/ BindRefused(o) \/ StartWrite(o) \/ WriteFails(o) \/ Sign(o)
          \/ Crash \/ Open
          \/ \E r \in Replicas : Repair(r) \/ Backup(r) \/ Outage(r) \/ Heal(r)
          \/ \E S \in AllowedRestoreSets, b \in backups : Restore(S, b)
          \/ \E n \in Leaves : Include(n)

FSpec == FInit /\ [][NextF]_fvars

\* Every acknowledged leaf lies in the window it was asked for.
InWindow == \A x \in handed : x[2] <= x[1] /\ x[1] < x[3]

\* No leaf is acknowledged twice, across crashes, concurrency, restores and
\* tampering (stronger than P1: also leaves that were never signed).
HandedOnce == \A x, y \in handed : x[1] = y[1] => x = y

=============================================================================
