# Phase 9: upstream feedback (#12845 posted; #12974 and #12991 drafts not posted)

Stage 8. The owner decides whether and when to post.

- **#12845:** posted on the owner's instruction on 2026-12-19 at 01:39 UTC as
  [issuecomment-7858569262](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7858569262).
  The text is in §2a.
- **#12974:** the draft (§3) is held and has not been posted.
- **#12991:** the draft (§5, written 2026-12-19) has not been posted.

No pull request was opened upstream, and no contributor was contacted by any other route.

Report: [`phase9-report.md`](phase9-report.md). Threads read (read-only) on 2026-12-18 at about
21:00 UTC:
- **EIPs #12845:** head `63e36f07`, open. The last items are the owner's hash-width question
  (12-10), Etan's answer (12-17), and Ben Adams's review 6409573710 (12-18), which asks what a wallet
  tracks when a proof is replaced.
- **EIPs #12974:** head `8fa14ad8`. It is a **draft** by lightclient with no comments.

## 1. Brief: what is fed back, and where

| Point | Evidence | Goes to |
|---|---|---|
| Independent reproduction of the identity vectors: 90/90 (#12845), 60/60 (master), 48/48 (#12974) | [TEST] `frame/txid.py`, `identity_vectors.py` | #12845; #12974 |
| Proof-only changes keep the signature hash and the signed message, and change #12845's (and master's) tx hash. Under #12974 they keep the tx hash, including an invalid variant | [TEST] 25-case matrix | #12845; #12974 |
| Neither identifier tells a stateful signer that a one-time key is unused. Releasing a key on a lookup miss breaks one-time use under every identifier. The binding rule holds under all of them | [MC], bounded | #12845 |
| What a wallet can conclude from a hit or a miss, per identifier | [MC] `PR_Infer_*`; [TEST] Nethermind R2 | #12845, as the answer to Ben's question |
| For LMS, only the key holder can make a second valid proof of a claim, and doing so spends a one-time key. Re-signing with a fresh randomiser is OTS reuse | [TEST] cases 2, 2c | #12845, with a question on the Proof Malleability text |
| Under #12974, JSON-RPC exposes no hash that names the included proof | [SPEC] | #12974 |

**Held back** (owner's call; the evidence is in `phase9-measurements.md`):
- **Master's mempool and LMS.** At `MAX_VERIFY_GAS = 100,000`, LMS proof frames are admitted only from
  a wallet that counts chain hashes before signing. This is about master, not about either PR. It is a
  candidate for the Magicians thread.
- **The claim format.** EELS #4209's plan to remove variable-length claims would affect design D. It
  is not a question for these PRs.
- **Nethermind agreement.** It holds for an open client PR at one commit, so it is cited only as
  supporting evidence.

**Recommendation.**
- **#12845:** post §2 when the owner chooses. It answers an open review question, and it stays valid
  whichever identifier is chosen.
- **#12974:** hold §3 until the PR leaves draft, or fold its question into §2 if #12974 is closed in
  favour of #12845.

## 2. Draft comment for EIPs #12845 (as drafted, superseded by §2a)

> Following up on @benaadams's question in his review, about what a wallet tracks when a proof is
> replaced. Thanks @etan-status for the hash-width answer above. We looked at it from the side of a
> stateful hash-based signer (LMS, RFC 8554) behind a proof frame. Everything below is pinned at
> [`PIN`](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/docs/phase9-report.md).
>
> **Reproduced.** An independent implementation, using hashlib only and no remerkleable, matches
> every field of the transaction-hash vectors:
> - at `63e36f07`: 90/90, including the raw serialization and the partial reconstruction;
> - master's at `d2bd6d42`: 60/60;
> - #12974's at `8fa14ad8`: 48/48.
>
> The script and output are
> [`txid.py`](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/frame/txid.py) and
> [`upstream-crosscheck.csv`](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/frame/results/phase9-identity/upstream-crosscheck.csv).
>
> **Executed.** We ran 25 variants of one transaction from an LMS account, each changing one thing
> ([matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/docs/phase9-proof-replacement.md#3-the-replacement-matrix-test)).
> They ran on master's rules: EELS #4209 with #12958 patched in, and all identities were computed for
> this PR as well. Every proof-only change kept the signature hash and the signed message, and changed
> this PR's transaction hash, as on master. The changes covered:
> - a second valid proof from another one-time key;
> - two proofs swapped;
> - a corrupted proof.
>
> Under #12974's identifier, all of them kept the transaction hash, including the invalid one.
>
> **For a stateful signer, neither identifier is evidence that a one-time key is unused.** We checked
> this in a bounded TLA+ model
> ([results](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/tla/results/PR_SUMMARY.md)).
> - **Releasing on a miss fails.** Suppose a signer releases a key when a lookup of its transaction
>   misses. It then signs two messages with one key, under master's, this PR's and #12974's
>   identifiers. No relayer is needed, only two payloads competing for one nonce.
> - **Binding first holds.** Suppose a signer binds each key durably to its message before the
>   signature leaves, and never releases it. It keeps one-time use under all of them.
>
> So the choice Ben raises doesn't affect signer safety. What it changes is what a wallet can
> conclude:
>
> | | master / this PR | #12974 / Ben's suggestion |
> |---|---|---|
> | lookup hits | this exact proof was included | this payload was included, with some proof of these lengths |
> | lookup misses, nonce used | another transaction took the nonce, possibly this payload with another proof | another payload took the nonce |
>
> In both columns a wallet has to resolve a miss by `(sender, nonce)`.
>
> **One more stateful point, on Proof Malleability.** For LMS, only the key holder can make a second
> valid proof of a claim, and doing so spends a one-time key. A signer can also re-sign an unchanged
> message on the same key with a fresh randomizer, which RFC 8554's random `C` allows. That reuses the
> one-time key. We executed this: both proofs were valid, and both were included in separate blocks
> (case 2c).
>
> Questions:
> 1. Whichever identifier this PR settles on, could the Transaction Hash section say what a lookup
>    miss means once the nonce has been used? Under the current text it doesn't show that the payload
>    was left out.
> 2. Would a non-normative sentence in Proof Malleability be welcome? For example: "A stateful signer
>    must not infer from a transaction hash that a one-time key is unused, and must not re-sign a
>    message with a fresh randomizer."
> 3. We'll re-run the vectors after the re-base onto merged EIP-8526. Is the re-base expected to change
>    the transaction-root layout (payload root beside proofs root) beyond the hasher?
>
> The model results hold within bounds and are not proofs. Strong unforgeability of LMS against
> third parties is assumed, not shown.

About 570 words. Links resolve only after the branch is pushed (§4).

## 2a. Comment as posted on EIPs #12845

Posted 2026-12-19 01:39 UTC by KBryan:
[issuecomment-7858569262](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7858569262).
The checks in §4 were re-run just before posting.

**Changes from the §2 draft:**
- **Head.** #12845 had moved from `63e36f07` to `28729d6a`, through two merges of master. The
  vectors file there is byte-identical to the pinned copy: sha256 `5acb5229…79fe` for both.
  `frame/identity_vectors.py` was re-run and gave 90/90, 60/60 and 48/48, identical to the committed
  `upstream-crosscheck.csv`. The comment quotes `28729d6a`.
- **Question 3.** The branch now includes merged EIP-8526, while the vectors are unchanged. The
  question asks whether the transaction-root layout changes when the frame transaction text moves to
  EIP-8526.
- **Links.** `PIN` is now `6112dac98e3719a1c09da1f04b0171fce9ab9e3d`, the merge of PR #153. All five
  linked files resolve at that commit.
- **Line breaks.** Hard-wrapped lines were joined, because GitHub renders single newlines in comments.

The text below is the comment body as GitHub returns it, byte for byte:

```markdown
Following up on @benaadams's question in his review, about what a wallet tracks when a proof is replaced. Thanks @etan-status for the hash-width answer above. We looked at it from the side of a stateful hash-based signer (LMS, RFC 8554) behind a proof frame. Everything below is pinned at [`6112dac`](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/docs/phase9-report.md).

**Reproduced.** An independent implementation, using hashlib only and no remerkleable, matches every field of the transaction-hash vectors:
- at `28729d6a` (the vectors are unchanged since `63e36f07`): 90/90, including the raw serialization and the partial reconstruction;
- master's at `d2bd6d42`: 60/60;
- #12974's at `8fa14ad8`: 48/48.

The script and output are [`txid.py`](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/frame/txid.py) and [`upstream-crosscheck.csv`](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/frame/results/phase9-identity/upstream-crosscheck.csv).

**Executed.** We ran 25 variants of one transaction from an LMS account, each changing one thing ([matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/docs/phase9-proof-replacement.md#3-the-replacement-matrix-test)). They ran on master's rules: EELS #4209 with #12958 patched in, and all identities were computed for this PR as well. Every proof-only change kept the signature hash and the signed message, and changed this PR's transaction hash, as on master. The changes covered:
- a second valid proof from another one-time key;
- two proofs swapped;
- a corrupted proof.

Under #12974's identifier, all of them kept the transaction hash, including the invalid one.

**For a stateful signer, neither identifier is evidence that a one-time key is unused.** We checked this in a bounded TLA+ model ([results](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/tla/results/PR_SUMMARY.md)).
- **Releasing on a miss fails.** Suppose a signer releases a key when a lookup of its transaction misses. It then signs two messages with one key, under master's, this PR's and #12974's identifiers. No relayer is needed, only two payloads competing for one nonce.
- **Binding first holds.** Suppose a signer binds each key durably to its message before the signature leaves, and never releases it. It keeps one-time use under all of them.

So the choice Ben raises doesn't affect signer safety. What it changes is what a wallet can conclude:

| | master / this PR | #12974 / Ben's suggestion |
|---|---|---|
| lookup hits | this exact proof was included | this payload was included, with some proof of these lengths |
| lookup misses, nonce used | another transaction took the nonce, possibly this payload with another proof | another payload took the nonce |

In both columns a wallet has to resolve a miss by `(sender, nonce)`.

**One more stateful point, on Proof Malleability.** For LMS, only the key holder can make a second valid proof of a claim, and doing so spends a one-time key. A signer can also re-sign an unchanged message on the same key with a fresh randomizer, which RFC 8554's random `C` allows. That reuses the one-time key. We executed this: both proofs were valid, and both were included in separate blocks (case 2c).

Questions:
1. Whichever identifier this PR settles on, could the Transaction Hash section say what a lookup miss means once the nonce has been used? Under the current text it doesn't show that the payload was left out.
2. Would a non-normative sentence in Proof Malleability be welcome? For example: "A stateful signer must not infer from a transaction hash that a one-time key is unused, and must not re-sign a message with a fresh randomizer."
3. The branch now carries merged EIP-8526, and the vectors are unchanged. When the frame transaction text moves to it, is the transaction-root layout (payload root beside proofs root) expected to change beyond the hasher? We'll re-run the vectors then.

The model results hold within bounds and are not proofs. Strong unforgeability of LMS against third parties is assumed, not shown.
```

## 3. Draft comment for EIPs #12974 (hold while it is a draft)

> Two data points from the stateful-signer side, for when this is ready for review.
> - **Vectors.** An independent implementation matches the vectors at `8fa14ad8`, 48/48 fields
>   ([csv](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/frame/results/phase9-identity/upstream-crosscheck.csv)).
> - **Executed.** These ran on master's rules with an LMS account
>   ([matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/docs/phase9-proof-replacement.md#3-the-replacement-matrix-test)).
>   Every variant that differs only in a proof keeps this PR's transaction hash, and a corrupted proof
>   does too. That is as the Networking rationale says, and it is why announcing by the full hash
>   matters.
> - **Model.** In a bounded TLA+ model, signer safety doesn't depend on the identifier. A signer that
>   frees a one-time key when a lookup misses breaks one-time use under this PR's identifier, as under
>   master's (`PR_Rpc_A_74`). This PR therefore needs nothing extra for stateful signers.
>
> The difference falls on applications. A receipt no longer says which proof was included, and
> JSON-RPC exposes only the transaction hash.
>
> Question: an application may need to know which proof was included, for example to audit which
> one-time key signed. Is reading the block the intended route, or would you consider exposing the
> full hash on transaction objects returned by RPC?

About 180 words.

## 4. Before posting (checklist for the owner; applied to #12845 on 2026-12-19, see §2a)

1. **Push the branch** (or merge it), so the evidence is public. Replace every `PIN` with that commit's
   hash. Every link must use a commit, not a branch.
2. **Re-check the heads.** These are #12845 `63e36f07`, #12974 `8fa14ad8` and master `d2bd6d42`. If
   any has moved, re-run `frame/identity_vectors.py` against the new vectors before quoting 90/90 or
   48/48.
3. **Re-read the threads.** If #12845 has been re-based onto merged EIP-8526, drop question 3. Instead,
   either quote the re-run, or say the vectors were not yet re-run.
4. **Leave out** "first", "novel" or any priority claim, and any security claim stronger than the
   labels in [`assurance-ledger.md`](assurance-ledger.md) §8a.
5. **No tool or AI attribution** in the comment (repository rule).

## 5. Draft comment for EIPs #12991 (not posted)

Written 2026-12-19 against head `4e6d4ef7`, a draft by lightclient with no comments. The evidence links are pinned to
`2134c16`, which is on `main`. Unlike #12974, this one is useful while the PR is a draft, because it is about the scope being decided.

```markdown
One case to weigh against dropping sponsored transactions: **recovering an account whose key was stolen and whose balance is gone.**

Our account keeps a second, recovery key that can only replace the everyday key. If the everyday key leaks, the thief can empty the account in one transaction, and the account can then no longer pay for its own key change. Sending it ETH first doesn't fix that in general: the thief holds the same key and can race to spend it. (Our account refuses plain transfers anyway, which is our own choice.) So the recovery key approves execution and someone else approves payment: `[only_verify, pay, rotate]`.

We ran this on EELS and Nethermind, on the revision before proof frames (`dc5d5fa6`):
- With a zero balance, the key change without a sponsor is rejected.
- With an ordinary EOA as sponsor, it is included on both clients, and Nethermind's pool accepts it.

([cases](https://github.com/KBryan/post-quantum-agent-authority/blob/2134c161982610f164a743ec495cb6b9793727cc/frame/ROTATION.md), [EELS results](https://github.com/KBryan/post-quantum-agent-authority/blob/2134c161982610f164a743ec495cb6b9793727cc/frame/results/eels-rotation.csv), [Nethermind pool results](https://github.com/KBryan/post-quantum-agent-authority/blob/2134c161982610f164a743ec495cb6b9793727cc/frame/results/nethermind/sponsor-cap.json))

Those tests used LMS signatures and declared 290,000 gas of validation, under Nethermind's 300,000 default, so that exact transaction is over the 100,000 limit here anyway. The problem doesn't depend on LMS: an account with a leanSPHINCS recovery key fits the limit and needs a sponsor just the same.

Under this draft such a recovery stays valid but has to reach a builder privately, at the moment the owner is racing a thief.

I understand the reason for the rule: a shared payer can invalidate many senders' transactions. Would a narrower shape keep that property?
- the payer is an account without code, approving through the default code with a claim checked by a protocol verifier;
- each payer backs at most one pending transaction, and that uses up the payer's own slot as a sender.

One balance change would then still invalidate at most one pending transaction. We haven't built or tested this rule.

If sponsorship stays out for day one, could the Public mempool scope section name recovery of a drained account as a known consequence? Wallet authors could then plan a private route before they need it.
```

**Left out on purpose:**
- LMS through a contract verifier would be excluded too. The draft intends that, and leanSPHINCS covers most users.
- The expiry frame. Our accounts refuse a rotation with an expiry at the front (review finding R19), which is our design.

**Before posting:** re-read the head and the thread, and check that the draft still excludes separate payment approvals.
