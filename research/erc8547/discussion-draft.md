# Magicians thread: what was posted, and a draft follow-up

**Posted by the owner (KBryan), 2026-12-22 02:28 UTC:** [post 49](https://ethereum-magicians.org/t/30655/49), a shorter form of the first draft, with F3, F1 and F4 and the
offer of a profile for coordinated executions. **Answered 10:36 UTC:** [post 53](https://ethereum-magicians.org/t/30655/53). F3 and F4 led to changes in `303b7d12`, F1 is
called intended, and the profile is welcome as a pull request to the `pq-agent-attestations` branch, under `assets/eip-8547/`, CC0.

**Posted by the owner, 2026-12-23 03:00 UTC:** [post 56](https://ethereum-magicians.org/t/30655/56), which announces the coordination profile, proposed as
[alextitonis/ERCs#2](https://github.com/alextitonis/ERCs/pull/2). Answered the same day, below. The text:

> @alextitonis The coordination profile is ready for review: https://github.com/alextitonis/ERCs/pull/2
>
> It's an optional CC0 addition, with no changes to the ERC or existing profiles.
>
> It checks whether a recognised ERC-8001 coordinator executed an intent with all required acceptances, returning `confirmed`, `refuted` or `unknown`. Trust and authorisation stay out of scope.
>
> I tested seven Base Sepolia entries: six confirmed, one refuted. These are my own fixtures, so independent testing would be valuable.
>
> Two things I'd welcome feedback on:
>
> 1. **Payload hash:** Encoding isn't fixed by ERC-8001, so the profile specifies it per coordinator.
>
> 2. **Proposer acceptance:** The profile treats `CoordinationProposed` as the proposer's acceptance when there's no separate event.
>
> Payment decoding is still limited, so we're confirming executions, not payment details.
>
> @locopolk, if you're testing the core vectors, `check.py` and `check.mjs` can run these offline too.

The entries are existing executions on Base Sepolia, by a coordinator contract the owner wrote. The log about them was made afterwards.

**Answered 2026-12-23 08:47 UTC:** [post 59](https://ethereum-magicians.org/t/30655/59), by the ERC's author. The profile is merged (`2d90ea70`), and the ERC
draft names it as optional in `7cf48698`. As the author reports it:

- The checkers pass, 68/68 in Node and 67/67 in Python with the signature check skipped. `read.mjs` gives the published coordinations on three nodes:
  Tenderly, thirdweb and OnFinality. This is the first run by somebody else.
- Payload hash: agreed, the form is listed per coordinator, and an unknown form stays unavailable.
- Proposer acceptance: agreed. A line in ERC-8001 saying whether it is allowed would settle it at the source.
- Our README was wrong about nodes that no longer serve the blocks. dRPC and PublicNode returned no receipt instead of an error, so the report had all seven
  entries `unknown` (`transaction_not_found`). Corrected here, and proposed
  upstream as [alextitonis/ERCs#3](https://github.com/alextitonis/ERCs/pull/3).

**Posted by the owner, 2026-12-23 13:21 UTC:** [post 60](https://ethereum-magicians.org/t/30655/60). No reply when recorded, and ERCs#3 is still open. The text:

> @alextitonis Thanks for merging and testing on three nodes! Great to have the first independent run.
>
> You're right about the README. A missing receipt returns `unknown (transaction_not_found)`, not an error. I've opened a small fix in [#3](https://github.com/alextitonis/ERCs/pull/3).
>
> I agree proposer acceptance belongs in ERC-8001. Since it's Final, we're limited to errata and non-normative clarifications. I'll look into what's possible. For now, the profile keeps its own rule.

Open for the owner: what a non-normative clarification in ERC-8001 could say about proposer acceptance.

## Draft follow-up (not posted)

For Kwame's review. Written against the thread as of post 53, with the pull request head at `303b7d12`. Check both before posting. Its
last paragraph is out of date, since the profile is written. Its two questions have not been asked.

---

@alextitonis thanks for the quick changes. I ran `303b7d12`: every receipt vector passes, including F11 and O3, and relayed coordinations no longer turn `response` to 0.

Two follow-ups:

1. **ERC-8373:** I should have said that I meant a sale. A seller binds their first key with a far-future `activated_at`, then sells. No key governs yet, and nothing was revoked. If the buyer binds now, their key activates before its predecessor and the chain is malformed. If they delay, they wait until the seller's date. Should a succession be exempt from that ordering rule?
2. **Relayed entries:** the right form depends on the validator's token list, which an agent may not know when it signs. If a relayed transfer cites its hash and the token isn't listed, `response` is 0. If the hash goes in the earlier field and the token is listed, `transfer-from` completeness is `false`. Could an uncited entry's earlier hash count for completeness only?

And yes, I'll draft the coordination profile: recognised coordinators, how to read their payloads, and a separate result, with vectors.

---
