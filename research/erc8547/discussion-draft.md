# Magicians thread: what was posted, and a draft follow-up

**Posted by the owner (KBryan), 2026-12-22 02:28 UTC:** [post 49](https://ethereum-magicians.org/t/30655/49), a shorter form of the first draft, with F3, F1 and F4 and the
offer of a profile for coordinated executions. **Answered 10:36 UTC:** [post 53](https://ethereum-magicians.org/t/30655/53). F3 and F4 led to changes in `303b7d12`, F1 is
called intended, and the profile is welcome as a pull request to the `pq-agent-attestations` branch, under `assets/eip-8547/`, CC0.

## Draft follow-up (not posted)

For Kwame's review. Written against the thread as of post 53, with the pull request head at `303b7d12`. Check both before posting. It commits Kwame
to writing the profile.

---

@alextitonis thanks for the quick changes. I ran `303b7d12`: every receipt vector passes, including F11 and O3, and relayed coordinations no longer turn `response` to 0.

Two follow-ups:

1. **ERC-8373:** I should have said that I meant a sale. A seller binds their first key with a far-future `activated_at`, then sells. No key governs yet, and nothing was revoked. If the buyer binds now, their key activates before its predecessor and the chain is malformed. If they delay, they wait until the seller's date. Should a succession be exempt from that ordering rule?
2. **Relayed entries:** the right form depends on the validator's token list, which an agent may not know when it signs. If a relayed transfer cites its hash and the token isn't listed, `response` is 0. If the hash goes in the earlier field and the token is listed, `transfer-from` completeness is `false`. Could an uncited entry's earlier hash count for completeness only?

And yes, I'll draft the coordination profile: recognised coordinators, how to read their payloads, and a separate result, with vectors.

---
