# Draft reply for the Magicians thread (not posted)

For Kwame's review. Check that the pull request head is still `eeee9afd` before posting. 221 words.

---

I've been testing the draft at `eeee9afd` with a verifier written separately from the SDK. The published message, tree, key, request and report vectors all reproduce, and TMerlini's binding cases and pipavlo82's audits saved me a lot of time.

Three things came up:

1. Receipt vector P4 looks older than the token-list rule added on 21 December. It passes only if the token is on the validator's list, and the file doesn't name one.
2. ERC-8373 says a successor's activation can't precede its predecessor's. If a seller binds with a far-future `activated_at` and then sells, an ordinary binding by the buyer makes the chain malformed, and a delayed one leaves no key in force until the seller's date. Is that intended?
3. A coordination executed by a relayer gets `response` 0 when no listed token moves, although the entry is truthful. Smart accounts had the same gap before the EntryPoint list.

I wrote ERC-8001 and ERC-8107, so I also checked how they fit. They cover a different question: who agreed to an action, and who was trusted when it ran. Your results rightly leave that open, and I found no need for new signed fields.

Would a short optional profile for reading coordinated executions be useful, or is that better kept outside this ERC? I can share the fixtures either way.

---
