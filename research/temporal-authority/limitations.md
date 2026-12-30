# Limits and threats to validity

**Model checking is bounded.** Two participants (three in four runs), one intent (two in one run), a clock of at most three values, at most two changes of authority each. No
counterexample exists within those bounds. That is not a proof. The order D ⇒ C ⇒ B ⇒ A has a short argument that does not depend on them ([authority-models.md](authority-models.md), section 2).

**Some properties hold by construction.** Execution checks the expiry and the acceptances in its guard, so P2, P3 and P5 restate the design. The informative results are P8,
the implications between models, the liveness results and the configurations that must fail.

**The model reads current state exactly.** It has no 64-slot lag; that part rests on the geth tests. It has no reorganisations, fees or mempool. A change of authority is one step. A
relaunched network with the same chain id, as in PR #241, would reset counters: neither D nor ERC-8001's nonces would survive that.

**ERC-8580 is a prototype here.** The policy checks run in the clear: there is no zero-knowledge proof. The way the account answers ERC-1271 is PR #245's, not the ERC's; its authors have
not said whether it belongs there. If they choose a design with another lifetime for signatures, the findings about 64 slots change.

**One client.** go-ethereum's `hegota-devnet-1` branch with a local patch, blocks and calls only. No public mempool, no second client, no public network.

**The Live and Epoch coordinators are test code**, written to observe the models, by the author of the models. They are not proposals and have had no security review. The Epoch one
trusts a counter in a test wallet. Epochs for ERC-8580 were read from the store by a test that knows the key `A`; no private way to show them was built.

**ENS is a stand-in** in the trust tests. Registration continuity was studied from the text and earlier work, not run.

**Not tested:** an EIP-8141 default account as a participant; more than two participants on chain; an application whose execution fails; any deployed coordinator. A later
[survey](survey/README.md) replays executions of deployed coordinators; what their users expect is still not known.

**Same author.** The specifications ERC-8001 and ERC-8107, the ERC-8547 profile, the prototype and this study come from the same author. Independent review is outstanding.

**Not verified as security.** This is a functional study. It did not look for vulnerabilities, and passing tests here say nothing about the safety of any deployment.
