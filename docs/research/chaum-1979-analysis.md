# Chaum (1979): analysis of the primary source

Phase 1 of the Chaumian privacy track ([README](README.md)). Research-track base `R0 = ac3a0f4`.

## 1. Source and provenance

| Field | Value |
|---|---|
| Title | *Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms* |
| Author | D. L. Chaum |
| Report | Memorandum No. UCB/ERL M79/9, Electronics Research Laboratory, University of California, Berkeley, 22 February 1979 |
| Copy used | PDF supplied in the owner's workspace, downloaded from the author's site: `https://chaum.com/wp-content/uploads/2022/09/UNTRACEABLE-ELECTRONIC-MAIL-RETURN-ADDRESSES-AND-DIGITAL-PSEUDONYMS-tech-report.pdf` (macOS `kMDItemWhereFroms`) |
| SHA-256 of the copy | `211d2ce6c461e723822dfe47a7872f45610b0b2429f0a8f5418c232a0e709979` (354,816 bytes, 8 PDF pages) |
| Pages | PDF p. 1: cover. PDF pp. 2–8: memo pages 1–7. Citations below use the **memo** page numbers printed on each page ("- 2 -" etc.); the abstract and introduction are memo p. 1 |
| Reading | Every page was read from the scanned images. Equations (5)–(8) were also rendered at 4× from the PDF to check the subscripts (§4.2) |

This is the 1979 technical memorandum, not the 1981 journal version. The journal version is
*Communications of the ACM* 24(2), February 1981 (`dblp.org/rec/journals/cacm/Chaum81`); its page
range differs between indexes. It was not compared with the memo here. Where this document says
"the paper", it means M79/9 only.

The memo was not compared with any later version, so nothing here says whether later versions
change an equation.

## 2. The problem

Chaum separates two problems (M79/9 p. 1–2):

- secrecy of **content**, which cryptography had long addressed;
- the **traffic-analysis problem**: "the problem of keeping confidential who converses with whom,
  and when they converse".

He contrasts his solution with the military's, citing Baran 1964. The military approach "requires each participant to trust a
common authority". His systems "can be compromised only by subversion or conspiracy of all of a set
of authorities. Each participant is an authority in the limiting case" (p. 2).

The adversary is not defined formally. From the text [INSP], it:

- observes the "un-secured underlying telecommunication system" (abstract), so every link;
- may control some mixes, since the guarantee is stated against "all of a set of authorities".

The memo states no bound on adversary computation, and no definition of untraceability beyond
"hide the correspondence between the items it receives as input, and the items it outputs" (p. 3).

## 3. Notation and primitives (equation 1)

A participant creates a key pair `K`, `K⁻¹` "from a randomly generated seed". `K` is public.
`K(X)` is the image of `X` under the algorithm keyed with `K`. The defining property (p. 2) is:

```
K⁻¹(K(X)) = K(K⁻¹(X)) = X                                         (1)
```

**Meaning.**

- The public and private operations are mutually inverse permutations on one message space, as in
  textbook RSA (Rivest–Shamir–Adleman 1978 is cited).
- One pair of operations gives both encryption (apply `K`, invert with `K⁻¹`) and signatures (apply
  `K⁻¹`, check with `K`).

Two derived operations are defined (p. 2):

- **Sealing** `K(R, X)`. A key-sized random string `R` is attached to `X` before encrypting. Without
  `R`, "anyone can verify a guess that Y = X by checking whether K(Y) = K(X)". `R` makes encryption
  randomised, so a guessed plaintext cannot be confirmed.
- **Signing** `K⁻¹(C, X) = Y`, with `C` a key-sized constant ("all zeros, e.g."). Anyone verifies
  by checking `K(Y) = C, X`. The constant prefix is redundancy that distinguishes a valid
  signature from a random value.

## 4. The constructions, equation by equation

Notation used below:

- `,` is concatenation as the memo writes it.
- `→` is "the mix transforms the left side into the right side".
- `A` is a real address.
- `Kₐ` is the addressee's key.
- `Rₐ`, `R₁`, … are random strings.

### 4.1 Forward mail through one mix: equation (2)

```
K₁(R₁, Kₐ(Rₐ, M), A)  →  Kₐ(Rₐ, M), A                              (2)
```

**Meaning** (p. 3):

1. The sender seals `M` for the addressee: `Kₐ(Rₐ, M)`.
2. The sender appends the address `A` and seals the result for mix 1: `K₁(R₁, …)`.
3. The mix decrypts with `K₁⁻¹`, discards `R₁`, and outputs the remainder.
4. The output carries the address in the clear, so the mix's output can be delivered. Only the
   addressee can open `Kₐ(Rₐ, M)`.

**What hides the link** (p. 3):

- *Values*: "the uniformly-sized items" do not reveal the correspondence, "because the input items
  are sealed, whereas the output items are not".
- *Order*: "The order of arrival of items is hidden by outputting items in lexicographically-ordered
  batches".

**Two consequences** [INSP]:

- **Uniform size is a precondition, not a by-product.** The memo calls the items "uniformly-sized"
  but gives no padding rule. Items of different lengths would be linkable by length.
- **Lexicographic order is deterministic.** It does not rely on the mix's randomness: the output
  order is a function of the output multiset alone. A mix running this rule cannot leak arrival
  order through its output order, but it can still leak it through *timing* if outputs are not
  released as one batch.

### 4.2 Signed receipts and accountability

A participant may obtain a signed receipt for each submission (p. 3). The receipt is the mix's
signature on the input:

```
Y = K₁⁻¹(C, K₁(R₁, X)),   where X = Kₐ(Rₐ, M), A
```

If the item is missing from the output, "only a wronged participant" can supply three things:

- the receipt `Y`;
- the missing output `X`;
- the retained string `R₁`.

These satisfy `K₁(Y) = C, K₁(R₁, X)`.

- The receipt proves the mix accepted the item.
- `R₁` and `X` let anyone recompute the sealed input and check that it matches the receipt.
- "A mix signs each batch of output as a whole", so whether an item was output "should not be the
  subject of dispute".

**Meaning** [INSP]:

- This is **accountability for dropping**, not for wrong decryption or for traceability.
- It relies on sealing being *re-computable from `(R₁, X)`*, which deterministic encryption with
  explicit randomness gives.
- A modern randomised KEM does not have this property without exposing its encapsulation
  randomness (§7).
- Exhibiting the evidence reveals `X` and therefore the address `A`. The wronged participant gives up
  that item's unlinkability to accuse the mix.

### 4.3 Cascades: equations (3) and (4)

"An item is prepared for a cascade of n mixes the same as for a single mix; then it is successively
sealed for each succeeding mix" (p. 3):

```
Kₙ(Rₙ, Kₙ₋₁(Rₙ₋₁, …, K₂(R₂, K₁(R₁, Kₐ(Rₐ, M), A))…))  →            (3)
```

"The first mix yields a lexicographically ordered batch of items, each of the form"

```
Kₙ₋₁(Rₙ₋₁, …, K₂(R₂, K₁(R₁, Kₐ(Rₐ, M), A))…)  →                    (4)
```

"The final outputs of a cascade are of the form `Kₐ(Rₐ, M), A`, the same as those of a single mix."

**Meaning.**

- In (3) and (4) the outermost layer is `Kₙ`, so **the first mix to process an item holds `Kₙ`**,
  and mix `K₁` is last. The indices count the order in which the sender adds layers.
- The return-address equations (6)–(8) index the other way: `K₁` is outermost and processes first.
  This is a notational inversion between the two sections, not a different mechanism [INSP]. The
  prototype (`rust/chaum-privacy-research/`) numbers mixes in processing order everywhere.

**Guarantee as stated** (p. 3): "any single constituent mix is able to provide the secrecy of the
correspondence between the inputs and the outputs of the entire cascade". This is the
**honest-mix assumption** (§6). Incriminating a misbehaving mix "also remains possible", by the
receipt mechanism applied hop by hop.

### 4.4 Untraceable return addresses: equation (5)

Participant `x` wants `y` to reply without `y` learning `x`'s identity (p. 4).

- `x` forms the return address `Rₐ, K₁(R₁, A)`.
  - `A` is `x`'s real address.
  - `Rₐ` and `R₁` are random strings.
- `x` sends this to `y` inside a forward message.
- `y` replies by sending the address part and the message encrypted under `Rₐ` to "a new kind of
  mix":

```
K₁(R₁, A), Rₐ(M)  →  A, R₁(Rₐ(M))                                  (5)
```

**Meaning.**

- `Rₐ` is used as a key: `Rₐ(M)` is encryption under `Rₐ`. The memo notes that "Conventional as
  opposed to public key cryptography could be used for both encryptions of `M`" (p. 4), that is,
  symmetric encryption.
- The mix opens the address part with `K₁⁻¹` and learns `R₁` and `A`. It re-encrypts the message
  part under `R₁` and sends it to `A`.
- "Only the addressee can decrypt the resulting output, because it created both `R₁` and `Rₐ`."
- The message part changes at the mix (`Rₐ(M)` in, `R₁(Rₐ(M))` out). This is what stops an observer
  matching input to output by the message bits.

### 4.5 Return addresses through a cascade: equations (6), (7), (8)

```
K₁(R₁, K₂(R₂, …, Kₙ₋₁(Rₙ₋₁, Kₙ(Rₙ, A))…)), K₁(Rₐ(M))  →            (6)   [as printed]
K₂(R₂, …, Kₙ₋₁(Rₙ₋₁, Kₙ(Rₙ, A))…), R₁(Rₐ(M))  →                    (7)
A, Rₙ(…R₂(R₁(Rₐ(M)))…)                                             (8)
```

**Meaning.**

- Each mix `i`, in processing order 1…n, opens the outermost address layer with `Kᵢ⁻¹`. It obtains
  `Rᵢ` and the remaining address, and applies `Rᵢ` to the message part.
- After `n` mixes the output is the real address `A` and the message under `n + 1` symmetric layers.
- `x` created every `Rᵢ` and `Rₐ`, so `x` alone can remove them.

**Textual inconsistency in (6)** [INSP, checked on a 4× rendering of memo p. 4]:

- As printed, the message part of (6) is `K₁(Rₐ(M))`.
- Three things contradict it:
  - the sentence introducing (6): "the message part is prepared as for a single mix", which in (5)
    is `Rₐ(M)`;
  - equation (7), whose message part is `R₁(Rₐ(M))`;
  - equation (8), which contains no public-key layer around `Rₐ(M)`.
- The reading consistent with (5), (7) and (8) is that the message part of (6) is `Rₐ(M)`.
- This document and the prototype use that reading. It is an interpretation, recorded as such.

### 4.6 Single use, replay and dummy traffic

"Any single mix can ensure the anonymity of the issuer of a return address, provided the address is
used only once" (p. 4).

**Why.** A reused address part is seen identically by every mix, so its uses are linkable (p. 4).
The memo offers three countermeasures (pp. 4–5):

1. **Record and refuse.** "Mixes … record address parts, and refuse to pass any repeats."
2. **Key rotation per batch.** Mixes "change their public keys, signing a new one with the previous
   private key, before each batch", so an address is valid for one batch only.
3. **Exactly once per batch.** Each address is used once in each batch. Mixes seal (not merely
   encrypt) message parts and "create dummy messages with address parts that are absent from the
   input".

It adds that "Filling unused channel capacities with null messages, however, is also necessary to
eliminate some potentials for analysis" (p. 5).

**Two observations** [INSP]:

- The memo states the replay rule only for return addresses. It states no rule against
  resubmitting a *forward* item. A mix that decrypts deterministically outputs the same `X` twice
  for a twice-submitted input, which links that input to its output. Under countermeasure 2 the old
  key no longer opens a replayed item. Countermeasure 1, applied to forward items, would close
  this; the memo does not say so.
- Countermeasure 2 makes key rotation a replay defence. Its analogue in PQAA is epoch-scoped
  authority (`epoch` in spec §4), which this track uses for revocation (`privacy-threat-model.md` §5).

### 4.7 Rosters of digital pseudonyms

"A pseudonym is a public key used to verify signatures made by the anonymous holder of the
corresponding private key" (p. 5).

**Roster creation.** An authority creates a roster. It "can decide which applications to accept, but
… will be unable to trace the pseudonyms in the completed roster". Each application contains:

- the information the authority needs for its decision;
- an *un-mailed letter* addressed to the authority, carrying the applicant's proposed pseudonym as
  its message.

The authority mails the letters of accepted applications. "The mail system will process these
letters as a single batch". The final mix's output is the roster, because the pseudonyms "will not
have been sealed with `Kₐ`".

**Registered letters** (p. 5). The address `A` in a registered letter also carries an untraceable
return address for the sender. The final mix mails the sender a receipt naming:

- the message;
- the delivery address;
- the output batch.

The applicant is then "protected, or at least supplied with incriminating evidence".

**What the roster establishes, and what it does not** [INSP, PAPER]:

- *Eligibility*: each roster entry came from an application the authority accepted. This holds only
  if the authority mails exactly the accepted letters.
  - The memo gives no check that the authority did not add letters of its own.
  - A public count of accepted applications equal to the roster size would detect additions. The
    memo does not specify one.
- *Unlinkability*: the authority sees which applicant sent which sealed letter. It does not see
  which pseudonym is inside, provided at least one mix in the cascade is honest and the batch is
  processed as a whole.
- *Exclusive signing*: "Applicants retain the exclusive ability to make digital signatures
  corresponding to their pseudonyms" (abstract). This rests on the secrecy of the pseudonym's
  private key alone.
- *One pseudonym per applicant*: "The organization would be assured that the same client could not
  come to it under different names" (p. 6). This holds **only if** the authority accepts at most one
  application per person per roster. The cryptography adds nothing to it: it is a registration
  policy.

### 4.8 Verifiable elections

If only registered voters are accepted onto a roster, it can be used for an election (pp. 5–6):

1. Voters sign ballots "with the private inverses of their pseudonyms".
2. Ballots go through the same batch handling as the roster letters.
3. "Anyone can count the votes in the output batch of the final mix, and make sure that no one has
   voted twice, by using the public keys in the roster to check the ballots' signatures."

**Meaning** [INSP, PAPER]:

- **Public verifiability of eligibility and of one-vote-per-pseudonym.** Every counted ballot
  carries a valid signature under a roster key, and no key signs twice.
- **No receipt-freeness or coercion resistance.** A voter can prove the vote by revealing the
  pseudonym's signature or key.
- **Ballot privacy** rests on the cascade and on the voter's network behaviour around the roster
  and voting batches.
- **Ballot dropping** is handled only to the extent receipts are used.

### 4.9 Organisations and clients

"An individual might be known to an organization by a pseudonym that appears in a roster of
acceptable clients", and the organisation "can correspond with the clients via untraceable return
addresses" (p. 6). This is a long-lived pseudonym:

- all of a client's interactions with that organisation are linkable *to each other*;
- they are not linkable to the client's real identity.

This is the memo's closest analogue to a pseudonymous agent.

## 5. Summary of what the memo establishes

| Mechanism | Stated guarantee | Stated condition | Our classification |
|---|---|---|---|
| Single mix (2) | Input/output correspondence hidden | Uniform item size; sealed inputs; lexicographic batch output | [INSP] of source. No formal definition or proof in the memo |
| Cascade (3)–(4) | Hidden if any one mix is honest | At least one honest mix | [INSP]. The memo gives no proof |
| Receipts | A dropped item can be proven | Deterministic re-sealing; batch signatures | [INSP] |
| Return address (5)–(8) | Issuer's identity hidden from replier and mixes | Address used once | [INSP] |
| Rosters | Authority cannot trace accepted pseudonyms | Batch processing; one honest mix; authority mails exactly the accepted letters | [INSP]; the last condition is our reading |
| Elections | Public count, no double votes | Roster of eligible voters; signatures checked | [INSP] |

The memo contains **no definitions in the modern sense**:

- no indistinguishability game;
- no anonymity-set size;
- no adversary computation bound;
- no security proof.

## 6. Distributed trust and the honest-mix assumption

The cascade's guarantee needs one honest mix. Stated precisely [PAPER]:

- **If every mix in the cascade colludes**, the adversary composes their decryptions and links every
  input to its output. No construction in the memo resists this. It is the boundary of the
  guarantee, as `KS_ALL` is the boundary of AP1 in this repository.
- **One honest mix does not suffice against an active adversary that controls the rest of the
  batch.**
  - Suppose the adversary submits every item in a batch except the target's: the "n − 1" or flooding
    attack.
  - The honest mix's permutation hides nothing, because the adversary recognises its own outputs.
  - The memo's "one honest mix" claim assumes, implicitly, that the batch contains other honest
    users' items.
  - Dummy messages (p. 5) can raise the anonymity set only if the adversary cannot tell dummies from
    real items.
- **Selective delay and dropping** let a mix (or the network) shrink a batch to fewer honest items.
  The receipt mechanism detects dropping by a mix after the fact. It does not prevent it, and it
  does not address network-level dropping before the mix.

## 7. Distinction from modern mechanisms

This section is a comparison of mechanisms. The modern works are cited at abstract level
(`[NOT REVIEWED in full]`) and are not relied on for any result in this track.

| Mechanism | Relation to the 1979 memo |
|---|---|
| **Modern mixnets** (Sphinx: Danezis and Goldberg, IEEE S&P 2009, ePrint 2008/475; Outfox: Rial, Piotrowska and Halpin, arXiv 2412.19937; KEM Sphinx in Echomix, arXiv 2501.02933) [NOT REVIEWED in full] | Keep the layered encryption of (3). They change four things:<br>- a compact, constant-size header, so path position is hidden (the memo's cascade reveals position by item size);<br>- integrity on each layer against tagging;<br>- per-hop key derivation from a group element or a KEM;<br>- in some designs, continuous (stop-and-go or Poisson) mixing instead of batches.<br>Sphinx's original proof was later reported flawed, and an adapted version proven (Scherer, Weis and Strufe, arXiv 2312.08028) [NOT REVIEWED in full] |
| **Onion routing** (Tor-style circuits) | Shares the layering, but forwards immediately and in order, without batching or mixing. It defends against a local observer, not a global passive one. The memo's batching is exactly what onion routing gives up for latency |
| **Anonymous credentials** | Prove possession of an issuer-certified attribute *without a fixed pseudonym*, possibly unlinkably across uses, using signatures with efficient proofs. The memo's roster is a precursor:<br>- the authority certifies a *set* of keys, and anonymity comes from mixing;<br>- the roster is public;<br>- each use reveals which roster entry acts |
| **Zero-knowledge proofs** | Prove a statement about hidden values, for example "my key is in the roster and not revoked". In the memo, every verification is a plain signature check against a published key. Nothing is proven in zero knowledge, and nothing about the *signer's position in the roster* is hidden from the verifier |

## 8. Assumptions unsafe or obsolete under modern threat models

| # | Assumption in the memo | Why it is unsafe now | Consequence for this track |
|---|---|---|---|
| U1 | Encryption and signature are the same trapdoor permutation with commuting inverses (1) | Modern encryption (KEMs, lattice schemes) is not a permutation and has no signing inverse. Modern signatures are separate schemes. Equation (1) does not hold for ML-KEM, ML-DSA, SLH-DSA or LMS | Sealing and signing need separate primitives (KEM + AEAD; a signature scheme) |
| U2 | "Sealing" is textbook encryption with a random prefix | It is malleable and not chosen-ciphertext secure. Against mixes built directly on RSA, an active attack using RSA's multiplicative structure breaks untraceability (Pfitzmann and Pfitzmann, EUROCRYPT '89, LNCS 434, pp. 373–381, doi:10.1007/3-540-46885-4_37) [NOT REVIEWED in full: abstract only]. A mix is a decryption oracle, so its layer encryption must resist active attacks | Every layer needs authenticated encryption (IND-CCA2 KEM + AEAD) and rejection of malformed items. Tested in the prototype (tagging tests) |
| U3 | Signing is `K⁻¹(C, X)` on the message itself, with a constant prefix | This is textbook-RSA signing with fixed redundancy and no hash. It is not a modern EUF-CMA construction | Receipts and ballots need a standard signature scheme |
| U4 | Uniform item size is given | The memo gives no padding scheme, and in a cascade the item size reveals the hop | Fixed-size padding is part of the design, and size is part of the leakage function |
| U5 | Replay is addressed only for return addresses | A replayed forward item links input to output (§4.6) | Mixes must refuse repeated items (a per-key replay cache), and keys rotate per epoch |
| U6 | One honest mix suffices | Not against n − 1 flooding, selective dropping or global timing correlation (§6) | Anonymity sets must be counted *over honest items*, and the threat model states the minimum |
| U7 | Receipts are checkable by re-sealing with `R₁` | KEM encapsulation randomness is not normally exported. Re-sealing evidence would need a committed, deterministic encapsulation | Receipts in the prototype sign the *received ciphertext's hash* instead. That proves acceptance, not correct decryption |
| U8 | Public-key security is assumed indefinitely | RSA, the memo's example, and every discrete-log scheme are broken by a large quantum computer (Shor) | **Harvest now, deanonymise later.** A recorded batch whose layers used a classical KEM can be opened later and linked retroactively. Unlinkability then lasts only as long as the weakest layer KEM, so CP7 must cover layer confidentiality, not only signatures |
| U9 | Sybil resistance comes from the authority's acceptance policy | The cryptography gives no one-person-one-pseudonym property | A PQAA analogue must state the issuer's policy as an assumption |
| U10 | Timing is hidden by batches, plus null messages for "some potentials" | Long-term intersection attacks over many rounds are not addressed | Repeated pseudonymous activity leaks through intersection; this is part of CP1 and CP2 leakage |

## 9. Hypotheses carried forward

Falsifiable statements for later phases:

- **H1.** Mixing transport alone does not hide PQAA authority relationships, because the on-chain
  record names the acting key, grant and target ([private-agent-authority.md](private-agent-authority.md), architecture A).
- **H2.** A Chaumian roster lets an issuer certify eligibility without linking pseudonyms to
  principals. Per-principal revocation is then impossible without either:
  - revoking the whole roster epoch; or
  - adding a mechanism the memo does not have, such as escrowed linkage or a zero-knowledge proof of
    non-revocation.
- **H3.** An LMS public key used as a pseudonym links every use, through `I`, and leaks the number of
  earlier uses, through `q`.
- **H4.** With an honest-mix cascade, unlinkability holds in the symbolic model only if the honest
  mix's batch contains at least two honest items. It fails under n − 1 flooding, under in-order
  forwarding and when every mix is compromised.
