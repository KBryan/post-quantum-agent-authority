// Authority over time for an ERC-8580 account in the unchanged reference implementation of ERC-8001.
// The chain, the policies, the proofs and the account (DirectTagged) come from frame/geth/erc8580-upgrade and frame/geth/erc8580-erc1271.

package core

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const taAC = "AgentCoordination"

var taStatus = []string{"None", "Proposed", "Ready", "Executed", "Cancelled", "Expired"}

// taRun is one coordination between a plain account (the user's gas key, which proposes) and the ERC-8580 account.
type taRun struct {
	*sgChain
	app, eoa common.Address
	id       [32]byte
	payload  sgPayload
	accept   [32]byte // digest of the account's acceptance
	sig      []byte   // the account's recorded signature
	policy   *ksPolicy
	root     uint64 // slot of the root in sig
}

func (r *taRun) digest(b *types.Block, h [32]byte) common.Hash {
	return r.get(b, taAC, r.app, "getTypedDataDigest", h)[0].([32]byte)
}

func (r *taRun) status(b *types.Block) string {
	return taStatus[r.get(b, taAC, r.app, "getCoordinationStatus", r.id)[0].(uint8)]
}

// epoch reads what the store holds for key A: the commitment, and nonces[A].
func (r *taRun) epoch(b *types.Block) (common.Hash, uint64) {
	return r.get(b, "Store", ksStore, "policyCommitments", r.a)[0].([32]byte), r.get(b, "Store", ksStore, "nonces", r.a)[0].(uint64)
}

// signed is a signature of the account for its acceptance: by a policy, with the root of a slot.
func (r *taRun) signed(b *types.Block, by *ksPolicy, slot uint64) []byte {
	return r.sign(b, sgReq{account: ksAccount, sighash: r.sighash(b, ksAccount, r.accept), slot: slot, signer: by}).sig
}

func (r *taRun) ok(b *types.Block, sig []byte) string {
	if r.valid(b, ksAccount, r.accept, sig) {
		return "Valid"
	}
	return "Invalid"
}

func same(x bool) string {
	if x {
		return "same"
	}
	return "different"
}

func (r *taRun) row(what, from, want, got, to string) {
	r.t.Helper()
	if got != want {
		r.t.Fatalf("%s: got %q, want %q", what, got, want)
	}
	r.t.Logf("%s: %s", what, got)
	if path := os.Getenv("TA_OUT"); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			r.t.Fatal(err)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(map[string]string{"test": r.t.(*testing.T).Name(), "case": what, "initial": from, "expected": want, "observed": got, "final": to}); err != nil {
			r.t.Fatal(err)
		}
	}
}

// send makes a block with an ordinary transaction and records the result.
func (r *taRun) send(b *types.Block, what string, data []byte, want string) *types.Block {
	r.t.Helper()
	from := r.status(b)
	next, res := r.legacy(b, r.user, &r.app, data)
	r.row(what, from, want, res.String(), r.status(next))
	return next
}

func (r *taRun) execute(b *types.Block, what, want string) *types.Block {
	r.t.Helper()
	return r.send(b, what, r.pack(taAC, "executeCoordination", r.id, r.payload, []byte{}), want)
}

// ready has the coordination Ready: proposed in slot 201 or later, both acceptances in the next two slots.
// life is the time after which the intent expires, 0 for never. first runs before all that and may change the policy that signs;
// between runs just before the ERC-8580 account accepts, with a signature that uses the last root from before between.
func ready(t *testing.T, life uint64, first func(*sgChain, *types.Block) (*ksPolicy, *types.Block), between ...func(*taRun, *types.Block) *types.Block) (*taRun, *types.Block) {
	c, b := newSgChain(t, "DirectTagged")
	b = c.to(b, 200)
	r := &taRun{sgChain: c, eoa: crypto.PubkeyToAddress(c.user.PublicKey), policy: c.old}
	if first != nil {
		r.policy, b = first(c, b)
	}
	b, res := c.legacy(b, c.user, nil, c.init)
	if !res.ok {
		t.Fatal(res)
	}
	r.app = crypto.CreateAddress(r.eoa, res.tx.Nonce())
	r.payload = sgPayload{Timestamp: new(big.Int)}
	expiry := sgFar.Uint64()
	if life != 0 {
		expiry = b.Time() + life
	}
	ps := []common.Address{r.eoa, ksAccount}
	if bytes.Compare(ps[0][:], ps[1][:]) > 0 {
		ps[0], ps[1] = ps[1], ps[0]
	}
	in := sgIntent{Expiry: expiry, Nonce: 1, AgentId: r.eoa, CoordinationValue: new(big.Int), Participants: ps}
	in.PayloadHash = c.get(b, taAC, r.app, "getPayloadHash", r.payload)[0].([32]byte)
	r.id = c.get(b, taAC, r.app, "getIntentHash", in)[0].([32]byte)
	plain := func(h [32]byte) []byte {
		d := r.digest(b, h)
		s, err := crypto.Sign(d[:], c.user)
		if err != nil {
			t.Fatal(err)
		}
		s[64] += 27
		return s
	}
	b = r.send(b, "the plain account proposes", c.pack(taAC, "proposeCoordination", in, plain(r.id), r.payload), "success")
	acc := func(who common.Address) sgAcceptance {
		return sgAcceptance{IntentHash: r.id, Participant: who, Expiry: sgFar.Uint64()}
	}
	hash := func(a sgAcceptance) [32]byte { return c.get(b, taAC, r.app, "getAcceptanceHash", a)[0].([32]byte) }
	mine := acc(r.eoa)
	mine.Signature = plain(hash(mine))
	b = r.send(b, "the plain account accepts", c.pack(taAC, "acceptCoordination", r.id, mine), "success")
	theirs := acc(ksAccount)
	r.accept = r.digest(b, hash(theirs))
	r.root = ksSlot(b)
	r.sig = r.signed(b, r.policy, r.root)
	for _, f := range between {
		b = f(r, b)
	}
	theirs.Signature = r.sig
	b = r.send(b, "the ERC-8580 account accepts", c.pack(taAC, "acceptCoordination", r.id, theirs), "success")
	if s := r.status(b); s != "Ready" {
		t.Fatal(s)
	}
	return r, b
}

func TestTemporalMixedLifecycle(t *testing.T) {
	r, b := ready(t, 0, nil)
	b = r.execute(b, "execute", "success")
	r.execute(b, "execute again", "reverted: Not ready")
	r.imported(b)
}

func TestTemporalCancelAndExpiry(t *testing.T) {
	r, b := ready(t, 0, nil)
	cancel := r.pack(taAC, "cancelCoordination", r.id, "")
	// The account that did not propose calls through its own execute function, with a proof.
	from := r.status(b)
	res := r.do(b, ksCall{payer: r.user, signer: r.old, slot: ksSlot(b), data: func(i int64) []byte {
		return r.pack("ApprovalLevel", "execute", big.NewInt(i), r.app, cancel)
	}})
	r.row("the ERC-8580 account, which only accepted, cancels", from, "reverted: Not authorised", res.String(), r.status(res.block))
	b = r.send(b, "the proposer cancels", cancel, "success")
	r.execute(b, "execute after cancellation", "reverted: Not ready")

	r, b = ready(t, 100, nil)
	b = r.to(b, ksSlot(b)+30)
	r.execute(b, "execute after the intent expired", "reverted: Intent expired")
	b = r.send(b, "cancel after expiry", cancelOf(r), "success")
	if s := r.status(b); s != "Expired" {
		t.Fatal(s)
	}
}

func cancelOf(r *taRun) []byte { return r.pack(taAC, "cancelCoordination", r.id, "") }

// TestTemporalRotation: the policy is replaced after the acceptance. What does the acceptance's own signature say, and does it matter?
func TestTemporalRotation(t *testing.T) {
	r, b := ready(t, 0, nil)
	r.row("recorded signature, one slot after acceptance", "Ready", "Valid", r.ok(b, r.sig), "Ready")
	r.execute(b, "execute with nothing changed", "success")
	b = r.want(b, "the user replaces the policy", r.rotate(r.old, r.new), "success")
	rotated := ksSlot(b)
	b = r.to(b, rotated+4)
	r.row("recorded signature, after the policy was replaced", "Ready", "Valid", r.ok(b, r.sig), "Ready")
	r.row("new signature by the replaced policy, root from before the change", "Ready", "Valid", r.ok(b, r.signed(b, r.old, rotated)), "Ready")
	r.row("new signature by the replaced policy, root from after it", "Ready", "Invalid", r.ok(b, r.sign(b, sgReq{account: ksAccount,
		sighash: r.sighash(b, ksAccount, r.accept), slot: rotated + 1, signer: r.old}).sig), "Ready")
	r.row("new signature by the policy in force", "Ready", "Valid", r.ok(b, r.signed(b, r.new, rotated+1)), "Ready")
	r.execute(b, "execute after the policy was replaced", "success")
	b = r.to(b, r.root+ksMaxAge+2)
	r.row("recorded signature, root 65 slots old", "Ready", "Invalid", r.ok(b, r.sig), "Ready")
	b = r.execute(b, "execute when neither the policy nor the signature is valid any more", "success")
	r.imported(b)
}

// TestTemporalLag: the acceptance is recorded after the policy that signed it was replaced. The account looks at the policy of a
// recent root, so authority at acceptance means authority at most 64 slots before it.
func TestTemporalLag(t *testing.T) {
	const wait = 20
	r, b := ready(t, 0, nil, func(r *taRun, b *types.Block) *types.Block {
		b = r.want(b, "the user replaces the policy", r.rotate(r.old, r.new), "success")
		return r.to(b, ksSlot(b)+wait)
	})
	if c, _ := r.epoch(b); c != r.new.commitment(r.secret) {
		t.Fatal("the policy was not replaced")
	}
	r.row("status after the acceptance signed by the replaced policy", "Proposed", "Ready", r.status(b), r.status(b))
	// Which epoch does this acceptance belong to? The one in the state of its root, not the one in force when it was recorded.
	_, signed := r.epoch(r.ancestor(b, r.root-1))
	_, recorded := r.epoch(b)
	r.row("nonces[A] in the state of the root and at acceptance", "Ready", "different", same(signed == recorded), "Ready")
	later := r.to(b, ksSlot(b)+5)
	_, now := r.epoch(later)
	r.row("nonces[A] at acceptance and five slots later", "Ready", "same", same(recorded == now), "Ready")
	r.execute(b, "execute", "success")
}

// TestTemporalSignatureAge: the policy never changes, and the recorded signature stops being valid all the same.
func TestTemporalSignatureAge(t *testing.T) {
	r, b := ready(t, 0, nil)
	c0, n0 := r.epoch(b)
	b = r.to(b, r.root+ksMaxAge+1)
	r.row("recorded signature, root 64 slots old", "Ready", "Valid", r.ok(b, r.sig), "Ready")
	b = r.to(b, r.root+ksMaxAge+2)
	r.row("recorded signature, root 65 slots old", "Ready", "Invalid", r.ok(b, r.sig), "Ready")
	if c1, n1 := r.epoch(b); c1 != c0 || n1 != n0 {
		t.Fatal("the policy changed")
	}
	r.row("new signature by the same policy", "Ready", "Valid", r.ok(b, r.signed(b, r.old, ksSlot(b)-1)), "Ready")
	r.execute(b, "execute", "success")
}

// TestTemporalEpoch: the policy is replaced and put back. The commitment is the same again, and nonces[A] is not.
func TestTemporalEpoch(t *testing.T) {
	r, b := ready(t, 0, nil)
	c0, n0 := r.epoch(b)
	b = r.want(b, "the user replaces the policy", r.rotate(r.old, r.new), "success")
	b = r.want(b, "and puts the first one back", r.rotate(r.new, r.old), "success")
	b = r.to(b, ksSlot(b)+3)
	c1, n1 := r.epoch(b)
	r.row("policy commitment at acceptance and now", "Ready", "same", same(c0 == c1), "Ready")
	r.row("nonces[A] at acceptance and now", "Ready", "different", same(n0 == n1), "Ready")
	if n1 != n0+2 {
		t.Fatalf("nonce %d, then %d", n0, n1)
	}
	r.row("new signature by the policy in force", "Ready", "Valid", r.ok(b, r.signed(b, r.old, ksSlot(b)-1)), "Ready")
	r.execute(b, "execute", "success")
}

// TestTemporalRecovery: a policy with a key to spend and a key to change the policy. The account accepts with the first;
// then the second replaces both, as after the loss of the first.
func TestTemporalRecovery(t *testing.T) {
	two := newKsPolicy("two keys")
	two.update = newKsPolicy("update").key
	r, b := ready(t, 0, func(c *sgChain, b *types.Block) (*ksPolicy, *types.Block) {
		b = c.want(b, "the policy has a key to spend and a key to update", c.rotate(c.old, two), "success")
		return two, c.block(b, nil).block
	})
	spend := &ksPolicy{"spend key only", two.key, two.key}
	res := r.do(b, func() ksCall { x := r.rotate(spend, r.new); x.claims = two; return x }())
	r.row("the spend key replaces the policy", "Ready", ksBadSignature, res.String(), "Ready")
	b = r.want(b, "the update key replaces the policy", r.rotate(two, r.new), "success")
	at := ksSlot(b)
	b = r.to(b, at+ksMaxAge+3)
	r.row("new signature by the lost key, 65 slots after the recovery", "Ready", "Invalid", r.ok(b, r.signed(b, two, at)), "Ready")
	r.row("new signature by the recovered account", "Ready", "Valid", r.ok(b, r.signed(b, r.new, ksSlot(b)-1)), "Ready")
	r.execute(b, "execute with the acceptance from before the recovery", "success")
}
