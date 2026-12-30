// Tests of ERC-1271 for accounts controlled by the Private Policy Keystore, ERC-8580 (ethereum/ERCs#2413).
// The chain, the policies and the proofs come from ../erc8580-upgrade/erc8580_test.go.

package core

import (
	"bytes"
	"crypto/ecdsa"
	_ "embed"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

//go:embed testdata/erc8580/artifacts1271.json
var sgArtifacts []byte

var (
	sgToken  = common.HexToAddress("0x70ce")
	sgBallot = common.HexToAddress("0xba11")
	sgSecond = common.HexToAddress("0xacc2") // another account of the same user, under the same policy
	sgSalts  = map[common.Address]common.Hash{ksAccount: crypto.Keccak256Hash([]byte("salt")), sgSecond: crypto.Keccak256Hash([]byte("salt 2"))}
	sgFar    = new(big.Int).Lsh(common.Big1, 60) // a deadline that never comes
	sgMagic  = common.RightPadBytes(common.FromHex("0x1626ba7e"), 32)
)

// sgChain is a chain with two accounts that use impl, a token and a ballot. The policy c.old is in force from slot 11 on.
type sgChain struct {
	*ksChain
	init     []byte
	framed   bool // design B
	rootless bool // the policy signs only sighash, not root
}

func newSgChain(t testing.TB, impl string) (*sgChain, *types.Block) {
	var art struct {
		Code, Init map[string]string
		Abi        map[string]abi.ABI
	}
	if err := json.Unmarshal(sgArtifacts, &art); err != nil {
		t.Fatal(err)
	}
	c := &sgChain{ksChain: newKsChain(t, "ApprovalLevel"), init: common.FromHex(art.Init["AgentCoordination"]), framed: strings.HasPrefix(impl, "Framed")}
	impl, c.rootless = strings.CutSuffix(impl, "/rootless")
	for n, a := range art.Abi {
		c.abis[n] = a
	}
	code := func(n string) []byte {
		if art.Code[n] == "" {
			t.Fatalf("no contract %s", n)
		}
		return common.FromHex(art.Code[n])
	}
	alloc := c.gspec.Alloc
	alloc[ksImpl] = types.Account{Code: code(impl), Nonce: 1}
	if c.rootless {
		alloc[ksVerifier] = types.Account{Code: code("ClearVerifierRootless"), Nonce: 1}
	}
	for a, salt := range sgSalts {
		x := alloc[ksAccount]
		x.Storage = map[common.Hash]common.Hash{
			{}:                              common.BytesToHash(ksImpl[:]),
			common.BigToHash(big.NewInt(1)): crypto.Keccak256Hash(salt[:], c.a[:]),
		}
		alloc[a] = x
	}
	alloc[sgToken] = types.Account{Code: code("Token"), Nonce: 1, Storage: map[common.Hash]common.Hash{
		crypto.Keccak256Hash(common.LeftPadBytes(ksAccount[:], 32), make([]byte, 32)): common.BigToHash(ksFunds),
	}}
	alloc[sgBallot] = types.Account{Code: code("Ballot"), Nonce: 1}
	c.db = rawdb.NewMemoryDatabase()
	tdb := triedb.NewDatabase(c.db, triedb.HashDefaults)
	defer tdb.Close()
	c.genesis = c.gspec.MustCommit(c.db, tdb)
	b := c.to(c.genesis, 10)
	return c, c.want(b, "store replaces the default policy", c.rotate(c.first, c.old), "success")
}

// sgReq asks for an ERC-1271 signature.
type sgReq struct {
	account common.Address
	sighash common.Hash // what the policy signs: the result of sighash(hash)
	slot    uint64      // slot of the root
	signer  *ksPolicy
	claims  *ksPolicy // the policy the witness names; nil means signer
	level   bool
	rs      *[2][32]byte // a policy signature made before, instead of a new one
	root    *common.Hash // a false root
}

type sgSig struct {
	sig   []byte // the bytes the app passes on
	proof []byte // data of a proof frame with the same proof
	rs    [2][32]byte
}

func (c *sgChain) sign(at *types.Block, q sgReq) (out sgSig) {
	if q.claims == nil {
		q.claims = q.signer
	}
	b := c.ancestor(at, q.slot-1)
	root := b.Root()
	if q.root != nil {
		root = *q.root
	}
	salt := sgSalts[q.account]
	w := ksWitness{PolicyKey: c.a, Secret: c.secret, Salt: salt, Policy: q.claims.program()}
	policyHash, ap, sp := c.proof(b)
	w.PolicyHash, w.AccountProof, w.StorageProof = policyHash, ap, sp
	st := ksStatement{Update: q.level, SenderCommitment: crypto.Keccak256Hash(be8(bogotaConfig().ChainID.Uint64()), q.account[:]),
		Root: root, SenderPolicyHash: crypto.Keccak256Hash(salt[:], c.a[:])}
	if q.rs != nil {
		out.rs = *q.rs
	} else {
		signed := root
		if c.rootless {
			signed = common.Hash{}
		}
		out.rs[0], out.rs[1] = q.signer.sign(q.sighash, signed, q.level)
	}
	w.R, w.S = out.rs[0], out.rs[1]
	m := c.abis["ClearVerifier"].Methods["format"]
	stmt, err := m.Inputs[:1].Pack(st)
	if err != nil {
		c.t.Fatal(err)
	}
	body, err := m.Inputs.Pack(st, w)
	if err != nil {
		c.t.Fatal(err)
	}
	out.proof = append(append(append([]byte{32, 32}, crypto.Keccak256(stmt)...), q.sighash[:]...), body...)
	if c.framed {
		body = nil
	}
	if out.sig, err = c.abis["Signs"].Methods["isValidSignature"].Inputs[1:].Pack(func() []byte {
		u64, _ := abi.NewType("uint64", "", nil)
		b32, _ := abi.NewType("bytes32", "", nil)
		bs, _ := abi.NewType("bytes", "", nil)
		x, err := abi.Arguments{{Type: u64}, {Type: b32}, {Type: bs}}.Pack(q.slot, root, body)
		if err != nil {
			c.t.Fatal(err)
		}
		return x
	}()); err != nil {
		c.t.Fatal(err)
	}
	// Pack of one bytes argument is offset || length || data; the app's own encoder adds those.
	n := new(big.Int).SetBytes(out.sig[32:64]).Uint64()
	out.sig = out.sig[64 : 64+n]
	return out
}

// view is eth_call on the state after b: no transaction, no frames.
func (c *sgChain) view(b *types.Block, to common.Address, data []byte) ([]byte, uint64, error) {
	evm := vm.NewEVM(NewEVMBlockContext(b.Header(), &BlockChain{chainConfig: c.gspec.Config}, &common.Address{}), c.state(b), c.gspec.Config, vm.Config{})
	const gas = 15_000_000
	out, left, err := evm.StaticCall(common.Address{1}, to, data, vm.NewGasBudget(gas, 0))
	return out, gas - left.ExecutionGas, err
}

func (c *sgChain) get(b *types.Block, contract string, to common.Address, method string, args ...any) []any {
	c.t.Helper()
	out, _, err := c.view(b, to, c.pack(contract, method, args...))
	if err != nil {
		c.t.Fatalf("%s: %v", method, err)
	}
	v, err := c.abis[contract].Unpack(method, out)
	if err != nil {
		c.t.Fatal(err)
	}
	return v
}

// sighash asks the account what the policy has to sign, as a wallet would.
func (c *sgChain) sighash(b *types.Block, account common.Address, hash common.Hash) common.Hash {
	return c.get(b, "Signs", account, "sighash", hash)[0].([32]byte)
}

func (c *sgChain) valid(b *types.Block, account common.Address, hash common.Hash, sig []byte) bool {
	out, _, err := c.view(b, account, c.pack("Signs", "isValidSignature", hash, sig))
	return err == nil && bytes.Equal(out, sgMagic)
}

// legacy sends an ordinary transaction, with no frames.
func (c *sgChain) legacy(b *types.Block, key *ecdsa.PrivateKey, to *common.Address, data []byte) (*types.Block, ksResult) {
	tx := types.MustSignNewTx(key, types.LatestSigner(c.gspec.Config), &types.DynamicFeeTx{ChainID: c.gspec.Config.ChainID,
		Nonce: c.state(b).GetNonce(crypto.PubkeyToAddress(key.PublicKey)), To: to, Gas: 40_000_000, GasFeeCap: big.NewInt(1e12), GasTipCap: big.NewInt(1), Data: data})
	revert := ""
	hooks := sgRevert(&revert)
	blocks, receipts := GenerateChain(c.gspec.Config, b, beacon.New(ethash.NewFaker()), c.db, 1, func(_ int, g *BlockGen) {
		g.SetParentBeaconRoot(common.Hash{})
		g.addTx(&BlockChain{chainConfig: c.gspec.Config}, vm.Config{Tracer: hooks}, tx)
	})
	rawdb.WriteHeader(c.db, blocks[0].Header())
	c.blocks[blocks[0].Hash()] = blocks[0]
	r := ksResult{ok: receipts[0][0].Status == types.ReceiptStatusSuccessful, block: blocks[0], tx: tx}
	if !r.ok {
		r.reason = "reverted: " + revert
	}
	return blocks[0], r
}

// frameTx sends the call in a frame transaction with one more proof frame.
func (c *sgChain) frameTx(b *types.Block, key *ecdsa.PrivateKey, to common.Address, data, proof []byte) ksResult {
	payer := crypto.PubkeyToAddress(key.PublicKey)
	secp := append(types.Secp256k1Claim(payer, common.Hash{}), make([]byte, 65)...)
	zero := new(uint256.Int)
	ftx := &types.FrameTx{ChainID: uint256.MustFromBig(c.gspec.Config.ChainID), Sender: payer, Nonce: c.state(b).GetNonce(payer),
		Fees: types.Fees{MaxFee: uint256.NewInt(1e18), MaxPriorityFeePerGas: uint256.NewInt(1)},
		Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &params.Secp256k1VerifierAddress, GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas}, Value: zero, Data: secp},
			{Mode: types.ModeProof, Target: &ksVerifier, GasLimits: types.Limits{Execution: 3_000_000}, Value: zero, Data: proof},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: zero},
			{Mode: types.ModeSender, Target: &to, GasLimits: types.Limits{Execution: 2_000_000, State: 2_000_000}, Value: zero, Data: data},
		}}
	hash := types.NewBogotaSigner(c.gspec.Config.ChainID).Hash(types.NewTx(ftx))
	sig, err := crypto.Sign(hash[:], key)
	if err != nil {
		c.t.Fatal(err)
	}
	secp[len(secp)-65] = sig[64]
	copy(secp[len(secp)-64:], sig[:64])
	return c.block(b, types.NewTx(ftx))
}

// app sends a call with a signature in it the way the design needs: in an ordinary transaction (A), or with the proof in a frame (B).
func (c *sgChain) app(b *types.Block, what string, to common.Address, data []byte, s sgSig, want string) *types.Block {
	c.t.Helper()
	var r ksResult
	if c.framed {
		r = c.frameTx(b, c.user, to, data, s.proof)
	} else {
		_, r = c.legacy(b, c.user, &to, data)
	}
	if r.String() != want {
		c.t.Fatalf("slot %d, %s: got %q, want %q", ksSlot(b)+1, what, r, want)
	}
	c.t.Logf("slot %d: %s: %s", ksSlot(b)+1, what, r)
	return r.block
}

func each(t *testing.T, impls []string, f func(*testing.T, *sgChain, *types.Block)) {
	for _, impl := range impls {
		t.Run(impl, func(t *testing.T) {
			c, b := newSgChain(t, impl)
			f(t, c, c.to(b, 200))
		})
	}
}

type sgIntent struct {
	PayloadHash       [32]byte
	Expiry, Nonce     uint64
	AgentId           common.Address
	CoordinationType  [32]byte
	CoordinationValue *big.Int
	Participants      []common.Address
}
type sgPayload struct {
	Version, CoordinationType [32]byte
	CoordinationData          []byte
	ConditionsHash            [32]byte
	Timestamp                 *big.Int
	Metadata                  []byte
}
type sgAcceptance struct {
	IntentHash     [32]byte
	Participant    common.Address
	Nonce, Expiry  uint64
	ConditionsHash [32]byte
	Signature      []byte
}

// TestERC1271Coordination: the account proposes and accepts in the unchanged reference implementation of ERC-8001.
func TestERC1271Coordination(t *testing.T) {
	each(t, []string{"DirectTagged", "FramedTagged"}, func(t *testing.T, c *sgChain, b *types.Block) {
		b, r := c.legacy(b, c.user, nil, c.init)
		if !r.ok {
			t.Fatal(r)
		}
		app := crypto.CreateAddress(crypto.PubkeyToAddress(c.user.PublicKey), r.tx.Nonce())
		const ac = "AgentCoordination"
		p := sgPayload{Timestamp: new(big.Int)}
		in := sgIntent{Expiry: sgFar.Uint64(), Nonce: 1, AgentId: ksAccount, CoordinationValue: new(big.Int), Participants: []common.Address{ksAccount}}
		in.PayloadHash = c.get(b, ac, app, "getPayloadHash", p)[0].([32]byte)
		id := c.get(b, ac, app, "getIntentHash", in)[0].([32]byte)
		sign := func(b *types.Block, structHash [32]byte, by *ksPolicy) sgSig {
			hash := c.get(b, ac, app, "getTypedDataDigest", structHash)[0].([32]byte)
			return c.sign(b, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b), signer: by, claims: c.old})
		}
		s := sign(b, id, c.new)
		c.app(b, "propose, signed by another key", app, c.pack(ac, "proposeCoordination", in, s.sig, p), s, map[bool]string{false: "reverted: Bad intent signature", true: ksBadSignature}[c.framed])
		s = sign(b, id, c.old)
		b = c.app(b, "propose", app, c.pack(ac, "proposeCoordination", in, s.sig, p), s, "success")
		acc := sgAcceptance{IntentHash: id, Participant: ksAccount, Expiry: sgFar.Uint64()}
		h := c.get(b, ac, app, "getAcceptanceHash", acc)[0].([32]byte)
		s = sign(b, h, c.old)
		acc.Signature = s.sig
		data := c.pack(ac, "acceptCoordination", id, acc)
		if c.framed {
			_, r := c.legacy(b, c.user, &app, data)
			if r.ok {
				t.Fatal("accepted with no frame")
			}
			t.Logf("accept in an ordinary transaction: %s", r)
		}
		b = c.app(b, "accept", app, data, s, "success")
		if n := c.get(b, ac, app, "getCoordinationStatus", id)[0].(uint8); n != 2 {
			t.Fatalf("status %d, want 2 (Ready)", n)
		}
		c.imported(b)
	})
}

// TestERC1271Offchain: isValidSignature through eth_call, as for a login or an order book.
func TestERC1271Offchain(t *testing.T) {
	each(t, []string{"DirectTagged", "FramedTagged"}, func(t *testing.T, c *sgChain, b *types.Block) {
		hash := common.Hash(c.get(b, "Ballot", sgBallot, "digest", common.Big1)[0].([32]byte))
		s := c.sign(b, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b) - 1, signer: c.old})
		out, gas, err := c.view(b, ksAccount, c.pack("Signs", "isValidSignature", hash, s.sig))
		ok := err == nil && bytes.Equal(out, sgMagic)
		if ok == c.framed {
			t.Fatalf("valid: %v", ok)
		}
		// The same call in a transaction of the next slot, to see that the frame is all that is missing.
		if c.framed {
			if gas < 14_000_000 {
				t.Fatalf("only %d gas used, so it failed before HASCLAIM", gas)
			}
			c.app(b, "the same signature in a transaction with the frame", sgBallot, c.pack("Ballot", "vote", ksAccount, common.Big1, s.sig), s, "success")
		}
		t.Logf("valid: %v (error: %v), %d of 15000000 gas used", ok, err, gas)
		if ok {
			bad := func(what string, hash common.Hash, q sgReq) {
				if c.valid(b, ksAccount, hash, c.sign(b, q).sig) {
					t.Fatalf("%s: valid", what)
				}
				t.Logf("%s: not valid", what)
			}
			q := sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b) - 1, signer: c.old}
			bad("the root of the current slot", hash, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b), signer: c.old})
			bad("another hash", common.Hash{1}, q)
			x := q
			x.signer, x.claims = c.new, c.old
			bad("another key", hash, x)
			x = q
			x.signer = c.new
			bad("a policy that is not in force", hash, x)
			x = q
			x.root = &common.Hash{1}
			bad("a root that was never written", hash, x)
			x = q
			x.level = true
			bad("a proof with is_update = true", hash, x)
		}
	})
}

// TestERC1271Window compares the account with a model for every root and slot around a policy change in slot 202.
func TestERC1271Window(t *testing.T) {
	hash := crypto.Keccak256Hash([]byte("order"))
	c, b := newSgChain(t, "DirectTagged")
	b = c.want(c.to(b, 202), "user replaces the policy", c.rotate(c.old, c.new), "success")
	end := c.to(b, 271)
	sh := c.sighash(end, ksAccount, hash)
	n, valid, last := 0, 0, uint64(0)
	for _, p := range []*ksPolicy{c.old, c.new} {
		for root := uint64(136); root <= 270; root++ {
			// The entry of slot s holds the state from before the block of slot s, so that of 202 still has the old policy.
			q := sgReq{account: ksAccount, sighash: sh, slot: root, signer: p}
			s := c.sign(end, q)
			for at := end; ksSlot(at) >= 200; at = c.ancestor(at, ksSlot(at)-1) {
				slot := ksSlot(at)
				want := root < slot && slot-root <= ksMaxAge && (p == c.old) == (root <= 202)
				if got := c.valid(at, ksAccount, hash, s.sig); got != want {
					t.Fatalf("%s policy, root of slot %d, in slot %d: valid %v, want %v", p.name, root, slot, got, want)
				}
				if n++; want {
					valid++
					if p == c.old {
						last = max(last, slot)
					}
				}
			}
		}
	}
	t.Logf("%d cases agree with the model, %d of them valid; the old policy signs last in slot %d", n, valid, last)
}

// TestERC1271Expires: a signature dies with its root, whatever the app's own deadline says, and with no policy change.
func TestERC1271Expires(t *testing.T) {
	each(t, []string{"DirectTagged", "FramedTagged"}, func(t *testing.T, c *sgChain, b *types.Block) {
		hash := common.Hash(c.get(b, "Token", sgToken, "digest", ksAccount, ksLoot, common.Big1, sgFar)[0].([32]byte))
		slot := ksSlot(b)
		s := c.sign(b, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: slot, signer: c.old})
		data := c.pack("Token", "permit", ksAccount, ksLoot, common.Big1, sgFar, s.sig)
		b = c.to(b, slot+ksMaxAge)
		c.app(b, "permit, root 64 slots old", sgToken, data, s, "success")
		b = c.to(b, slot+ksMaxAge+1)
		c.app(b, "the same permit, root 65 slots old", sgToken, data, s, "reverted: bad signature")
	})
}

// TestERC1271TxHash: the thief asks for a signature of a hash that is the signature hash of a transaction that spends.
func TestERC1271TxHash(t *testing.T) {
	each(t, []string{"DirectRaw", "FramedRaw", "DirectTagged", "FramedTagged"}, func(t *testing.T, c *sgChain, b *types.Block) {
		spend := ksCall{payer: c.thief, signer: newKsPolicy("nobody"), claims: c.old, slot: ksSlot(b), data: func(i int64) []byte {
			return c.pack("DelayCancelNewer", "spend", big.NewInt(i), ksLoot, ksFunds)
		}}
		c.want(b, "thief spends with no signature of the user", spend, ksBadSignature)
		hash := types.NewBogotaSigner(c.gspec.Config.ChainID).Hash(c.tx(b, spend))
		s := c.sign(b, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b), signer: c.old})
		spend.mutate = func(f []types.Frame) { f[1].Data = append(common.CopyBytes(f[1].Data[:66]), s.proof[66:]...) }
		want, loot := ksBadSignature, new(big.Int)
		if !strings.HasSuffix(t.Name(), "Tagged") {
			want, loot = "success", ksFunds
		}
		b = c.want(b, "thief puts the user's ERC-1271 signature into the transaction", spend, want)
		if got := c.state(b).GetBalance(ksLoot).ToBig(); got.Cmp(loot) != 0 {
			t.Fatalf("thief has %v, want %v", got, loot)
		}
		t.Logf("thief has %v wei", loot)
		if want == "success" {
			c.imported(b)
		}
	})
}

// TestERC1271OtherAccount: can a signature for one account be used for another one under the same policy?
func TestERC1271OtherAccount(t *testing.T) {
	each(t, []string{"DirectRaw", "FramedRaw", "DirectTagged", "FramedTagged"}, func(t *testing.T, c *sgChain, b *types.Block) {
		tagged := strings.HasSuffix(t.Name(), "Tagged")
		refused := func(proof string) string {
			if c.framed {
				return proof
			}
			return "reverted: bad signature"
		}
		vote := func(who common.Address, s sgSig) []byte { return c.pack("Ballot", "vote", who, common.Big1, s.sig) }
		hash := common.Hash(c.get(b, "Ballot", sgBallot, "digest", common.Big1)[0].([32]byte))
		q := sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b), signer: c.old}
		s := c.sign(b, q)
		c.app(b, "vote of the first account", sgBallot, vote(ksAccount, s), s, "success")
		c.app(b, "the same proof for the second account", sgBallot, vote(sgSecond, s), s, "reverted: bad signature")

		// Someone who knows secret but no key makes a new proof around the same policy signature.
		q.account, q.sighash, q.rs, q.signer, q.claims = sgSecond, c.sighash(b, sgSecond, hash), &s.rs, nil, c.old
		s2 := c.sign(b, q)
		want := "success"
		if tagged {
			want = refused(ksBadSignature)
		}
		c.app(b, "a new proof for the second account, with the old policy signature", sgBallot, vote(sgSecond, s2), s2, want)

		// A permit names the owner, so the app's own hash differs between the accounts.
		h := func(owner common.Address) common.Hash {
			return c.get(b, "Token", sgToken, "digest", owner, ksLoot, common.Big1, sgFar)[0].([32]byte)
		}
		p := c.sign(b, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, h(ksAccount)), slot: ksSlot(b), signer: c.old})
		q.sighash, q.rs = c.sighash(b, sgSecond, h(sgSecond)), &p.rs
		p2 := c.sign(b, q)
		c.app(b, "the same with a permit, which names the owner", sgToken, c.pack("Token", "permit", sgSecond, ksLoot, common.Big1, sgFar, p2.sig), p2, refused(ksBadSignature))
	})
}

// TestERC1271SpendKey: what a key that can only spend can sign.
func TestERC1271SpendKey(t *testing.T) {
	each(t, []string{"DirectTagged", "DirectTaggedUpdate"}, func(t *testing.T, c *sgChain, b *types.Block) {
		// Replace the policy by one with two keys.
		c.new.update = newKsPolicy("update").key
		b = c.want(b, "user replaces the policy by one with a spend key and an update key", c.rotate(c.old, c.new), "success")
		b = c.block(b, nil).block // the root of this slot is the first with the new policy
		strict := strings.HasSuffix(t.Name(), "Update")
		hash := common.Hash(c.get(b, "Token", sgToken, "digest", ksAccount, ksLoot, ksFunds, sgFar)[0].([32]byte))
		permit := func(key *ecdsa.PrivateKey) sgSig {
			return c.sign(b, sgReq{account: ksAccount, sighash: c.sighash(b, ksAccount, hash), slot: ksSlot(b),
				signer: &ksPolicy{"one key", key, key}, claims: c.new, level: strict})
		}
		try := func(what string, s sgSig, want string) {
			t.Helper()
			c.app(b, what, sgToken, c.pack("Token", "permit", ksAccount, ksLoot, ksFunds, sgFar, s.sig), s, want)
		}
		if !strict {
			try("permit for all tokens, signed by the spend key", permit(c.new.key), "success")
			return
		}
		try("permit for all tokens, signed by the spend key", permit(c.new.key), "reverted: bad signature")
		try("permit for all tokens, signed by the update key", permit(c.new.update), "success")
	})
}

// sgPolicies: the account with an expiry, under a policy that signs root and under one that does not.
var sgPolicies = []string{"DirectExpiring", "DirectExpiring/rootless"}

func sgExpirySighash(c *sgChain, a common.Address, expiry uint64, hash common.Hash) common.Hash {
	return crypto.Keccak256Hash(crypto.Keccak256([]byte("ERC-8580 ERC-1271 signature with expiry")), common.BigToHash(c.gspec.Config.ChainID).Bytes(),
		common.LeftPadBytes(a[:], 32), common.BigToHash(new(big.Int).SetUint64(expiry)).Bytes(), hash[:])
}

// sgExpirySig signs, or makes a new proof around the key signature rs.
func sgExpirySig(c *sgChain, at *types.Block, a common.Address, expiry uint64, hash common.Hash, root uint64, rs *[2][32]byte) sgSig {
	q := sgReq{account: a, sighash: sgExpirySighash(c, a, expiry, hash), slot: root, signer: c.old, claims: c.old, rs: rs}
	if rs != nil {
		q.signer = nil
	}
	s := c.sign(at, q)
	s.sig = append(common.BigToHash(new(big.Int).SetUint64(expiry)).Bytes(), s.sig...)
	return s
}

func sgCheck(t *testing.T, what string, got, want bool) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: valid %v, want %v", what, got, want)
	}
	t.Logf("%s: valid %v", what, got)
}

// The expiry is slot 700. The first signature is made in about slot 200.
func TestERC1271ExpiryLifetime(t *testing.T) {
	each(t, sgPolicies, func(t *testing.T, c *sgChain, b *types.Block) {
		b = c.to(b, 201)
		hash := crypto.Keccak256Hash([]byte("order"))
		end := c.to(b, 720)
		x := c.ancestor(end, 700)
		expiry := x.Time()
		s := sgExpirySig(c, b, ksAccount, expiry, hash, ksSlot(b)-1, nil)
		sgCheck(t, "fresh", c.valid(b, ksAccount, hash, s.sig), true)
		re := func(slot uint64) bool {
			at := c.ancestor(end, slot)
			return c.valid(at, ksAccount, hash, sgExpirySig(c, at, ksAccount, expiry, hash, slot-1, &s.rs).sig)
		}
		sgCheck(t, "old proof in slot 500", c.valid(c.ancestor(end, 500), ksAccount, hash, s.sig), false)
		sgCheck(t, "new proof, old key signature, slot 500", re(500), c.rootless)
		sgCheck(t, "the same in slot 700, the expiry", re(700), c.rootless)
		sgCheck(t, "the same in slot 701", re(701), false)
		// The key holder also cannot get past an expiry with a fresh key signature over the same expiry.
		at := c.ancestor(end, 701)
		sgCheck(t, "fresh key signature with the past expiry, slot 701", c.valid(at, ksAccount, hash, sgExpirySig(c, at, ksAccount, expiry, hash, 700, nil).sig), false)
		for _, e := range []uint64{expiry + 1, expiry + 1_000_000, 0, ^uint64(0)} {
			if c.valid(at, ksAccount, hash, sgExpirySig(c, at, ksAccount, e, hash, 700, &s.rs).sig) {
				t.Fatalf("expiry changed to %d: valid", e)
			}
			// Same, but the proof is still for the old expiry and only the clear value changes.
			y := sgExpirySig(c, at, ksAccount, expiry, hash, 700, &s.rs)
			copy(y.sig[:32], common.BigToHash(new(big.Int).SetUint64(e)).Bytes())
			if c.valid(at, ksAccount, hash, y.sig) {
				t.Fatalf("clear expiry changed to %d: valid", e)
			}
		}
		t.Log("changed expiry, in the clear value or in a new proof: never valid")
		// A control: with a fresh key signature over a later expiry the same slot works.
		sgCheck(t, "control: fresh key signature with a later expiry, slot 701", c.valid(at, ksAccount, hash, sgExpirySig(c, at, ksAccount, expiry+1000, hash, 700, nil).sig), true)
	})
}

func TestERC1271ExpiryBinding(t *testing.T) {
	each(t, sgPolicies, func(t *testing.T, c *sgChain, b *types.Block) {
		b = c.to(b, 201)
		slotTime := b.Time() - c.ancestor(b, ksSlot(b)-1).Time()
		t.Logf("slot time %d s", slotTime)
		hash, root, expiry := crypto.Keccak256Hash([]byte("login")), ksSlot(b)-1, b.Time()+10*slotTime
		s := sgExpirySig(c, b, ksAccount, expiry, hash, root, nil)
		sgCheck(t, "fresh, expiry 10 slots away", c.valid(b, ksAccount, hash, s.sig), true)
		sgCheck(t, "another hash", c.valid(b, ksAccount, common.Hash{1}, s.sig), false)
		sgCheck(t, "the second account, same proof", c.valid(b, sgSecond, hash, s.sig), false)
		sgCheck(t, "the second account, new proof around the key signature", c.valid(b, sgSecond, hash, sgExpirySig(c, b, sgSecond, expiry, hash, root, &s.rs).sig), false)
		sgCheck(t, "control: the second account, own key signature", c.valid(b, sgSecond, hash, sgExpirySig(c, b, sgSecond, expiry, hash, root, nil).sig), true)
		end := c.to(b, 290)
		last := uint64(0)
		for slot := ksSlot(b); slot <= ksSlot(end); slot++ {
			if c.valid(c.ancestor(end, slot), ksAccount, hash, s.sig) {
				last = slot
			}
		}
		if last != ksSlot(b)+10 {
			t.Fatalf("last valid in slot %d", last)
		}
		t.Log("the same proof is last valid 10 slots later, before the 64-slot limit")
		// Expired at latest, but the finalized block is older than the expiry.
		top := ksSlot(end)
		fin := c.ancestor(end, top-80)
		f := sgExpirySig(c, end, ksAccount, expiry, hash, top-81, nil)
		l := sgExpirySig(c, end, ksAccount, expiry, hash, top-1, nil)
		sgCheck(t, "expired login against the finalized state, 80 slots back", c.valid(fin, ksAccount, hash, f.sig), true)
		sgCheck(t, "expired login against the latest state", c.valid(end, ksAccount, hash, l.sig), false)
	})
}

// The policy is replaced long before the expiry.
func TestERC1271ExpiryRotation(t *testing.T) {
	each(t, sgPolicies, func(t *testing.T, c *sgChain, b *types.Block) {
		b = c.to(b, 201)
		hash, expiry := crypto.Keccak256Hash([]byte("order")), b.Time()+1_000_000
		s := sgExpirySig(c, b, ksAccount, expiry, hash, ksSlot(b)-1, nil)
		r := c.want(c.to(b, 400), "user replaces the policy", c.rotate(c.old, c.new), "success")
		rot := ksSlot(r)
		end := c.to(r, rot+70)
		last := uint64(0)
		for slot := rot + 1; slot <= ksSlot(end); slot++ {
			at := c.ancestor(end, slot)
			for root := slot - 64; root < slot; root++ {
				if c.valid(at, ksAccount, hash, sgExpirySig(c, at, ksAccount, expiry, hash, root, &s.rs).sig) {
					last = slot
				}
			}
		}
		want := uint64(0)
		if c.rootless {
			want = rot + 64
		}
		if last != want {
			t.Fatalf("replaced in slot %d, last valid in slot %d, want %d", rot, last, want)
		}
		t.Logf("replaced in slot %d; old approval last usable in slot %d (0 = never)", rot, last)
	})
}

// One proof against two states: "finalized" is gap slots behind the latest block.
func TestERC1271TwoStates(t *testing.T) {
	c, b := newSgChain(t, "DirectTagged")
	hash := crypto.Keccak256Hash([]byte("login"))
	end := c.to(b, 300)
	top := ksSlot(end)
	sh := c.sighash(end, ksAccount, hash)
	sigs := map[uint64][]byte{}
	for r := uint64(190); r < top; r++ {
		sigs[r] = c.sign(end, sgReq{account: ksAccount, sighash: sh, slot: r, signer: c.old}).sig
	}
	for gap := uint64(60); gap <= 96; gap++ {
		fin := c.ancestor(end, top-gap)
		n := 0
		for _, s := range sigs {
			if c.valid(fin, ksAccount, hash, s) && c.valid(end, ksAccount, hash, s) {
				n++
			}
		}
		want := 0
		if gap < 64 {
			want = int(64 - gap)
		}
		if n != want {
			t.Fatalf("gap %d: %d roots pass both, want %d", gap, n, want)
		}
		// two proofs, one for each state
		if !c.valid(fin, ksAccount, hash, sigs[top-gap-1]) || !c.valid(end, ksAccount, hash, sigs[top-1]) {
			t.Fatalf("gap %d: two proofs fail", gap)
		}
		if gap == 60 || gap == 63 || gap == 64 || gap == 96 {
			t.Logf("gap %d: %d roots pass both states; two proofs pass", gap, n)
		}
	}
}

// sgRevert records the reason of the outermost revert.
func sgRevert(reason *string) *tracing.Hooks {
	return &tracing.Hooks{OnExit: func(_ int, output []byte, _ uint64, err error, reverted bool) {
		if reverted && err != nil {
			if s, e := abi.UnpackRevert(output); e == nil {
				*reason = s
			}
		}
	}}
}
