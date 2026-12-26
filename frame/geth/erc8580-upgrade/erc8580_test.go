// Tests of code upgrades authorized by the Private Policy Keystore, ERC-8580 (ethereum/ERCs#2413).

package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

//go:embed testdata/erc8580/artifacts.json
var ksArtifacts []byte

// Runtime code of the recent root contract with max_age, ethereum/EIPs#13018 at ee5e03db.
const ksRecentRootCode = "0x346100c757366040146100cd5736605036066100c75780156100c75761050081116100c7574b60005b602081013560c01c828110156100c757808303826048013560c01c80611fff106100c757106100c7577f8f42481679c8e6fefa040974b3c905e0ce3f2e464ba93acdb074a41181617efc60005260488260203760686000207fbdc897da2177d260ff5f4be5d4b2aad43f89c3347a305b584fa5a2546d053daa60005290611fff1660c01b60405260486000205414156100c75760500182811061002857005b60006000fd5b33600052602060006020376034600c20807f8f42481679c8e6fefa040974b3c905e0ce3f2e464ba93acdb074a41181617efc6040524b606852606052602060206088376068604020817fbdc897da2177d260ff5f4be5d4b2aad43f89c3347a305b584fa5a2546d053daa60a852611fff4b1660d05260c852604860a8205500"

const (
	ksMaxAge = 64  // MAX_ROOT_AGE of the ERC
	ksDelay  = 100 // DELAY of the test contracts
	ksStart  = 200 // slot in which the thief schedules
)

var (
	ksStore    = common.HexToAddress("0x8580")
	ksVerifier = common.HexToAddress("0x8581")
	ksFrames   = common.HexToAddress("0x8582")
	ksAccount  = common.HexToAddress("0xacc0")
	ksImpl     = common.HexToAddress("0xacc1")
	ksThief    = common.HexToAddress("0xbad1") // the thief's code
	ksNew      = common.HexToAddress("0x600d") // the user's new code
	ksLoot     = common.HexToAddress("0xbad2") // where the thief sends the money
	ksPayee    = common.HexToAddress("0x9a1d")
	ksSource   = common.HexToHash("0xf170e9b86725f5669ab53b352cceabb23d292fd68f9cea74cd85f381a3fc4fb2")
	ksFunds    = big.NewInt(1e18)
)

type ksStatement struct {
	FromStore, Update                                                           bool
	SenderCommitment, Root, SenderPolicyHash, PolicyKeyPublic, PolicyHashPublic [32]byte
}

type ksWitness struct {
	PolicyKey, Secret, Salt, PolicyHash [32]byte
	Policy                              []byte
	R, S                                [32]byte
	AccountProof, StorageProof          [][]byte
}

// ksPolicy is a policy with a P-256 key to spend and one for is_update. They are the same key, except in twoKeys.
type ksPolicy struct {
	name        string
	key, update *ecdsa.PrivateKey
}

func newKsPolicy(name string) *ksPolicy {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &ksPolicy{name, key, key}
}

func (p *ksPolicy) program() []byte {
	b := make([]byte, 128)
	p.key.X.FillBytes(b[:32])
	p.key.Y.FillBytes(b[32:64])
	p.update.X.FillBytes(b[64:96])
	p.update.Y.FillBytes(b[96:])
	return b
}

// commitment is KECCAK256(secret, policy).
func (p *ksPolicy) commitment(secret common.Hash) common.Hash {
	return crypto.Keccak256Hash(secret[:], crypto.Keccak256(p.program()))
}

func (p *ksPolicy) sign(message, root common.Hash, update bool) (r, s [32]byte) {
	var u common.Hash
	key := p.key
	if update {
		u[31] = 1
		key = p.update
	}
	x, y, err := ecdsa.Sign(rand.Reader, key, crypto.Keccak256(message[:], root[:], u[:]))
	if err != nil {
		panic(err)
	}
	x.FillBytes(r[:])
	y.FillBytes(s[:])
	return r, s
}

// ksChain builds one block per slot. Blocks form a tree: every function takes a parent and returns a child.
type ksChain struct {
	t       testing.TB
	db      ethdb.Database
	gspec   *Genesis
	genesis *types.Block
	abis    map[string]abi.ABI
	code    map[string][]byte

	secret, salt common.Hash
	a            common.Hash // the key A of the policy
	first        *ksPolicy   // the default policy behind A
	old, new     *ksPolicy
	blocks       map[common.Hash]*types.Block
	user, thief  *ecdsa.PrivateKey // they pay for the gas; they have no other rights
}

func newKsChain(t testing.TB, impl string) *ksChain {
	var art struct {
		Code map[string]string
		Abi  map[string]abi.ABI
	}
	if err := json.Unmarshal(ksArtifacts, &art); err != nil {
		t.Fatal(err)
	}
	c := &ksChain{t: t, abis: art.Abi, code: map[string][]byte{}, blocks: map[common.Hash]*types.Block{}, db: rawdb.NewMemoryDatabase()}
	for n, h := range art.Code {
		c.code[n] = common.FromHex(h)
	}
	c.secret, c.salt = crypto.Keccak256Hash([]byte("secret")), crypto.Keccak256Hash([]byte("salt"))
	c.first, c.old, c.new = newKsPolicy("default"), newKsPolicy("old"), newKsPolicy("new")
	c.a = c.first.commitment(c.secret)
	c.user, _ = crypto.GenerateKey()
	c.thief, _ = crypto.GenerateKey()

	alloc := SystemContractAllocs()
	rich := new(big.Int).Mul(big.NewInt(1e6), big.NewInt(params.Ether))
	alloc[crypto.PubkeyToAddress(c.user.PublicKey)] = types.Account{Balance: rich}
	alloc[crypto.PubkeyToAddress(c.thief.PublicKey)] = types.Account{Balance: rich}
	alloc[RecentRootAddress] = types.Account{Code: common.FromHex(ksRecentRootCode), Nonce: 1}
	alloc[ksStore] = types.Account{Code: c.code["Store"], Nonce: 1}
	alloc[ksVerifier] = types.Account{Code: c.code["ClearVerifier"], Nonce: 1}
	alloc[ksFrames] = types.Account{Code: c.code["Frames"], Nonce: 1}
	alloc[ksImpl] = types.Account{Code: c.code[impl], Nonce: 1}
	alloc[ksThief] = types.Account{Code: c.code["ThiefCode"], Nonce: 1}
	alloc[ksNew] = types.Account{Code: c.code["NewCode"], Nonce: 1}
	alloc[ksAccount] = types.Account{Code: c.code["Proxy"], Nonce: 1, Balance: ksFunds, Storage: map[common.Hash]common.Hash{
		{}:                              common.BytesToHash(ksImpl[:]),
		common.BigToHash(big.NewInt(1)): crypto.Keccak256Hash(c.salt[:], c.a[:]), // sender_policy_hash
	}}
	c.gspec = &Genesis{Config: bogotaConfig(), Alloc: alloc, GasLimit: 200_000_000}
	tdb := triedb.NewDatabase(c.db, triedb.HashDefaults)
	defer tdb.Close()
	c.genesis = c.gspec.MustCommit(c.db, tdb)
	return c
}

func (c *ksChain) state(b *types.Block) *state.StateDB {
	s, err := state.New(b.Root(), state.NewDatabase(triedb.NewDatabase(c.db, triedb.HashDefaults), nil))
	if err != nil {
		c.t.Fatal(err)
	}
	return s
}

type ksProof [][]byte

func (p *ksProof) Put(_, v []byte) error { *p = append(*p, common.CopyBytes(v)); return nil }
func (p *ksProof) Delete([]byte) error   { panic("unused") }

// proof returns the policy in force at A in the state after b, with its Merkle branch.
func (c *ksChain) proof(b *types.Block) (policyHash common.Hash, account, storage ksProof) {
	tdb := triedb.NewDatabase(c.db, triedb.HashDefaults)
	defer tdb.Close()
	at, err := trie.NewStateTrie(trie.StateTrieID(b.Root()), tdb)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := at.Prove(crypto.Keccak256(ksStore[:]), &account); err != nil {
		c.t.Fatal(err)
	}
	slot := crypto.Keccak256Hash(c.a[:], make([]byte, 32))
	st := c.state(b)
	sr := st.GetStorageRoot(ksStore)
	if sr == types.EmptyRootHash || sr == (common.Hash{}) {
		return common.Hash{}, account, nil
	}
	tr, err := trie.NewStateTrie(trie.StorageTrieID(b.Root(), crypto.Keccak256Hash(ksStore[:]), sr), tdb)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := tr.Prove(crypto.Keccak256(slot[:]), &storage); err != nil {
		c.t.Fatal(err)
	}
	return st.GetState(ksStore, slot), account, storage
}

func ksSlot(b *types.Block) uint64 { return *b.Header().SlotNumber }

// ancestor returns the block of slot s before or at b.
func (c *ksChain) ancestor(b *types.Block, s uint64) *types.Block {
	for ksSlot(b) > s {
		b = types.NewBlockWithHeader(rawdb.ReadHeader(c.db, b.ParentHash(), b.NumberU64()-1))
	}
	return b
}

// ksCall is a call to the account or the store with a keystore proof.
type ksCall struct {
	payer  *ecdsa.PrivateKey
	signer *ksPolicy // signs
	claims *ksPolicy // the policy the witness names; nil means signer
	slot   uint64    // slot of the root, for calls to the account
	maxAge uint64
	source common.Hash
	root   *common.Hash // a false root
	data   func(rootFrame int64) []byte
	update *common.Hash // new commitment, for calls to the store
	level  bool         // is_update, for calls to the account
	mutate func([]types.Frame)
}

type ksResult struct {
	ok     bool
	reason string // revert string, or why the transaction is invalid in a block
	block  *types.Block
	tx     *types.Transaction
	gas    []types.FrameReceipt
}

func (r ksResult) String() string {
	if r.ok {
		return "success"
	}
	return r.reason
}

func (c *ksChain) pack(contract, method string, args ...any) []byte {
	b, err := c.abis[contract].Pack(method, args...)
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

func be8(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// tx builds and signs the frame transaction of call for the child of parent.
func (c *ksChain) tx(parent *types.Block, call ksCall) *types.Transaction {
	claims := call.claims
	if claims == nil {
		claims = call.signer
	}
	chain := be8(bogotaConfig().ChainID.Uint64())
	st := ksStatement{}
	w := ksWitness{PolicyKey: c.a, Secret: c.secret, Salt: c.salt, Policy: claims.program()}
	var (
		message common.Hash // zero stands for the signature hash
		target  = ksAccount
		tuple   []byte
	)
	if call.update != nil {
		s := c.state(parent)
		cur := s.GetState(ksStore, crypto.Keccak256Hash(c.a[:], make([]byte, 32)))
		nonce := s.GetState(ksStore, crypto.Keccak256Hash(c.a[:], common.BigToHash(common.Big1).Bytes())).Big().Uint64()
		st.FromStore, st.Update, st.PolicyKeyPublic, st.PolicyHashPublic = true, true, c.a, cur
		st.SenderCommitment = crypto.Keccak256Hash(chain, ksStore[:])
		message = crypto.Keccak256Hash(chain, ksStore[:], c.a[:], be8(nonce), call.update[:])
		w.PolicyHash = cur
		target = ksStore
	} else {
		// The entry of slot s holds the state root from before the block of slot s.
		b := c.ancestor(parent, call.slot-1)
		root := b.Root()
		if call.root != nil {
			root = *call.root
		}
		policyHash, ap, sp := c.proof(b)
		w.PolicyHash, w.AccountProof, w.StorageProof = policyHash, ap, sp
		st.SenderCommitment, st.Root = crypto.Keccak256Hash(chain, ksAccount[:]), root
		st.Update = call.level
		st.SenderPolicyHash = crypto.Keccak256Hash(c.salt[:], c.a[:])
		source, maxAge := ksSource, uint64(ksMaxAge)
		if call.source != (common.Hash{}) {
			source = call.source
		}
		if call.maxAge != 0 {
			maxAge = call.maxAge
		}
		tuple = append(append(append(append(tuple, source[:]...), be8(call.slot)...), root[:]...), be8(maxAge)...)
	}
	encode := func() []byte {
		m := c.abis["ClearVerifier"].Methods["format"]
		stmt, err := m.Inputs[:1].Pack(st)
		if err != nil {
			c.t.Fatal(err)
		}
		body, err := m.Inputs.Pack(st, w)
		if err != nil {
			c.t.Fatal(err)
		}
		return append(append(append([]byte{32, 32}, crypto.Keccak256(stmt)...), message[:]...), body...)
	}
	payer := crypto.PubkeyToAddress(call.payer.PublicKey)
	secp := append(types.Secp256k1Claim(payer, common.Hash{}), make([]byte, 65)...)
	zero := new(uint256.Int)
	frames := []types.Frame{
		{Mode: types.ModeProof, Target: &params.Secp256k1VerifierAddress, GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas}, Value: zero, Data: secp},
		{Mode: types.ModeProof, Target: &ksVerifier, GasLimits: types.Limits{Execution: 3_000_000}, Value: zero, Data: encode()},
	}
	if tuple != nil {
		frames = append(frames, types.Frame{Mode: types.ModeVerify, Target: &RecentRootAddress, GasLimits: types.Limits{Execution: 50_000}, Value: zero, Data: tuple})
	}
	frames = append(frames,
		types.Frame{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: zero},
		types.Frame{Mode: types.ModeSender, Target: &target, GasLimits: types.Limits{Execution: 1_000_000, State: 2_000_000}, Value: zero, Data: call.data(2)},
	)
	ftx := &types.FrameTx{ChainID: uint256.MustFromBig(bogotaConfig().ChainID), Sender: payer, Nonce: c.state(parent).GetNonce(payer), Frames: frames,
		Fees: types.Fees{MaxFee: uint256.NewInt(1e18), MaxPriorityFeePerGas: uint256.NewInt(1)}}
	hash := types.NewBogotaSigner(bogotaConfig().ChainID).Hash(types.NewTx(ftx))
	signed := message
	if call.update == nil {
		signed = hash
	}
	w.R, w.S = call.signer.sign(signed, st.Root, st.Update)
	frames[1].Data = encode() // same length, so the same signature hash
	if call.mutate != nil {
		call.mutate(frames)
		hash = types.NewBogotaSigner(bogotaConfig().ChainID).Hash(types.NewTx(ftx))
	}
	sig, err := crypto.Sign(hash[:], call.payer)
	if err != nil {
		c.t.Fatal(err)
	}
	secp[len(secp)-65] = sig[64]
	copy(secp[len(secp)-64:], sig[:64])
	return types.NewTx(ftx)
}

// block makes the next block with tx, or an empty one.
func (c *ksChain) block(parent *types.Block, tx *types.Transaction) (res ksResult) {
	res.tx = tx
	var revert string
	hooks := &tracing.Hooks{OnExit: func(depth int, output []byte, _ uint64, err error, reverted bool) {
		if reverted && err != nil {
			if s, e := abi.UnpackRevert(output); e == nil {
				revert = s
			}
		}
	}}
	defer func() {
		if e := recover(); e != nil {
			err, ok := e.(error)
			if !ok || !strings.Contains(err.Error(), ErrFrameTxInvalidExecution.Error()) {
				panic(e)
			}
			why := err.Error()[strings.LastIndex(err.Error(), ": ")+2:]
			if strings.Contains(why, "proof") && revert != "" {
				why += " (" + revert + ")"
			}
			res = ksResult{reason: "invalid transaction: " + why, tx: tx}
		}
	}()
	blocks, receipts := GenerateChain(c.gspec.Config, parent, beacon.New(ethash.NewFaker()), c.db, 1, func(_ int, b *BlockGen) {
		b.SetParentBeaconRoot(common.Hash{})
		if tx != nil {
			b.addTx(&BlockChain{chainConfig: c.gspec.Config}, vm.Config{Tracer: hooks}, tx)
		}
	})
	res.block, res.ok = blocks[0], true
	rawdb.WriteHeader(c.db, blocks[0].Header())
	c.blocks[blocks[0].Hash()] = blocks[0]
	if tx != nil {
		r := receipts[0][0]
		res.gas = r.FrameReceipts
		if r.FrameReceipts[len(r.FrameReceipts)-1].Status != frameStatusSuccess {
			res.ok, res.reason = false, "reverted: "+revert
		}
	}
	return res
}

func (c *ksChain) do(parent *types.Block, call ksCall) ksResult {
	return c.block(parent, c.tx(parent, call))
}

// to adds empty blocks until the next block is that of slot s.
func (c *ksChain) to(b *types.Block, s uint64) *types.Block {
	for ksSlot(b)+1 < s {
		b = c.block(b, nil).block
	}
	if ksSlot(b)+1 != s {
		c.t.Fatalf("already at slot %d, want %d next", ksSlot(b), s)
	}
	return b
}

func (c *ksChain) schedule(payer *ecdsa.PrivateKey, p *ksPolicy, slot uint64, code string) ksCall {
	return ksCall{payer: payer, signer: p, slot: slot, data: func(i int64) []byte {
		return c.pack("DelayCancelNewer", "scheduleUpgrade", big.NewInt(i), crypto.Keccak256Hash(c.code[code]))
	}}
}
func (c *ksChain) execute(payer *ecdsa.PrivateKey, p *ksPolicy, slot uint64, code common.Address) ksCall {
	return ksCall{payer: payer, signer: p, slot: slot, data: func(i int64) []byte {
		return c.pack("DelayCancelNewer", "executeUpgrade", big.NewInt(i), code)
	}}
}
func (c *ksChain) cancel(payer *ecdsa.PrivateKey, p *ksPolicy, slot uint64) ksCall {
	return ksCall{payer: payer, signer: p, slot: slot, data: func(i int64) []byte {
		return c.pack("DelayCancelNewer", "cancelUpgrade", big.NewInt(i))
	}}
}
func (c *ksChain) spend(payer *ecdsa.PrivateKey, p *ksPolicy, slot uint64) ksCall {
	return ksCall{payer: payer, signer: p, slot: slot, data: func(i int64) []byte {
		return c.pack("DelayCancelNewer", "spend", big.NewInt(i), ksPayee, big.NewInt(1))
	}}
}

// rotate replaces the policy at A through the store, signed by the policy in force.
func (c *ksChain) rotate(from, to *ksPolicy) ksCall {
	n := to.commitment(c.secret)
	return ksCall{payer: c.user, signer: from, update: &n, data: func(int64) []byte { return c.pack("Store", "set", c.a, n) }}
}

func (c *ksChain) implementation(b *types.Block) common.Address {
	return common.BytesToAddress(c.state(b).GetState(ksAccount, common.Hash{}).Bytes())
}

// want makes the block, compares the result and logs it.
func (c *ksChain) want(b *types.Block, what string, call ksCall, want string) *types.Block {
	c.t.Helper()
	r := c.do(b, call)
	if r.String() != want {
		c.t.Fatalf("slot %d, %s: got %q, want %q", ksSlot(b)+1, what, r, want)
	}
	c.t.Logf("slot %d: %s: %s", ksSlot(b)+1, what, r)
	if r.block == nil {
		return b
	}
	return r.block
}

// scheduled has the old policy in force and, in slot ksStart, the thief's upgrade scheduled with the oldest usable root.
func (c *ksChain) scheduled() *types.Block {
	c.t.Helper()
	b := c.to(c.genesis, 10)
	b = c.want(b, "store replaces the default policy by the old one, the key of which is later stolen", c.rotate(c.first, c.old), "success")
	b = c.to(b, ksStart)
	return c.want(b, fmt.Sprintf("thief schedules with the old policy and the root of slot %d", ksStart-ksMaxAge), c.schedule(c.thief, c.old, ksStart-ksMaxAge, "ThiefCode"), "success")
}

// imported executes the whole chain again in a new node database, through the import path of geth.
func (c *ksChain) imported(b *types.Block) {
	c.t.Helper()
	var list []*types.Block
	for b.NumberU64() > 0 {
		full := c.blocks[b.Hash()]
		if full == nil {
			c.t.Fatalf("block %d unknown", b.NumberU64())
		}
		list = append([]*types.Block{full}, list...)
		b = c.ancestor(b, ksSlot(b)-1)
	}
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), c.gspec, beacon.New(ethash.NewFaker()), DefaultConfig())
	if err != nil {
		c.t.Fatal(err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(list); err != nil {
		c.t.Fatalf("import of block %d: %v", n, err)
	}
	last := list[len(list)-1]
	if chain.CurrentBlock().Hash() != last.Hash() {
		c.t.Fatal("import ended at another head")
	}
	c.t.Logf("import: %d blocks executed again by a new chain, same state root %x", len(list), last.Root())
}

// TestERC8580Attack is the attack on the upgrade as proposed, and what it costs the user.
func TestERC8580Attack(t *testing.T) {
	c := newKsChain(t, "AsProposed")
	b := c.scheduled()
	b = c.want(c.to(b, 202), "user replaces the old policy", c.rotate(c.old, c.new), "success")
	last := uint64(202 + ksMaxAge) // the root of slot 202 is from before the replacement
	b = c.to(b, last)
	branch := b
	b = c.want(b, "thief executes the upgrade with the old policy and the root of slot 202", c.execute(c.thief, c.old, 202, ksThief), "success")
	if c.implementation(b) != ksThief {
		t.Fatal("the account does not have the thief's code")
	}
	// Long after the window, the thief needs no policy at all.
	b = c.to(b, 400)
	ftx := c.spend(c.thief, c.old, 399)
	ftx.data = func(int64) []byte { return c.pack("ThiefCode", "drain", ksLoot) }
	tx := c.plain(b, c.thief, ksAccount, ftx.data(0))
	r := c.block(b, tx)
	if got := c.state(r.block).GetBalance(ksLoot).ToBig(); !r.ok || got.Cmp(ksFunds) != 0 {
		t.Fatalf("drain: %v, %v", r, got)
	}
	t.Logf("slot 400: thief takes the whole balance, %v wei, with no proof: success", ksFunds)
	c.imported(r.block)

	t.Log("the same chain, but the thief is one slot late:")
	b = c.to(branch, last+1)
	c.want(b, "thief executes the upgrade with the root of slot 202", c.execute(c.thief, c.old, 202, ksThief), "invalid transaction: VERIFY frame failed")
	c.want(b, "thief executes the upgrade with the root of slot 203", c.execute(c.thief, c.old, 203, ksThief), "invalid transaction: proof frame claim does not hold (policy)")
	c.want(b, "thief spends with the old policy and the root of slot 203", c.spend(c.thief, c.old, 203), "invalid transaction: proof frame claim does not hold (policy)")
	c.want(b, "user spends with the new policy", c.spend(c.user, c.new, 203), "success")
}

// plain is a frame transaction that calls target without a keystore proof.
func (c *ksChain) plain(parent *types.Block, key *ecdsa.PrivateKey, target common.Address, data []byte) *types.Transaction {
	from := crypto.PubkeyToAddress(key.PublicKey)
	secp := append(types.Secp256k1Claim(from, common.Hash{}), make([]byte, 65)...)
	zero := new(uint256.Int)
	ftx := &types.FrameTx{ChainID: uint256.MustFromBig(bogotaConfig().ChainID), Sender: from, Nonce: c.state(parent).GetNonce(from),
		Fees: types.Fees{MaxFee: uint256.NewInt(1e18), MaxPriorityFeePerGas: uint256.NewInt(1)}, Frames: []types.Frame{
			{Mode: types.ModeProof, Target: &params.Secp256k1VerifierAddress, GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas}, Value: zero, Data: secp},
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: zero},
			{Mode: types.ModeSender, Target: &target, GasLimits: types.Limits{Execution: 1_000_000, State: 2_000_000}, Value: zero, Data: data},
		}}
	hash := types.NewBogotaSigner(bogotaConfig().ChainID).Hash(types.NewTx(ftx))
	sig, err := crypto.Sign(hash[:], key)
	if err != nil {
		c.t.Fatal(err)
	}
	secp[len(secp)-65] = sig[64]
	copy(secp[len(secp)-64:], sig[:64])
	return types.NewTx(ftx)
}

// TestERC8580ReplacedBeforeScheduling checks the claim made for the proposal: a policy replaced before the
// upgrade was scheduled cannot complete it. It tries every slot in which the thief can schedule.
func TestERC8580ReplacedBeforeScheduling(t *testing.T) {
	for _, impl := range []string{"AsProposed", "ApprovalLevel"} {
		t.Run(impl, func(t *testing.T) { ksReplacedBeforeScheduling(t, impl) })
	}
}

func ksReplacedBeforeScheduling(t *testing.T, impl string) {
	c := newKsChain(t, impl)
	level := func(x ksCall) ksCall { x.level = impl == "ApprovalLevel"; return x }
	b := c.to(c.genesis, 10)
	b = c.want(b, "store replaces the default policy by the old one", c.rotate(c.first, c.old), "success")
	const r = 200
	b = c.want(c.to(b, r), "user replaces the old policy", c.rotate(c.old, c.new), "success")
	tried := 0
	for at := uint64(r + 1); at <= r+ksMaxAge; at++ {
		b = c.to(b, at)
		s1 := at - ksMaxAge
		s := c.do(b, level(c.schedule(c.thief, c.old, s1, "ThiefCode")))
		if !s.ok {
			t.Fatalf("slot %d: schedule: %v", at, s)
		}
		// The newest root with the old policy is that of slot r; that of the next slot has the new policy.
		for _, try := range []struct {
			slot uint64
			want string
		}{{r, "reverted: s2 too early"}, {r + 1, "invalid transaction: proof frame claim does not hold (policy)"}} {
			if at+1 <= try.slot || at+1-try.slot > ksMaxAge {
				continue
			}
			if e := c.do(s.block, level(c.execute(c.thief, c.old, try.slot, ksThief))); e.String() != try.want {
				t.Fatalf("schedule in %d, root %d: got %v, want %s", at, try.slot, e, try.want)
			}
			tried++
		}
	}
	t.Logf("thief schedules in every slot %d..%d after the replacement in slot %d: all %d attempts to execute fail", r+1, r+ksMaxAge, r, tried)
}

// ksModel says whether the old policy can execute in slot e, from the rules alone.
func ksModel(s1, rotated, e, earliest uint64) bool {
	for s := s1 + ksMaxAge + 1; s < e; s++ {
		if e-s <= ksMaxAge && s <= rotated && e >= earliest {
			return true
		}
	}
	return false
}

// TestERC8580Timing compares geth with the model for every slot around the window.
func TestERC8580Timing(t *testing.T) {
	for _, impl := range []string{"AsProposed", "DelayOnly"} {
		t.Run(impl, func(t *testing.T) {
			if impl == "DelayOnly" {
				t.Logf("delay of %d slots", ksDelay)
			}
			c := newKsChain(t, impl)
			start := c.scheduled()
			earliest := uint64(0)
			if impl == "DelayOnly" {
				earliest = ksStart + ksDelay
			}
			tries, wins := 0, 0
			for _, after := range []uint64{1, 2, 3, 10, 35, 36, 40, 64, 100, 120} {
				rotated := ksStart + after
				b := c.to(start, rotated)
				b = c.do(b, c.rotate(c.old, c.new)).block
				var won []uint64
				for e := rotated + 1; e <= rotated+ksMaxAge+4; e++ {
					b = c.to(b, e)
					// The newest root with the old policy is the thief's best choice.
					r := c.do(b, c.execute(c.thief, c.old, rotated, ksThief))
					if want := ksModel(ksStart-ksMaxAge, rotated, e, earliest); r.ok != want {
						t.Fatalf("replaced in %d, execute in %d: geth %v, model %v", rotated, e, r, want)
					}
					tries++
					if r.ok {
						wins++
						won = append(won, e)
					}
				}
				if len(won) == 0 {
					t.Logf("scheduled in %d, policy replaced in %d: the old policy cannot execute", ksStart, rotated)
				} else {
					t.Logf("scheduled in %d, policy replaced in %d: the old policy can execute in slots %d..%d (%d slots)", ksStart, rotated, won[0], won[len(won)-1], len(won))
				}
			}
			t.Logf("%d attempts, %d succeed; geth and the model agree on all", tries, wins)
		})
	}
}

// TestERC8580Cancel is the version with a delay, cancellation and newer roots.
func TestERC8580Cancel(t *testing.T) {
	c := newKsChain(t, "DelayCancelNewer")
	b := c.scheduled()
	t.Run("user reacts in time", func(t *testing.T) {
		b := c.want(c.to(b, 250), "user replaces the old policy", c.rotate(c.old, c.new), "success")
		c.want(b, "user cancels with the root of slot 250, which has the old policy", c.cancel(c.user, c.new, 250), "invalid transaction: proof frame claim does not hold (policy)")
		b = c.to(b, 252)
		b = c.want(b, "user cancels with the root of slot 251", c.cancel(c.user, c.new, 251), "success")
		c.want(b, "thief schedules again with the root of slot 250", c.schedule(c.thief, c.old, 250, "ThiefCode"), "reverted: root not newer")
		b = c.to(b, 300)
		b = c.want(b, "thief executes with the root of slot 250", c.execute(c.thief, c.old, 250, ksThief), "reverted: nothing pending")
		b = c.want(b, "user schedules the new code", c.schedule(c.user, c.new, 300, "NewCode"), "success")
		c.want(b, "thief cancels the user's upgrade with the root of slot 250", c.cancel(c.thief, c.old, 250), "reverted: root not newer")
		c.want(b, "user executes before the delay is over", c.execute(c.user, c.new, 301, ksNew), "reverted: s2 too early")
		b = c.to(b, 400)
		c.want(b, "user executes one slot before the delay is over", c.execute(c.user, c.new, 399, ksNew), "reverted: delay")
		b = c.to(b, 401)
		b = c.want(b, "user executes", c.execute(c.user, c.new, 400, ksNew), "success")
		if c.implementation(b) != ksNew {
			t.Fatal("not upgraded")
		}
		c.imported(b)
	})
	t.Run("user reacts just in time", func(t *testing.T) {
		b := c.want(c.to(b, 297), "user replaces the old policy", c.rotate(c.old, c.new), "success")
		c.want(b, "thief executes before the delay is over", c.execute(c.thief, c.old, 297, ksThief), "reverted: delay")
		b = c.to(b, 299)
		c.want(b, "thief executes one slot before the delay is over", c.execute(c.thief, c.old, 297, ksThief), "reverted: delay")
		b = c.want(b, "user cancels with the root of slot 298", c.cancel(c.user, c.new, 298), "success")
		c.want(b, "thief executes as soon as the delay is over", c.execute(c.thief, c.old, 297, ksThief), "reverted: nothing pending")
	})
	t.Run("user reacts too late", func(t *testing.T) {
		b := c.want(c.to(b, 299), "user replaces the old policy", c.rotate(c.old, c.new), "success")
		b = c.want(b, "thief executes as soon as the delay is over, before the user can cancel", c.execute(c.thief, c.old, 299, ksThief), "success")
		if c.implementation(b) != ksThief {
			t.Fatal("not upgraded")
		}
	})
}

// TestERC8580CancelWithoutNewerRoot shows why cancelling must need a newer root.
func TestERC8580CancelWithoutNewerRoot(t *testing.T) {
	c := newKsChain(t, "DelayCancel")
	b := c.want(c.to(c.genesis, 10), "store replaces the default policy by the old one", c.rotate(c.first, c.old), "success")
	b = c.want(c.to(b, 200), "user replaces the old policy", c.rotate(c.old, c.new), "success")
	b = c.want(c.to(b, 202), "user schedules the new code", c.schedule(c.user, c.new, 201, "NewCode"), "success")
	b = c.want(b, "thief cancels it with the old policy and the root of slot 200", c.cancel(c.thief, c.old, 200), "success")
	if c.state(b).GetState(ksAccount, common.BigToHash(common.Big2)) != (common.Hash{}) {
		t.Fatal("still pending")
	}
}

// TestERC8580Controls checks that the setup accepts an honest upgrade and rejects what it must.
func TestERC8580Controls(t *testing.T) {
	c := newKsChain(t, "AsProposed")
	b := c.to(c.genesis, 10)
	c.want(b, "store: a policy change signed by another key", func() ksCall { x := c.rotate(c.old, c.new); x.claims = c.first; return x }(), "invalid transaction: proof frame claim does not hold (policy signature)")
	b = c.want(b, "store: a policy change signed by the default policy", c.rotate(c.first, c.old), "success")
	c.want(b, "store: a second change signed by the default policy", c.rotate(c.first, c.new), "invalid transaction: proof frame claim does not hold (policy)")
	b = c.to(b, 200)
	ok := func() ksCall { return c.schedule(c.user, c.old, 199, "NewCode") }
	try := func(what, want string, change func(*ksCall)) {
		t.Helper()
		x := ok()
		change(&x)
		c.want(b, what, x, want)
	}
	const badProof = "invalid transaction: proof frame claim does not hold "
	try("schedule signed by another key", badProof+"(policy signature)", func(x *ksCall) { x.claims, x.signer = c.old, c.new })
	try("schedule with a policy that was never in force", badProof+"(policy)", func(x *ksCall) { x.signer = c.new })
	try("schedule with max_age 65", "reverted: max_age", func(x *ksCall) { x.maxAge = 65 })
	try("schedule with the root of slot 135, 65 slots old", "invalid transaction: VERIFY frame failed", func(x *ksCall) { x.slot = 135 })
	try("schedule with the root of slot 136, 64 slots old", "success", func(x *ksCall) { x.slot = 136 })
	try("schedule with a root that was never written", "invalid transaction: VERIFY frame failed", func(x *ksCall) {
		x.root = &common.Hash{1}
		x.mutate = func(f []types.Frame) { f[1] = f[0] }
	})
	try("schedule with the call data changed after signing", badProof+"(policy signature)", func(x *ksCall) {
		x.mutate = func(f []types.Frame) { f[len(f)-1].Data[len(f[len(f)-1].Data)-1] ^= 1 }
	})
	try("schedule without the keystore proof", "reverted: no keystore proof", func(x *ksCall) {
		x.mutate = func(f []types.Frame) { f[1] = f[0] }
	})
	b = c.want(b, "honest schedule", ok(), "success")
	c.want(b, "execute with a root less than 65 slots newer", c.execute(c.user, c.old, 200, ksNew), "reverted: s2 too early")
	b = c.to(b, 265)
	b = c.want(b, "honest execute, 65 slots later", c.execute(c.user, c.old, 264, ksNew), "success")
	if c.implementation(b) != ksNew {
		t.Fatal("not upgraded")
	}
	c.imported(b)
}

// twoKeys puts a policy in force that has one key to spend and another for is_update. The thief has the first and the secret.
// It returns the chain, and a function that has the thief sign a call with the stolen key.
func (c *ksChain) twoKeys() (*types.Block, func(ksCall) ksCall) {
	c.t.Helper()
	c.old.update = newKsPolicy("update").key
	stolen := &ksPolicy{"stolen", c.old.key, c.old.key}
	b := c.want(c.to(c.genesis, 10), "store replaces the default policy by one with a spend key and an update key", c.rotate(c.first, c.old), "success")
	return c.to(b, ksStart), func(x ksCall) ksCall {
		x.payer, x.signer, x.claims = c.thief, stolen, c.old
		return x
	}
}

// high asks for the approval level of set.
func high(x ksCall) ksCall { x.level = true; return x }

// via sends the call through the execute function of the account, so that the account calls itself.
func (c *ksChain) via(x ksCall) ksCall {
	inner := x.data
	x.data = func(i int64) []byte { return c.pack("ApprovalLevel", "execute", big.NewInt(i), ksAccount, inner(i)) }
	return x
}

const (
	ksBadSignature = "invalid transaction: proof frame claim does not hold (policy signature)"
	ksNoProof      = "reverted: no keystore proof"
)

// TestERC8580SpendKeyAsDrafted: with is_update false for every call from an account, the spend key is enough to upgrade.
func TestERC8580SpendKeyAsDrafted(t *testing.T) {
	t.Run("AsProposed", func(t *testing.T) {
		c := newKsChain(t, "AsProposed")
		b, thief := c.twoKeys()
		c.want(b, "thief replaces the policy with the spend key", thief(c.rotate(c.old, c.new)), ksBadSignature)
		b = c.want(b, "thief schedules with the spend key", thief(c.schedule(nil, c.old, ksStart-ksMaxAge, "ThiefCode")), "success")
		b = c.want(c.to(b, 202), "user replaces the policy with the update key", c.rotate(c.old, c.new), "success")
		b = c.want(c.to(b, 266), "thief executes with the spend key and the root of slot 202", thief(c.execute(nil, c.old, 202, ksThief)), "success")
		if c.implementation(b) != ksThief {
			t.Fatal("not upgraded")
		}
		c.imported(b)
	})
	t.Run("DelayOnly", func(t *testing.T) {
		c := newKsChain(t, "DelayOnly")
		b, thief := c.twoKeys()
		start := c.want(b, "thief schedules with the spend key", thief(c.schedule(nil, c.old, ksStart-ksMaxAge, "ThiefCode")), "success")
		for _, x := range []struct {
			rotated uint64
			want    string
			impl    common.Address
		}{{235, "invalid transaction: VERIFY frame failed", ksImpl}, {236, "success", ksThief}} {
			b := c.want(c.to(start, x.rotated), "user replaces the policy with the update key", c.rotate(c.old, c.new), "success")
			b = c.want(c.to(b, ksStart+ksDelay), "thief executes as soon as the delay is over", thief(c.execute(nil, c.old, x.rotated, ksThief)), x.want)
			if c.implementation(b) != x.impl {
				t.Fatal("wrong code")
			}
		}
	})
}

// TestERC8580ApprovalLevel: upgrades need is_update = true, and no delay beyond MAX_ROOT_AGE.
func TestERC8580ApprovalLevel(t *testing.T) {
	c := newKsChain(t, "ApprovalLevel")
	b, thief := c.twoKeys()
	steal := func() ksCall { return thief(c.schedule(nil, c.old, 199, "ThiefCode")) }
	c.want(b, "thief spends with the spend key", thief(c.spend(nil, c.old, 199)), "success")
	c.want(b, "thief schedules with a proof for a payment", steal(), ksNoProof)
	c.want(b, "thief schedules with a proof for an upgrade, signed by the spend key", high(steal()), ksBadSignature)
	c.want(b, "thief schedules through execute", c.via(steal()), ksNoProof)
	c.want(b, "user spends with a proof for an upgrade", high(c.spend(c.user, c.old, 199)), ksNoProof)
	b = c.want(b, "user schedules with the update key", high(c.schedule(c.user, c.old, 199, "NewCode")), "success")
	c.want(b, "user executes with a root less than 65 slots newer", high(c.execute(c.user, c.old, 200, ksNew)), "reverted: s2 too early")
	b = c.to(b, 265)
	c.want(b, "thief executes the user's upgrade with a proof for a payment", thief(c.execute(nil, c.old, 264, ksNew)), ksNoProof)
	b = c.want(b, "user executes with the update key", high(c.execute(c.user, c.old, 264, ksNew)), "success")
	if c.implementation(b) != ksNew {
		t.Fatal("not upgraded")
	}
	c.imported(b)
}

// TestERC8580SelfCallOnly: the approval level is lost if the upgrade functions only check that the account calls itself.
func TestERC8580SelfCallOnly(t *testing.T) {
	c := newKsChain(t, "SelfCallOnly")
	b, thief := c.twoKeys()
	c.want(b, "thief schedules directly", thief(c.schedule(nil, c.old, 199, "ThiefCode")), "reverted: not a self call")
	b = c.want(b, "thief schedules through execute, with a proof for a payment", c.via(thief(c.schedule(nil, c.old, 199, "ThiefCode"))), "success")
	b = c.want(c.to(b, 265), "thief executes through execute, with a proof for a payment", c.via(thief(c.execute(nil, c.old, 264, ksThief))), "success")
	if c.implementation(b) != ksThief {
		t.Fatal("not upgraded")
	}
	c.imported(b)
}

// TestERC8580UpdateKeyStolen: with the update key, the thief does not need an upgrade, so no rule for upgrades helps.
func TestERC8580UpdateKeyStolen(t *testing.T) {
	c := newKsChain(t, "ApprovalLevel")
	b, _ := c.twoKeys()
	evil := newKsPolicy("evil")
	take := c.rotate(c.old, evil)
	take.payer = c.thief
	t.Run("the thief replaces the policy", func(t *testing.T) {
		b := c.want(b, "thief replaces the policy with the update key", take, "success")
		c.want(b, "user replaces the policy", c.rotate(c.old, c.new), "invalid transaction: proof frame claim does not hold (policy)")
		b = c.to(b, 265)
		c.want(b, "user spends with the root of slot 201", c.spend(c.user, c.old, 201), "invalid transaction: proof frame claim does not hold (policy)")
		c.want(b, "thief spends with the root of slot 201", c.spend(c.thief, evil, 201), "success")
	})
	t.Run("the thief upgrades instead", func(t *testing.T) {
		b := c.want(b, "thief schedules with the update key", high(c.schedule(c.thief, c.old, ksStart-ksMaxAge, "ThiefCode")), "success")
		b = c.want(c.to(b, 202), "user replaces the policy", c.rotate(c.old, c.new), "success")
		b = c.want(c.to(b, 266), "thief executes with the root of slot 202", high(c.execute(c.thief, c.old, 202, ksThief)), "success")
		if c.implementation(b) != ksThief {
			t.Fatal("not upgraded")
		}
	})
}
