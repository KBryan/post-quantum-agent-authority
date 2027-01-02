package nullifier

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	eddsabn "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/groth16"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
)

// ---------- off-chain hashes, the same as in the circuits ----------

func H(in ...*big.Int) *big.Int {
	h := mimc.NewMiMC()
	for _, x := range in {
		var e fr.Element
		e.SetBigInt(x)
		b := e.Bytes()
		h.Write(b[:])
	}
	return new(big.Int).SetBytes(h.Sum(nil))
}

func n64(v int) *big.Int { return big.NewInt(int64(v)) }

func randField() *big.Int {
	var e fr.Element
	e.SetRandom()
	var b big.Int
	return e.BigInt(&b)
}

type policyKey struct {
	priv   *eddsabn.PrivateKey
	policy *big.Int
}

func newPolicyKey(t *testing.T) policyKey {
	priv, err := eddsabn.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var x, y big.Int
	priv.PublicKey.A.X.BigInt(&x)
	priv.PublicKey.A.Y.BigInt(&y)
	return policyKey{priv, H(n64(TagPolicy), &x, &y)}
}

func (k policyKey) sign(t *testing.T, sighash *big.Int) []byte {
	var e fr.Element
	e.SetBigInt(H(n64(TagMessage), sighash))
	b := e.Bytes()
	sig, err := k.priv.Sign(b[:], mimc.NewMiMC())
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// user holds one secret; policies[n] is the policy in force at nonce n, policies[0] is the default policy.
type user struct {
	name     string
	secret   *big.Int
	policies []policyKey
}

func (u *user) key() *big.Int { return H(n64(TagKey), u.secret, u.policies[0].policy) }
func (u *user) commitment(n int) *big.Int {
	if n == 0 {
		return big.NewInt(0)
	}
	return H(n64(TagCommitment), u.key(), u.policies[n].policy, n64(n))
}
func (u *user) nullifier(n int) *big.Int { return H(n64(TagNullifier), u.secret, u.key(), n64(n)) }
func (u *user) salt(i int) *big.Int      { return H(u.secret, n64(1000+i)) }
func (u *user) sender(i int) *big.Int    { return H(n64(TagSender), u.salt(i), u.key()) }

// ---------- store tree mirror ----------

type tree struct{ leaves [][32]byte }

func sha(a, b [32]byte) [32]byte {
	return sha256.Sum256(append(a[:], b[:]...))
}

func (tr *tree) path(index int) (root [32]byte, sib [Depth][32]byte) {
	level := make([][32]byte, 1<<Depth)
	copy(level, tr.leaves)
	idx := index
	for d := 0; d < Depth; d++ {
		sib[d] = level[idx^1]
		next := make([][32]byte, len(level)/2)
		for i := range next {
			next[i] = sha(level[2*i], level[2*i+1])
		}
		level = next
		idx /= 2
	}
	return level[0], sib
}

func leafOf(v *big.Int) [32]byte {
	var out [32]byte
	v.FillBytes(out[:])
	return out
}

// ---------- proving ----------

type system struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
	vk  groth16.VerifyingKey
	sol string
}

func setup(t *testing.T, c frontend.Circuit, name string) *system {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := vk.ExportSolidity(&buf, solidity.WithPragmaVersion("^0.8.24")); err != nil {
		t.Fatal(err)
	}
	sol := strings.Replace(buf.String(), "contract Verifier", "contract "+name, 1)
	t.Logf("%s: %d constraints", name, ccs.GetNbConstraints())
	return &system{ccs, pk, vk, sol}
}

func (s *system) prove(t *testing.T, assignment frontend.Circuit) []byte {
	w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(s.ccs, s.pk, w, solidity.WithProverTargetSolidityVerifier(backend.GROTH16))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := w.Public()
	if err := groth16.Verify(proof, s.vk, pub, solidity.WithVerifierTargetSolidityVerifier(backend.GROTH16)); err != nil {
		t.Fatal(err)
	}
	return proof.(*groth16bn254.Proof).MarshalSolidity()
}

// ---------- chain ----------

type chain struct {
	t      *testing.T
	sim    *simulated.Backend
	signer types.Signer
	abis   map[string]abi.ABI
	bins   map[string][]byte
}

var deployerKey, _ = crypto.HexToECDSA("8a1f9a8f95be41cd7ccb6168179afb4504aefe388d1e14474d32c45c72ce7b7a")
var deployer = crypto.PubkeyToAddress(deployerKey.PublicKey)

func compile(t *testing.T, gen map[string]string) (map[string]abi.ABI, map[string][]byte) {
	solc := os.Getenv("SOLC")
	if solc == "" {
		solc = "solc"
	}
	dir := t.TempDir()
	var files []string
	for _, f := range []string{"Store.sol", "Account.sol"} {
		b, err := os.ReadFile(filepath.Join("contracts", f))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, f), b, 0o644)
		files = append(files, f)
	}
	for name, src := range gen {
		os.WriteFile(filepath.Join(dir, name+".sol"), []byte(src), 0o644)
		files = append(files, name+".sol")
	}
	cmd := exec.Command(solc, append([]string{"--optimize", "--combined-json", "abi,bin"}, files...)...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("solc: %v", err)
	}
	var res struct {
		Contracts map[string]struct {
			Abi json.RawMessage `json:"abi"`
			Bin string          `json:"bin"`
		} `json:"contracts"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	abis, bins := map[string]abi.ABI{}, map[string][]byte{}
	for k, v := range res.Contracts {
		name := k[strings.LastIndex(k, ":")+1:]
		raw := v.Abi
		var s string
		if json.Unmarshal(raw, &s) == nil {
			raw = []byte(s)
		}
		a, err := abi.JSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		abis[name] = a
		bins[name] = common.FromHex(v.Bin)
	}
	return abis, bins
}

func (c *chain) send(to *common.Address, data []byte, value *big.Int) *types.Receipt {
	ctx := context.Background()
	cl := c.sim.Client()
	nonce, _ := cl.PendingNonceAt(ctx, deployer)
	head, _ := cl.HeaderByNumber(ctx, nil)
	tx := types.MustSignNewTx(deployerKey, c.signer, &types.DynamicFeeTx{
		ChainID: big.NewInt(1337), Nonce: nonce, To: to, Data: data, Value: value,
		Gas: 16_000_000, GasFeeCap: new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), big.NewInt(1e9)), GasTipCap: big.NewInt(1e9),
	})
	if err := cl.SendTransaction(ctx, tx); err != nil {
		c.t.Fatal(err)
	}
	c.sim.Commit()
	for i := 0; ; i++ {
		r, err := cl.TransactionReceipt(ctx, tx.Hash())
		if err == nil {
			return r
		}
		if i == 200 {
			c.t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
		if i%20 == 19 {
			c.sim.Commit()
		}
	}
}

func (c *chain) deploy(name string, value *big.Int, args ...any) common.Address {
	a := c.abis[name]
	packed, err := a.Pack("", args...)
	if err != nil {
		c.t.Fatal(err)
	}
	r := c.send(nil, append(append([]byte{}, c.bins[name]...), packed...), value)
	if r.Status != 1 {
		c.t.Fatalf("deploy %s failed: initcode %d bytes, gas used %d", name, len(c.bins[name]), r.GasUsed)
	}
	return r.ContractAddress
}

func (c *chain) call(name string, to common.Address, method string, args ...any) ([]any, error) {
	a := c.abis[name]
	data, err := a.Pack(method, args...)
	if err != nil {
		c.t.Fatal(err)
	}
	out, err := c.sim.Client().CallContract(context.Background(), ethereum.CallMsg{From: deployer, To: &to, Data: data}, nil)
	if err != nil {
		return nil, err
	}
	return a.Unpack(method, out)
}

// tx sends a call and returns the receipt and, if it reverted, the revert reason from eth_call first.
func (c *chain) tx(name string, to common.Address, method string, args ...any) (*types.Receipt, string) {
	data, err := c.abis[name].Pack(method, args...)
	if err != nil {
		c.t.Fatal(err)
	}
	_, callErr := c.sim.Client().CallContract(context.Background(), ethereum.CallMsg{From: deployer, To: &to, Data: data, Gas: 8_000_000}, nil)
	r := c.send(&to, data, nil)
	reason := ""
	if callErr != nil {
		reason = callErr.Error()
	}
	return r, reason
}

// ---------- the test ----------

func TestNullifierEscapeLinkage(t *testing.T) {
	upd := setup(t, &UpdateCircuit{}, "UpdateVerifier")
	esc := setup(t, &EscapeCircuit{}, "EscapeVerifier")
	abis, bins := compile(t, map[string]string{"UpdateVerifier": upd.sol, "EscapeVerifier": esc.sol})

	sim := simulated.NewBackend(types.GenesisAlloc{deployer: {Balance: new(big.Int).Lsh(big.NewInt(1), 100)}})
	defer sim.Close()
	c := &chain{t: t, sim: sim, signer: types.LatestSignerForChainID(big.NewInt(1337)), abis: abis, bins: bins}
	chainID := big.NewInt(1337)

	updV := c.deploy("UpdateVerifier", nil)
	escV := c.deploy("EscapeVerifier", nil)
	store := c.deploy("Store", nil, updV)
	var tr tree

	mkUser := func(name string, policies int) *user {
		u := &user{name: name, secret: randField()}
		for i := 0; i < policies; i++ {
			u.policies = append(u.policies, newPolicyKey(t))
		}
		return u
	}
	alice, bob, carol, dave := mkUser("alice", 3), mkUser("bob", 4), mkUser("carol", 3), mkUser("dave", 1)

	accountOwner := map[common.Address]string{}
	account := func(u *user, i int, check bool) common.Address {
		a := c.deploy("Account", big.NewInt(1e18), store, escV, u.sender(i), check)
		accountOwner[a] = fmt.Sprintf("%s/%d", u.name, i)
		return a
	}

	// update moves u from nonce n to n+1, signed by policy signer (normally u.policies[n]).
	updateProof := func(u *user, n int, newPolicy *big.Int, signer policyKey) (*big.Int, *big.Int, [32]byte, []byte) {
		nul := u.nullifier(n)
		newC := H(n64(TagCommitment), u.key(), newPolicy, n64(n+1))
		rootV, _ := c.call("Store", store, "root")
		root := rootV[0].([32]byte)
		a := &UpdateCircuit{
			Nullifier: nul, NewCommitment: newC,
			RootHi: new(big.Int).SetBytes(root[:16]), RootLo: new(big.Int).SetBytes(root[16:]),
			Secret: u.secret, DefaultPolicy: u.policies[0].policy, Policy: u.policies[n].policy, N: n, NewPolicy: newPolicy,
		}
		idx := -1
		if n > 0 {
			leaf := leafOf(u.commitment(n))
			for i, l := range tr.leaves {
				if l == leaf {
					idx = i
				}
			}
			if idx < 0 {
				t.Fatalf("%s: commitment %d not in the tree", u.name, n)
			}
		}
		var sib [Depth][32]byte
		if idx >= 0 {
			var r [32]byte
			r, sib = tr.path(idx)
			if r != root {
				t.Fatalf("tree mirror root %x != store root %x", r, root)
			}
		}
		for d := 0; d < Depth; d++ {
			if idx >= 0 {
				a.PathBits[d] = (idx >> d) & 1
			} else {
				a.PathBits[d] = 0
			}
			for i := 0; i < 32; i++ {
				a.Siblings[d][i] = uints.NewU8(sib[d][i])
			}
		}
		sighash := new(big.Int).Rsh(new(big.Int).SetBytes(crypto.Keccak256(
			common.LeftPadBytes(chainID.Bytes(), 32), common.LeftPadBytes(store.Bytes(), 32),
			common.LeftPadBytes(nul.Bytes(), 32), common.LeftPadBytes(newC.Bytes(), 32))), 3)
		a.Sighash = sighash
		a.Pub.Assign(tedwards.BN254, signer.priv.PublicKey.Bytes())
		a.Sig.Assign(tedwards.BN254, signer.sign(t, sighash))
		return nul, newC, root, upd.prove(t, a)
	}
	doUpdate := func(u *user, n int) {
		nul, newC, root, proof := updateProof(u, n, u.policies[n+1].policy, u.policies[n])
		r, why := c.tx("Store", store, "update", nul, newC, root, proof)
		if r.Status != 1 {
			t.Fatalf("%s update %d→%d failed: %s", u.name, n, n+1, why)
		}
		tr.leaves = append(tr.leaves, leafOf(newC))
		t.Logf("%s updates nonce %d→%d (block %d, gas %d)", u.name, n, n+1, r.BlockNumber, r.GasUsed)
	}
	// spend through the escape hatch with the policy in force at nonce n, signed by signer.
	spend := func(u *user, acct common.Address, i, n int, signer policyKey) (*types.Receipt, string) {
		to := common.HexToAddress("0x000000000000000000000000000000000000bEEF")
		value := big.NewInt(1000)
		shv, _ := c.call("Account", acct, "sighashFor", to, value)
		sighash := shv[0].(*big.Int)
		a := &EscapeCircuit{
			Commitment: u.commitment(n), Nullifier: u.nullifier(n), SenderPolicyHash: u.sender(i), Sighash: sighash,
			Secret: u.secret, DefaultPolicy: u.policies[0].policy, Policy: u.policies[n].policy, N: n, Salt: u.salt(i),
		}
		a.Pub.Assign(tedwards.BN254, signer.priv.PublicKey.Bytes())
		a.Sig.Assign(tedwards.BN254, signer.sign(t, sighash))
		proof := esc.prove(t, a)
		return c.tx("Account", acct, "escapeSpend", to, value, u.commitment(n), u.nullifier(n), proof)
	}
	mustSpend := func(u *user, acct common.Address, i, n int) {
		r, why := spend(u, acct, i, n, u.policies[n])
		if r.Status != 1 {
			t.Fatalf("%s/%d escape spend at nonce %d failed: %s", u.name, i, n, why)
		}
		t.Logf("%s/%d spends through the escape hatch at nonce %d (block %d, gas %d)", u.name, i, n, r.BlockNumber, r.GasUsed)
	}

	a1, a2, a3 := account(alice, 1, true), account(alice, 2, true), account(alice, 3, true)
	a4 := account(alice, 4, false) // variant: escape hatch without the nullifier check
	c1, c2 := account(carol, 1, true), account(carol, 2, true)
	d1, d2 := account(dave, 1, true), account(dave, 2, true)
	_ = a3

	// Scenario. Bob's updates are interleaved so the updates are not in a user's order on chain.
	mustSpend(alice, a1, 1, 0)
	mustSpend(carol, c1, 1, 0)
	doUpdate(bob, 0)
	doUpdate(alice, 0)
	doUpdate(carol, 0)
	doUpdate(bob, 1)
	mustSpend(alice, a2, 2, 1)
	mustSpend(alice, a4, 4, 1)
	doUpdate(carol, 1)
	doUpdate(alice, 1)
	doUpdate(bob, 2)
	mustSpend(carol, c2, 2, 2)
	mustSpend(dave, d1, 1, 0)
	mustSpend(dave, d2, 2, 0)
	mustSpend(alice, a1, 1, 2)

	results := map[string]string{}

	// Revocation: the replaced policy at nonce 1 (nA1 now spent) through the escape hatch.
	r, why := spend(alice, a2, 2, 1, alice.policies[1])
	if r.Status != 0 || !strings.Contains(why, "not live") {
		t.Fatalf("old policy spend with nullifier check: status %d, %q", r.Status, why)
	}
	results["old policy (nonce 1) spends after its nullifier is spent, nullifier checked"] = "blocked: " + why
	r, why = spend(alice, a2, 2, 0, alice.policies[0])
	if r.Status != 0 || !strings.Contains(why, "not live") {
		t.Fatalf("default policy spend after first update: status %d, %q", r.Status, why)
	}
	results["default policy (nonce 0) spends after the first update, nullifier checked"] = "blocked: " + why
	r, why = spend(alice, a4, 4, 1, alice.policies[1])
	if r.Status != 1 {
		t.Fatalf("variant account should accept the old policy: %q", why)
	}
	results["old policy (nonce 1) spends after replacement, escape hatch without nullifier check"] = "ACCEPTED"
	r, why = spend(alice, a4, 4, 0, alice.policies[0])
	if r.Status != 1 {
		t.Fatalf("variant account should accept the default policy: %q", why)
	}
	results["default policy (nonce 0) spends after two updates, without nullifier check"] = "ACCEPTED"

	// A second update from a spent nonce, with a valid proof.
	nul, newC, root, proof := updateProof(alice, 0, randField(), alice.policies[0])
	r, why = c.tx("Store", store, "update", nul, newC, root, proof)
	if r.Status != 0 || !strings.Contains(why, "nullified") {
		t.Fatalf("second update from nonce 0: status %d, %q", r.Status, why)
	}
	results["second update from nonce 0 (valid proof)"] = "blocked: " + why
	// A proof for another recipient.
	shv, _ := c.call("Account", a1, "sighashFor", common.HexToAddress("0x1"), big.NewInt(1))
	ea := &EscapeCircuit{
		Commitment: alice.commitment(2), Nullifier: alice.nullifier(2), SenderPolicyHash: alice.sender(1), Sighash: shv[0].(*big.Int),
		Secret: alice.secret, DefaultPolicy: alice.policies[0].policy, Policy: alice.policies[2].policy, N: 2, Salt: alice.salt(1),
	}
	ea.Pub.Assign(tedwards.BN254, alice.policies[2].priv.PublicKey.Bytes())
	ea.Sig.Assign(tedwards.BN254, alice.policies[2].sign(t, shv[0].(*big.Int)))
	other := esc.prove(t, ea)
	r, why = c.tx("Account", a1, "escapeSpend", common.HexToAddress("0xbeef"), big.NewInt(1000), alice.commitment(2), alice.nullifier(2), other)
	if r.Status != 0 {
		t.Fatal("proof for another recipient accepted")
	}
	results["proof made for another recipient"] = "blocked: " + why

	// ---------- the observer: public logs only ----------
	updatedID := abis["Store"].Events["Updated"].ID
	spentID := abis["Account"].Events["Spent"].ID
	logs, err := sim.Client().FilterLogs(context.Background(), ethereum.FilterQuery{FromBlock: big.NewInt(0)})
	if err != nil {
		t.Fatal(err)
	}
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			r := find(p)
			parent[x] = r
			return r
		}
		parent[x] = x
		return x
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	type updLog struct{ nul, c *big.Int }
	var updates []updLog
	var accounts []common.Address
	seen := map[common.Address]bool{}
	for _, l := range logs {
		switch l.Topics[0] {
		case updatedID:
			v, _ := abis["Store"].Events["Updated"].Inputs.Unpack(l.Data)
			u := updLog{v[0].(*big.Int), v[1].(*big.Int)}
			updates = append(updates, u)
			union("n:"+u.nul.String(), "c:"+u.c.String()) // one update: nonce n spent, commitment n+1 added
		case spentID:
			v, _ := abis["Account"].Events["Spent"].Inputs.Unpack(l.Data)
			acct := "a:" + l.Address.Hex()
			if cm := v[0].(*big.Int); cm.Sign() != 0 {
				union(acct, "c:"+cm.String())
			}
			union(acct, "n:"+v[1].(*big.Int).String())
			if !seen[l.Address] {
				seen[l.Address] = true
				accounts = append(accounts, l.Address)
			}
		}
	}
	groups := map[string][]string{}
	for _, a := range accounts {
		groups[find("a:"+a.Hex())] = append(groups[find("a:"+a.Hex())], accountOwner[a])
	}
	updatesIn := map[string]int{}
	for _, u := range updates {
		updatesIn[find("n:"+u.nul.String())]++
	}
	t.Logf("observer: %d updates, %d accounts that used the escape hatch", len(updates), len(accounts))
	linked := map[string]string{}
	for root, members := range groups {
		line := fmt.Sprintf("%v with %d update(s)", members, updatesIn[root])
		t.Logf("observer group: %s", line)
		for _, m := range members {
			linked[m] = line
		}
	}
	bobGroups := map[string]bool{}
	for _, u := range updates {
		for n := 0; n < 3; n++ {
			if u.nul.Cmp(bob.nullifier(n)) == 0 {
				bobGroups[find("n:"+u.nul.String())] = true
			}
		}
	}

	// Expected links.
	sameGroup := func(x, y common.Address) bool { return find("a:"+x.Hex()) == find("a:"+y.Hex()) }
	check := func(name string, got, want bool) {
		if got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
		results[name] = fmt.Sprint(got)
	}
	check("alice/1 (nonce 0, 2) linked to alice/2 (nonce 1)", sameGroup(a1, a2), true)
	check("alice/2 (nonce 1) linked to alice/4 (nonce 1)", sameGroup(a2, a4), true)
	check("carol/1 (nonce 0) linked to carol/2 (nonce 2)", sameGroup(c1, c2), false)
	check("dave/1 linked to dave/2 (both nonce 0, no update)", sameGroup(d1, d2), true)
	check("alice linked to carol", sameGroup(a1, c1) || sameGroup(a1, c2), false)
	check("alice/3 (never used the escape hatch) seen by the observer", seen[a3], false)
	check("bob's three updates linked to each other", len(bobGroups) < 3, false)
	check("alice's two updates both in alice/1's group", updatesIn[find("a:"+a1.Hex())] == 2, true)

	var out strings.Builder
	for _, k := range sortedKeys(results) {
		fmt.Fprintf(&out, "RESULT %s: %s\n", k, results[k])
	}
	t.Log("\n" + out.String())
}

func sortedKeys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	for i := range ks {
		for j := i + 1; j < len(ks); j++ {
			if ks[j] < ks[i] {
				ks[i], ks[j] = ks[j], ks[i]
			}
		}
	}
	return ks
}
