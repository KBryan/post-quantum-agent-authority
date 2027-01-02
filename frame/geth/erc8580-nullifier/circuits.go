// Package nullifier tests the commitment and nullifier design proposed for ERC-8580 in
// https://github.com/ethereum/ERCs/pull/2413#issuecomment-8290899452, with an escape hatch that reads the store
// in the clear. The proofs are real Groth16 proofs over BN254, checked on chain by gnark's Solidity verifiers.
package nullifier

import (
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// Depth is the depth of the store's append-only commitment tree.
const Depth = 8

// Domain tags keep the hashes apart.
const (
	TagKey        = 1 // A = H(1, secret, defaultPolicy)
	TagCommitment = 2 // cAn = H(2, A, policy, n)
	TagNullifier  = 3 // nAn = H(3, secret, A, n)
	TagPolicy     = 4 // policy = H(4, pub.X, pub.Y), our stand-in for a LeanVM program hash
	TagSender     = 5 // sender_policy_hash = H(5, salt, A)
	TagMessage    = 6 // signed message = H(6, sighash)
)

func mimcHash(api frontend.API, in ...frontend.Variable) frontend.Variable {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		panic(err)
	}
	h.Write(in...)
	return h.Sum()
}

// authorize checks that the policy is the hash of pub and that sig signs sighash under pub.
func authorize(api frontend.API, policy, sighash frontend.Variable, pub eddsa.PublicKey, sig eddsa.Signature) error {
	api.AssertIsEqual(mimcHash(api, TagPolicy, pub.A.X, pub.A.Y), policy)
	curve, err := twistededwards.NewEdCurve(api, tedwards.BN254)
	if err != nil {
		return err
	}
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	return eddsa.Verify(curve, sig, mimcHash(api, TagMessage, sighash), pub, &h)
}

// UpdateCircuit is the policy update of the proposal: it spends nAn and adds c(A, n+1). The current commitment
// cAn stays private; the proof shows it is a leaf of a recent root. At n = 0 the default policy is used and no
// leaf is needed.
type UpdateCircuit struct {
	Nullifier     frontend.Variable `gnark:",public"`
	NewCommitment frontend.Variable `gnark:",public"`
	RootHi        frontend.Variable `gnark:",public"`
	RootLo        frontend.Variable `gnark:",public"`
	Sighash       frontend.Variable `gnark:",public"`

	Secret, DefaultPolicy, Policy, N, NewPolicy frontend.Variable
	PathBits                                    [Depth]frontend.Variable
	Siblings                                    [Depth][32]uints.U8
	Pub                                         eddsa.PublicKey
	Sig                                         eddsa.Signature
}

func (c *UpdateCircuit) Define(api frontend.API) error {
	api.ToBinary(c.N, 32)
	isDefault := api.IsZero(c.N)
	key := mimcHash(api, TagKey, c.Secret, c.DefaultPolicy)
	api.AssertIsEqual(api.Mul(isDefault, api.Sub(c.Policy, c.DefaultPolicy)), 0)

	current := mimcHash(api, TagCommitment, key, c.Policy, c.N)
	hi, lo, err := merkleRoot(api, current, c.PathBits, c.Siblings)
	if err != nil {
		return err
	}
	notDefault := api.Sub(1, isDefault)
	api.AssertIsEqual(api.Mul(notDefault, api.Sub(hi, c.RootHi)), 0)
	api.AssertIsEqual(api.Mul(notDefault, api.Sub(lo, c.RootLo)), 0)

	api.AssertIsEqual(c.Nullifier, mimcHash(api, TagNullifier, c.Secret, key, c.N))
	api.AssertIsEqual(c.NewCommitment, mimcHash(api, TagCommitment, key, c.NewPolicy, api.Add(c.N, 1)))
	return authorize(api, c.Policy, c.Sighash, c.Pub, c.Sig)
}

// merkleRoot hashes a leaf (the 32-byte big-endian encoding of a field element) up the SHA-256 tree that the
// store keeps on chain, and returns the root as two 128-bit halves.
func merkleRoot(api frontend.API, leaf frontend.Variable, pathBits [Depth]frontend.Variable, siblings [Depth][32]uints.U8) (frontend.Variable, frontend.Variable, error) {
	bapi, err := uints.NewBytes(api)
	if err != nil {
		return nil, nil, err
	}
	bits := api.ToBinary(leaf, 254) // little-endian
	cur := make([]uints.U8, 32)
	for i := 0; i < 32; i++ { // byte i (big-endian) holds bits 8*(31-i) .. 8*(31-i)+7
		var b []frontend.Variable
		for j := 0; j < 8; j++ {
			k := 8*(31-i) + j
			if k < 254 {
				b = append(b, bits[k])
			} else {
				b = append(b, 0)
			}
		}
		cur[i] = bapi.ValueOf(api.FromBinary(b...))
	}
	for d := 0; d < Depth; d++ {
		api.AssertIsBoolean(pathBits[d])
		in := make([]uints.U8, 64)
		for i := 0; i < 32; i++ {
			in[i] = bapi.Select(pathBits[d], siblings[d][i], cur[i])
			in[32+i] = bapi.Select(pathBits[d], cur[i], siblings[d][i])
		}
		h, err := sha2.New(api)
		if err != nil {
			return nil, nil, err
		}
		h.Write(in)
		cur = h.Sum()
	}
	var hi, lo frontend.Variable = 0, 0
	for i := 0; i < 16; i++ {
		hi = api.Add(api.Mul(hi, 256), bapi.Value(cur[i]))
		lo = api.Add(api.Mul(lo, 256), bapi.Value(cur[16+i]))
	}
	return hi, lo, nil
}

// EscapeCircuit is a spend through the escape hatch: the verifier reads the store in the current state, so
// cAn and nAn are public inputs. At n = 0 the commitment is 0 and the default policy is used.
type EscapeCircuit struct {
	Commitment       frontend.Variable `gnark:",public"`
	Nullifier        frontend.Variable `gnark:",public"`
	SenderPolicyHash frontend.Variable `gnark:",public"`
	Sighash          frontend.Variable `gnark:",public"`

	Secret, DefaultPolicy, Policy, N, Salt frontend.Variable
	Pub                                    eddsa.PublicKey
	Sig                                    eddsa.Signature
}

func (c *EscapeCircuit) Define(api frontend.API) error {
	api.ToBinary(c.N, 32)
	isDefault := api.IsZero(c.N)
	key := mimcHash(api, TagKey, c.Secret, c.DefaultPolicy)
	api.AssertIsEqual(api.Mul(isDefault, api.Sub(c.Policy, c.DefaultPolicy)), 0)
	api.AssertIsEqual(api.Mul(isDefault, c.Commitment), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, isDefault), api.Sub(c.Commitment, mimcHash(api, TagCommitment, key, c.Policy, c.N))), 0)
	api.AssertIsEqual(c.Nullifier, mimcHash(api, TagNullifier, c.Secret, key, c.N))
	api.AssertIsEqual(c.SenderPolicyHash, mimcHash(api, TagSender, c.Salt, key))
	return authorize(api, c.Policy, c.Sighash, c.Pub, c.Sig)
}
