package nullifier

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/test"
)

// TestEscapeBindsNullifier checks that an escape-hatch proof cannot pair the commitment of nonce n with any
// nullifier other than nAn, so it cannot hide the link by showing a fresh nullifier, and that the secret and salt
// are bound.
func TestEscapeBindsNullifier(t *testing.T) {
	u := &user{name: "u", secret: randField()}
	for i := 0; i < 3; i++ {
		u.policies = append(u.policies, newPolicyKey(t))
	}
	sighash := big.NewInt(12345)
	mk := func(n int, nullifier, secret, salt *big.Int) *EscapeCircuit {
		a := &EscapeCircuit{
			Commitment: u.commitment(n), Nullifier: nullifier, SenderPolicyHash: u.sender(1), Sighash: sighash,
			Secret: secret, DefaultPolicy: u.policies[0].policy, Policy: u.policies[n].policy, N: n, Salt: salt,
		}
		a.Pub.Assign(tedwards.BN254, u.policies[n].priv.PublicKey.Bytes())
		a.Sig.Assign(tedwards.BN254, u.policies[n].sign(t, sighash))
		return a
	}
	f := ecc.BN254.ScalarField()
	if err := test.IsSolved(&EscapeCircuit{}, mk(1, u.nullifier(1), u.secret, u.salt(1)), f); err != nil {
		t.Fatalf("honest witness rejected: %v", err)
	}
	cases := map[string]*EscapeCircuit{
		"nullifier of nonce 2 with commitment of nonce 1": mk(1, u.nullifier(2), u.secret, u.salt(1)),
		"random nullifier":                                 mk(1, randField(), u.secret, u.salt(1)),
		"wrong secret":                                     mk(1, u.nullifier(1), randField(), u.salt(1)),
		"another account's salt":                           mk(1, u.nullifier(1), u.secret, u.salt(2)),
	}
	for name, a := range cases {
		if test.IsSolved(&EscapeCircuit{}, a, f) == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("RESULT circuit rejects %s", name)
		}
	}
}
