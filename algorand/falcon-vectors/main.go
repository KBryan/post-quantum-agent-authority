// Command falcon-vectors makes deterministic Falcon-DET1024 test keys and signatures with the
// library version go-algorand v5.1.2-stable pins. Test tooling only: the seeds are public.
//
//	falcon-vectors            write the vectors as JSON to stdout
//	falcon-vectors --check F  regenerate and compare with file F, and check that mutants fail
//	falcon-vectors sign SEED MSG   (hex) print the public key and the signature, one per line
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/algorand/falcon"
)

const library = "github.com/algorand/falcon v0.2.0"

// Vector is one key and one signature over a 32-byte message.
type Vector struct {
	Seed      string `json:"seed"`
	PublicKey string `json:"publicKey"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

// File is the JSON document.
type File struct {
	Description string   `json:"description"`
	Library     string   `json:"library"`
	SaltVersion int      `json:"saltVersion"`
	Vectors     []Vector `json:"vectors"`
}

func sign(seed, msg []byte) (falcon.PublicKey, falcon.CompressedSignature, error) {
	pk, sk, err := falcon.GenerateKey(seed)
	if err != nil {
		return pk, nil, fmt.Errorf("keygen: %w", err)
	}
	sig, err := sk.SignCompressed(msg)
	if err != nil {
		return pk, nil, fmt.Errorf("sign: %w", err)
	}
	if err := pk.Verify(sig, msg); err != nil {
		return pk, nil, fmt.Errorf("self-check: %w", err)
	}
	return pk, sig, nil
}

func generate() (File, error) {
	f := File{
		Description: "Falcon-DET1024 (deterministic, compressed format; not FIPS 206 FN-DSA). Public test seeds.",
		Library:     library,
		SaltVersion: falcon.CurrentSaltVersion,
	}
	for i := range 5 {
		seed := sha256.Sum256(fmt.Appendf(nil, "pqaa falcon test seed %d", i))
		msg := sha256.Sum256(fmt.Appendf(nil, "pqaa falcon test message %d", i))
		pk, sig, err := sign(seed[:], msg[:])
		if err != nil {
			return File{}, err
		}
		f.Vectors = append(f.Vectors, Vector{
			hex.EncodeToString(seed[:]), hex.EncodeToString(pk[:]),
			hex.EncodeToString(msg[:]), hex.EncodeToString(sig),
		})
	}
	return f, nil
}

func encode(f File) ([]byte, error) {
	out, err := json.MarshalIndent(f, "", "  ")
	return append(out, '\n'), err
}

// checkMutants reports an error if a one-byte change anywhere in the signature still verifies.
func checkMutants(v Vector) error {
	rawPK, err := hex.DecodeString(v.PublicKey)
	if err != nil {
		return err
	}
	if len(rawPK) != falcon.PublicKeySize {
		return fmt.Errorf("public key is %d bytes", len(rawPK))
	}
	pk := falcon.PublicKey(rawPK)
	msg, err := hex.DecodeString(v.Message)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(v.Signature)
	if err != nil {
		return err
	}
	for i := range sig {
		m := bytes.Clone(sig)
		m[i] ^= 1
		if pk.Verify(m, msg) == nil {
			return fmt.Errorf("signature with byte %d changed still verifies", i)
		}
	}
	return nil
}

func run(args []string) error {
	if len(args) == 3 && args[0] == "sign" {
		seed, err := hex.DecodeString(args[1])
		if err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		msg, err := hex.DecodeString(args[2])
		if err != nil {
			return fmt.Errorf("message: %w", err)
		}
		pk, sig, err := sign(seed, msg)
		if err != nil {
			return err
		}
		fmt.Printf("%x\n%x\n", pk[:], []byte(sig))
		return nil
	}
	f, err := generate()
	if err != nil {
		return err
	}
	out, err := encode(f)
	if err != nil {
		return err
	}
	switch {
	case len(args) == 0:
		_, err = os.Stdout.Write(out)
		return err
	case len(args) == 2 && args[0] == "--check":
		want, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		if !bytes.Equal(out, want) {
			return errors.New("regenerated vectors differ from the file")
		}
		for i, v := range f.Vectors {
			if err := checkMutants(v); err != nil {
				return fmt.Errorf("vector %d: %w", i, err)
			}
		}
		fmt.Printf("%d vectors identical; every one-byte signature change is refused\n", len(f.Vectors))
		return nil
	}
	return errors.New("usage: falcon-vectors [--check FILE | sign SEEDHEX MSGHEX]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "falcon-vectors:", err)
		os.Exit(1)
	}
}
