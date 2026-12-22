// Runs the go-ethereum plan of frame/claim_account_r_run.py: PqaaClaimAccountR (its variant PqaaClaimAccountRGeth, with
// LmsClaimVerifierDGeth) against go-ethereum's frame transaction pool and state transition. For go-ethereum PR #36447
// @ 52f72c8db8fb, which applies the mempool rules of EIPs #12991. Copy this file into core/txpool/framepool of that
// checkout; it uses the package's own test helpers.
//
//	PQAA_DIR=DIR go test ./core/txpool/framepool -run TestPQAAClaimAccountR -v -count=1
//
// DIR holds plan.json from `prepare-geth`. Writes DIR/geth.json. The pool is asked about the first transaction of each
// case, on the state before it, and must admit or refuse it as the plan says; every transaction is then executed as in
// a block.
package framepool

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/holiman/uint256"
)

type claimRPlan struct {
	Relay        common.Address `json:"relay"`
	RelayCode    hexutil.Bytes  `json:"relay_code"`
	Recipient    common.Address `json:"recipient"`
	Verifier     common.Address `json:"lms_verifier"`
	VerifierCode hexutil.Bytes  `json:"lms_verifier_code"`
	NoHash       common.Address `json:"nohash_verifier"`
	NoHashCode   hexutil.Bytes  `json:"nohash_verifier_code"`
	Cases        []struct {
		Label    string           `json:"label"`
		Account  common.Address   `json:"account"`
		Nonce    uint64           `json:"nonce"`
		Code     hexutil.Bytes    `json:"code"`
		Balance  *hexutil.Big     `json:"balance"`
		Initial  []string         `json:"initial"`
		Sponsors []common.Address `json:"sponsors"`
		Txs      []struct {
			What   string        `json:"what"`
			Expect string        `json:"expect"`
			Pool   string        `json:"pool"`
			Slots  []string      `json:"slots"`
			Raw    hexutil.Bytes `json:"raw"`
		} `json:"txs"`
	} `json:"cases"`
}

type claimRRow struct {
	Label          string   `json:"label"`
	Step           int      `json:"step"`
	What           string   `json:"what"`
	Expect         string   `json:"expect"`
	Got            string   `json:"got"`
	PoolExpect     string   `json:"pool_expect"`
	Pool           string   `json:"pool"`
	PrefixGas      uint64   `json:"prefix_gas"`
	TxGas          uint64   `json:"tx_gas"`
	FrameGas       []uint64 `json:"frame_gas"`
	ExecutionError string   `json:"execution_error,omitempty"`
	OK             bool     `json:"ok"`
}

func claimRWord(s string) common.Hash {
	v, ok := new(big.Int).SetString(s, 0)
	if !ok {
		panic("bad word " + s)
	}
	return common.BigToHash(v)
}

func TestPQAAClaimAccountR(t *testing.T) {
	dir := os.Getenv("PQAA_DIR")
	if dir == "" {
		t.Skip("PQAA_DIR not set")
	}
	blob, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plan claimRPlan
	if err := json.Unmarshal(blob, &plan); err != nil {
		t.Fatal(err)
	}
	slot := func(i int) common.Hash { return common.BigToHash(big.NewInt(int64(i))) }
	pool, chain, _ := setupFramePool(t, 64, func(s *state.StateDB) {
		s.SetCode(plan.Relay, plan.RelayCode, tracing.CodeChangeUnspecified)
		s.SetCode(plan.Verifier, plan.VerifierCode, tracing.CodeChangeUnspecified)
		s.SetCode(plan.NoHash, plan.NoHashCode, tracing.CodeChangeUnspecified)            // a control: no hash check
		s.SetBalance(plan.Recipient, uint256.NewInt(1), tracing.BalanceChangeUnspecified) // as in the EELS and Nethermind genesis
		for _, c := range plan.Cases {
			s.SetCode(c.Account, c.Code, tracing.CodeChangeUnspecified)
			s.SetNonce(c.Account, c.Nonce, tracing.NonceChangeUnspecified)
			s.SetBalance(c.Account, uint256.MustFromBig((*big.Int)(c.Balance)), tracing.BalanceChangeUnspecified)
			for i, v := range c.Initial {
				s.SetState(c.Account, slot(i), claimRWord(v))
			}
			for _, sponsor := range c.Sponsors {
				s.SetBalance(sponsor, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
			}
		}
	})
	head := chain.CurrentBlock()
	rules := chain.config.Rules(head.Number, true, head.Time)
	var rows []claimRRow
	for _, c := range plan.Cases {
		statedb, err := chain.StateAt(head.Root, head.Number, head.Time)
		if err != nil {
			t.Fatal(err)
		}
		for i, step := range c.Txs {
			row := claimRRow{Label: c.Label, Step: i, What: step.What, Expect: step.Expect, PoolExpect: step.Pool, Pool: "not asked"}
			tx := new(types.Transaction)
			if err := tx.UnmarshalBinary(step.Raw); err != nil {
				t.Fatalf("%s: %v", c.Label, err)
			}
			poolOK := true
			if i == 0 {
				prefix, _ := ClassifyPrefix(tx.Frames(), *tx.FrameSender())
				row.PrefixGas, row.Pool = prefix.ExecutionGas, "admitted"
				err := pool.Add([]*types.Transaction{tx}, true)[0]
				if err != nil {
					row.Pool = err.Error()
				}
				poolOK = (err == nil) == (step.Pool == "admitted")
			}
			snapshot := statedb.Snapshot()
			author := common.Address{}
			evm := vm.NewEVM(core.NewEVMBlockContext(head, nil, &author), statedb, chain.config, vm.Config{})
			msg, err := core.TransactionToMessage(tx, pool.signer, head.BaseFee)
			var res *core.ExecutionResult
			if err == nil {
				res, err = core.ApplyMessage(evm, msg, nil)
			}
			if err != nil {
				statedb.RevertToSnapshot(snapshot)
				row.Got, row.ExecutionError = "refused", err.Error()
			} else {
				row.Got, row.TxGas = "ok", res.UsedGas
				for j, f := range res.FrameReceipts {
					row.FrameGas = append(row.FrameGas, f.GasUsed)
					if f.Status != 1 {
						row.Got = "reverted"
						if j != len(res.FrameReceipts)-1 {
							row.Got = "wrong frame failed"
						}
					}
				}
				statedb.Finalise(rules)
			}
			row.OK = poolOK && row.Got == step.Expect
			for j, v := range step.Slots {
				row.OK = row.OK && statedb.GetState(c.Account, slot(j)) == claimRWord(v)
			}
			t.Logf("ok=%v %s #%d %s | %s | pool: %s | prefix %d gas %d %v %s", row.OK, c.Label, i, step.What, row.Got, row.Pool, row.PrefixGas, row.TxGas, row.FrameGas, row.ExecutionError)
			if !row.OK {
				t.Errorf("%s #%d: not as expected", c.Label, i)
			}
			rows = append(rows, row)
		}
	}
	out, err := json.MarshalIndent(map[string]any{"client": "go-ethereum #36447 @ 52f72c8db8fb", "max_verify_gas": MaxVerifyGas, "transactions": rows}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geth.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
