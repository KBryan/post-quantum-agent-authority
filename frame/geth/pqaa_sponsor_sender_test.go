// Runs the plan of frame/sponsor_sender.py against go-ethereum's frame transaction pool and state transition.
// For go-ethereum PR #36447 @ 52f72c8db8fb, which applies the mempool rules of EIPs #12991. Copy this file into
// core/txpool/framepool of that checkout; it uses the package's own test helpers.
//
//	PQAA_DIR=DIR go test ./core/txpool/framepool -run TestPQAASponsorSender -v -count=1
//
// DIR holds plan.json from `prepare-geth`. Writes DIR/geth-sponsor-sender.json.
package framepool

import (
	"encoding/json"
	"errors"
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

type pqaaPlan struct {
	Relay     common.Address `json:"relay"`
	RelayCode hexutil.Bytes  `json:"relay_code"`
	Balance   uint64         `json:"balance"`
	Slots     []common.Hash  `json:"slots"`
	Cases     []struct {
		Label    string           `json:"label"`
		Account  common.Address   `json:"account"`
		Nonce    uint64           `json:"nonce"`
		Code     hexutil.Bytes    `json:"code"`
		Initial  []string         `json:"initial"`
		Sponsors []common.Address `json:"sponsors"`
		Txs      []struct {
			Expect          string         `json:"expect"`
			Repeat          bool           `json:"repeat"`
			Storage         []string       `json:"storage"`
			Sponsor         common.Address `json:"sponsor"`
			SponsorIsSender bool           `json:"sponsor_is_sender"`
			Raw             hexutil.Bytes  `json:"raw"`
		} `json:"txs"`
	} `json:"cases"`
}

type pqaaRow struct {
	Label           string   `json:"label"`
	Step            int      `json:"step"`
	Expect          string   `json:"expect"`
	Got             string   `json:"got"`
	Pool            string   `json:"pool"`
	SponsorIsSender bool     `json:"sponsor_is_sender"`
	PrefixGas       uint64   `json:"prefix_gas"`
	TxGas           uint64   `json:"tx_gas"`
	FrameStatus     []uint64 `json:"frame_status"`
	FrameGas        []uint64 `json:"frame_gas"`
	ExecutionError  string   `json:"execution_error,omitempty"`
	OK              bool     `json:"ok"`
}

func pqaaWord(s string) common.Hash {
	v, ok := new(big.Int).SetString(s, 0)
	if !ok {
		panic("bad word " + s)
	}
	return common.BigToHash(v)
}

func TestPQAASponsorSender(t *testing.T) {
	dir := os.Getenv("PQAA_DIR")
	if dir == "" {
		t.Skip("PQAA_DIR not set")
	}
	blob, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plan pqaaPlan
	if err := json.Unmarshal(blob, &plan); err != nil {
		t.Fatal(err)
	}
	pool, chain, _ := setupFramePool(t, 64, func(s *state.StateDB) {
		s.SetCode(plan.Relay, plan.RelayCode, tracing.CodeChangeUnspecified)
		for _, c := range plan.Cases {
			s.SetCode(c.Account, c.Code, tracing.CodeChangeUnspecified)
			s.SetNonce(c.Account, c.Nonce, tracing.NonceChangeUnspecified)
			for i, v := range c.Initial {
				s.SetState(c.Account, plan.Slots[i], pqaaWord(v))
			}
			for _, sponsor := range c.Sponsors {
				s.SetBalance(sponsor, uint256.NewInt(plan.Balance), tracing.BalanceChangeUnspecified)
			}
		}
	})
	head := chain.CurrentBlock()
	rules := chain.config.Rules(head.Number, true, head.Time)
	var rows []pqaaRow
	for _, c := range plan.Cases {
		statedb, err := chain.StateAt(head.Root, head.Number, head.Time)
		if err != nil {
			t.Fatal(err)
		}
		for i, step := range c.Txs {
			row := pqaaRow{Label: c.Label, Step: i, Expect: step.Expect, SponsorIsSender: step.SponsorIsSender}
			tx := new(types.Transaction)
			if err := tx.UnmarshalBinary(step.Raw); err != nil {
				t.Fatalf("%s: %v", c.Label, err)
			}
			// The pool sees the state before the case. The repeat of a pending transaction says nothing new.
			poolOK := true
			switch {
			case step.Repeat:
				row.Pool = "not asked"
			default:
				prefix, _ := ClassifyPrefix(tx.Frames(), *tx.FrameSender())
				row.PrefixGas = prefix.ExecutionGas
				err := pool.Add([]*types.Transaction{tx}, true)[0]
				row.Pool = "admitted"
				if err != nil {
					row.Pool = err.Error()
				}
				if step.SponsorIsSender {
					poolOK = (err == nil) == (step.Expect != "refused")
				} else {
					poolOK = errors.Is(err, ErrInvalidPrefix)
				}
			}
			// Execution as in a block, on the state the earlier steps left.
			balance := statedb.GetBalance(step.Sponsor).Clone()
			snapshot := statedb.Snapshot()
			author := common.Address{}
			evm := vm.NewEVM(core.NewEVMBlockContext(head, nil, &author), statedb, chain.config, vm.Config{})
			msg, err := core.TransactionToMessage(tx, pool.signer, head.BaseFee)
			var res *core.ExecutionResult
			if err == nil {
				res, err = core.ApplyMessage(evm, msg, nil)
			}
			paid := new(uint256.Int)
			if err != nil {
				statedb.RevertToSnapshot(snapshot)
				row.Got, row.ExecutionError = "refused", err.Error()
			} else {
				row.Got, row.TxGas = "rotated", res.UsedGas
				for j, f := range res.FrameReceipts {
					row.FrameStatus, row.FrameGas = append(row.FrameStatus, f.Status), append(row.FrameGas, f.GasUsed)
					if f.Status != 1 {
						row.Got = "unchanged"
						if j != len(res.FrameReceipts)-1 {
							row.Got = "wrong frame failed"
						}
					}
				}
				if res.FramePayer == nil || *res.FramePayer != step.Sponsor {
					row.Got = "wrong payer"
				}
				price := new(big.Int).Add(head.BaseFee, tx.EffectiveGasTipValue(head.BaseFee))
				paid = uint256.MustFromBig(price.Mul(price, new(big.Int).SetUint64(res.UsedGas)))
				statedb.Finalise(rules)
			}
			row.OK = poolOK && row.Got == step.Expect && statedb.GetBalance(c.Account).IsZero() &&
				new(uint256.Int).Sub(balance, statedb.GetBalance(step.Sponsor)).Eq(paid)
			for j, v := range step.Storage {
				row.OK = row.OK && statedb.GetState(c.Account, plan.Slots[j]) == pqaaWord(v)
			}
			t.Logf("ok=%v %s #%d | %s | pool: %s | prefix %d gas %d %v %s", row.OK, c.Label, i, row.Got, row.Pool, row.PrefixGas, row.TxGas, row.FrameGas, row.ExecutionError)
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
	if err := os.WriteFile(filepath.Join(dir, "geth-sponsor-sender.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
