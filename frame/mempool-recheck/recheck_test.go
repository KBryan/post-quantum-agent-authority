package framepool

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

const (
	ownCode    = "366100305762{N}5B61100060002050600190038061000957506000541561002A57600360006000AA5B60006000FD5B60003560005500"
	sharedCode = "366100505762{N}5B611000600020506001900380610009575060206000600060007300000000000000000000000000000000000AAAAA5AFA506000511561004A57600360006000AA5B60006000FD5B60003560005500"
	helperCode = "366100105760005460005260206000F35B60003560005500"
	touchCode  = "6040356000526000355B60006000602060006000855AF15060010160203581106100095700"
)

var (
	benchDelegate = common.HexToAddress("0xDDDDD")
	benchHelper   = common.HexToAddress("0xAAAAA")
	benchToucher  = common.HexToAddress("0xCCCCC")
	benchCaller   = common.HexToAddress("0xEEEEE")
)

func benchSender(i int) common.Address { return common.BigToAddress(big.NewInt(0x10000000 + int64(i))) }

func benchHex(t *testing.T, code string, loops int) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(code, "{N}", fmt.Sprintf("%06X", loops)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// benchChain serves committed states, as the real chain does.
type benchChain struct {
	config *params.ChainConfig
	db     state.Database
	head   *types.Header
	blocks map[common.Hash]*types.Block
}

func (c *benchChain) Config() *params.ChainConfig                   { return c.config }
func (c *benchChain) CurrentBlock() *types.Header                   { return c.head }
func (c *benchChain) GetBlock(h common.Hash, _ uint64) *types.Block { return c.blocks[h] }
func (c *benchChain) StateAt(root common.Hash, _ *big.Int, _ uint64) (*state.StateDB, error) {
	return state.New(root, c.db)
}

func (c *benchChain) rules() params.Rules { return c.config.Rules(big.NewInt(1), true, 100) }

// next commits a block in which the toucher writes value to slot 0 of addresses [first, first+count). It returns the gas used.
func (c *benchChain) next(t *testing.T, first common.Address, count int, value uint64) uint64 {
	s, err := state.New(c.head.Root, c.db)
	if err != nil {
		t.Fatal(err)
	}
	var used uint64
	h := types.CopyHeader(c.head)
	h.ParentHash, h.Time = c.head.Hash(), c.head.Time+12
	h.Number.Add(h.Number, common.Big1)
	for done := 0; done < count; done += 250 {
		ctx := vm.BlockContext{CanTransfer: core.CanTransfer, Transfer: core.Transfer, GetHash: func(uint64) common.Hash { return common.Hash{} },
			BlockNumber: h.Number, Time: h.Time, Difficulty: new(big.Int), BaseFee: new(big.Int), BlobBaseFee: new(big.Int), GasLimit: h.GasLimit,
			Random: &common.Hash{}, CostPerStateByte: params.CostPerStateByte}
		start := new(big.Int).Add(first.Big(), big.NewInt(int64(done)))
		end := new(big.Int).Add(first.Big(), big.NewInt(int64(min(done+250, count))))
		data := append(common.BigToHash(start).Bytes(), common.BigToHash(end).Bytes()...)
		data = append(data, common.BigToHash(new(big.Int).SetUint64(value)).Bytes()...)
		msg := &core.Message{To: &benchToucher, From: benchCaller, Nonce: s.GetNonce(benchCaller), Value: new(uint256.Int), GasLimit: params.MaxTxGas,
			GasPrice: new(uint256.Int), GasFeeCap: new(uint256.Int), GasTipCap: new(uint256.Int), Data: data}
		evm := vm.NewEVM(ctx, s, c.config, vm.Config{NoBaseFee: true})
		res, err := core.ApplyMessage(evm, msg, core.NewGasPool(params.MaxTxGas))
		if err != nil || res.Err != nil {
			t.Fatal(err, res)
		}
		used += res.UsedGas
	}
	root, err := s.Commit(c.rules(), h.Number.Uint64())
	if err != nil {
		t.Fatal(err)
	}
	check, _ := state.New(root, c.db)
	for i := 0; i < count; i++ {
		a := common.BigToAddress(new(big.Int).Add(first.Big(), big.NewInt(int64(i))))
		if got := check.GetState(a, common.Hash{}).Big().Uint64(); got != value {
			t.Fatalf("%v slot is %d, want %d", a, got, value)
		}
	}
	h.Root = root
	c.head = h
	c.blocks[h.Hash()] = types.NewBlockWithHeader(h)
	return used
}

func benchPool(t *testing.T, code string, n int, limit uint64) (*FramePool, *benchChain, []error) {
	MaxVerifyGas = limit
	config := *params.AllDevChainProtocolChanges
	config.AmsterdamTime = new(uint64)
	c := &benchChain{config: &config, db: state.NewDatabaseForTesting(), blocks: map[common.Hash]*types.Block{}}
	s, _ := state.New(types.EmptyRootHash, c.db)
	one := common.BigToHash(common.Big1)
	loops := int(limit-13_000) / 829
	set := func(a common.Address, code []byte) {
		s.SetCode(a, code, tracing.CodeChangeUnspecified)
		s.SetNonce(a, 0, tracing.NonceChangeUnspecified)
		s.SetBalance(a, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		s.SetState(a, common.Hash{}, one)
	}
	set(benchDelegate, benchHex(t, code, loops))
	set(benchHelper, benchHex(t, helperCode, 0))
	set(benchToucher, benchHex(t, touchCode, 0))
	s.SetBalance(benchCaller, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	for i := range n {
		set(benchSender(i), types.AddressToEIP7702Delegation(benchDelegate))
	}
	root, err := s.Commit(c.rules(), 0)
	if err != nil {
		t.Fatal(err)
	}
	c.head = &types.Header{Root: root, Number: big.NewInt(1), Time: 100, GasLimit: 100_000_000, GasUsed: 50_000_000, BaseFee: big.NewInt(10), Difficulty: new(big.Int)}
	c.blocks[c.head.Hash()] = types.NewBlockWithHeader(c.head)
	pool := New(Config{GlobalSlots: uint64(n), PriceBump: 10}, c, nil)
	if err := pool.Init(1, c.head, txpool.NewReservationTracker().NewHandle(0)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	txs := make([]*types.Transaction, n)
	for i := range n {
		f := verifyFrame(types.ApproveExecutionAndPayment)
		f.GasLimits.Execution = limit
		inner := &types.FrameTx{ChainID: uint256.MustFromBig(config.ChainID), Sender: benchSender(i), Frames: []types.Frame{f},
			Fees: types.Fees{MaxPriorityFeePerGas: uint256.NewInt(2), MaxFee: uint256.NewInt(1e10)}}
		txs[i] = types.NewTx(inner)
	}
	return pool, c, pool.Add(txs, true)
}

func TestRecheckCost(t *testing.T) {
	limits := []uint64{100_000, 300_000, 1_000_000}
	n := 1000
	if v := os.Getenv("SENDERS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	for _, limit := range limits {
		heads := 5
		if limit >= 1_000_000 {
			heads = 3
		}
		pool, c, errs := benchPool(t, ownCode, n, limit)
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, sc := range []struct {
			name  string
			first common.Address
			count int
		}{{"nothing_relevant_changed", benchHelper, 1}, {"own_slot_of_each_sender", benchSender(0), n}} {
			var ms []float64
			var gas uint64
			for k := range heads {
				old := c.head
				gas = c.next(t, sc.first, sc.count, uint64(100+k))
				pool.simulations.Store(0)
				start := time.Now()
				pool.Reset(old, c.head)
				ms = append(ms, float64(time.Since(start).Microseconds())/1000)
				if got := pool.simulations.Load(); got != uint64(n) {
					t.Fatalf("simulated %d of %d", got, n)
				}
				if pend, _ := pool.Stats(); pend != n {
					t.Fatalf("%d of %d still pending", pend, n)
				}
			}
			slices.Sort(ms)
			fmt.Printf("RESULT client=geth cap=%d pending=%d samples=%d change=%s block_gas=%d rechecked=%d reset_ms_min=%.0f median=%.0f max=%.0f\n",
				limit, n, heads, sc.name, gas, n, ms[0], ms[len(ms)/2], ms[len(ms)-1])
		}
		// Clearing the slots must evict all of them, which shows that the recheck reads the new state.
		old := c.head
		c.next(t, benchSender(0), n, 0)
		pool.Reset(old, c.head)
		if pend, _ := pool.Stats(); pend != 0 {
			t.Fatalf("%d still pending after their slots were cleared", pend)
		}
	}
}

func TestRecheckSharedSlotRefused(t *testing.T) {
	_, _, errs := benchPool(t, sharedCode, 3, 100_000)
	for _, err := range errs {
		if err == nil {
			t.Fatal("a VERIFY frame that reads another contract's slot was admitted")
		}
	}
	fmt.Println("RESULT client=geth shared_slot_in_helper=refused:", errs[0])
}
