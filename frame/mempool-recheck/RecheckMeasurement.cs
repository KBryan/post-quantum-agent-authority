#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autofac;
using Nethermind.Config;
using Nethermind.Core;
using Nethermind.Core.Crypto;
using Nethermind.Core.Extensions;
using Nethermind.Core.Specs;
using Nethermind.Core.Test.Blockchain;
using Nethermind.Core.Test.Builders;
using Nethermind.Core.Test.Container;
using Nethermind.Crypto;
using Nethermind.Evm.State;
using Nethermind.Int256;
using Nethermind.Specs;
using Nethermind.Specs.Forks;
using NUnit.Framework;

namespace Nethermind.TxPool.Test;

/// <summary>Real blocks change state that pending frame transactions depend on; counts and times the pool's rechecks.</summary>
[TestFixture, Explicit("measurement"), NonParallelizable]
public class RecheckMeasurement
{
    private const string OwnCode = "366100305762{N}5B61100060002050600190038061000957506000541561002A57600360006000AA5B60006000FD5B60003560005500";
    private const string SharedCode = "366100505762{N}5B611000600020506001900380610009575060206000600060007300000000000000000000000000000000000AAAAA5AFA506000511561004A57600360006000AA5B60006000FD5B60003560005500";
    private const string HelperCode = "366100105760005460005260206000F35B60003560005500";
    private const string TouchCode = "6040356000526000355B60006000602060006000855AF15060010160203581106100095700";
    private static readonly int N = int.Parse(Environment.GetEnvironmentVariable("SENDERS") ?? "1000");

    private static Address At(long value) => new(((UInt256)(ulong)value).ToBigEndian().AsSpan(12));
    private static readonly Address Delegate = At(0xDDDDD), Helper = At(0xAAAAA), Toucher = At(0xCCCCC);
    private const long FirstSender = 0x10000000;

    private static byte[] Code(string hex, ulong loops = 0) => Bytes.FromHexString(hex.Replace("{N}", loops.ToString("X6", CultureInfo.InvariantCulture)));

    private sealed class Chain(TxPoolConfig config) : TestBlockchain
    {
        protected override IEnumerable<IConfig> CreateConfigs() => [.. base.CreateConfigs(), config];
        protected override Task AddBlocksOnStart() => Task.CompletedTask;
        public Task Start(Action<ContainerBuilder> configure) => Build(configure);
    }

    private sealed class Timer(IFrameTxPrefixSimulator inner) : IFrameTxPrefixSimulator
    {
        public long Ticks; public int Ran; public int Undecided;
        public FrameTxSimulationResult Simulate(Transaction tx, bool proofsPreVerified = false, bool local = false, CancellationToken token = default, Func<bool>? preempt = null)
        {
            long start = Stopwatch.GetTimestamp();
            FrameTxSimulationResult result = inner.Simulate(tx, proofsPreVerified, local, token, preempt);
            Ticks += Stopwatch.GetTimestamp() - start;
            if (result.Indeterminate) Undecided++; else Ran++;
            return result;
        }
        public void Reset() { Ticks = 0; Ran = 0; Undecided = 0; }
    }

    private Chain _chain = null!;
    private Timer _timer = null!;
    private ulong _nonce;

    private async Task Start(string delegateCode, ulong cap, int budgetMs)
    {
        TxPoolConfig config = new() { FrameTxMaxVerifyGas = cap, FrameTxSimulationBudgetPerHeadMs = budgetMs, Size = 8192 };
        TestSpecProvider specs = new(Eip8141Prototype.Instance) { AllowTestChainOverride = false };
        _chain = new Chain(config);
        _nonce = 0;
        await _chain.Start(builder =>
        {
            builder.AddSingleton<ISpecProvider>(specs);
            builder.AddDecorator<IFrameTxPrefixSimulator>((_, inner) => _timer = new Timer(inner));
            builder.WithGenesisPostProcessor((block, state, sp) =>
            {
                block.Header.GasLimit = 100_000_000;
                block.Header.BaseFeePerGas = 1.GWei;
                void Set(Address a, byte[] code)
                {
                    state.CreateAccount(a, 10.Ether);
                    state.InsertCode(a, code, sp.GenesisSpec);
                    state.Set(new StorageCell(a, UInt256.Zero), UInt256.One);
                }
                Set(Delegate, Code(delegateCode, (cap - 13_000) / 829));
                Set(Helper, Code(HelperCode));
                Set(Toucher, Code(TouchCode));
                byte[] delegation = [0xef, 0x01, 0x00, .. Delegate.Bytes];
                for (int i = 0; i < N; i++) Set(At(FirstSender + i), delegation);
                state.RecalculateStateRoot();
            });
        });
        await _chain.AddBlock();
    }

    [TearDown]
    public void Stop() => _chain?.Dispose();

    // The fee cap is below the base fee, so that the block producer leaves the transactions pending.
    private AcceptTxResult Submit(int i, ulong cap)
    {
        Transaction tx = new()
        {
            Type = TxType.FrameTx, ChainId = _chain.SpecProvider.ChainId, Nonce = 0, SenderAddress = At(FirstSender + i),
            Frames = [new TxFrame(FrameMode.Verify, FrameFlags.ApproveExecutionAndPayment, target: null, gasLimit: cap, UInt256.Zero, default)],
            GasLimit = cap + 1_000_000, GasPrice = 0, DecodedMaxFeePerGas = 100_000_000,
        };
        tx.Hash = tx.CalculateHash();
        return _chain.TxPool.SubmitTx(tx, TxHandlingOptions.PersistentBroadcast);
    }

    private async Task<(ulong Gas, double WallMs, long Revalidations)> Touch(long first, int count, ulong value)
    {
        List<Transaction> txs = [];
        for (int done = 0; done < count; done += 250)
        {
            byte[] data = [.. ((UInt256)(ulong)(first + done)).ToBigEndian(), .. ((UInt256)(ulong)(first + Math.Min(done + 250, count))).ToBigEndian(), .. ((UInt256)value).ToBigEndian()];
            txs.Add(Build.A.Transaction.WithType(TxType.EIP1559).WithChainId(_chain.SpecProvider.ChainId).WithNonce(_nonce++).WithTo(Toucher).WithData(data)
                .WithGasLimit(16_000_000).WithMaxFeePerGas(20.GWei).WithMaxPriorityFeePerGas(1.GWei)
                .SignedAndResolved(new EthereumEcdsa(_chain.SpecProvider.ChainId), TestItem.PrivateKeyB).TestObject);
        }
        long before = Volatile.Read(ref Metrics.FrameTxRevalidations);
        _timer.Reset();
        long start = Stopwatch.GetTimestamp();
        Block block = await _chain.AddBlock([.. txs]);
        double wall = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        Assert.That(block.Transactions.Length, Is.EqualTo(txs.Count), "the block does not hold exactly the touching transactions");
        for (int i = 0; i < count; i += Math.Max(1, count - 1))
        {
            _chain.StateReader.GetStorage(_chain.BlockTree.Head!.Header, At(first + i), UInt256.Zero, out UInt256 got);
            Assert.That(got, Is.EqualTo((UInt256)value), "the write did not happen");
        }
        return (block.GasUsed, wall, Volatile.Read(ref Metrics.FrameTxRevalidations) - before);
    }

    [TestCase(100_000ul, 0), TestCase(300_000ul, 0), TestCase(1_000_000ul, 0)]
    [TestCase(100_000ul, 1000), TestCase(300_000ul, 1000), TestCase(1_000_000ul, 1000)]
    public async Task Cost(ulong cap, int budgetMs)
    {
        await Start(OwnCode, cap, budgetMs);
        for (int i = 0; i < N; i++) Assert.That(Submit(i, cap), Is.EqualTo(AcceptTxResult.Accepted));
        ulong value = 100;
        int samples = cap >= 1_000_000 ? 3 : 5;
        foreach ((string name, long first, int count) in new[] { ("unrelated_account", 0xAAAAAL, 1), ("own_slot_of_each_sender", FirstSender, N), ("storage_of_shared_delegate", 0xDDDDDL, 1) })
        {
            List<double> ms = []; List<int> ran = []; ulong gas = 0; long reval = 0; int undecided = 0;
            for (int k = 0; k < samples; k++)
            {
                (gas, _, reval) = await Touch(first, count, value++);
                ms.Add(_timer.Ticks * 1000d / Stopwatch.Frequency); ran.Add(_timer.Ran); undecided = _timer.Undecided;
                Assert.That(_chain.TxPool.GetPendingTransactions().Count(t => t.Type == TxType.FrameTx), Is.EqualTo(N));
                // Let transactions carried over from this head settle, so that each sample starts clean.
                for (int s = 0; s < 3; s++) await Touch(0xAAAAA, 1, value++);
            }
            ms.Sort(); ran.Sort();
            Emit($"client=nethermind cap={cap} budget_ms={budgetMs} pending={N} samples={samples} change={name} block_gas={gas} selected={reval} rechecked_min={ran[0]} rechecked_median={ran[samples / 2]} rechecked_max={ran[^1]} not_reached_last={undecided} simulate_ms_min={ms[0]:F0} median={ms[samples / 2]:F0} max={ms[^1]:F0}");
        }
        if (budgetMs == 0)
        {
            await Touch(FirstSender, N, 0);
            Assert.That(_chain.TxPool.GetPendingTransactions().Count(t => t.Type == TxType.FrameTx), Is.Zero, "cleared slots must evict");
        }
    }

    [Test]
    public async Task SharedSlotInHelper()
    {
        await Start(SharedCode, 100_000, 0);
        AcceptTxResult[] results = [.. Enumerable.Range(0, N).Select(i => Submit(i, 100_000))];
        int admitted = results.Count(r => r == AcceptTxResult.Accepted);
        if (admitted == 0) { Emit($"client=nethermind shared_slot_in_helper=refused:{results[0]}"); return; }
        (ulong gas, _, long reval) = await Touch(0xAAAAA, 1, 0);
        int pending = _chain.TxPool.GetPendingTransactions().Count(t => t.Type == TxType.FrameTx);
        AcceptTxResult again = N > 0 ? SubmitFresh() : default;
        Emit($"client=nethermind shared_slot_in_helper=admitted admitted={admitted} block_gas={gas} selected={reval} rechecked={_timer.Ran} still_pending_though_invalid={pending} same_shape_now=\"{again}\"");
    }

    // The first sender again with another limit: a new hash, simulated against the changed slot.
    private AcceptTxResult SubmitFresh() => Submit(0, 99_999);

    private static void Emit(string line)
    {
        TestContext.Out.WriteLine("RESULT " + line);
        File.AppendAllText(Environment.GetEnvironmentVariable("RECHECK_OUT") ?? "/tmp/recheck.txt", "RESULT " + line + Environment.NewLine);
    }
}
