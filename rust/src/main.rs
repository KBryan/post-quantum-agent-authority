//! `pqaa` command-line interface. Every command prints one JSON object on stdout; errors
//! print `{"error": "..."}` on stderr and exit with status 1 (2 for usage errors).

use pqaa_signer::eip712::{self, parse_u256, parse_uint, Domain, Op};
use pqaa_signer::frame::{FrameTx, RotationContext};
use pqaa_signer::keystore::{KeyStore, KeygenOptions, OpenOptions, Warning, DEFAULT_RESERVED_TAIL};
use pqaa_signer::lms::{self, LmsType, OtsType};
use pqaa_signer::vectors;
use pqaa_signer::vfs::Vfs;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

/// The file system the store runs on: the real one, behind the test-only pause points when
/// the `crash-points` feature is built in.
fn store_fs() -> Arc<dyn Vfs> {
    #[cfg(feature = "crash-points")]
    return Arc::new(pqaa_signer::crash_points::PauseFs::from_env());
    #[cfg(not(feature = "crash-points"))]
    Arc::new(pqaa_signer::vfs::RealFs)
}

/// A test-only pause point (no-op unless the `crash-points` feature is built in).
fn pause_point(_name: &str) {
    #[cfg(feature = "crash-points")]
    pqaa_signer::crash_points::point(_name);
}

const USAGE: &str = "\
usage:
  pqaa keygen  --dir D --witness W [--witness W]... [--lms H10] [--ots W4] [--reserved-tail N]
               [--frame-k K [--frame-n0 N]]   (an EIP-8141 frame-transaction key: K leaves
                                               per nonce from nonce N; no rotation reserve)
               [--frame-k K --frame-n0-at-first-signature]   (n0 not known yet: a key that a
                                               rotation will install; frame-sign --rotated-log
                                               binds it)
               [--recovery]       (a recovery key of PqaaFrameAccountR: signs rotations only,
                                   at leaves >= the account's recovery floor; frame/ROTATION.md)
  pqaa pubkey  --dir D [--witness W]...
  pqaa status  --dir D [--witness W]... [--repair-missing-replica R]... [--retire-replica R]...
               [--retire-destroyed-replica R]...
               [--burn-equivocating-leaves]
  pqaa reserve --dir D [--witness W]... [--for-rotation]
  pqaa sign    --dir D --leaf N --digest 0x<32 bytes> [--witness W]...   (bind, then sign)
  pqaa sync    --dir D --max-used-nonce N [--skip-leaves N] [--witness W]...
               [--repair-missing-replica R]... [--retire-replica R]... [--retire-destroyed-replica R]...
                                     (a sync that burns free or reserved leaves is refused
                                      unless --skip-leaves gives their exact number)
  pqaa frame-hash --tx FILE [--strategy a|b]    (a: EIP-8141 canonical signature hash;
                                                b: fee-agnostic digest, frame/STRATEGY_B.md)
  pqaa frame-sign --dir D (--tx FILE [--strategy a|b] | --nonce N --sig-hash 0x<32 bytes>)
                  [--n0 N | --rotated-log FILE [--rotation-block FILE --finalized-block N]]
                  [--skip-windows N] [--witness W]...
                                     (--rotated-log, with --tx: the Rotated log, or the receipt,
                                      of the rotation that installed this key, from a final block.
                                      The first signature of a --frame-n0-at-first-signature key
                                      binds n0 from it, for good, so it also needs
                                      --finalized-block N, the number of a finalized block, and
                                      then --rotation-block, the chain's block at the log's
                                      height (eth_getBlockByNumber). --n0 N, the account's
                                      storage slot 2, and --rotated-log on a bound key are checked
                                      against the key's n0 before any leaf is used; --n0 never
                                      binds. A nonce that skips whole windows with no used leaf
                                      burns them, and is refused unless --skip-windows gives
                                      their exact number)
  pqaa frame-sign --dir D --recovery-floor F --retiring-key 0x<32 bytes> --tx FILE
                  [--skip-leaves N]
                  [--witness W]...   (a recovery key: F is the account's storage slot 5 and
                                      the retiring key its slot 0; the transaction must be a
                                      rotation. Signs Drec, which has no nonce or fees: the
                                      same rotation at another nonce or fee reuses the leaf.
                                      A floor above the key's next leaf burns the unused
                                      leaves below it, and is refused unless --skip-leaves
                                      gives their exact number)
  pqaa frame-sync --dir D (--account-nonce N [--skip-windows N] |
                                     --recovery-floor F [--skip-leaves N])
                  [--witness W]... [--repair-missing-replica R]...
                                     (--skip-windows, --skip-leaves: as frame-sign, for
                                      what lies before the nonce or floor)
  pqaa frame-rotate-data --dir D [--witness W]...   (the rotate() call installing key D)
  pqaa claim-sign --dir D --tx FILE --state FILE [--rules c1f411a6|1d62dd5e]
                  [--skip-windows N] [--witness W]...
                  (PqaaClaimAccountR's operational key, keygen --frame-k 4, H5 or H10: FILE
                   holds the raw transaction, 0x06..., its LMS proof frame's proof empty;
                   --state is frame/claim_state.py's output for this key. Checks the
                   transaction against the state, raises the proof frame's gas limit to what
                   the leaf's signature needs, and prints the signed transaction. A key made
                   with --frame-n0-at-first-signature binds n0 from the state's final block.
                   A nonce that skips whole windows with no used leaf burns them, and is refused
                   unless --skip-windows gives their exact number.
                   docs/claim-operational-signer.md)
  (--repair-missing-replica R: rewrite replica R from the others if it has no state file,
   e.g. a new witness. A recorded replica is repaired only if a recorded witness that was
   never the primary still has its state file; otherwise the key is refused for good)
  (--retire-replica R: drop R, a replica recorded in the state files but no longer configured,
   e.g. a lost witness. Needs the same surviving witness. R must be reachable and hold this
   key's state file (or its tombstone): it is overwritten with a tombstone and can never be
   used again. An empty directory at R, such as an unmounted disk's mount point, is refused)
  (--retire-destroyed-replica R: as --retire-replica, for a replica whose medium is destroyed.
   Create an empty directory at exactly its recorded path first; it must hold nothing of this
   key. Only if no copy of the medium survives anywhere: if it does, the key forks)
  (--burn-equivocating-leaves: when the replicas bind a leaf to two digests (Equivocation),
   burn that leaf on every replica instead of refusing the key; it is never signed again,
   and the output names it with both digests. Needs the same surviving witness. If both
   digests were signed, that leaf's key was used twice: a recovery key should rotate so the
   account's recovery floor passes it (docs/phase8-g1-g4-design.md))
  (--insecure-no-witness: keygen, and every command that opens a key, refuse a replica set
   with no witness (spec §7.2: a lone replica can be rolled back and sign a used leaf again).
   This flag accepts that risk for one call; it is never stored, and each use warns on stderr)
  pqaa verify  --public-key 0x.. (--digest 0x<32 bytes> | --message 0x..) --signature 0x..
  pqaa keyid   --public-key 0x..
  pqaa vectors --out FILE
  pqaa digest execute --chain-id N --account 0xA --grant-id N --nonce N --target 0xA
                      --value N --data 0x.. --call-gas N --deadline N
  pqaa digest approve --chain-id N --account 0xA --grant-id N --nonce N --domain-separator 0x..
                      --type-hash 0x.. --encoded-data 0x.. --approval-expiry N --deadline N
  pqaa digest grant   --chain-id N --account 0xA --grant-id N --nonce N --delegate-key-id 0x..
                      --scope-root 0x.. --max-value-per-call N --value-budget N --max-uses N
                      --valid-after N --valid-until N --deadline N
  pqaa digest revoke  --chain-id N --account 0xA --grant-id N --nonce N --target-grant-id N --deadline N
  pqaa digest rotate  --chain-id N --account 0xA --grant-id N --nonce N --new-key-id 0x.. --deadline N
  pqaa digest invalidate --chain-id N --account 0xA --grant-id N --nonce N --target-nonces N,N,..
                      --deadline N   (sign with a fresh leaf, never one of the target nonces)
Integers are decimal or 0x-hex. Output hex is 0x-prefixed.";

enum Fail {
    Usage(String),
    Run(String),
}

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Self {
        Fail::Run(e.to_string())
    }
}

fn usage(msg: impl Into<String>) -> Fail {
    Fail::Usage(msg.into())
}

/// `--name value` options (repeatable ones collected in order) and bare `--flag`s.
struct Args {
    opts: Vec<(String, String)>,
    flags: Vec<String>,
}

const FLAGS: &[&str] = &[
    "for-rotation",
    "recovery",
    "insecure-no-witness",
    "burn-equivocating-leaves",
    "frame-n0-at-first-signature",
];
const REPEATABLE: &[&str] =
    &["witness", "repair-missing-replica", "retire-replica", "retire-destroyed-replica"];

impl Args {
    fn parse(raw: &[String], allowed: &[&str]) -> Result<Self, Fail> {
        let mut opts = Vec::new();
        let mut flags = Vec::new();
        let mut it = raw.iter();
        while let Some(a) = it.next() {
            let name =
                a.strip_prefix("--").ok_or_else(|| usage(format!("unexpected argument {a:?}")))?;
            if !allowed.contains(&name) {
                return Err(usage(format!("unknown option --{name}")));
            }
            if FLAGS.contains(&name) {
                flags.push(name.to_string());
                continue;
            }
            let v = it.next().ok_or_else(|| usage(format!("--{name} needs a value")))?;
            if opts.iter().any(|(k, _)| k == name) && !REPEATABLE.contains(&name) {
                return Err(usage(format!("--{name} given twice")));
            }
            opts.push((name.to_string(), v.clone()));
        }
        Ok(Self { opts, flags })
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.opts.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn req(&self, name: &str) -> Result<&str, Fail> {
        self.get(name).ok_or_else(|| usage(format!("missing --{name}")))
    }
    fn all(&self, name: &str) -> Vec<PathBuf> {
        self.opts.iter().filter(|(k, _)| k == name).map(|(_, v)| PathBuf::from(v)).collect()
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
    fn hex(&self, name: &str) -> Result<Vec<u8>, Fail> {
        let v = self.req(name)?;
        let h = v
            .strip_prefix("0x")
            .ok_or_else(|| usage(format!("--{name} must be 0x-prefixed hex")))?;
        hex::decode(h).map_err(|e| usage(format!("--{name}: {e}")))
    }
    fn hex_n<const N: usize>(&self, name: &str) -> Result<[u8; N], Fail> {
        let b = self.hex(name)?;
        let len = b.len();
        b.try_into().map_err(|_| usage(format!("--{name} must be {N} bytes, got {len}")))
    }
    fn u256(&self, name: &str) -> Result<eip712::U256, Fail> {
        parse_u256(self.req(name)?).map_err(|e| usage(format!("--{name}: {e}")))
    }
    fn uint(&self, name: &str, bits: u32) -> Result<u64, Fail> {
        parse_uint(self.req(name)?, bits).map_err(|e| usage(format!("--{name}: {e}")))
    }
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn with_warnings(mut v: Value, ks: &KeyStore) -> Value {
    let w: Vec<String> = ks.take_warnings().iter().map(Warning::to_string).collect();
    if !w.is_empty() {
        v["warnings"] = json!(w);
    }
    v
}

thread_local! {
    /// Warnings of a store whose command failed before it could print them.
    static UNPRINTED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// An open store. Whatever warnings it still holds when it is dropped, because the command
/// failed, are printed with the error (review finding R15).
struct Opened(KeyStore);

impl std::ops::Deref for Opened {
    type Target = KeyStore;
    fn deref(&self) -> &KeyStore {
        &self.0
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let w = self.0.take_warnings();
        UNPRINTED.with(|u| u.borrow_mut().extend(w.iter().map(Warning::to_string)));
    }
}

fn open(a: &Args) -> Result<Opened, Fail> {
    let opts = OpenOptions {
        repair_missing_replicas: a.all("repair-missing-replica"),
        retire_replicas: a.all("retire-replica"),
        retire_destroyed_replicas: a.all("retire-destroyed-replica"),
        insecure_no_witness: a.flag("insecure-no-witness"),
        burn_equivocating_leaves: a.flag("burn-equivocating-leaves"),
    };
    let ks =
        KeyStore::open_with(store_fs(), &PathBuf::from(a.req("dir")?), &a.all("witness"), &opts)?;
    warn_if_insecure(&ks);
    Ok(Opened(ks))
}

/// The store runs on its primary alone (only possible with --insecure-no-witness): say so on
/// stderr, every time.
fn warn_if_insecure(ks: &KeyStore) {
    if ks.insecure_no_witness() {
        eprintln!(
            "{}",
            json!({"warning": "INSECURE: --insecure-no-witness: this key has no witness replica. \
                A rollback of its only replica (snapshot, backup restore, VM clone) can make it \
                sign a used leaf again, which enables forgery (spec §7.2)"})
        );
    }
}

fn key_info(ks: &KeyStore) -> Value {
    let pk = ks.lms_public_key();
    let mut v = json!({
        "publicKey": hx(ks.public_key()),
        "keyId": hx(&ks.key_id()),
        "h": pk.lms.height(),
        "w": pk.ots.w(),
        "lmsType": pk.lms.name(),
        "otsType": pk.ots.name(),
        "signatureLength": lms::hss1_sig_len(pk.lms, pk.ots),
        // What the owner types on the recovery device of a PqaaClaimAccountR to install this tree
        "fingerprint": pqaa_signer::claim_recovery::Tree::from_public_key(ks.public_key())
            .and_then(|t| t.fingerprint())
            .ok(),
    });
    if let Some(fp) = ks.frame_params() {
        // A first-signature key's n0 is null until its first signature binds it (G4).
        let n0 = ks.frame_start_nonce().ok().flatten();
        v["frame"] = json!({"keysPerNonce": fp.keys_per_nonce, "startNonce": n0,
                            "windowBy": fp.window_by});
        if fp.n0_at_first_signature {
            v["frame"]["n0AtFirstSignature"] = json!(true);
        }
    }
    v
}

/// The digest a frame account verifies: `a` = canonical signature hash, `b` = fee-agnostic.
fn frame_digest(a: &Args, tx: &FrameTx) -> Result<([u8; 32], &'static str), Fail> {
    match a.get("strategy").unwrap_or("a") {
        "a" => Ok((tx.sig_hash().map_err(|e| usage(e.to_string()))?, "a")),
        "b" => Ok((tx.fee_agnostic_digest().map_err(|e| usage(e.to_string()))?, "b")),
        _ => Err(usage("--strategy must be a or b")),
    }
}

fn read_tx(a: &Args) -> Result<FrameTx, Fail> {
    let path = a.req("tx")?;
    let s = std::fs::read_to_string(path).map_err(|e| Fail::Run(format!("reading {path}: {e}")))?;
    FrameTx::from_json(&s).map_err(usage)
}

fn read_json(option: &str, path: &str) -> Result<Value, Fail> {
    let text =
        std::fs::read_to_string(path).map_err(|e| Fail::Run(format!("--{option} {path}: {e}")))?;
    serde_json::from_str(&text).map_err(|e| Fail::Run(format!("--{option} {path}: {e}")))
}

fn run(argv: &[String]) -> Result<Value, Fail> {
    let cmd = argv.first().map(String::as_str).ok_or_else(|| usage("missing command"))?;
    let rest = &argv[1..];
    match cmd {
        "keygen" => {
            let a = Args::parse(
                rest,
                &[
                    "dir",
                    "lms",
                    "ots",
                    "witness",
                    "reserved-tail",
                    "frame-k",
                    "frame-n0",
                    "frame-n0-at-first-signature",
                    "recovery",
                    "insecure-no-witness",
                ],
            )?;
            let lms = LmsType::parse(a.get("lms").unwrap_or("H10"))
                .ok_or_else(|| usage("--lms must be one of H5, H10, H15, H20, H25"))?;
            let ots = OtsType::parse(a.get("ots").unwrap_or("W4"))
                .ok_or_else(|| usage("--ots must be one of W1, W2, W4, W8"))?;
            if a.flag("recovery") && (a.get("frame-k").is_some() || a.get("frame-n0").is_some()) {
                return Err(usage(
                    "--recovery makes a recovery key; it takes no --frame-k or --frame-n0",
                ));
            }
            let later = a.flag("frame-n0-at-first-signature");
            if later && (a.get("frame-n0").is_some() || a.get("frame-k").is_none()) {
                return Err(usage(
                    "--frame-n0-at-first-signature needs --frame-k and takes no --frame-n0",
                ));
            }
            let mut o = match a.get("frame-k") {
                None if a.flag("recovery") => KeygenOptions::recovery(lms, ots),
                Some(_) if later => KeygenOptions::frame_n0_at_first_signature(
                    lms,
                    ots,
                    a.uint("frame-k", 32)? as u32,
                ),
                Some(_) => {
                    let n0 = if a.get("frame-n0").is_some() { a.uint("frame-n0", 64)? } else { 0 };
                    KeygenOptions::frame(lms, ots, a.uint("frame-k", 32)? as u32, n0)
                }
                None if a.get("frame-n0").is_some() => {
                    return Err(usage("--frame-n0 needs --frame-k"));
                }
                None => KeygenOptions::new(lms, ots),
            };
            o.witnesses = a.all("witness");
            o.insecure_no_witness = a.flag("insecure-no-witness");
            if a.get("reserved-tail").is_some() {
                o.reserved_tail = a.uint("reserved-tail", 32)? as u32;
            } else if o.frame.is_none() {
                o.reserved_tail = DEFAULT_RESERVED_TAIL;
            }
            let start = std::time::Instant::now();
            let ks = KeyStore::create_dir(&PathBuf::from(a.req("dir")?), &o)?;
            warn_if_insecure(&ks);
            let mut v = key_info(&ks);
            v["reservedTail"] = json!(o.reserved_tail);
            v["replicas"] = json!(ks.replicas());
            v["keygenMs"] = json!(start.elapsed().as_millis() as u64);
            Ok(with_warnings(v, &ks))
        }
        "pubkey" => {
            let a = Args::parse(rest, &["dir", "witness", "insecure-no-witness"])?;
            let ks = open(&a)?;
            Ok(with_warnings(key_info(&ks), &ks))
        }
        "status" => {
            let a = Args::parse(
                rest,
                &[
                    "dir",
                    "witness",
                    "repair-missing-replica",
                    "retire-replica",
                    "retire-destroyed-replica",
                    "insecure-no-witness",
                    "burn-equivocating-leaves",
                ],
            )?;
            let ks = open(&a)?;
            let s = ks.status()?;
            let replicas: Vec<Value> = ks
                .replica_states()?
                .into_iter()
                .map(|(p, st)| json!({"path": p, "next": st.map(|s| s.next)}))
                .collect();
            let mut v = json!({
                "keyId": hx(&ks.key_id()),
                "next": s.next,
                "capacity": s.capacity,
                "reservedTail": s.reserved_tail,
                "remaining": s.capacity.saturating_sub(s.reserved_tail).saturating_sub(s.next),
                "reserved": s.reserved,
                "bound": s.bound,
                "burnt": s.burnt,
                "replicas": replicas,
                "insecure_no_witness": ks.insecure_no_witness(),
            });
            let seen: Vec<Value> = ks
                .burnt_leaf_digests()?
                .into_iter()
                .map(|l| serde_json::from_str(&l).unwrap_or(Value::String(l)))
                .collect();
            if !seen.is_empty() {
                v["burntLeafDigests"] = json!(seen);
            }
            Ok(with_warnings(v, &ks))
        }
        "reserve" => {
            let a = Args::parse(rest, &["dir", "witness", "for-rotation", "insecure-no-witness"])?;
            let ks = open(&a)?;
            let leaf =
                if a.flag("for-rotation") { ks.reserve_for_rotation()? } else { ks.reserve()? };
            Ok(with_warnings(json!({"leaf": leaf}), &ks))
        }
        "sign" => {
            let a =
                Args::parse(rest, &["dir", "witness", "leaf", "digest", "insecure-no-witness"])?;
            let leaf = a.uint("leaf", 32)? as u32;
            let digest = a.hex_n::<32>("digest")?;
            let ks = open(&a)?;
            let sig = ks.bind_and_sign(leaf, &digest)?;
            pause_point("generated");
            Ok(with_warnings(json!({"leaf": leaf, "signature": hx(&sig)}), &ks))
        }
        "sync" => {
            let a = Args::parse(
                rest,
                &[
                    "dir",
                    "witness",
                    "max-used-nonce",
                    "skip-leaves",
                    "repair-missing-replica",
                    "retire-replica",
                    "retire-destroyed-replica",
                    "insecure-no-witness",
                ],
            )?;
            let n = a.uint("max-used-nonce", 32)? as u32;
            let skip_leaves = skip(&a, "skip-leaves")?;
            let ks = open(&a)?;
            let burnt = ks.sync_with_chain(n, skip_leaves)?;
            let next = ks.status()?.next;
            Ok(with_warnings(json!({"next": next, "burnt": burnt}), &ks))
        }
        "frame-hash" => {
            let a = Args::parse(rest, &["tx", "strategy"])?;
            let tx = read_tx(&a)?;
            let (d, strategy) = frame_digest(&a, &tx)?;
            Ok(json!({"sigHash": hx(&d), "strategy": strategy}))
        }
        "frame-sign" => {
            let a = Args::parse(
                rest,
                &[
                    "dir",
                    "witness",
                    "tx",
                    "nonce",
                    "n0",
                    "rotated-log",
                    "rotation-block",
                    "finalized-block",
                    "sig-hash",
                    "strategy",
                    "recovery-floor",
                    "retiring-key",
                    "skip-windows",
                    "skip-leaves",
                    "insecure-no-witness",
                ],
            )?;
            if a.get("recovery-floor").is_some() {
                return recovery_sign(&a);
            }
            if a.get("retiring-key").is_some() {
                return Err(usage("--retiring-key applies to --recovery-floor"));
            }
            if a.get("skip-leaves").is_some() {
                return Err(usage("--skip-leaves applies to --recovery-floor; use --skip-windows"));
            }
            if a.get("n0").is_some() && a.get("rotated-log").is_some() {
                return Err(usage("give --n0 or --rotated-log, not both"));
            }
            if a.get("rotated-log").is_some() && a.get("tx").is_none() {
                return Err(usage(
                    "--rotated-log needs --tx: the log's account is checked against its sender",
                ));
            }
            let finality =
                match (a.get("rotation-block"), a.get("finalized-block")) {
                    (None, None) => None,
                    (Some(f), Some(_)) if a.get("rotated-log").is_some() => {
                        Some((f, a.uint("finalized-block", 64)?))
                    }
                    _ => return Err(usage(
                        "--rotation-block and --finalized-block go together, with --rotated-log",
                    )),
                };
            let skip_windows = skip(&a, "skip-windows")?;
            let mut sender = None;
            let (nonce, digest, committed) = match (a.get("tx"), a.get("sig-hash")) {
                (Some(_), None) => {
                    if a.get("nonce").is_some() {
                        return Err(usage("--nonce comes from the transaction with --tx"));
                    }
                    let tx = read_tx(&a)?;
                    if tx.has_recovery_verify_data() {
                        // R and RB send it to the recovery path: an operational signature can
                        // never verify there (review finding R7).
                        return Err(Fail::Run(
                            "a VERIFY frame on the sender carries RECOVERY_TAG data: that is a \
                             recovery rotation; sign it with the recovery key (--recovery-floor)"
                                .into(),
                        ));
                    }
                    let lens: Vec<usize> = tx
                        .signatures
                        .iter()
                        .filter_map(|s| match s.signature {
                            pqaa_signer::frame::SignatureBytes::Elided { length } => Some(length),
                            _ => None,
                        })
                        .collect();
                    let (d, strategy) = frame_digest(&a, &tx)?;
                    if strategy == "b" {
                        // The account requires maxFee <= cap (its VERIFY data); a transaction
                        // that fails it would only burn the leaf.
                        let cap = tx.fee_cap().ok_or_else(|| {
                            Fail::Run(
                                "strategy b: the VERIFY frame's data must be the 32-byte fee cap"
                                    .into(),
                            )
                        })?;
                        if tx.max_fee > cap {
                            return Err(Fail::Run(
                                "strategy b: maxFee is above the fee cap".into(),
                            ));
                        }
                    }
                    sender = Some(tx.sender);
                    (tx.nonce, d, Some(lens))
                }
                (None, Some(_)) => {
                    if a.get("strategy").is_some() {
                        return Err(usage(
                            "--strategy applies to --tx; --sig-hash is signed as given",
                        ));
                    }
                    (a.uint("nonce", 64)?, a.hex_n::<32>("sig-hash")?, None)
                }
                _ => return Err(usage("give --tx FILE, or --nonce N and --sig-hash")),
            };
            let ks = open(&a)?;
            if let Some(lens) = committed {
                // The transaction must commit to this key's signature length, or the
                // account's exact-length check rejects it: refuse before using a leaf.
                let pk = ks.lms_public_key();
                let want = lms::hss1_sig_len(pk.lms, pk.ots);
                if !lens.contains(&want) {
                    return Err(Fail::Run(format!(
                        "no empty-msg signature entry commits to this key's length {want} \
                         (entries: {lens:?})"
                    )));
                }
            }
            // R3 (docs/phase8-r3-design.md, option A): an unbound key's n0 comes from the
            // Rotated log that installed it, never from a bare number. On a bound key, --n0 and
            // --rotated-log are checks.
            let unbound = matches!(ks.frame_params(), Some(fp) if fp.n0_at_first_signature)
                && ks.frame_start_nonce()?.is_none();
            let n0 = match (a.get("n0"), a.get("rotated-log"), sender) {
                (Some(_), _, _) if unbound => {
                    return Err(Fail::Run(
                        "this key's n0 is not bound yet, and --n0 does not bind it: give \
                         --rotated-log FILE, the Rotated log (or the receipt) of the rotation \
                         that installed this key, once it is final"
                            .into(),
                    ))
                }
                (Some(_), _, _) => Some(a.uint("n0", 64)?),
                (None, Some(path), Some(sender)) => {
                    let v = read_json("rotated-log", path)?;
                    let log = pqaa_signer::frame::rotated_n0(&v, &sender, &ks.lms_public_key())
                        .map_err(|e| Fail::Run(format!("--rotated-log: {e}")))?;
                    // R14: n0 is bound for good, so only from a log in a final block.
                    match finality {
                        Some((file, finalized)) => log
                            .check_final(&read_json("rotation-block", file)?, finalized)
                            .map_err(Fail::Run)?,
                        None if unbound => {
                            return Err(Fail::Run(
                                "this log would bind the key's n0 for good: also give \
                                 --finalized-block N, the number of a finalized block, and \
                                 --rotation-block FILE, the block the chain then has at the \
                                 log's height (eth_getBlockByNumber)"
                                    .into(),
                            ))
                        }
                        None => {}
                    }
                    Some(log.n0)
                }
                _ => None,
            };
            let (leaf, sig, reused) = ks.frame_sign_with_n0(nonce, n0, skip_windows, &digest)?;
            pause_point("generated");
            Ok(with_warnings(
                json!({"nonce": nonce, "n0": ks.frame_start_nonce()?, "sigHash": hx(&digest),
                       "leaf": leaf, "reused": reused, "signature": hx(&sig)}),
                &ks,
            ))
        }
        "claim-sign" => claim_sign(rest),
        "frame-sync" => {
            let a = Args::parse(
                rest,
                &[
                    "dir",
                    "witness",
                    "account-nonce",
                    "recovery-floor",
                    "skip-windows",
                    "skip-leaves",
                    "repair-missing-replica",
                    "insecure-no-witness",
                ],
            )?;
            let by_nonce = match (a.get("account-nonce"), a.get("recovery-floor")) {
                (Some(_), None) => Some(a.uint("account-nonce", 64)?),
                (None, Some(_)) => None,
                _ => return Err(usage("give exactly one of --account-nonce or --recovery-floor")),
            };
            if by_nonce.is_none() && a.get("skip-windows").is_some() {
                return Err(usage("--recovery-floor takes no --skip-windows; use --skip-leaves"));
            }
            if by_nonce.is_some() && a.get("skip-leaves").is_some() {
                return Err(usage("--skip-leaves applies to --recovery-floor; use --skip-windows"));
            }
            let skip_windows = skip(&a, "skip-windows")?;
            let skip_leaves = skip(&a, "skip-leaves")?;
            let ks = open(&a)?;
            let burnt = match by_nonce {
                Some(n) => ks.frame_sync(n, skip_windows)?,
                None => ks.recovery_sync(a.uint("recovery-floor", 32)? as u32, skip_leaves)?,
            };
            let next = ks.status()?.next;
            Ok(with_warnings(json!({"next": next, "burnt": burnt}), &ks))
        }
        "frame-rotate-data" => {
            let a = Args::parse(rest, &["dir", "witness", "insecure-no-witness"])?;
            let ks = open(&a)?;
            let pk = ks.lms_public_key();
            let fp = ks.frame_params();
            if fp.is_none_or(|f| f.window_by != pqaa_signer::frame::WindowBy::Nonce) {
                return Err(Fail::Run(
                    "the key to install must be an operational frame key (keygen --frame-k)".into(),
                ));
            }
            let later = fp.is_some_and(|f| f.n0_at_first_signature);
            let n0 = ks.frame_start_nonce()?;
            // R17: rotate sets the account's n0 to the rotation's nonce + 1.
            if !later && n0 == Some(0) {
                return Err(Fail::Run(
                    "this key's n0 was fixed at 0 by keygen, and a rotation sets the account's n0 \
                     to at least 1: the account could never accept its signatures. Generate the \
                     key with --frame-n0-at-first-signature"
                        .into(),
                ));
            }
            let mut v = with_warnings(
                json!({"data": hx(&pqaa_signer::frame::rotate_data(&pk)),
                       "startNonce": n0, "n0AtFirstSignature": later}),
                &ks,
            );
            if let (false, Some(n0)) = (later, n0) {
                let w = format!(
                    "FixedStartNonce: n0 was fixed at {n0} by keygen: this key works only if the \
                     rotation lands at nonce {}; --frame-n0-at-first-signature has no such limit",
                    n0 - 1
                );
                match v["warnings"].as_array_mut() {
                    Some(a) => a.push(json!(w)),
                    None => v["warnings"] = json!([w]),
                }
            }
            Ok(v)
        }
        "verify" => {
            let a = Args::parse(rest, &["public-key", "digest", "message", "signature"])?;
            let pk = a.hex("public-key")?;
            let msg = match (a.get("digest"), a.get("message")) {
                (Some(_), None) => a.hex_n::<32>("digest")?.to_vec(),
                (None, Some(_)) => a.hex("message")?,
                _ => return Err(usage("give exactly one of --digest or --message")),
            };
            let sig = a.hex("signature")?;
            Ok(match lms::hss_verify(&pk, &msg, &sig) {
                Ok(v) => {
                    json!({"valid": true, "index": v.index_decimal(), "levels": v.levels.len()})
                }
                Err(e) => json!({"valid": false, "error": e.to_string()}),
            })
        }
        "keyid" => {
            let a = Args::parse(rest, &["public-key"])?;
            Ok(json!({"keyId": hx(&eip712::key_id(&a.hex("public-key")?))}))
        }
        "vectors" => {
            let a = Args::parse(rest, &["out"])?;
            let out = PathBuf::from(a.req("out")?);
            let v = vectors::generate();
            let mut text = serde_json::to_string_pretty(&v)?;
            text.push('\n');
            std::fs::write(&out, text)
                .map_err(|e| Fail::Run(format!("writing {}: {e}", out.display())))?;
            Ok(json!({
                "out": out,
                "lms": v["lms"].as_array().map_or(0, Vec::len),
                "negative": v["negative"].as_array().map_or(0, Vec::len),
            }))
        }
        "digest" => digest(rest),
        "help" | "--help" | "-h" => Ok(json!({"usage": USAGE})),
        other => Err(usage(format!("unknown command {other:?}"))),
    }
}

/// `--skip-windows N` or `--skip-leaves N`, 0 if not given.
fn skip(a: &Args, name: &str) -> Result<u32, Fail> {
    Ok(if a.get(name).is_some() { a.uint(name, 32)? as u32 } else { 0 })
}

/// `claim-sign`: PqaaClaimAccountR's operational signer (docs/claim-operational-signer.md).
fn claim_sign(rest: &[String]) -> Result<Value, Fail> {
    use pqaa_signer::claim_operational::{sign_operational, OpRequest};
    use pqaa_signer::claim_tx::{ClaimTx, Rules};
    let a = Args::parse(
        rest,
        &["dir", "witness", "tx", "state", "rules", "skip-windows", "insecure-no-witness"],
    )?;
    let rules = Rules::parse(a.get("rules").unwrap_or("c1f411a6"))
        .ok_or_else(|| usage("--rules must be c1f411a6 or 1d62dd5e"))?;
    let skip_windows = skip(&a, "skip-windows")?;
    let path = a.req("tx")?;
    let text = std::fs::read_to_string(path).map_err(|e| Fail::Run(format!("--tx {path}: {e}")))?;
    let text = text.trim();
    let raw = hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|e| usage(format!("--tx {path}: not hex: {e}")))?;
    let tx = ClaimTx::decode(&raw).map_err(|e| Fail::Run(format!("--tx {path}: {e}")))?;
    let state = serde_json::from_value(read_json("state", a.req("state")?)?)
        .map_err(|e| Fail::Run(format!("--state: {e}")))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| Fail::Run(e.to_string()))?
        .as_secs();
    let ks = open(&a)?;
    let s = sign_operational(&ks, &OpRequest { tx: &tx, state: &state, rules, now, skip_windows })
        .map_err(Fail::Run)?;
    pause_point("generated");
    Ok(with_warnings(
        json!({"raw": hx(&s.tx.encode()), "txHash": hx(&s.sig_hash[..32]),
               "sigHash": hx(&s.sig_hash), "rules": rules.name(), "nonce": s.tx.nonce,
               "n0": s.n0, "window": s.window, "leaf": s.leaf, "reused": s.reused,
               "proofFrame": s.frame, "proofLimit": {"given": s.given_limit,
               "signed": s.limit, "needed": s.need}}),
        &ks,
    ))
}

/// `frame-sign --recovery-floor F --retiring-key K --tx FILE`: a recovery key signs a
/// rotation's `Drec` (G5 option 3) at a leaf >= F, the account's recovery floor (storage
/// slot 5); K is the account's slot 0, the operational key the rotation retires. `Drec` has
/// no nonce or fees, so the same rotation re-sent at another nonce or fee is the same digest
/// and the store returns the leaf it already bound (`reused`). There is no `--sig-hash` form:
/// a raw hash cannot be checked against the rotation's shape, its cap or its entries.
fn recovery_sign(a: &Args) -> Result<Value, Fail> {
    if a.get("strategy").is_some()
        || a.get("nonce").is_some()
        || a.get("sig-hash").is_some()
        || a.get("n0").is_some()
        || a.get("rotated-log").is_some()
        || a.get("rotation-block").is_some()
        || a.get("finalized-block").is_some()
        || a.get("skip-windows").is_some()
    {
        return Err(usage(
            "--recovery-floor signs the rotation's Drec from --tx; no --strategy, --nonce, \
             --sig-hash, --n0, --rotated-log, --rotation-block, --finalized-block or --skip-windows",
        ));
    }
    let floor = a.uint("recovery-floor", 32)? as u32;
    let skip_leaves = skip(a, "skip-leaves")?;
    let retiring = a.hex_n::<32>("retiring-key")?;
    let tx = read_tx(a)?;
    let ks = open(a)?;
    let pk = ks.lms_public_key();
    let ctx = RotationContext { retiring_key: retiring, recovery_floor: floor, recovery_id: pk.id };
    // Everything the account would refuse that the signer can see, before any leaf is used.
    tx.check_rotation(&ctx)
        .map_err(|e| Fail::Run(format!("not a rotation the account accepts: {e}")))?;
    let lens: Vec<usize> = tx
        .signatures
        .iter()
        .filter_map(|s| match s.signature {
            pqaa_signer::frame::SignatureBytes::Elided { length } => Some(length),
            _ => None,
        })
        .collect();
    let digest = tx.recovery_digest(&retiring).map_err(|e| usage(e.to_string()))?;
    let want = lms::hss1_sig_len(pk.lms, pk.ots);
    if !lens.contains(&want) {
        return Err(Fail::Run(format!(
            "no empty-msg signature entry commits to this key's length {want} (entries: {lens:?})"
        )));
    }
    // Frame 0's gas (R20) depends on the signature, so it is checked once the leaf is known and
    // before it is bound.
    let (leaf, sig, reused) =
        ks.recovery_sign_checked(floor, skip_leaves, &digest, |leaf, hashes| {
            tx.check_recovery_verify_gas(pk.lms, pk.ots, leaf, hashes)
        })?;
    pause_point("generated");
    // Review finding R12: what the signature authorises, all committed by Drec and read from
    // the transaction check_rotation accepted (frame 0 is RECOVERY_TAG || cap, the last frame
    // rotate(key, root), a frame between them the sponsor's).
    let (first, last) = (&tx.frames[0], &tx.frames[tx.frames.len() - 1]);
    let sponsor = (tx.frames.len() == 3).then(|| tx.frames[1].target.map(|t| hx(&t))).flatten();
    Ok(with_warnings(
        json!({"recoveryFloor": floor, "retiringKey": hx(&retiring), "nonce": tx.nonce,
               "chainId": tx.chain_id, "sender": hx(&tx.sender), "cap": hx(&first.data[32..64]),
               "newKey": hx(&last.data[4..36]), "newRoot": hx(&last.data[36..68]),
               "sponsor": sponsor,
               "recoveryDigest": hx(&digest), "leaf": leaf, "reused": reused,
               "signature": hx(&sig)}),
        &ks,
    ))
}

fn digest(argv: &[String]) -> Result<Value, Fail> {
    let op = argv.first().map(String::as_str).ok_or_else(|| usage("missing digest operation"))?;
    let common = ["chain-id", "account", "grant-id", "nonce", "deadline"];
    let extra: &[&str] = match op {
        "execute" => &["target", "value", "data", "call-gas"],
        "approve" | "approve-typed" => {
            &["domain-separator", "type-hash", "encoded-data", "approval-expiry"]
        }
        "grant" => &[
            "delegate-key-id",
            "scope-root",
            "max-value-per-call",
            "value-budget",
            "max-uses",
            "valid-after",
            "valid-until",
        ],
        "revoke" => &["target-grant-id"],
        "rotate" => &["new-key-id"],
        "invalidate" => &["target-nonces"],
        other => return Err(usage(format!("unknown digest operation {other:?}"))),
    };
    let allowed: Vec<&str> = common.iter().chain(extra).copied().collect();
    let a = Args::parse(&argv[1..], &allowed)?;
    let domain = Domain { chain_id: a.u256("chain-id")?, verifying_contract: a.hex_n("account")? };
    let (grant_id, nonce, deadline) =
        (a.u256("grant-id")?, a.u256("nonce")?, a.uint("deadline", 64)?);
    let op = match op {
        "execute" => Op::Execute {
            grant_id,
            nonce,
            target: a.hex_n("target")?,
            value: a.u256("value")?,
            data: a.hex("data")?,
            call_gas: a.u256("call-gas")?,
            deadline,
        },
        "grant" => Op::Grant {
            grant_id,
            nonce,
            delegate_key_id: a.hex_n("delegate-key-id")?,
            scope_root: a.hex_n("scope-root")?,
            max_value_per_call: a.u256("max-value-per-call")?,
            value_budget: a.u256("value-budget")?,
            max_uses: a.uint("max-uses", 32)? as u32,
            valid_after: a.uint("valid-after", 64)?,
            valid_until: a.uint("valid-until", 64)?,
            deadline,
        },
        "revoke" => {
            Op::Revoke { grant_id, nonce, target_grant_id: a.u256("target-grant-id")?, deadline }
        }
        "rotate" => Op::Rotate { grant_id, nonce, new_key_id: a.hex_n("new-key-id")?, deadline },
        "invalidate" => {
            let list = a.req("target-nonces")?;
            let target_nonces = list
                .split(',')
                .map(|n| parse_u256(n.trim()).map_err(|e| usage(format!("--target-nonces: {e}"))))
                .collect::<Result<Vec<_>, _>>()?;
            Op::Invalidate { grant_id, nonce, target_nonces, deadline }
        }
        _ => Op::ApproveTyped {
            grant_id,
            nonce,
            domain_separator: a.hex_n("domain-separator")?,
            type_hash: a.hex_n("type-hash")?,
            encoded_data: a.hex("encoded-data")?,
            approval_expiry: a.uint("approval-expiry", 64)?,
            deadline,
        },
    };
    let mut v = json!({
        "type": op.type_string(),
        "primaryTypeHash": hx(&op.type_hash()),
        "domainSeparator": hx(&domain.separator()),
        "structHash": hx(&op.struct_hash()),
        "digest": hx(&op.digest(&domain)),
    });
    if let Op::ApproveTyped { domain_separator, type_hash, encoded_data, .. } = &op {
        v["approvalDigest"] =
            json!(hx(&eip712::approval_digest(domain_separator, type_hash, encoded_data)));
    }
    Ok(v)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let fail = |mut v: Value| {
        let w = UNPRINTED.with(|u| u.take());
        if !w.is_empty() {
            v["warnings"] = json!(w);
        }
        eprintln!("{v}");
    };
    match run(&argv) {
        Ok(v) => {
            println!("{v}");
            pause_point("released");
            ExitCode::SUCCESS
        }
        Err(Fail::Usage(m)) => {
            fail(json!({"error": m, "usage": USAGE}));
            ExitCode::from(2)
        }
        Err(Fail::Run(m)) => {
            fail(json!({"error": m}));
            ExitCode::FAILURE
        }
    }
}
