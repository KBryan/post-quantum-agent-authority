//! `pqaa-lean`: the recovery signer of `PqaaLeanAccount` (docs/lean-recovery-signer.md) and of
//! `PqaaClaimAccountR` (docs/claim-recovery-signer.md).
//! Prints one JSON object on stdout; what the owner must read goes to stderr.
//!
//! It has no signing code of its own. `--test-signer PROGRAM` runs a program for that, with test
//! keys only: see [`TestSigner`].
#![forbid(unsafe_code)]

use pqaa_signer::claim_recovery::{
    sign_claim_rotation, ClaimRequest, ClaimRotation, ClaimSnapshot, Shown, Tree,
};
use pqaa_signer::eip712::{parse_uint, Address};
use pqaa_signer::lean_recovery::*;
use pqaa_signer::vfs::RealFs;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
usage: (TEST KEYS ONLY: there is no vetted leanSPHINCS implementation yet)
  pqaa-lean init --dir D --role recovery|operational --test-signer PROGRAM
                 [--lean-sphincs e03316df|27c690a] [--limit N]
        (a store for one key: its leanSPHINCS revision, its signature count and the rotations it
         signed. e03316df (the default) is EIP-8141 c1f411a6: a 36-byte key, 32-byte messages,
         340,000 signatures. 27c690a is master 9d3f9505: a 40-byte key, 40-byte messages,
         130,687 signing requests, and PqaaLeanAccountWide. N is this device's share of the
         key's limit; default all of it)
  pqaa-lean status --dir D
  pqaa-lean prove-key --dir D --chain-id N --account 0xA --test-signer PROGRAM
        (with the new operational key: writes the new-key file for `sign` to stdout, and the
         key's fingerprint to stderr)
  pqaa-lean fingerprint --verifier 0xV --key 0xK     (for a key of another verifier)
  pqaa-lean sign --dir D --state FILE --new-key FILE --test-signer PROGRAM
                 [--valid-hours N] [--unchecked-new-key] [--replace]
        (with the recovery key: signs the rotation to the new key. FILE is from
         frame/lean_state.py. Shows the rotation, then asks for the new key's fingerprint: read
         it on the device that made the key. Default 24 hours, at most 168.
         --replace: an earlier rotation can still land, or the last one is not final, and it must
         not stand. Signs one rotation for every epoch the account can be in)
  pqaa-lean sign-claim-r --dir D --state FILE --new-tree FILE --test-signer PROGRAM [--valid-hours N]
        (with the recovery key of a PqaaClaimAccountR: signs its rotation to a new LMS tree.
         --new-tree is `pqaa pubkey` of the tree; --state is from frame/claim_state.py, fetched
         with that file. n0 is the account's nonce in the final block. Shows the rotation, then asks
         for the tree's fingerprint: read it in `pqaa pubkey` on the device that holds the tree.
         One at a time: refused while an earlier rotation to another tree can still land)";

/// Runs `PROGRAM public-key|sign|verify`, with a JSON object on stdin and one on stdout:
/// `{}` to `{publicKey}`, `{message}` to `{signature}`, `{publicKey, message, signature}` to
/// `{valid}`. frame/lean_test_signer.py is one.
struct TestSigner(PathBuf);

impl TestSigner {
    fn call(&self, op: &str, input: Value, field: &str) -> Result<Value, String> {
        let name = self.0.display();
        let fail = |e: &dyn std::fmt::Display| format!("{name} {op}: {e}");
        let mut c = Command::new(&self.0)
            .arg(op)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| fail(&e))?;
        // Dropped at the end of the statement, so the program sees the end of its input.
        c.stdin
            .take()
            .expect("piped")
            .write_all(input.to_string().as_bytes())
            .map_err(|e| fail(&e))?;
        let out = c.wait_with_output().map_err(|e| fail(&e))?;
        if !out.status.success() {
            return Err(fail(&out.status));
        }
        let mut v: Value = serde_json::from_slice(&out.stdout).map_err(|e| fail(&e))?;
        v.get_mut(field).map(Value::take).ok_or_else(|| fail(&format!("no {field}")))
    }
}

impl Scheme for TestSigner {
    fn public_key(&self) -> Result<Vec<u8>, String> {
        bytes(self.call("public-key", json!({}), "publicKey")?.as_str().unwrap_or_default())
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let v = self.call("sign", json!({ "message": h(message) }), "signature")?;
        bytes(v.as_str().unwrap_or_default())
    }
    fn verify(&self, key: &[u8], message: &[u8], sig: &[u8]) -> Result<bool, String> {
        let q = json!({ "publicKey": h(key), "message": h(message), "signature": h(sig) });
        self.call("verify", q, "valid")?.as_bool().ok_or_else(|| "valid is not a boolean".into())
    }
    fn test_only(&self) -> bool {
        true
    }
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn bytes(s: &str) -> Result<Vec<u8>, String> {
    let d = s.strip_prefix("0x").ok_or_else(|| format!("{s:?} does not start with 0x"))?;
    hex::decode(d).map_err(|e| format!("{s:?}: {e}"))
}

fn address(s: &str) -> Result<Address, String> {
    bytes(s)?.try_into().map_err(|_| format!("{s:?} is not a 20-byte address"))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_slice(&b).map_err(|e| format!("{path}: {e}"))
}

struct Args(BTreeMap<String, String>);

impl Args {
    fn parse(args: &[String], names: &[&str]) -> Result<Self, String> {
        let (mut m, mut it) = (BTreeMap::new(), args.iter());
        while let Some(a) = it.next() {
            if !names.contains(&a.as_str()) {
                return Err(format!("unknown option {a}"));
            }
            let v = match a.as_str() {
                "--unchecked-new-key" | "--replace" => String::new(),
                _ => it.next().ok_or_else(|| format!("{a} needs a value"))?.clone(),
            };
            if m.insert(a.clone(), v).is_some() {
                return Err(format!("{a} is given twice"));
            }
        }
        Ok(Self(m))
    }
    fn get(&self, name: &str) -> Result<&str, String> {
        self.0.get(name).map(String::as_str).ok_or_else(|| format!("{name} is missing"))
    }
    fn uint(&self, name: &str, default: Option<u64>) -> Result<u64, String> {
        match (self.0.get(name), default) {
            (None, Some(d)) => Ok(d),
            _ => parse_uint(self.get(name)?, 64).map_err(|e| format!("{name}: {e}")),
        }
    }
    fn signer(&self) -> Result<TestSigner, String> {
        Ok(TestSigner(self.get("--test-signer")?.into()))
    }
}

fn ask(rotations: &[Rotation], warnings: &[String], now: u64) -> Result<String, String> {
    let r = rotations.first().ok_or("nothing to sign")?;
    let k = &r.new_key;
    let kind = match k.verifier {
        LEAN_VERIFIER => " (leanSPHINCS)",
        SECP_VERIFIER => " (secp256k1)",
        _ => "",
    };
    eprintln!("Replace the operational key of this account:");
    eprintln!("  account   {}", h(&r.account));
    eprintln!("  chain     {}", r.chain_id);
    match rotations {
        [_] => eprintln!("  epoch     {}, becomes {}", r.epoch, r.epoch + 1),
        _ => eprintln!(
            "  epochs    one signature for each of {} to {}",
            r.epoch,
            r.epoch + rotations.len() as u64 - 1
        ),
    }
    eprintln!("  new key   {}", h(&k.key));
    eprintln!("  verifier  {}{kind}", h(&k.verifier));
    let left = r.deadline.saturating_sub(now);
    let (hours, minutes) = (left / 3600, left % 3600 / 60);
    eprintln!("  deadline  {} (in {hours} h {minutes} min)", r.deadline);
    for w in warnings {
        eprintln!("WARNING: {w}");
    }
    eprintln!("Check the account and the chain. Then type the new key's fingerprint, as shown by");
    eprintln!("the device that made it:");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line)
}

fn ask_claim(r: &ClaimRotation, x: &Shown, now: u64) -> Result<String, String> {
    let f = x.final_block;
    eprintln!("Replace the operational LMS tree of this PqaaClaimAccountR:");
    eprintln!("  account   {}", h(&r.account));
    eprintln!("  chain     {}", r.chain_id);
    eprintln!("  final     block {} {}", f.number, h(&f.hash));
    eprintln!("  current   {}", x.old_tree.describe());
    eprintln!("  new tree  {}, {} windows", r.new_tree.describe(), r.new_tree.windows());
    eprintln!("  n0        {} (the account's nonce in that block)", r.n0);
    let left = r.deadline.saturating_sub(now);
    let (hours, minutes) = (left / 3600, left % 3600 / 60);
    eprintln!("  deadline  {} (in {hours} h {minutes} min)", r.deadline);
    for w in x.warnings {
        eprintln!("WARNING: {w}");
    }
    eprintln!(
        "Check the account and the chain. Then type the new tree's fingerprint, as `pqaa pubkey`"
    );
    eprintln!("shows it on the device that holds the tree:");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line)
}

/// The new tree from `pqaa pubkey`'s output. A frame key must use the account's K leaves per nonce.
fn new_tree(path: &str) -> Result<Tree, String> {
    let v: Value = read_json(path)?;
    let pk = v["publicKey"].as_str().ok_or_else(|| format!("{path}: no publicKey"))?;
    if let Some(k) = v.get("frame").map(|f| &f["keysPerNonce"]) {
        if k.as_u64() != Some(pqaa_signer::claim_recovery::K) {
            return Err(format!(
                "{path}: the key signs {k} leaves per nonce; PqaaClaimAccountR uses {}",
                pqaa_signer::claim_recovery::K
            ));
        }
    }
    Tree::from_public_key(&bytes(pk)?).map_err(|e| format!("{path}: {e}"))
}

fn now() -> Result<u64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "this computer's clock is before 1970")?
        .as_secs())
}

fn run(cmd: &str, args: &[String]) -> Result<Value, String> {
    let fs = RealFs;
    match cmd {
        "init" => {
            let names = ["--dir", "--role", "--test-signer", "--lean-sphincs", "--limit"];
            let a = Args::parse(args, &names)?;
            let role = match a.get("--role")? {
                "recovery" => Role::Recovery,
                "operational" => Role::Operational,
                r => return Err(format!("unknown role {r}")),
            };
            let rev = match a.0.get("--lean-sphincs") {
                Some(r) => Revision::parse(r)?,
                None => Revision::default(),
            };
            let limit = a.uint("--limit", Some(rev.limit()))?;
            let dir = Path::new(a.get("--dir")?);
            let s = Store::create(&fs, dir, role, rev, limit, &a.signer()?)?;
            Ok(json!({
                "role": role, "leanSphincs": rev, "publicKey": h(&s.state().public_key),
                "limit": limit,
            }))
        }
        "status" => {
            let a = Args::parse(args, &["--dir"])?;
            let s = Store::open(&fs, Path::new(a.get("--dir")?))?;
            let rotations: Vec<Value> = s
                .state()
                .rotations
                .iter()
                .map(|r| json!({ "rotation": r.rotation, "signed": !r.signature.is_empty() }))
                .collect();
            let claim: Vec<Value> = s
                .state()
                .claim_rotations
                .iter()
                .map(|r| json!({ "rotation": r.rotation, "signed": !r.signature.is_empty() }))
                .collect();
            Ok(json!({
                "role": s.state().role, "leanSphincs": s.state().lean_sphincs,
                "publicKey": h(&s.state().public_key),
                "testOnly": s.state().test_only, "used": s.state().used,
                "limit": s.state().limit, "warning": s.count_warning(), "rotations": rotations,
                "claimRotations": claim,
            }))
        }
        "prove-key" => {
            let a = Args::parse(args, &["--dir", "--chain-id", "--account", "--test-signer"])?;
            let mut s = Store::open(&fs, Path::new(a.get("--dir")?))?;
            let account = address(a.get("--account")?)?;
            let chain_id = a.uint("--chain-id", None)?;
            let f = prove_new_key(&mut s, &a.signer()?, chain_id, &account)?;
            eprintln!("This key's fingerprint: {}", f.new_key.fingerprint()?);
            if let Some(w) = s.count_warning() {
                eprintln!("WARNING: {w}");
            }
            serde_json::to_value(f).map_err(|e| e.to_string())
        }
        "fingerprint" => {
            let a = Args::parse(args, &["--verifier", "--key"])?;
            let key =
                Key { verifier: address(a.get("--verifier")?)?, key: bytes(a.get("--key")?)? };
            Ok(json!({ "fingerprint": key.fingerprint()? }))
        }
        "sign" => {
            let names = [
                "--dir",
                "--state",
                "--new-key",
                "--test-signer",
                "--valid-hours",
                "--unchecked-new-key",
                "--replace",
            ];
            let a = Args::parse(args, &names)?;
            let state: Snapshot = read_json(a.get("--state")?)?;
            let new_key: NewKeyFile = read_json(a.get("--new-key")?)?;
            let mut s = Store::open(&fs, Path::new(a.get("--dir")?))?;
            let now = now()?;
            let rq = Request {
                state: &state,
                new_key: &new_key,
                unchecked_new_key: a.0.contains_key("--unchecked-new-key"),
                replace: a.0.contains_key("--replace"),
                valid_seconds: a.uint("--valid-hours", Some(24))?.saturating_mul(3600),
                now,
            };
            let x = sign_rotation(&mut s, &a.signer()?, &rq, &mut |r, w| ask(r, w, now))?;
            if x.repeated {
                eprintln!("This was signed before: here it is again, unchanged.");
            }
            let rev = s.state().lean_sphincs;
            let one = |r: &Signed| {
                let mut claim = vec![rev.key_len() as u8, rev.msg_len() as u8];
                claim.extend(&s.state().public_key);
                claim.extend(rev.message(&r.digest));
                json!({
                    "rotation": r.rotation, "digest": h(&r.digest),
                    "calldata": h(&r.rotation.calldata()), "claim": h(&claim),
                    "proof": h(&r.signature),
                })
            };
            Ok(json!({
                "verifier": h(&LEAN_VERIFIER), "leanSphincs": rev,
                "signed": x.signed.iter().map(one).collect::<Vec<_>>(),
                "repeated": x.repeated, "lastOtherEpoch": x.last_other_epoch,
                "used": s.state().used,
            }))
        }
        "sign-claim-r" => {
            let names = ["--dir", "--state", "--new-tree", "--test-signer", "--valid-hours"];
            let a = Args::parse(args, &names)?;
            let state: ClaimSnapshot = read_json(a.get("--state")?)?;
            let tree = new_tree(a.get("--new-tree")?)?;
            let mut s = Store::open(&fs, Path::new(a.get("--dir")?))?;
            let now = now()?;
            let rq = ClaimRequest {
                state: &state,
                new_tree: &tree,
                valid_seconds: a.uint("--valid-hours", Some(24))?.saturating_mul(3600),
                now,
            };
            let x =
                sign_claim_rotation(&mut s, &a.signer()?, &rq, &mut |r, w| ask_claim(r, w, now))?;
            if x.repeated {
                eprintln!("This was signed before: here it is again, unchanged.");
            }
            let rev = s.state().lean_sphincs;
            let mut claim = vec![rev.key_len() as u8, rev.msg_len() as u8];
            claim.extend(&s.state().public_key);
            claim.extend(rev.message(&x.digest));
            Ok(json!({
                "verifier": h(&LEAN_VERIFIER), "leanSphincs": rev, "rotation": x.rotation,
                "digest": h(&x.digest), "calldata": h(&x.rotation.calldata()), "claim": h(&claim),
                "proof": h(&x.signature), "repeated": x.repeated, "used": s.state().used,
            }))
        }
        _ => Err(format!("unknown command {cmd}\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match run(cmd, &args[1..]) {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", json!({ "error": e }));
            ExitCode::FAILURE
        }
    }
}
