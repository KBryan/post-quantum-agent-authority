//! RFC 8554 LMS / LM-OTS with SHA-256 (M = N = 32) and HSS verification.
//!
//! * Key generation follows RFC 8554 Appendix A: `x_q[i] = H(I ‖ u32(q) ‖ u16(i) ‖ u8(0xFF) ‖ SEED)`.
//! * The LM-OTS randomiser is derived deterministically (PQAA spec §3.3):
//!   `C = H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF) ‖ SEED)`.
//! * Encodings are the HSS encodings of RFC 8554 §6 (spec §3.2).
//! * Verification is strict: exact lengths, known type codes, signature types equal to
//!   the public key's types, `q < 2^h`, no trailing bytes.

use sha2::digest::generic_array::GenericArray;
use sha2::{Digest, Sha256};
use std::fmt;

/// Hash output / node size in bytes (M = N = 32).
pub const N: usize = 32;
/// Length of an LMS public key (`lms_type ‖ lmots_type ‖ I ‖ T1`).
pub const LMS_PUB_LEN: usize = 4 + 4 + 16 + N;
/// Length of an HSS public key (`u32(L) ‖ lms public key`).
pub const HSS_PUB_LEN: usize = 4 + LMS_PUB_LEN;
/// Maximum number of HSS levels accepted by the verifier (spec §3.2).
pub const MAX_LEVELS: u32 = 8;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;
/// Domain separator for the deterministic randomiser `C` (spec §3.3).
const D_RAND: u16 = 0xFFFD;

/// LMS parameter set (SHA-256, M = 32).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LmsType {
    H5,
    H10,
    H15,
    H20,
    H25,
}

impl LmsType {
    pub const ALL: [LmsType; 5] = [Self::H5, Self::H10, Self::H15, Self::H20, Self::H25];

    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }
    /// RFC 8554 / IANA type code.
    pub fn code(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 6,
            Self::H15 => 7,
            Self::H20 => 8,
            Self::H25 => 9,
        }
    }
    /// Tree height `h`.
    pub fn height(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 10,
            Self::H15 => 15,
            Self::H20 => 20,
            Self::H25 => 25,
        }
    }
    /// Number of leaves `2^h`.
    pub fn leaves(self) -> u32 {
        1u32 << self.height()
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::H5 => "LMS_SHA256_M32_H5",
            Self::H10 => "LMS_SHA256_M32_H10",
            Self::H15 => "LMS_SHA256_M32_H15",
            Self::H20 => "LMS_SHA256_M32_H20",
            Self::H25 => "LMS_SHA256_M32_H25",
        }
    }
    /// Accepts `H10` or `LMS_SHA256_M32_H10` (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.to_ascii_uppercase();
        Self::ALL
            .into_iter()
            .find(|t| s == t.name() || s == t.name().trim_start_matches("LMS_SHA256_M32_"))
    }
}

/// LM-OTS parameter set (SHA-256, N = 32).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OtsType {
    W1,
    W2,
    W4,
    W8,
}

impl OtsType {
    pub const ALL: [OtsType; 4] = [Self::W1, Self::W2, Self::W4, Self::W8];

    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }
    pub fn code(self) -> u32 {
        match self {
            Self::W1 => 1,
            Self::W2 => 2,
            Self::W4 => 3,
            Self::W8 => 4,
        }
    }
    /// Winternitz parameter `w` (bits per digit).
    pub fn w(self) -> u32 {
        match self {
            Self::W1 => 1,
            Self::W2 => 2,
            Self::W4 => 4,
            Self::W8 => 8,
        }
    }
    /// Number of chains `p` (RFC 8554 Table 1).
    pub fn p(self) -> usize {
        match self {
            Self::W1 => 265,
            Self::W2 => 133,
            Self::W4 => 67,
            Self::W8 => 34,
        }
    }
    /// Checksum left shift `ls` (RFC 8554 Table 1).
    fn ls(self) -> u32 {
        match self {
            Self::W1 => 7,
            Self::W2 => 6,
            Self::W4 => 4,
            Self::W8 => 0,
        }
    }
    /// Length of an LM-OTS signature (`lmots_type ‖ C ‖ y[p]`).
    /// The most chain hashes any signature costs a verifier ([`PrivateKey::verifier_chain_hashes`]):
    /// over every digit sum, the message digits' hashes plus those of its checksum.
    pub fn max_verifier_chain_hashes(self) -> u32 {
        let (w, mask) = (self.w(), (1u32 << self.w()) - 1);
        let message_digits = N as u32 * 8 / w;
        (0..=message_digits * mask)
            .map(|sum| {
                let cksm = (sum << self.ls()) & 0xffff;
                let digit = |i| (cksm >> (16 - w * (i + 1))) & mask;
                sum + (0..self.p() as u32 - message_digits).map(|i| mask - digit(i)).sum::<u32>()
            })
            .max()
            .unwrap_or(0)
    }
    pub fn sig_len(self) -> usize {
        4 + N + N * self.p()
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::W1 => "LMOTS_SHA256_N32_W1",
            Self::W2 => "LMOTS_SHA256_N32_W2",
            Self::W4 => "LMOTS_SHA256_N32_W4",
            Self::W8 => "LMOTS_SHA256_N32_W8",
        }
    }
    /// Accepts `W4` or `LMOTS_SHA256_N32_W4` (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.to_ascii_uppercase();
        Self::ALL
            .into_iter()
            .find(|t| s == t.name() || s == t.name().trim_start_matches("LMOTS_SHA256_N32_"))
    }
}

/// Length of an LMS signature for the given parameter sets.
pub fn lms_sig_len(lms: LmsType, ots: OtsType) -> usize {
    4 + ots.sig_len() + 4 + N * lms.height() as usize
}

/// Length of a single-level (L = 1) HSS signature.
pub fn hss1_sig_len(lms: LmsType, ots: OtsType) -> usize {
    4 + lms_sig_len(lms, ots)
}

// ---------------------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------------------

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 of exactly 55 bytes, which pads to a single 64-byte block.
///
/// Every chain step `H(I ‖ u32(q) ‖ u16(i) ‖ u8(j) ‖ tmp)`, every `x_q[i]` and `C` is
/// exactly 16+4+2+1+32 = 55 bytes, so this calls the compression function once without
/// the generic buffering. Checked against `Sha256::digest` in the unit tests.
fn sha256_55(input: &[u8; 55]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..55].copy_from_slice(input);
    block[55] = 0x80;
    block[56..].copy_from_slice(&(55u64 * 8).to_be_bytes());
    let mut state = SHA256_IV;
    sha2::compress256(&mut state, &[*GenericArray::from_slice(&block)]);
    let mut out = [0u8; 32];
    for (o, s) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        o.copy_from_slice(&s.to_be_bytes());
    }
    out
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `I ‖ u32(q)`, the 20-byte prefix of every per-leaf hash.
fn iq(id: &[u8; 16], q: u32) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[..16].copy_from_slice(id);
    b[16..].copy_from_slice(&q.to_be_bytes());
    b
}

/// `H(I ‖ u32(q) ‖ u16(i) ‖ u8(j) ‖ v)` for 32-byte `v`.
fn h55(iq: &[u8; 20], i: u16, j: u8, v: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 55];
    b[..20].copy_from_slice(iq);
    b[20..22].copy_from_slice(&i.to_be_bytes());
    b[22] = j;
    b[23..].copy_from_slice(v);
    sha256_55(&b)
}

/// Applies chain steps `j = start .. start+steps-1` to `v` for chain `i`.
fn chain(iq: &[u8; 20], i: u16, start: u32, steps: u32, v: [u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 55];
    b[..20].copy_from_slice(iq);
    b[20..22].copy_from_slice(&i.to_be_bytes());
    let mut tmp = v;
    for j in start..start + steps {
        b[22] = j as u8; // j ≤ 2^w − 2 ≤ 254
        b[23..].copy_from_slice(&tmp);
        tmp = sha256_55(&b);
    }
    tmp
}

/// Base-2^w digits of `Q ‖ Cksm(Q)` (RFC 8554 §4.4 and Algorithm 3 step 7).
fn digits(ots: OtsType, q_hash: &[u8; 32]) -> Vec<u32> {
    let w = ots.w() as usize;
    let mask = (1u32 << w) - 1;
    let coef = |s: &[u8], i: usize| -> u32 {
        let byte = s[i * w / 8] as u32;
        (byte >> (8 - (w * (i % (8 / w)) + w))) & mask
    };
    let mut sum: u32 = 0;
    for i in 0..(N * 8 / w) {
        sum += mask - coef(q_hash, i);
    }
    let cksm = (sum << ots.ls()) as u16;
    let mut s = [0u8; 34];
    s[..32].copy_from_slice(q_hash);
    s[32..].copy_from_slice(&cksm.to_be_bytes());
    (0..ots.p()).map(|i| coef(&s, i)).collect()
}

fn msg_hash(iq: &[u8; 20], c: &[u8], msg: &[u8]) -> [u8; 32] {
    hash(&[iq, &D_MESG.to_be_bytes(), c, msg])
}

fn leaf_node(id: &[u8; 16], r: u32, k: &[u8; 32]) -> [u8; 32] {
    hash(&[id, &r.to_be_bytes(), &D_LEAF.to_be_bytes(), k])
}

fn interior_node(id: &[u8; 16], r: u32, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash(&[id, &r.to_be_bytes(), &D_INTR.to_be_bytes(), left, right])
}

// ---------------------------------------------------------------------------------------
// Private key, tree, signing
// ---------------------------------------------------------------------------------------

/// Single-tree LMS private key: parameter sets, identifier `I` and `SEED` (RFC 8554 App. A).
#[derive(Clone)]
pub struct PrivateKey {
    pub lms: LmsType,
    pub ots: OtsType,
    pub id: [u8; 16],
    seed: [u8; 32],
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("lms", &self.lms)
            .field("ots", &self.ots)
            .field("id", &hex::encode(self.id))
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl PrivateKey {
    pub fn new(lms: LmsType, ots: OtsType, seed: [u8; 32], id: [u8; 16]) -> Self {
        Self { lms, ots, id, seed }
    }

    /// Fresh key from the OS CSPRNG.
    pub fn generate(lms: LmsType, ots: OtsType) -> Result<Self, getrandom::Error> {
        let mut seed = [0u8; 32];
        let mut id = [0u8; 16];
        getrandom::fill(&mut seed)?;
        getrandom::fill(&mut id)?;
        Ok(Self::new(lms, ots, seed, id))
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// `x_q[i]`, RFC 8554 Appendix A.
    fn x(&self, iq: &[u8; 20], i: u16) -> [u8; 32] {
        h55(iq, i, 0xFF, &self.seed)
    }

    /// LM-OTS public key `K` of leaf `q` (RFC 8554 Algorithm 1).
    pub fn ots_public(&self, q: u32) -> [u8; 32] {
        let iq = iq(&self.id, q);
        let top = (1u32 << self.ots.w()) - 1;
        let mut h = Sha256::new();
        h.update(iq);
        h.update(D_PBLC.to_be_bytes());
        for i in 0..self.ots.p() as u16 {
            h.update(chain(&iq, i, 0, top, self.x(&iq, i)));
        }
        h.finalize().into()
    }

    /// Computes every node of the Merkle tree. Leaves are spread over `threads` workers.
    pub fn build_tree(&self, threads: usize) -> Tree {
        let h = self.lms.height();
        let n_leaves = 1usize << h;
        let mut nodes = vec![[0u8; 32]; 2 * n_leaves];
        {
            let leaves = &mut nodes[n_leaves..];
            let threads = threads.clamp(1, n_leaves);
            let chunk = n_leaves.div_ceil(threads);
            std::thread::scope(|s| {
                for (c, out) in leaves.chunks_mut(chunk).enumerate() {
                    s.spawn(move || {
                        for (k, slot) in out.iter_mut().enumerate() {
                            let q = (c * chunk + k) as u32;
                            let r = (n_leaves as u32) + q;
                            *slot = leaf_node(&self.id, r, &self.ots_public(q));
                        }
                    });
                }
            });
        }
        for r in (1..n_leaves).rev() {
            nodes[r] = interior_node(&self.id, r as u32, &nodes[2 * r], &nodes[2 * r + 1]);
        }
        Tree { h, nodes }
    }

    /// Deterministic randomiser `C` for leaf `q` (spec §3.3).
    pub fn randomiser(&self, q: u32) -> [u8; 32] {
        h55(&iq(&self.id, q), D_RAND, 0xFF, &self.seed)
    }

    /// The chain hashes a verifier computes for leaf `q`'s signature over `msg`: the sum of
    /// `2^w - 1 - digit`. Known before anything is signed, as `C` is deterministic.
    pub fn verifier_chain_hashes(&self, q: u32, msg: &[u8]) -> u32 {
        let h = msg_hash(&iq(&self.id, q), &self.randomiser(q), msg);
        digits(self.ots, &h).into_iter().map(|a| (1 << self.ots.w()) - 1 - a).sum()
    }

    /// LM-OTS signature (RFC 8554 Algorithm 3 with deterministic `C`).
    fn ots_sign(&self, q: u32, msg: &[u8]) -> Vec<u8> {
        let iq = iq(&self.id, q);
        let c = self.randomiser(q);
        let mut out = Vec::with_capacity(self.ots.sig_len());
        out.extend_from_slice(&self.ots.code().to_be_bytes());
        out.extend_from_slice(&c);
        for (i, a) in digits(self.ots, &msg_hash(&iq, &c, msg)).into_iter().enumerate() {
            out.extend_from_slice(&chain(&iq, i as u16, 0, a, self.x(&iq, i as u16)));
        }
        out
    }

    /// LMS signature `u32(q) ‖ lmots_sig ‖ lms_type ‖ path` (RFC 8554 Algorithm 5).
    ///
    /// The caller is responsible for never signing two different messages with the same
    /// `q`; see `keystore`.
    pub fn sign_lms(&self, tree: &Tree, q: u32, msg: &[u8]) -> Result<Vec<u8>, LmsError> {
        #[cfg(feature = "crash-points")]
        crate::crash_points::point("generating");
        if tree.h != self.lms.height() {
            return Err(LmsError::TreeMismatch);
        }
        if q >= self.lms.leaves() {
            return Err(LmsError::IndexOutOfRange);
        }
        let mut out = Vec::with_capacity(lms_sig_len(self.lms, self.ots));
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&self.ots_sign(q, msg));
        out.extend_from_slice(&self.lms.code().to_be_bytes());
        for node in tree.path(q) {
            out.extend_from_slice(&node);
        }
        Ok(out)
    }

    /// Known answer for the signing context (`keystore::SigningContext::known_answer`):
    /// SHA-256 of a domain tag, the LM-OTS signature of a fixed message at leaf 1 and that
    /// leaf's LM-OTS public key, under a fixed **public** test SEED and `I` with the given
    /// types. It changes if the LM-OTS private key derivation, the chain function, the
    /// randomiser `C`, the message hash or the LM-OTS encoding changes. It uses no secret.
    pub fn context_known_answer(lms: LmsType, ots: OtsType) -> [u8; 32] {
        let k = Self::new(lms, ots, [0x4b; 32], [0x4b; 16]);
        let mut h = Sha256::new();
        h.update(b"PQAA signing-context known answer v1");
        h.update(k.ots_sign(1, b"PQAA signing-context known answer message"));
        h.update(k.ots_public(1));
        h.finalize().into()
    }

    /// Whether this SEED and `I` generate leaf `q`'s node of `tree`: the LM-OTS public key of
    /// `q`, hashed into its leaf node (RFC 8554 Algorithm 1), equals the node the tree holds.
    /// The tree is authenticated by the root, so this ties SEED to the public key for leaf `q`
    /// before anything is signed with it. Costs one LM-OTS key generation.
    pub fn leaf_matches(&self, tree: &Tree, q: u32) -> bool {
        tree.h == self.lms.height()
            && q < self.lms.leaves()
            && tree.nodes[(1usize << tree.h) + q as usize]
                == leaf_node(&self.id, (1u32 << tree.h) + q, &self.ots_public(q))
    }

    /// Single-level HSS signature `u32(0) ‖ lms_sig` (spec §3.2).
    pub fn sign_hss(&self, tree: &Tree, q: u32, msg: &[u8]) -> Result<Vec<u8>, LmsError> {
        let mut out = 0u32.to_be_bytes().to_vec();
        out.extend_from_slice(&self.sign_lms(tree, q, msg)?);
        Ok(out)
    }

    pub fn public_key(&self, tree: &Tree) -> LmsPublicKey {
        LmsPublicKey { lms: self.lms, ots: self.ots, id: self.id, root: tree.root() }
    }
}

/// The chain hashes a verifier computes for an LM-OTS signature by leaf `q` of tree `id`, with
/// randomiser `c`, over `msg`: the sum of `2^w - 1 - digit`. Public: `c` is in the signature.
pub fn chain_hashes_at(id: &[u8; 16], ots: OtsType, q: u32, c: &[u8; 32], msg: &[u8]) -> u32 {
    let h = msg_hash(&iq(id, q), c, msg);
    digits(ots, &h).into_iter().map(|a| (1 << ots.w()) - 1 - a).sum()
}

/// All `2^(h+1) − 1` nodes of an LMS tree, indexed as in RFC 8554 (root = 1).
#[derive(Clone, PartialEq, Eq)]
pub struct Tree {
    h: u32,
    nodes: Vec<[u8; 32]>, // index 0 unused
}

const TREE_MAGIC: &[u8; 8] = b"PQAATR01";

impl Tree {
    pub fn height(&self) -> u32 {
        self.h
    }
    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }
    /// Authentication path for leaf `q` (siblings from the leaf up).
    pub fn path(&self, q: u32) -> Vec<[u8; 32]> {
        let mut r = (1usize << self.h) + q as usize;
        let mut out = Vec::with_capacity(self.h as usize);
        while r > 1 {
            out.push(self.nodes[r ^ 1]);
            r >>= 1;
        }
        out
    }

    /// Cache encoding: `"PQAATR01" ‖ u32(lms_type) ‖ I ‖ nodes[1..]`.
    pub fn to_bytes(&self, lms: LmsType, id: &[u8; 16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(28 + 32 * self.nodes.len());
        out.extend_from_slice(TREE_MAGIC);
        out.extend_from_slice(&lms.code().to_be_bytes());
        out.extend_from_slice(id);
        for n in &self.nodes[1..] {
            out.extend_from_slice(n);
        }
        out
    }

    /// Parses a cache file and checks it against `(lms, I, expected_root)`: exact length,
    /// root equality, and that every interior node is the hash of its children. Leaf
    /// nodes cannot be checked without regenerating them; the signer verifies each
    /// signature it produces, which catches a corrupted leaf.
    pub fn from_bytes(
        b: &[u8],
        lms: LmsType,
        id: &[u8; 16],
        expected_root: &[u8; 32],
    ) -> Result<Self, String> {
        let h = lms.height();
        let n_nodes = (1usize << (h + 1)) - 1;
        if b.len() != 28 + 32 * n_nodes {
            return Err(format!(
                "tree cache has length {}, expected {}",
                b.len(),
                28 + 32 * n_nodes
            ));
        }
        if &b[..8] != TREE_MAGIC || b[8..12] != lms.code().to_be_bytes() || &b[12..28] != id {
            return Err("tree cache header does not match the key".into());
        }
        let mut nodes = vec![[0u8; 32]; n_nodes + 1];
        for (k, c) in b[28..].as_chunks::<32>().0.iter().enumerate() {
            nodes[k + 1] = *c;
        }
        if &nodes[1] != expected_root {
            return Err("tree cache root does not match the public key".into());
        }
        for r in 1..(1usize << h) {
            if nodes[r] != interior_node(id, r as u32, &nodes[2 * r], &nodes[2 * r + 1]) {
                return Err(format!("tree cache interior node {r} is inconsistent"));
            }
        }
        Ok(Self { h, nodes })
    }
}

// ---------------------------------------------------------------------------------------
// Public keys and verification
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LmsError {
    /// Input length differs from the length implied by its type codes, or trailing bytes.
    Length,
    /// A type code outside the permitted sets (spec §3.2).
    UnknownType,
    /// Signature type codes differ from the public key's.
    TypeMismatch,
    /// HSS `L` outside `1..=8`, or `Nspk ≠ L − 1`.
    Levels,
    /// `q ≥ 2^h`.
    IndexOutOfRange,
    /// Candidate root differs from the public key.
    Invalid,
    /// Signing: tree height does not match the key.
    TreeMismatch,
}

impl fmt::Display for LmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "length does not match the encoded type codes",
            Self::UnknownType => "unknown or unsupported LMS/LM-OTS type code",
            Self::TypeMismatch => "signature type codes differ from the public key",
            Self::Levels => "HSS level count out of range or inconsistent",
            Self::IndexOutOfRange => "leaf index q >= 2^h",
            Self::Invalid => "signature does not verify",
            Self::TreeMismatch => "tree does not match the key parameters",
        })
    }
}

impl std::error::Error for LmsError {}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// LMS public key `lms_type ‖ lmots_type ‖ I ‖ T1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsPublicKey {
    pub lms: LmsType,
    pub ots: OtsType,
    pub id: [u8; 16],
    pub root: [u8; 32],
}

impl LmsPublicKey {
    /// Parses exactly `LMS_PUB_LEN` bytes.
    pub fn parse(b: &[u8]) -> Result<Self, LmsError> {
        if b.len() < 8 {
            return Err(LmsError::Length);
        }
        let lms = LmsType::from_code(be32(&b[0..4])).ok_or(LmsError::UnknownType)?;
        let ots = OtsType::from_code(be32(&b[4..8])).ok_or(LmsError::UnknownType)?;
        if b.len() != LMS_PUB_LEN {
            return Err(LmsError::Length);
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&b[8..24]);
        let mut root = [0u8; 32];
        root.copy_from_slice(&b[24..56]);
        Ok(Self { lms, ots, id, root })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LMS_PUB_LEN);
        out.extend_from_slice(&self.lms.code().to_be_bytes());
        out.extend_from_slice(&self.ots.code().to_be_bytes());
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.root);
        out
    }

    /// Single-level HSS encoding `u32(1) ‖ lms public key`.
    pub fn to_hss_bytes(&self) -> Vec<u8> {
        let mut out = 1u32.to_be_bytes().to_vec();
        out.extend_from_slice(&self.to_bytes());
        out
    }

    /// Verifies the LMS signature at the front of `sig` and returns `(q, bytes consumed)`.
    /// The caller checks for trailing bytes.
    fn verify_prefix(&self, msg: &[u8], sig: &[u8]) -> Result<(u32, usize), LmsError> {
        if sig.len() < 8 {
            return Err(LmsError::Length);
        }
        let q = be32(&sig[0..4]);
        let ots = OtsType::from_code(be32(&sig[4..8])).ok_or(LmsError::UnknownType)?;
        if ots != self.ots {
            return Err(LmsError::TypeMismatch);
        }
        let ots_end = 4 + ots.sig_len();
        if sig.len() < ots_end + 4 {
            return Err(LmsError::Length);
        }
        let lms =
            LmsType::from_code(be32(&sig[ots_end..ots_end + 4])).ok_or(LmsError::UnknownType)?;
        if lms != self.lms {
            return Err(LmsError::TypeMismatch);
        }
        let total = lms_sig_len(lms, ots);
        if sig.len() < total {
            return Err(LmsError::Length);
        }
        if q >= lms.leaves() {
            return Err(LmsError::IndexOutOfRange);
        }

        // RFC 8554 Algorithm 4b: candidate LM-OTS public key.
        let iq = iq(&self.id, q);
        let c = &sig[8..8 + N];
        let ys = &sig[8 + N..ots_end];
        let top = (1u32 << ots.w()) - 1;
        let mut kh = Sha256::new();
        kh.update(iq);
        kh.update(D_PBLC.to_be_bytes());
        for (i, a) in digits(ots, &msg_hash(&iq, c, msg)).into_iter().enumerate() {
            let mut y = [0u8; 32];
            y.copy_from_slice(&ys[i * N..(i + 1) * N]);
            kh.update(chain(&iq, i as u16, a, top - a, y));
        }
        let kc: [u8; 32] = kh.finalize().into();

        // RFC 8554 Algorithm 6a: candidate root.
        let mut r = lms.leaves() + q;
        let mut tmp = leaf_node(&self.id, r, &kc);
        for sib in sig[ots_end + 4..total].as_chunks::<N>().0 {
            tmp = if r % 2 == 1 {
                interior_node(&self.id, r / 2, sib, &tmp)
            } else {
                interior_node(&self.id, r / 2, &tmp, sib)
            };
            r /= 2;
        }
        if tmp != self.root {
            return Err(LmsError::Invalid);
        }
        Ok((q, total))
    }

    /// Verifies a bare LMS signature (no HSS wrapper); returns `q`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<u32, LmsError> {
        let (q, used) = self.verify_prefix(msg, sig)?;
        if used != sig.len() {
            return Err(LmsError::Length);
        }
        Ok(q)
    }
}

/// HSS public key `u32(L) ‖ lms public key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HssPublicKey {
    pub levels: u32,
    pub top: LmsPublicKey,
}

impl HssPublicKey {
    pub fn parse(b: &[u8]) -> Result<Self, LmsError> {
        if b.len() < 4 {
            return Err(LmsError::Length);
        }
        let levels = be32(&b[0..4]);
        if !(1..=MAX_LEVELS).contains(&levels) {
            return Err(LmsError::Levels);
        }
        Ok(Self { levels, top: LmsPublicKey::parse(&b[4..])? })
    }
}

/// Result of a successful HSS verification: `(q_i, h_i)` for each level, top first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HssVerified {
    pub levels: Vec<(u32, u32)>,
}

impl HssVerified {
    /// Signature index `Σ q_i · Π_{j>i} 2^{h_j}` as a 256-bit big-endian integer
    /// (at most 8 · 25 = 200 bits are used).
    pub fn index_be(&self) -> [u8; 32] {
        let mut acc = [0u8; 32];
        for &(q, h) in &self.levels {
            for _ in 0..h {
                let mut carry = 0u8;
                for b in acc.iter_mut().rev() {
                    let nb = (*b << 1) | carry;
                    carry = *b >> 7;
                    *b = nb;
                }
            }
            let mut add = q as u64;
            for b in acc.iter_mut().rev() {
                let s = *b as u64 + (add & 0xFF);
                *b = s as u8;
                add = (add >> 8) + (s >> 8);
            }
        }
        acc
    }

    /// The signature index in decimal.
    pub fn index_decimal(&self) -> String {
        let mut n = self.index_be();
        let mut digits = Vec::new();
        loop {
            let mut rem = 0u32;
            for b in n.iter_mut() {
                let cur = (rem << 8) | *b as u32;
                *b = (cur / 10) as u8;
                rem = cur % 10;
            }
            digits.push(b'0' + rem as u8);
            if n.iter().all(|&b| b == 0) {
                break;
            }
        }
        digits.reverse();
        String::from_utf8(digits).expect("ascii digits")
    }
}

/// HSS verification (RFC 8554 Algorithm 8) for `1 ≤ L ≤ 8`, strict per spec §3.2.
pub fn hss_verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<HssVerified, LmsError> {
    let pk = HssPublicKey::parse(public_key)?;
    if sig.len() < 4 {
        return Err(LmsError::Length);
    }
    if be32(&sig[0..4]) != pk.levels - 1 {
        return Err(LmsError::Levels);
    }
    let mut off = 4;
    let mut current = pk.top;
    let mut levels = Vec::with_capacity(pk.levels as usize);
    for _ in 1..pk.levels {
        // Locate the child public key that follows this level's signature, then verify the
        // signature over it.
        let (q, used) = {
            let rest = &sig[off..];
            let sig_len = signature_len_for(&current, rest)?;
            if rest.len() < sig_len + LMS_PUB_LEN {
                return Err(LmsError::Length);
            }
            let child = &rest[sig_len..sig_len + LMS_PUB_LEN];
            let (q, used) = current.verify_prefix(child, rest)?;
            debug_assert_eq!(used, sig_len);
            (q, used)
        };
        levels.push((q, current.lms.height()));
        let child = LmsPublicKey::parse(&sig[off + used..off + used + LMS_PUB_LEN])?;
        off += used + LMS_PUB_LEN;
        current = child;
    }
    let (q, used) = current.verify_prefix(msg, &sig[off..])?;
    levels.push((q, current.lms.height()));
    if off + used != sig.len() {
        return Err(LmsError::Length);
    }
    Ok(HssVerified { levels })
}

/// Length of the LMS signature at the front of `sig` under `pk`'s types, with the same
/// type checks as `verify_prefix`.
fn signature_len_for(pk: &LmsPublicKey, sig: &[u8]) -> Result<usize, LmsError> {
    if sig.len() < 8 {
        return Err(LmsError::Length);
    }
    let ots = OtsType::from_code(be32(&sig[4..8])).ok_or(LmsError::UnknownType)?;
    if ots != pk.ots {
        return Err(LmsError::TypeMismatch);
    }
    let total = lms_sig_len(pk.lms, ots);
    if sig.len() < total {
        return Err(LmsError::Length);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_55_matches_reference() {
        for k in 0..64u8 {
            let mut b = [0u8; 55];
            for (i, x) in b.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(31).wrapping_add(k);
            }
            let r: [u8; 32] = Sha256::digest(b).into();
            assert_eq!(sha256_55(&b), r);
        }
    }

    #[test]
    fn digits_checksum_w8_and_w1() {
        // All-zero Q maximises the checksum.
        let d = digits(OtsType::W8, &[0u8; 32]);
        assert_eq!(d.len(), 34);
        let cksm = 32 * 255u32;
        assert_eq!(d[32], cksm >> 8);
        assert_eq!(d[33], cksm & 0xFF);
        let d = digits(OtsType::W1, &[0xFF; 32]);
        assert!(d[..256].iter().all(|&x| x == 1));
        assert!(d[256..].iter().all(|&x| x == 0));
    }

    #[test]
    fn index_formatting() {
        let v = HssVerified { levels: vec![(3, 10), (5, 5)] };
        assert_eq!(v.index_decimal(), (3 * 32 + 5).to_string());
        let v = HssVerified { levels: vec![(0, 5)] };
        assert_eq!(v.index_decimal(), "0");
        let v = HssVerified { levels: vec![((1 << 25) - 1, 25); 8] };
        // 2^200 − 1
        let s = v.index_decimal();
        assert_eq!(s, "1606938044258990275541962092341162602522202993782792835301375");
    }

    #[test]
    fn sign_verify_roundtrip_small() {
        for ots in OtsType::ALL {
            let sk = PrivateKey::new(LmsType::H5, ots, [7u8; 32], [9u8; 16]);
            let tree = sk.build_tree(2);
            let pk = sk.public_key(&tree).to_hss_bytes();
            for q in [0u32, 1, 17, 31] {
                let sig = sk.sign_hss(&tree, q, b"hello").unwrap();
                assert_eq!(sig.len(), hss1_sig_len(LmsType::H5, ots));
                let v = hss_verify(&pk, b"hello", &sig).unwrap();
                assert_eq!(v.levels, vec![(q, 5)]);
                assert_eq!(hss_verify(&pk, b"hellp", &sig), Err(LmsError::Invalid));
                // Deterministic: identical bytes on retry.
                assert_eq!(sig, sk.sign_hss(&tree, q, b"hello").unwrap());
            }
            assert_eq!(sk.sign_hss(&tree, 32, b"x"), Err(LmsError::IndexOutOfRange));
            let bytes = tree.to_bytes(sk.lms, &sk.id);
            assert!(Tree::from_bytes(&bytes, sk.lms, &sk.id, &tree.root()).unwrap() == tree);
        }
    }
}
