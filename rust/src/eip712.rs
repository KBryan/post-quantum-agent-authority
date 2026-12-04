//! EIP-712 digests for the PQAA operations (spec §6) and `keyId` (spec §3.1).

use tiny_keccak::{Hasher, Keccak};

/// `ALG_LMS_SHA256` (spec §3.1).
pub const ALG_LMS_SHA256: u8 = 1;

pub type U256 = [u8; 32];
pub type Address = [u8; 20];

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// `keyId = keccak(u8(ALG_LMS_SHA256) ‖ publicKeyBytes)`.
pub fn key_id(public_key: &[u8]) -> [u8; 32] {
    key_id_for(ALG_LMS_SHA256, public_key)
}

pub fn key_id_for(alg: u8, public_key: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + public_key.len());
    b.push(alg);
    b.extend_from_slice(public_key);
    keccak256(&b)
}

pub fn u256(x: u64) -> U256 {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&x.to_be_bytes());
    b
}

fn word_addr(a: &Address) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[12..].copy_from_slice(a);
    b
}

/// Parses a uint256 given in decimal or `0x` hex.
pub fn parse_u256(s: &str) -> Result<U256, String> {
    let s = s.trim();
    let mut out = [0u8; 32];
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if h.is_empty() || h.len() > 64 {
            return Err(format!("bad hex uint256 {s:?}"));
        }
        let padded = format!("{h:0>64}");
        hex::decode_to_slice(padded, &mut out)
            .map_err(|e| format!("bad hex uint256 {s:?}: {e}"))?;
        return Ok(out);
    }
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("bad decimal uint256 {s:?}"));
    }
    for c in s.bytes() {
        // out = out * 10 + digit, with overflow detection.
        let mut carry = (c - b'0') as u32;
        for b in out.iter_mut().rev() {
            let v = *b as u32 * 10 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(format!("uint256 overflow {s:?}"));
        }
    }
    Ok(out)
}

/// Parses an unsigned integer of at most `bits` bits (decimal or hex).
pub fn parse_uint(s: &str, bits: u32) -> Result<u64, String> {
    let v = parse_u256(s)?;
    let x = u64::from_be_bytes(v[24..].try_into().expect("8 bytes"));
    if v[..24].iter().any(|&b| b != 0) || (bits < 64 && x >> bits != 0) {
        return Err(format!("{s:?} does not fit in uint{bits}"));
    }
    Ok(x)
}

pub const EIP712_DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// `hashStruct(EIP712Domain)` for an arbitrary name/version.
pub fn domain_separator_with(
    name: &str,
    version: &str,
    chain_id: &U256,
    verifying_contract: &Address,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(5 * 32);
    b.extend_from_slice(&keccak256(EIP712_DOMAIN_TYPE.as_bytes()));
    b.extend_from_slice(&keccak256(name.as_bytes()));
    b.extend_from_slice(&keccak256(version.as_bytes()));
    b.extend_from_slice(chain_id);
    b.extend_from_slice(&word_addr(verifying_contract));
    keccak256(&b)
}

/// The PQAA domain `{name: "PQAA", version: "1", chainId, verifyingContract}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain {
    pub chain_id: U256,
    pub verifying_contract: Address,
}

impl Domain {
    pub fn separator(&self) -> [u8; 32] {
        domain_separator_with("PQAA", "1", &self.chain_id, &self.verifying_contract)
    }
}

/// `keccak(0x19 ‖ 0x01 ‖ domainSeparator ‖ structHash)`.
pub fn typed_data_digest(domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(66);
    b.extend_from_slice(&[0x19, 0x01]);
    b.extend_from_slice(domain_separator);
    b.extend_from_slice(struct_hash);
    keccak256(&b)
}

/// The approval digest stored by `ApproveTyped` (spec §6.3):
/// `D = keccak(0x1901 ‖ domainSeparator ‖ keccak(typeHash ‖ encodedData))`.
pub fn approval_digest(
    domain_separator: &[u8; 32],
    type_hash: &[u8; 32],
    encoded_data: &[u8],
) -> [u8; 32] {
    let mut b = Vec::with_capacity(32 + encoded_data.len());
    b.extend_from_slice(type_hash);
    b.extend_from_slice(encoded_data);
    typed_data_digest(domain_separator, &keccak256(&b))
}

pub const EXECUTE_TYPE: &str = "Execute(uint256 grantId,uint256 nonce,address target,uint256 value,bytes data,uint256 callGas,uint64 deadline)";
pub const APPROVE_TYPE: &str = "ApproveTyped(uint256 grantId,uint256 nonce,bytes32 domainSeparator,bytes32 typeHash,bytes encodedData,uint64 approvalExpiry,uint64 deadline)";
pub const GRANT_TYPE: &str = "Grant(uint256 grantId,uint256 nonce,bytes32 delegateKeyId,bytes32 scopeRoot,uint256 maxValuePerCall,uint256 valueBudget,uint32 maxUses,uint64 validAfter,uint64 validUntil,uint64 deadline)";
pub const REVOKE_TYPE: &str =
    "Revoke(uint256 grantId,uint256 nonce,uint256 targetGrantId,uint64 deadline)";
pub const ROTATE_TYPE: &str =
    "Rotate(uint256 grantId,uint256 nonce,bytes32 newKeyId,uint64 deadline)";
pub const INVALIDATE_TYPE: &str =
    "Invalidate(uint256 grantId,uint256 nonce,uint256[] targetNonces,uint64 deadline)";

/// A PQAA operation (spec §6). Every field is encoded as one 32-byte ABI word; `bytes`
/// fields are replaced by their keccak hash as EIP-712 requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Execute {
        grant_id: U256,
        nonce: U256,
        target: Address,
        value: U256,
        data: Vec<u8>,
        call_gas: U256,
        deadline: u64,
    },
    ApproveTyped {
        grant_id: U256,
        nonce: U256,
        domain_separator: [u8; 32],
        type_hash: [u8; 32],
        encoded_data: Vec<u8>,
        approval_expiry: u64,
        deadline: u64,
    },
    Grant {
        grant_id: U256,
        nonce: U256,
        delegate_key_id: [u8; 32],
        scope_root: [u8; 32],
        max_value_per_call: U256,
        value_budget: U256,
        max_uses: u32,
        valid_after: u64,
        valid_until: u64,
        deadline: u64,
    },
    Revoke {
        grant_id: U256,
        nonce: U256,
        target_grant_id: U256,
        deadline: u64,
    },
    Rotate {
        grant_id: U256,
        nonce: U256,
        new_key_id: [u8; 32],
        deadline: u64,
    },
    Invalidate {
        grant_id: U256,
        nonce: U256,
        target_nonces: Vec<U256>,
        deadline: u64,
    },
}

impl Op {
    pub fn type_string(&self) -> &'static str {
        match self {
            Op::Execute { .. } => EXECUTE_TYPE,
            Op::ApproveTyped { .. } => APPROVE_TYPE,
            Op::Grant { .. } => GRANT_TYPE,
            Op::Revoke { .. } => REVOKE_TYPE,
            Op::Rotate { .. } => ROTATE_TYPE,
            Op::Invalidate { .. } => INVALIDATE_TYPE,
        }
    }

    pub fn type_hash(&self) -> [u8; 32] {
        keccak256(self.type_string().as_bytes())
    }

    /// `hashStruct(op) = keccak(typeHash ‖ encodeData(op))`.
    pub fn struct_hash(&self) -> [u8; 32] {
        let mut w: Vec<[u8; 32]> = vec![self.type_hash()];
        match self {
            Op::Execute { grant_id, nonce, target, value, data, call_gas, deadline } => {
                w.extend([*grant_id, *nonce, word_addr(target), *value, keccak256(data)]);
                w.extend([*call_gas, u256(*deadline)]);
            }
            Op::ApproveTyped {
                grant_id,
                nonce,
                domain_separator,
                type_hash,
                encoded_data,
                approval_expiry,
                deadline,
            } => {
                w.extend([*grant_id, *nonce, *domain_separator, *type_hash]);
                w.extend([keccak256(encoded_data), u256(*approval_expiry), u256(*deadline)]);
            }
            Op::Grant {
                grant_id,
                nonce,
                delegate_key_id,
                scope_root,
                max_value_per_call,
                value_budget,
                max_uses,
                valid_after,
                valid_until,
                deadline,
            } => {
                w.extend([*grant_id, *nonce, *delegate_key_id, *scope_root, *max_value_per_call]);
                w.extend([*value_budget, u256(*max_uses as u64), u256(*valid_after)]);
                w.extend([u256(*valid_until), u256(*deadline)]);
            }
            Op::Revoke { grant_id, nonce, target_grant_id, deadline } => {
                w.extend([*grant_id, *nonce, *target_grant_id, u256(*deadline)]);
            }
            Op::Rotate { grant_id, nonce, new_key_id, deadline } => {
                w.extend([*grant_id, *nonce, *new_key_id, u256(*deadline)]);
            }
            Op::Invalidate { grant_id, nonce, target_nonces, deadline } => {
                // EIP-712 encodes an array as the keccak of its concatenated element encodings.
                let targets = keccak256(&target_nonces.concat());
                w.extend([*grant_id, *nonce, targets, u256(*deadline)]);
            }
        }
        keccak256(&w.concat())
    }

    /// The 32-byte message the LMS key signs (spec §6.1 step 4).
    pub fn digest(&self, domain: &Domain) -> [u8; 32] {
        typed_data_digest(&domain.separator(), &self.struct_hash())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.trim_start_matches("0x")).unwrap()
    }

    #[test]
    fn keccak_empty() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    /// The worked example from the EIP-712 specification (`Mail`), which exercises the
    /// domain separator, typehashes, `string`, `address` and nested struct encoding.
    #[test]
    fn eip712_mail_example() {
        let contract: Address = h("CcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC").try_into().unwrap();
        let ds = domain_separator_with("Ether Mail", "1", &u256(1), &contract);
        assert_eq!(
            hex::encode(ds),
            "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
        let person_t = keccak256(b"Person(string name,address wallet)");
        let person = |name: &str, wallet: &str| {
            let a: Address = h(wallet).try_into().unwrap();
            keccak256(&[person_t, keccak256(name.as_bytes()), word_addr(&a)].concat())
        };
        let mail_t = keccak256(
            b"Mail(Person from,Person to,string contents)Person(string name,address wallet)",
        );
        let mail = keccak256(
            &[
                mail_t,
                person("Cow", "CD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"),
                person("Bob", "bBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"),
                keccak256(b"Hello, Bob!"),
            ]
            .concat(),
        );
        assert_eq!(
            hex::encode(mail),
            "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e"
        );
        assert_eq!(
            hex::encode(typed_data_digest(&ds, &mail)),
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
    }

    #[test]
    fn parse_numbers() {
        assert_eq!(parse_u256("0").unwrap(), [0u8; 32]);
        assert_eq!(parse_u256("256").unwrap(), u256(256));
        assert_eq!(parse_u256("0x100").unwrap(), u256(256));
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(parse_u256(max).unwrap(), [0xFF; 32]);
        assert!(parse_u256(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        )
        .is_err());
        assert!(parse_u256("-1").is_err());
        assert!(parse_u256("").is_err());
        assert_eq!(parse_uint("4294967295", 32).unwrap(), u32::MAX as u64);
        assert!(parse_uint("4294967296", 32).is_err());
        assert!(parse_uint("18446744073709551616", 64).is_err());
    }
}
