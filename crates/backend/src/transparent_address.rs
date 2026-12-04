//! Transparent query addresses and unspent output shapes for legacy and post-quantum coins.

use std::fmt;

use zakura_chain::{
    amount::{Amount, NonNegative},
    block,
    parameters::Network,
    transparent,
};

/// Bech32m checksum constant (BIP 350).
const BECH32M_CONST: u32 = 0x2bc8_30a3;
/// Bech32/Bech32m character set.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// Minimum checksum length in characters.
const CHECKSUM_LEN: usize = 6;
/// Maximum encoded length of a Bech32m PQ address (comfortably covers 32- or 48-byte hashes).
const MAX_PQ_ADDRESS_LEN: usize = 128;

/// Error returned when parsing a transparent address string fails.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseTransparentAddressError {
    /// The string is neither a valid legacy transparent address nor a valid PQ transparent address.
    #[error("invalid address: {0}")]
    Invalid(String),
    /// The Bech32m HRP of a post-quantum transparent address does not match the served network.
    #[error("post-quantum address HRP {hrp:?} is not valid for this network")]
    WrongNetwork {
        /// The human-readable part found in the address.
        hrp: String,
    },
}

/// A transparent address accepted by `CompactTxStreamer` address RPCs: either a legacy
/// P2PKH/P2SH address (`t1…`/`t3…`) or a standalone post-quantum transparent address
/// (`tpq1…` on mainnet).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransparentAddress {
    /// A legacy P2PKH or P2SH transparent address.
    Legacy(transparent::Address),
    /// A standalone Bech32m post-quantum transparent address, stored in canonical lowercase.
    Pq(String),
}

impl TransparentAddress {
    /// Parses a legacy transparent address or a standalone Bech32m PQ transparent address for
    /// `network`.
    pub fn parse(address: &str, network: &Network) -> Result<Self, ParseTransparentAddressError> {
        if let Ok(legacy) = address.parse::<transparent::Address>() {
            return Ok(Self::Legacy(legacy));
        }
        if let Some(canonical) = parse_pq_bech32m(address, network)? {
            return Ok(Self::Pq(canonical));
        }
        Err(ParseTransparentAddressError::Invalid(format!(
            "not a valid legacy or post-quantum transparent address: {address:?}"
        )))
    }

    /// Returns the legacy address if this is [`Self::Legacy`].
    pub const fn as_legacy(&self) -> Option<&transparent::Address> {
        match self {
            Self::Legacy(address) => Some(address),
            Self::Pq(_) => None,
        }
    }

    /// Returns `true` if this is a post-quantum transparent address.
    pub const fn is_pq(&self) -> bool {
        matches!(self, Self::Pq(_))
    }
}

impl From<transparent::Address> for TransparentAddress {
    fn from(address: transparent::Address) -> Self {
        Self::Legacy(address)
    }
}

impl fmt::Display for TransparentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy(address) => fmt::Display::fmt(address, f),
            Self::Pq(address) => f.write_str(address),
        }
    }
}

/// Post-quantum transparent output metadata: format, scheme, and script commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqOutput {
    /// One-byte output format (`0` for format 0: SHA-256 commitment).
    pub format: u8,
    /// One-byte signature scheme within `format` (`1` for Bonsai / ZPQ-SHA2-160).
    pub scheme: u8,
    /// 32-byte SHA-256 commitment to the spending script.
    pub script_hash: [u8; 32],
}

/// The value and locking data of an unspent transparent output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressUtxoOutput {
    /// A legacy P2PKH or P2SH output with its value and lock script.
    Legacy(transparent::Output),
    /// A v7 post-quantum transparent output (which has no legacy `scriptPubKey`).
    Pq {
        /// The output value in zatoshis.
        value: Amount<NonNegative>,
        /// The output's format, scheme, and script commitment.
        pq: PqOutput,
    },
}

impl AddressUtxoOutput {
    /// Returns the value of the output, in zatoshis.
    pub const fn value(&self) -> Amount<NonNegative> {
        match self {
            Self::Legacy(output) => output.value,
            Self::Pq { value, .. } => *value,
        }
    }
}

/// One unspent transparent output (legacy or post-quantum).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressUtxo {
    /// The address the output pays to.
    pub address: TransparentAddress,
    /// The transaction and index that identify the output.
    ///
    /// Legacy outputs occupy `0..n` and post-quantum outputs follow at `n + j`.
    pub outpoint: transparent::OutPoint,
    /// The output's value and locking data.
    pub output: AddressUtxoOutput,
    /// The height the transaction was mined at.
    pub height: block::Height,
}

/// Parses a Bech32m standalone PQ transparent address if `address` has a `tpq*` HRP.
///
/// Returns `Ok(None)` when `address` does not start with a `tpq` Bech32m prefix so callers can
/// treat it as an ordinary invalid address.
fn parse_pq_bech32m(
    address: &str,
    network: &Network,
) -> Result<Option<String>, ParseTransparentAddressError> {
    if address.len() > MAX_PQ_ADDRESS_LEN || !address.is_ascii() {
        return Ok(None);
    }
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Ok(None);
    }
    let canonical = address.to_ascii_lowercase();
    let Some((hrp, data)) = canonical.rsplit_once('1') else {
        return Ok(None);
    };
    if !hrp.starts_with("tpq") {
        return Ok(None);
    }
    if data.len() <= CHECKSUM_LEN {
        return Ok(None);
    }
    let Some(values) = decode_charset(data) else {
        return Ok(None);
    };
    if !verify_bech32m_checksum(hrp, &values) {
        return Ok(None);
    }
    if !hrp_matches_network(hrp, network) {
        return Err(ParseTransparentAddressError::WrongNetwork { hrp: hrp.to_owned() });
    }
    Ok(Some(canonical))
}

fn hrp_matches_network(hrp: &str, network: &Network) -> bool {
    match network {
        Network::Mainnet => hrp == "tpq",
        Network::Testnet(params) if params.is_regtest() => hrp == "tpqregtest" || hrp == "tpqtest",
        Network::Testnet(_) => hrp == "tpqtest",
    }
}

fn decode_charset(data: &str) -> Option<Vec<u8>> {
    data.bytes().map(|byte| CHARSET.iter().position(|&c| c == byte).map(|i| i as u8)).collect()
}

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (index, &generator) in GEN.iter().enumerate() {
            if (top >> index) & 1 != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes().map(|b| b >> 5).chain(std::iter::once(0)).chain(hrp.bytes().map(|b| b & 0x1f))
}

fn verify_bech32m_checksum(hrp: &str, data: &[u8]) -> bool {
    polymod(hrp_expand(hrp).chain(data.iter().copied())) == BECH32M_CONST
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_bech32m(hrp: &str, payload_5bit: &[u8]) -> String {
        let chk = polymod(
            hrp_expand(hrp).chain(payload_5bit.iter().copied()).chain(std::iter::repeat_n(0, 6)),
        ) ^ BECH32M_CONST;
        let checksum = (0..6).map(|i| ((chk >> (5 * (5 - i))) & 0x1f) as u8);
        let mut out = format!("{hrp}1");
        for value in payload_5bit.iter().copied().chain(checksum) {
            out.push(CHARSET[usize::from(value)] as char);
        }
        out
    }

    #[test]
    fn parses_legacy_and_bech32m_pq_addresses() {
        let legacy = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";
        let parsed = TransparentAddress::parse(legacy, &Network::Mainnet).unwrap();
        assert!(!parsed.is_pq());
        assert_eq!(parsed.to_string(), legacy);

        // 5-bit format (0) + scheme (1) + 52 5-bit groups (32-byte hash) = 64-char `tpq1qp...`.
        let mut words = vec![0u8, 1u8];
        words.extend(std::iter::repeat_n(0u8, 52));
        let pq_main = encode_bech32m("tpq", &words);
        assert!(pq_main.starts_with("tpq1qp"));
        assert_eq!(pq_main.len(), 64);

        let parsed = TransparentAddress::parse(&pq_main, &Network::Mainnet).unwrap();
        assert!(parsed.is_pq());
        assert_eq!(parsed.to_string(), pq_main);

        // Uppercase Bech32m normalizes to lowercase.
        let parsed_upper =
            TransparentAddress::parse(&pq_main.to_ascii_uppercase(), &Network::Mainnet).unwrap();
        assert_eq!(parsed_upper, parsed);

        // Wrong network HRP is rejected cleanly.
        let pq_test = encode_bech32m("tpqtest", &words);
        assert!(matches!(
            TransparentAddress::parse(&pq_test, &Network::Mainnet),
            Err(ParseTransparentAddressError::WrongNetwork { .. })
        ));
        assert!(TransparentAddress::parse(&pq_test, &Network::new_default_testnet()).is_ok());

        // Corrupted checksum is rejected.
        let mut bad = pq_main.into_bytes();
        *bad.last_mut().unwrap() = if *bad.last().unwrap() == b'q' { b'p' } else { b'q' };
        let bad = String::from_utf8(bad).unwrap();
        assert!(matches!(
            TransparentAddress::parse(&bad, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid(_))
        ));
    }
}
