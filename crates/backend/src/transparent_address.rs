//! Transparent query addresses for legacy (`t1…`/`t3…`) and provisional post-quantum (`tpq1…`)
//! outputs.
//!
//! Standalone Bech32m PQ address encoding is provisional until finalized in Common and Zakura:
//! each address uses one canonical HRP per network (`tpq`, `tpqtest`, or `tpqregtest`), two 5-bit
//! header words `(format, scheme)`, and a 5-bit-packed 32-byte commitment to the spending script
//! body.

use std::fmt;

use zakura_chain::{parameters::Network, transparent};

/// Bech32m checksum constant (BIP 350).
const BECH32M_CONST: u32 = 0x2bc8_30a3;
/// Bech32/Bech32m character set.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// Bech32m checksum length in characters.
const CHECKSUM_LEN: usize = 6;
/// BIP 350 maximum encoded string length.
const MAX_PQ_ADDRESS_LEN: usize = 90;
/// Format 0 (32-byte SHA-256 script body commitment).
const PQ_FORMAT_0: u8 = 0;
/// Scheme 1 within format 0: Bonsai (ZPQ-SHA2-160).
const PQ_SCHEME_BONSAI: u8 = 1;
/// Number of 5-bit groups needed to pack a 32-byte commitment (`ceil(256 / 5)`).
const PQ_COMMITMENT_WORDS: usize = 52;

/// A transparent address accepted by `CompactTxStreamer` address RPCs: either a legacy
/// P2PKH/P2SH address (`t1…`/`t3…`) or a provisional standalone Bech32m post-quantum transparent
/// address (`tpq1…` on mainnet).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransparentAddress {
    /// A legacy P2PKH or P2SH transparent address.
    Legacy(transparent::Address),
    /// A provisional standalone Bech32m post-quantum transparent address, stored in decoded
    /// canonical form.
    Pq {
        /// Canonical lowercase HRP for the served network (`tpq`, `tpqtest`, or `tpqregtest`).
        hrp: &'static str,
        /// The decoded `(format, scheme, commitment)` lock.
        lock: PqLock,
    },
}

impl TransparentAddress {
    /// Parses a legacy transparent address or a provisional standalone Bech32m PQ transparent
    /// address for `network`.
    ///
    /// Legacy addresses preserve Zakura's existing `transparent::Address::from_str` behavior;
    /// PQ addresses validate the served network's canonical HRP, Bech32m checksum, defined
    /// `(format, scheme)` pair, and exact 32-byte commitment with zero padding bits.
    pub fn parse(address: &str, network: &Network) -> Result<Self, ParseTransparentAddressError> {
        if let Ok(legacy) = address.parse::<transparent::Address>() {
            return Ok(Self::Legacy(legacy));
        }
        if let Some((hrp, lock)) = parse_pq_bech32m(address, network)? {
            return Ok(Self::Pq { hrp, lock });
        }
        Err(ParseTransparentAddressError::Invalid)
    }

    /// Constructs a canonical post-quantum transparent address for `network` and `lock`.
    pub fn pq(network: &Network, lock: PqLock) -> Self {
        Self::Pq { hrp: canonical_pq_hrp(network), lock }
    }

    /// Returns `true` if this is a post-quantum transparent address.
    pub const fn is_pq(&self) -> bool {
        matches!(self, Self::Pq { .. })
    }

    /// Returns the decoded [`PqLock`] if this is a post-quantum transparent address.
    pub const fn pq_lock(&self) -> Option<PqLock> {
        match self {
            Self::Legacy(_) => None,
            Self::Pq { lock, .. } => Some(*lock),
        }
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
            Self::Pq { hrp, lock } => f.write_str(&encode_pq_bech32m(hrp, *lock)),
        }
    }
}

/// What a v7 post-quantum transparent output is locked to: a parameter set header
/// `(format, scheme)` and a 32-byte commitment to its spending script body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqLock {
    /// One-byte output format (`0` for format 0: SHA-256 commitment).
    pub format: u8,
    /// One-byte signature scheme within `format` (`1` for Bonsai / ZPQ-SHA2-160).
    pub scheme: u8,
    /// 32-byte commitment to the spending script body (`SHA-256(body)` for format 0).
    pub commitment: [u8; 32],
}

impl PqLock {
    /// Constructs a [`PqLock`] if `(format, scheme)` names a defined parameter set.
    pub const fn new(format: u8, scheme: u8, commitment: [u8; 32]) -> Option<Self> {
        match (format, scheme) {
            (PQ_FORMAT_0, PQ_SCHEME_BONSAI) => Some(Self { format, scheme, commitment }),
            _ => None,
        }
    }
}

/// Error returned when parsing a transparent address string fails.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseTransparentAddressError {
    /// The string is neither a valid legacy transparent address nor a valid PQ transparent address.
    #[error("not a valid legacy or post-quantum transparent address")]
    Invalid,
    /// The Bech32m HRP of a post-quantum transparent address does not match the served network.
    #[error("post-quantum address HRP {hrp:?} is not valid for this network")]
    WrongNetwork {
        /// The human-readable part found in the address.
        hrp: String,
    },
}

/// Parses a provisional Bech32m standalone PQ transparent address if `address` carries a known
/// `tpq*` HRP and valid Bech32m payload.
fn parse_pq_bech32m(
    address: &str,
    network: &Network,
) -> Result<Option<(&'static str, PqLock)>, ParseTransparentAddressError> {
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
    let Some(known_hrp) = parse_known_pq_hrp(hrp) else {
        return Ok(None);
    };
    if data.len() != 2 + PQ_COMMITMENT_WORDS + CHECKSUM_LEN {
        return Ok(None);
    }
    let Some(values) = decode_charset(data) else {
        return Ok(None);
    };
    if !verify_bech32m_checksum(known_hrp, &values) {
        return Ok(None);
    }
    let payload = &values[..values.len() - CHECKSUM_LEN];
    let format = payload[0];
    let scheme = payload[1];
    let Some(commitment) = decode_commitment_5to8(&payload[2..]) else {
        return Ok(None);
    };
    let Some(lock) = PqLock::new(format, scheme, commitment) else {
        return Ok(None);
    };
    if known_hrp != canonical_pq_hrp(network) {
        return Err(ParseTransparentAddressError::WrongNetwork { hrp: known_hrp.to_owned() });
    }
    Ok(Some((known_hrp, lock)))
}

fn canonical_pq_hrp(network: &Network) -> &'static str {
    match network {
        Network::Mainnet => "tpq",
        Network::Testnet(params) if params.is_regtest() => "tpqregtest",
        Network::Testnet(_) => "tpqtest",
    }
}

fn parse_known_pq_hrp(hrp: &str) -> Option<&'static str> {
    match hrp {
        "tpq" => Some("tpq"),
        "tpqtest" => Some("tpqtest"),
        "tpqregtest" => Some("tpqregtest"),
        _ => None,
    }
}

fn decode_charset(data: &str) -> Option<Vec<u8>> {
    data.bytes().map(|byte| CHARSET.iter().position(|&c| c == byte).map(|i| i as u8)).collect()
}

/// Strictly converts 52 5-bit Bech32 words into 32 bytes, rejecting non-zero padding bits.
fn decode_commitment_5to8(words: &[u8]) -> Option<[u8; 32]> {
    if words.len() != PQ_COMMITMENT_WORDS {
        return None;
    }
    let mut out = [0u8; 32];
    let mut out_index = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &word in words {
        acc = (acc << 5) | u32::from(word);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out[out_index] = ((acc >> bits) & 0xff) as u8;
            out_index += 1;
        }
    }
    let mask = (1u32 << bits) - 1;
    (out_index == 32 && bits < 5 && (acc & mask) == 0).then_some(out)
}

fn encode_commitment_8to5(commitment: &[u8; 32]) -> [u8; PQ_COMMITMENT_WORDS] {
    let mut out = [0u8; PQ_COMMITMENT_WORDS];
    let mut out_index = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in commitment {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out[out_index] = ((acc >> bits) & 0x1f) as u8;
            out_index += 1;
        }
    }
    if bits > 0 {
        out[out_index] = ((acc << (5 - bits)) & 0x1f) as u8;
    }
    out
}

fn encode_pq_bech32m(hrp: &str, lock: PqLock) -> String {
    let words = encode_commitment_8to5(&lock.commitment);
    let payload = [lock.format, lock.scheme].into_iter().chain(words);
    let chk = polymod(hrp_expand(hrp).chain(payload.clone()).chain(std::iter::repeat_n(0, 6)))
        ^ BECH32M_CONST;
    let checksum = (0..CHECKSUM_LEN).map(|i| ((chk >> (5 * (CHECKSUM_LEN - 1 - i))) & 0x1f) as u8);
    let mut out = String::with_capacity(hrp.len() + 1 + 2 + PQ_COMMITMENT_WORDS + CHECKSUM_LEN);
    out.push_str(hrp);
    out.push('1');
    for value in payload.chain(checksum) {
        out.push(CHARSET[usize::from(value)] as char);
    }
    out
}

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    values.into_iter().fold(1u32, |chk, value| {
        let top = chk >> 25;
        let shifted = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        GEN.iter().enumerate().fold(shifted, |acc, (index, &generator)| {
            if (top >> index) & 1 != 0 { acc ^ generator } else { acc }
        })
    })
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

    fn encode_raw_with_const(hrp: &str, payload_5bit: &[u8], constant: u32) -> String {
        let chk = polymod(
            hrp_expand(hrp).chain(payload_5bit.iter().copied()).chain(std::iter::repeat_n(0, 6)),
        ) ^ constant;
        let checksum = (0..6).map(|i| ((chk >> (5 * (5 - i))) & 0x1f) as u8);
        let mut out = format!("{hrp}1");
        for value in payload_5bit.iter().copied().chain(checksum) {
            out.push(CHARSET[usize::from(value)] as char);
        }
        out
    }

    #[test]
    fn parses_legacy_and_structured_bech32m_pq_addresses() {
        let legacy = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";
        let parsed = TransparentAddress::parse(legacy, &Network::Mainnet).unwrap();
        assert!(!parsed.is_pq());
        assert_eq!(parsed.pq_lock(), None);
        assert_eq!(parsed.to_string(), legacy);

        // Non-zero 32-byte commitment round-trips canonically as 64-char `tpq1qp...`.
        let commitment: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let lock = PqLock::new(0, 1, commitment).unwrap();
        let addr = TransparentAddress::pq(&Network::Mainnet, lock);
        let encoded = addr.to_string();
        assert!(encoded.starts_with("tpq1qp"));
        assert_eq!(encoded.len(), 64);

        let parsed = TransparentAddress::parse(&encoded, &Network::Mainnet).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(parsed.pq_lock(), Some(lock));

        // Uppercase Bech32m normalizes to the same decoded value and canonical lowercase Display.
        let parsed_upper =
            TransparentAddress::parse(&encoded.to_ascii_uppercase(), &Network::Mainnet).unwrap();
        assert_eq!(parsed_upper, addr);
        assert_eq!(parsed_upper.to_string(), encoded);

        // Mixed case is rejected per BIP 350.
        let mut mixed = encoded.clone().into_bytes();
        mixed[0] = b'T';
        let mixed = String::from_utf8(mixed).unwrap();
        assert_eq!(
            TransparentAddress::parse(&mixed, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );
    }

    #[test]
    fn enforces_single_canonical_hrp_per_network() {
        let lock = PqLock::new(0, 1, [0x42; 32]).unwrap();
        let testnet = Network::new_default_testnet();
        let regtest = Network::new_regtest(Default::default());

        let main_str = TransparentAddress::pq(&Network::Mainnet, lock).to_string();
        let test_str = TransparentAddress::pq(&testnet, lock).to_string();
        let reg_str = TransparentAddress::pq(&regtest, lock).to_string();

        assert!(main_str.starts_with("tpq1qp"));
        assert!(test_str.starts_with("tpqtest1qp"));
        assert!(reg_str.starts_with("tpqregtest1qp"));

        assert!(TransparentAddress::parse(&main_str, &Network::Mainnet).is_ok());
        assert!(TransparentAddress::parse(&test_str, &testnet).is_ok());
        assert!(TransparentAddress::parse(&reg_str, &regtest).is_ok());

        // No cross-network acceptance, including no `tpqtest` alias on regtest.
        assert_eq!(
            TransparentAddress::parse(&test_str, &Network::Mainnet),
            Err(ParseTransparentAddressError::WrongNetwork { hrp: "tpqtest".into() })
        );
        assert_eq!(
            TransparentAddress::parse(&test_str, &regtest),
            Err(ParseTransparentAddressError::WrongNetwork { hrp: "tpqtest".into() })
        );
        assert_eq!(
            TransparentAddress::parse(&reg_str, &testnet),
            Err(ParseTransparentAddressError::WrongNetwork { hrp: "tpqregtest".into() })
        );

        // Unknown `tpq*` HRP is rejected as invalid.
        let mut words = vec![0u8, 1u8];
        words.extend_from_slice(&encode_commitment_8to5(&[0x42; 32]));
        let unknown_hrp = encode_raw_with_const("tpqfoo", &words, BECH32M_CONST);
        assert_eq!(
            TransparentAddress::parse(&unknown_hrp, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );
    }

    #[test]
    fn rejects_invalid_payloads_headers_padding_and_checksums() {
        let commitment_words = encode_commitment_8to5(&[0xab; 32]);
        let mut valid_words = vec![0u8, 1u8];
        valid_words.extend_from_slice(&commitment_words);

        // Too short (1 data word with valid Bech32m checksum).
        let tiny = encode_raw_with_const("tpq", &[0], BECH32M_CONST);
        assert_eq!(
            TransparentAddress::parse(&tiny, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );

        // Too long (extra 5-bit word with valid Bech32m checksum).
        let mut too_long = valid_words.clone();
        too_long.push(0);
        let too_long = encode_raw_with_const("tpq", &too_long, BECH32M_CONST);
        assert_eq!(
            TransparentAddress::parse(&too_long, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );

        // Over BIP 350 90-character limit.
        let over_limit = format!("tpq1{}", "q".repeat(90));
        assert_eq!(
            TransparentAddress::parse(&over_limit, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );

        // Non-zero trailing padding bit in last 5-bit commitment word (lowest 4 bits must be 0).
        let mut bad_pad = valid_words.clone();
        *bad_pad.last_mut().unwrap() |= 0x01;
        let bad_pad = encode_raw_with_const("tpq", &bad_pad, BECH32M_CONST);
        assert_eq!(
            TransparentAddress::parse(&bad_pad, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );

        // Undefined (format, scheme) pairs: (0, 2) and (1, 1).
        for (format, scheme) in [(0u8, 2u8), (1u8, 1u8), (0u8, 0u8)] {
            let mut bad_header = valid_words.clone();
            bad_header[0] = format;
            bad_header[1] = scheme;
            let encoded = encode_raw_with_const("tpq", &bad_header, BECH32M_CONST);
            assert_eq!(
                TransparentAddress::parse(&encoded, &Network::Mainnet),
                Err(ParseTransparentAddressError::Invalid)
            );
        }

        // Legacy Bech32 (constant = 1) instead of Bech32m is rejected.
        let legacy_bech32 = encode_raw_with_const("tpq", &valid_words, 1);
        assert_eq!(
            TransparentAddress::parse(&legacy_bech32, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );

        // Corrupted checksum is rejected.
        let mut bad_chk = encode_raw_with_const("tpq", &valid_words, BECH32M_CONST).into_bytes();
        *bad_chk.last_mut().unwrap() = if *bad_chk.last().unwrap() == b'q' { b'p' } else { b'q' };
        let bad_chk = String::from_utf8(bad_chk).unwrap();
        assert_eq!(
            TransparentAddress::parse(&bad_chk, &Network::Mainnet),
            Err(ParseTransparentAddressError::Invalid)
        );
    }
}
