//! Selective parser for ZIP 248 v7 transaction bundle maps.
//!
//! A v7 transaction carries three length-framed maps keyed by `(bundleType, bundleVariant)`:
//! `mValuePoolDeltas`, `mEffectBundles`, and `mAuthBundles`. This parser checks ZIP 248's
//! structural map rules and extracts only the shielded wallet-scanning fields from the Sapling
//! `(2, 0)`, Orchard `(3, 0)`, and Ironwood `(4, 0)` effecting bundles. Transparent bundles
//! (including post-quantum transparent inputs and outputs, whether in bundle `(7, 0)` or inside
//! bundle `(0, 0)`) and authorizing payloads are skipped by their declared lengths.

use crate::types::{CompactShieldedAction, CompactTransaction};

use super::{MAX_TRANSACTION_BYTES, Reader, TransactionParseError};

const BUNDLE_TYPE_SAPLING: u32 = 2;
const BUNDLE_TYPE_ORCHARD: u32 = 3;
const BUNDLE_TYPE_IRONWOOD: u32 = 4;
const BUNDLE_VARIANT_0: u32 = 0;

type BundleId = (u32, u32);
type DeltaEntry = (BundleId, usize);

struct BundleEntry<'a> {
    bundle: BundleId,
    payload: &'a [u8],
    offset: usize,
}

/// Parses the three ZIP 248 bundle maps of a v7 transaction and fills `compact` with any Sapling,
/// Orchard, or Ironwood scanning data present in `mEffectBundles`.
pub(crate) fn parse_v7_bundles(
    reader: &mut Reader<'_>,
    compact: &mut CompactTransaction,
) -> Result<(), TransactionParseError> {
    let deltas = read_delta_map(reader)?;
    let effects = read_bundle_map(reader)?;
    let auths = read_bundle_map(reader)?;

    check_variant_consistency(&deltas, &effects, &auths)?;
    check_auth_requires_effect(&effects, &auths)?;

    for entry in &effects {
        match entry.bundle {
            (BUNDLE_TYPE_SAPLING, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                (compact.sapling_spends, compact.sapling_outputs) =
                    parse_v7_sapling_effects(entry.payload, entry.offset)?;
            }
            (BUNDLE_TYPE_ORCHARD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                compact.orchard_actions = parse_v7_orchard_effects(entry.payload, entry.offset)?;
            }
            (BUNDLE_TYPE_IRONWOOD, BUNDLE_VARIANT_0) => {
                require_auth(&auths, entry.bundle, entry.offset)?;
                compact.ironwood_actions = parse_v7_orchard_effects(entry.payload, entry.offset)?;
            }
            _ => {}
        }
    }

    Ok(())
}

fn read_bundle_id(reader: &mut Reader<'_>) -> Result<BundleId, TransactionParseError> {
    let bundle_type = reader.compact_size(u32::MAX as usize)? as u32;
    let bundle_variant = reader.compact_size(u32::MAX as usize)? as u32;
    Ok((bundle_type, bundle_variant))
}

fn read_delta_map(reader: &mut Reader<'_>) -> Result<Vec<DeltaEntry>, TransactionParseError> {
    let count = reader.count()?;
    let mut entries = Vec::with_capacity(count);
    let mut previous_type: Option<u32> = None;
    for _ in 0..count {
        let offset = reader.offset();
        let bundle = read_bundle_id(reader)?;
        ensure_increasing_type(previous_type, bundle.0, offset)?;
        previous_type = Some(bundle.0);
        if reader.i64()? == 0 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset,
                reason: "a zero value pool delta must be omitted",
            });
        }
        entries.push((bundle, offset));
    }
    Ok(entries)
}

fn read_bundle_map<'a>(
    reader: &mut Reader<'a>,
) -> Result<Vec<BundleEntry<'a>>, TransactionParseError> {
    let count = reader.count()?;
    let mut entries = Vec::with_capacity(count);
    let mut previous_type: Option<u32> = None;
    for _ in 0..count {
        let offset = reader.offset();
        let bundle = read_bundle_id(reader)?;
        ensure_increasing_type(previous_type, bundle.0, offset)?;
        previous_type = Some(bundle.0);
        let len = reader.compact_size(MAX_TRANSACTION_BYTES)?;
        let payload = reader.take(len)?;
        entries.push(BundleEntry { bundle, payload, offset });
    }
    Ok(entries)
}

const fn ensure_increasing_type(
    previous: Option<u32>,
    current: u32,
    offset: usize,
) -> Result<(), TransactionParseError> {
    if let Some(previous) = previous
        && current <= previous
    {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 map entries must be in strictly increasing bundle type order",
        });
    }
    Ok(())
}

fn check_variant_consistency(
    deltas: &[DeltaEntry],
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    let mut all: Vec<DeltaEntry> = deltas
        .iter()
        .copied()
        .chain(effects.iter().map(|entry| (entry.bundle, entry.offset)))
        .chain(auths.iter().map(|entry| (entry.bundle, entry.offset)))
        .collect();
    all.sort_unstable_by_key(|&(bundle, _)| bundle);
    for pair in all.windows(2) {
        if pair[0].0.0 == pair[1].0.0 && pair[0].0.1 != pair[1].0.1 {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: pair[1].1,
                reason: "v7 entries for one bundle type must use the same variant",
            });
        }
    }
    Ok(())
}

fn check_auth_requires_effect(
    effects: &[BundleEntry<'_>],
    auths: &[BundleEntry<'_>],
) -> Result<(), TransactionParseError> {
    for auth in auths {
        if effects.binary_search_by_key(&auth.bundle.0, |effect| effect.bundle.0).is_err() {
            return Err(TransactionParseError::InvalidV7Bundle {
                offset: auth.offset,
                reason: "v7 authorizing data needs effecting data",
            });
        }
    }
    Ok(())
}

fn require_auth(
    auths: &[BundleEntry<'_>],
    bundle: BundleId,
    offset: usize,
) -> Result<(), TransactionParseError> {
    if auths.binary_search_by_key(&bundle.0, |auth| auth.bundle.0).is_err() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "v7 shielded bundle needs authorizing data",
        });
    }
    Ok(())
}

fn parse_v7_sapling_effects(
    payload: &[u8],
    offset: usize,
) -> Result<(Vec<crate::Digest>, Vec<crate::types::CompactSaplingOutput>), TransactionParseError> {
    let mut sub = Reader::new(payload);
    let (spends, outputs) = sub.sapling_prefixes()?;
    sub.finish()?;
    if spends.is_empty() && outputs.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Sapling bundle must be omitted",
        });
    }
    Ok((spends, outputs))
}

fn parse_v7_orchard_effects(
    payload: &[u8],
    offset: usize,
) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
    let mut sub = Reader::new(payload);
    let actions = sub.action_prefixes()?;
    if actions.is_empty() {
        return Err(TransactionParseError::InvalidV7Bundle {
            offset,
            reason: "an empty v7 Orchard-protocol bundle must be omitted",
        });
    }
    // Single-byte flags field follows the action descriptions in ZIP 248.
    sub.skip(1)?;
    sub.finish()?;
    Ok(actions)
}
