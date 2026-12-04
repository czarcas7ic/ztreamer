use super::{v7_vectors::V7_VECTORS, *};
use crate::{
    Digest,
    epk_shift::shifted_ephemeral_key,
    types::{CompactSaplingOutput, CompactShieldedAction},
};
use zakura_chain::{
    block::{Block, Height},
    parameters::NetworkUpgrade,
    serialization::{ZcashDeserialize as _, ZcashSerialize as _},
    transaction::{LockTime, Transaction},
};
use zakura_test::vectors::{
    BLOCK_MAINNET_949496_BYTES, BLOCK_MAINNET_1687106_BYTES, BLOCK_TESTNET_1842421_BYTES,
};

#[test]
fn selective_parser_matches_full_zakura_parse() {
    let mut saw_sapling = false;
    let mut saw_sapling_spend = false;
    let mut saw_orchard = false;

    for encoded_block in
        [&*BLOCK_MAINNET_949496_BYTES, &*BLOCK_MAINNET_1687106_BYTES, &*BLOCK_TESTNET_1842421_BYTES]
    {
        let block = Block::zcash_deserialize(encoded_block.as_slice()).unwrap();
        let height = block.coinbase_height().unwrap();
        let parsed =
            parse_block(&RawIndexBlock::from_bytes(encoded_block.to_vec()).unwrap()).unwrap();
        let transaction_bytes = block
            .transactions
            .iter()
            .map(|transaction| transaction.zcash_serialize_to_vec().unwrap())
            .collect::<Vec<_>>();
        let stored = parse_stored_block(
            height.0,
            block.hash(),
            block.header.previous_block_hash,
            u32::try_from(block.header.time.timestamp()).unwrap(),
            transaction_bytes
                .iter()
                .zip(&block.transactions)
                .map(|(bytes, transaction)| (bytes.as_slice(), transaction.hash())),
        )
        .unwrap();
        assert_eq!(stored, parsed);
        let expected_transactions = block
            .transactions
            .iter()
            .enumerate()
            .map(|(index, transaction)| reference(transaction, index as u64))
            .filter(CompactTransaction::has_payload)
            .collect::<Vec<_>>();
        assert_eq!(parsed.transactions, expected_transactions);
        for (index, transaction) in block.transactions.iter().enumerate() {
            let bytes = transaction.zcash_serialize_to_vec().unwrap();
            let actual = parse_transaction(&bytes, transaction.hash(), index as u64).unwrap();
            let expected = reference(transaction, index as u64);
            saw_sapling |= !expected.sapling_outputs.is_empty();
            saw_sapling_spend |= !expected.sapling_spends.is_empty();
            saw_orchard |= !expected.orchard_actions.is_empty();
            assert_eq!(actual, expected);
        }
    }

    assert!(saw_sapling && saw_sapling_spend && saw_orchard);
}

#[test]
fn v6_keeps_orchard_and_ironwood_separate() {
    let block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let shielded = block
        .transactions
        .iter()
        .find_map(|transaction| transaction.orchard_shielded_data().cloned())
        .unwrap();
    let transaction = Transaction::V6 {
        network_upgrade: NetworkUpgrade::Nu6_3,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(1),
        inputs: Vec::new(),
        outputs: Vec::new(),
        sapling_shielded_data: None,
        orchard_shielded_data: Some(Box::new(shielded.clone())),
        ironwood_shielded_data: Some(shielded),
    };
    let bytes = transaction.zcash_serialize_to_vec().unwrap();
    let parsed = Transaction::zcash_deserialize(bytes.as_slice()).unwrap();
    assert_eq!(parse_transaction(&bytes, parsed.hash(), 0).unwrap(), reference(&parsed, 0));
}

#[test]
fn malformed_lengths_are_bounded() {
    let mut bytes = vec![1, 0, 0, 0, 0xff];
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_transaction(&bytes, zakura_chain::transaction::Hash([0; 32]), 0),
        Err(TransactionParseError::LengthLimit { .. })
    ));
}

#[test]
fn v7_matches_zakura_known_answer_vectors() {
    for (index, vector) in V7_VECTORS.iter().enumerate() {
        let bytes = decode_hex(vector.tx_hex);
        let txid = transaction::Hash([index as u8; 32]);
        let actual = parse_transaction(&bytes, txid, index as u64)
            .unwrap_or_else(|err| panic!("vector {} failed: {err}", vector.name));

        assert_eq!(actual.sapling_spends.len(), vector.sapling_spends, "{}", vector.name);
        assert_eq!(actual.sapling_outputs.len(), vector.sapling_outputs, "{}", vector.name);
        assert_eq!(actual.orchard_actions.len(), vector.orchard_actions, "{}", vector.name);
        assert_eq!(actual.ironwood_actions.len(), vector.ironwood_actions, "{}", vector.name);

        if let Some(expected_nf) = vector.first_sapling_nf {
            assert_eq!(
                actual.sapling_spends[0],
                decode_digest(expected_nf),
                "{} sapling nf",
                vector.name
            );
        }
        if let Some(expected_cmu) = vector.first_sapling_cmu {
            assert_eq!(
                actual.sapling_outputs[0].cmu,
                decode_digest(expected_cmu),
                "{} sapling cmu",
                vector.name
            );
        }
        if let Some(expected_cm) = vector.first_orchard_cm {
            assert_eq!(
                actual.orchard_actions[0].commitment,
                decode_digest(expected_cm),
                "{} orchard cm",
                vector.name
            );
        }
        if let Some(expected_cm) = vector.first_ironwood_cm {
            assert_eq!(
                actual.ironwood_actions[0].commitment,
                decode_digest(expected_cm),
                "{} ironwood cm",
                vector.name
            );
        }
    }
}

#[test]
fn v7_parse_block_matches_parse_stored_block_across_mixed_versions() {
    let orchard_block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let v5_tx =
        orchard_block.transactions.iter().find(|tx| tx.orchard_actions().next().is_some()).unwrap();
    let v5_bytes = v5_tx.zcash_serialize_to_vec().unwrap();
    let v5_expected = reference(v5_tx, 1);

    let shielded_coinbase = decode_hex(V7_VECTORS[3].tx_hex);
    let all_bundles = decode_hex(V7_VECTORS[0].tx_hex);
    let transparent_coinbase = decode_hex(V7_VECTORS[4].tx_hex);
    let pq_only = encode_v7_tx(
        &[((5, 0), 53_000), ((7, 0), 53_000)],
        &[((7, 0), &build_v7_pq_effect())],
        &[((7, 0), &[0x01, 0x00, 0x01, 0x51])],
    );

    let tx_list = [
        (shielded_coinbase.as_slice(), transaction::Hash([0x01; 32])),
        (v5_bytes.as_slice(), v5_tx.hash()),
        (pq_only.as_slice(), transaction::Hash([0x02; 32])),
        (all_bundles.as_slice(), transaction::Hash([0x03; 32])),
        (transparent_coinbase.as_slice(), transaction::Hash([0x04; 32])),
    ];

    let previous_hash = block::Hash([0xaa; 32]);
    let hash = block::Hash([0xbb; 32]);
    let time = 1_700_000_123u32;
    let raw_bytes = build_raw_block(previous_hash, time, &tx_list);
    let raw_block = RawIndexBlock {
        height: Height(42),
        hash,
        bytes: raw_bytes,
        txids: tx_list.iter().map(|(_, txid)| *txid).collect(),
    };

    let parsed = parse_block(&raw_block).unwrap();
    let stored = parse_stored_block(42, hash, previous_hash, time, tx_list).unwrap();
    assert_eq!(parsed, stored);

    // Only the three shielded transactions survive into compact block transactions (indices 0, 1, 3).
    assert_eq!(parsed.transactions.iter().map(|tx| tx.index).collect::<Vec<_>>(), vec![0, 1, 3]);
    assert_eq!(parsed.transactions[1], v5_expected);
    assert_eq!(parsed.sapling_additions, 1 + 2);
    assert_eq!(parsed.orchard_additions, v5_expected.orchard_actions.len() as u32 + 2);
    assert_eq!(parsed.ironwood_additions, 2 + 2);
}

#[test]
fn v7_extracts_shielded_bundles_and_skips_opaque_bundles() {
    let sapling_expected = [
        &*BLOCK_MAINNET_949496_BYTES,
        &*BLOCK_MAINNET_1687106_BYTES,
        &*BLOCK_TESTNET_1842421_BYTES,
    ]
    .into_iter()
    .flat_map(|bytes| Block::zcash_deserialize(bytes.as_slice()).unwrap().transactions)
    .find(|tx| {
        tx.sapling_spends_per_anchor().next().is_some() && tx.sapling_outputs().next().is_some()
    })
    .map(|tx| reference(&tx, 3))
    .unwrap();
    let sapling_effect = build_v7_sapling_effect(&sapling_expected);

    let orchard_block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let orchard_tx =
        orchard_block.transactions.iter().find(|tx| tx.orchard_actions().next().is_some()).unwrap();
    let orchard_expected = reference(orchard_tx, 3);
    let orchard_effect = build_v7_orchard_effect(&orchard_expected.orchard_actions, 0x03);
    let ironwood_effect = build_v7_orchard_effect(&orchard_expected.orchard_actions, 0x07);

    // Legacy transparent (0, 0), PQ transparent (7, 0), and unknown bundle (9, 0) alongside shielded.
    let pq_effect = build_v7_pq_effect();
    let pq_auth = vec![0x01, 0x00, 0x03, 0xaa, 0xbb, 0xcc];

    let bytes = encode_v7_tx(
        &[((2, 0), -1000), ((3, 0), 500), ((4, 0), 500), ((7, 0), 42)],
        &[
            ((0, 0), &[0, 0]),
            ((2, 0), &sapling_effect),
            ((3, 0), &orchard_effect),
            ((4, 0), &ironwood_effect),
            ((7, 0), &pq_effect),
            ((9, 0), &[0xca, 0xfe]),
        ],
        &[((2, 0), &[0xde]), ((3, 0), &[0xad]), ((4, 0), &[0xbe]), ((7, 0), &pq_auth)],
    );
    let txid = transaction::Hash([0x77; 32]);
    let actual = parse_transaction(&bytes, txid, 3).unwrap();

    assert_eq!(actual.index, 3);
    assert_eq!(actual.txid, txid);
    assert_eq!(actual.sapling_spends, sapling_expected.sapling_spends);
    assert_eq!(actual.sapling_outputs, sapling_expected.sapling_outputs);
    assert_eq!(actual.orchard_actions, orchard_expected.orchard_actions);
    assert_eq!(actual.ironwood_actions, orchard_expected.orchard_actions);

    // Empty maps and unknown-only bundle types parse with no shielded payload.
    let empty = encode_v7_tx(&[], &[], &[]);
    assert!(!parse_transaction(&empty, txid, 0).unwrap().has_payload());
    let unknown_only = encode_v7_tx(&[], &[((9, 0), &[0x01, 0x02])], &[]);
    assert!(!parse_transaction(&unknown_only, txid, 0).unwrap().has_payload());
}

#[test]
fn v7_rejects_malformed_bundle_maps() {
    let txid = transaction::Hash([0x11; 32]);
    let orchard_block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let orchard_tx =
        orchard_block.transactions.iter().find(|tx| tx.orchard_actions().next().is_some()).unwrap();
    let orchard_effect = build_v7_orchard_effect(&reference(orchard_tx, 0).orchard_actions, 0x03);
    let sapling_block = Block::zcash_deserialize(BLOCK_MAINNET_949496_BYTES.as_slice()).unwrap();
    let sapling_tx =
        sapling_block.transactions.iter().find(|tx| tx.sapling_outputs().next().is_some()).unwrap();
    let sapling_effect = build_v7_sapling_effect(&reference(sapling_tx, 0));

    let invalid_cases: &[(&str, Vec<u8>, &str)] = &[
        (
            "zero delta",
            encode_v7_tx(&[((7, 0), 0)], &[((7, 0), &[0, 0])], &[]),
            "a zero value pool delta must be omitted",
        ),
        (
            "unsorted bundle types",
            encode_v7_tx(&[], &[((7, 0), &[0]), ((0, 0), &[0])], &[]),
            "v7 map entries must be in strictly increasing bundle type order",
        ),
        (
            "duplicate type same variant",
            encode_v7_tx(&[], &[((7, 0), &[0]), ((7, 0), &[1])], &[]),
            "v7 map entries must be in strictly increasing bundle type order",
        ),
        (
            "duplicate type different variant",
            encode_v7_tx(&[], &[((7, 0), &[0]), ((7, 1), &[1])], &[]),
            "v7 map entries must be in strictly increasing bundle type order",
        ),
        (
            "variant mismatch delta vs effect",
            encode_v7_tx(&[((7, 1), 10)], &[((7, 0), &[0])], &[]),
            "v7 entries for one bundle type must use the same variant",
        ),
        (
            "variant mismatch effect vs auth",
            encode_v7_tx(&[], &[((7, 0), &[0])], &[((7, 1), &[0])]),
            "v7 entries for one bundle type must use the same variant",
        ),
        (
            "orphan auth without effect",
            encode_v7_tx(&[], &[], &[((7, 0), &[0])]),
            "v7 authorizing data needs effecting data",
        ),
        (
            "sapling missing auth",
            encode_v7_tx(&[], &[((2, 0), &sapling_effect)], &[]),
            "v7 shielded bundle needs authorizing data",
        ),
        (
            "orchard missing auth",
            encode_v7_tx(&[], &[((3, 0), &orchard_effect)], &[]),
            "v7 shielded bundle needs authorizing data",
        ),
        (
            "ironwood missing auth",
            encode_v7_tx(&[], &[((4, 0), &orchard_effect)], &[]),
            "v7 shielded bundle needs authorizing data",
        ),
        (
            "empty sapling bundle",
            encode_v7_tx(&[], &[((2, 0), &[0x00, 0x00])], &[((2, 0), &[0x01])]),
            "an empty v7 Sapling bundle must be omitted",
        ),
        (
            "empty orchard bundle",
            encode_v7_tx(&[], &[((3, 0), &[0x00, 0x03])], &[((3, 0), &[0x01])]),
            "an empty v7 Orchard-protocol bundle must be omitted",
        ),
        (
            "unsupported sapling variant",
            encode_v7_tx(&[], &[((2, 1), &[0x00])], &[((2, 1), &[0x01])]),
            "unsupported v7 shielded bundle variant",
        ),
        (
            "unsupported orchard variant",
            encode_v7_tx(&[], &[((3, 1), &[0x00])], &[((3, 1), &[0x01])]),
            "unsupported v7 shielded bundle variant",
        ),
        (
            "unsupported ironwood variant",
            encode_v7_tx(&[], &[((4, 2), &[0x00])], &[((4, 2), &[0x01])]),
            "unsupported v7 shielded bundle variant",
        ),
    ];

    for (name, bytes, expected_reason) in invalid_cases {
        match parse_transaction(bytes, txid, 0) {
            Err(TransactionParseError::InvalidV7Bundle { reason, .. }) => {
                assert_eq!(reason, *expected_reason, "case {name}");
            }
            other => panic!("case {name}: expected InvalidV7Bundle, got {other:?}"),
        }
    }

    // Wrong version group ID.
    let mut bad_group = encode_v7_tx(&[], &[], &[]);
    bad_group[4..8].copy_from_slice(&V6_GROUP_ID.to_le_bytes());
    assert!(matches!(
        parse_transaction(&bad_group, txid, 0),
        Err(TransactionParseError::VersionGroup { actual: V6_GROUP_ID, expected: V7_GROUP_ID })
    ));
}

#[test]
fn v7_rejects_framing_bounds_and_reports_enclosing_offsets() {
    let txid = transaction::Hash([0x22; 32]);
    let orchard_block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let orchard_tx =
        orchard_block.transactions.iter().find(|tx| tx.orchard_actions().next().is_some()).unwrap();
    let orchard_effect = build_v7_orchard_effect(&reference(orchard_tx, 0).orchard_actions, 0x03);
    let sapling_block = Block::zcash_deserialize(BLOCK_MAINNET_949496_BYTES.as_slice()).unwrap();
    let sapling_tx =
        sapling_block.transactions.iter().find(|tx| tx.sapling_outputs().next().is_some()).unwrap();
    let sapling_effect = build_v7_sapling_effect(&reference(sapling_tx, 0));

    // Trailing byte inside Sapling payload reports enclosing transaction offset.
    let mut sapling_trailing = sapling_effect.clone();
    sapling_trailing.push(0x99);
    let tx_sapling_trailing =
        encode_v7_tx(&[], &[((2, 0), &sapling_trailing)], &[((2, 0), &[0x01])]);
    let expected_offset =
        20 + 1 + 1 + 2 + compact_size_len(sapling_trailing.len()) + sapling_effect.len();
    assert!(matches!(
        parse_transaction(&tx_sapling_trailing, txid, 0),
        Err(TransactionParseError::TrailingBytes { offset }) if offset == expected_offset
    ));

    // Trailing byte inside Orchard payload reports enclosing transaction offset.
    let mut orchard_trailing = orchard_effect.clone();
    orchard_trailing.push(0x99);
    let tx_orchard_trailing =
        encode_v7_tx(&[], &[((3, 0), &orchard_trailing)], &[((3, 0), &[0x01])]);
    let expected_offset =
        20 + 1 + 1 + 2 + compact_size_len(orchard_trailing.len()) + orchard_effect.len();
    assert!(matches!(
        parse_transaction(&tx_orchard_trailing, txid, 0),
        Err(TransactionParseError::TrailingBytes { offset }) if offset == expected_offset
    ));

    // Missing Orchard flags byte reports enclosing transaction offset.
    let orchard_no_flags = &orchard_effect[..orchard_effect.len() - 1];
    let tx_no_flags = encode_v7_tx(&[], &[((3, 0), orchard_no_flags)], &[((3, 0), &[0x01])]);
    let expected_offset =
        20 + 1 + 1 + 2 + compact_size_len(orchard_no_flags.len()) + orchard_no_flags.len();
    assert!(matches!(
        parse_transaction(&tx_no_flags, txid, 0),
        Err(TransactionParseError::Truncated { offset }) if offset == expected_offset
    ));

    // Trailing byte after the v7 transaction.
    let mut tx_trailing = encode_v7_tx(&[], &[], &[]);
    let end_offset = tx_trailing.len();
    tx_trailing.push(0x00);
    assert!(matches!(
        parse_transaction(&tx_trailing, txid, 0),
        Err(TransactionParseError::TrailingBytes { offset }) if offset == end_offset
    ));

    // Payload length past the end of input.
    let mut truncated_payload = v7_header_prefix();
    truncated_payload.extend_from_slice(&[0x00, 0x01, 0x07, 0x00, 0x10, 0xaa, 0xbb]);
    assert!(matches!(
        parse_transaction(&truncated_payload, txid, 0),
        Err(TransactionParseError::Truncated { .. })
    ));

    // Oversized map count (65_535) on short input is rejected before allocating (delta and effect).
    let mut huge_delta_count = v7_header_prefix();
    huge_delta_count.extend_from_slice(&[0xfd, 0xff, 0xff]);
    assert!(matches!(
        parse_transaction(&huge_delta_count, txid, 0),
        Err(TransactionParseError::Truncated { offset: 23 })
    ));
    let mut huge_effect_count = v7_header_prefix();
    huge_effect_count.extend_from_slice(&[0x00, 0xfd, 0xff, 0xff]);
    assert!(matches!(
        parse_transaction(&huge_effect_count, txid, 0),
        Err(TransactionParseError::Truncated { offset: 24 })
    ));

    // Non-canonical CompactSize in bundle type ID.
    let mut non_canonical_id = v7_header_prefix();
    non_canonical_id.extend_from_slice(&[0x00, 0x01, 0xfd, 0x07, 0x00, 0x00, 0x00, 0x00]);
    assert!(matches!(
        parse_transaction(&non_canonical_id, txid, 0),
        Err(TransactionParseError::NonCanonicalCompactSize { offset: 22 })
    ));

    // Bundle ID exceeding u32::MAX.
    let mut huge_id = v7_header_prefix();
    huge_id.extend_from_slice(&[0x00, 0x01, 0xff]);
    huge_id.extend_from_slice(&(u64::from(u32::MAX) + 1).to_le_bytes());
    huge_id.extend_from_slice(&[0x00, 0x00, 0x00]);
    assert!(matches!(
        parse_transaction(&huge_id, txid, 0),
        Err(TransactionParseError::LengthLimit { offset: 22 })
    ));
}

fn compact_size_len(value: usize) -> usize {
    match value {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    chunks
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn decode_digest(hex: &str) -> Digest {
    decode_hex(hex).try_into().unwrap()
}

fn build_raw_block(
    previous_hash: block::Hash,
    time: u32,
    transactions: &[(&[u8], transaction::Hash)],
) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_PREFIX_BYTES];
    out[0..4].copy_from_slice(&4u32.to_le_bytes());
    out[4..36].copy_from_slice(&previous_hash.0);
    out[100..104].copy_from_slice(&time.to_le_bytes());
    // Empty Equihash solution for framing tests.
    push_compact_size(&mut out, 0);
    push_compact_size(&mut out, transactions.len());
    for (tx, _) in transactions {
        out.extend_from_slice(tx);
    }
    out
}

fn v7_header_prefix() -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&(7u32 | (1 << 31)).to_le_bytes());
    out.extend_from_slice(&V7_GROUP_ID.to_le_bytes());
    // nConsensusBranchId, nLockTime, nExpiryHeight.
    out.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&100u32.to_le_bytes());
    out
}

fn push_compact_size(out: &mut Vec<u8>, value: usize) {
    match value {
        0..=252 => out.push(value as u8),
        253..=0xffff => {
            out.push(253);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(254);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(255);
            out.extend_from_slice(&(value as u64).to_le_bytes());
        }
    }
}

fn encode_v7_tx(
    deltas: &[((u32, u32), i64)],
    effects: &[((u32, u32), &[u8])],
    auths: &[((u32, u32), &[u8])],
) -> Vec<u8> {
    let mut out = v7_header_prefix();

    push_compact_size(&mut out, deltas.len());
    for &((bundle_type, variant), value) in deltas {
        push_compact_size(&mut out, bundle_type as usize);
        push_compact_size(&mut out, variant as usize);
        out.extend_from_slice(&value.to_le_bytes());
    }

    for map in [effects, auths] {
        push_compact_size(&mut out, map.len());
        for &((bundle_type, variant), payload) in map {
            push_compact_size(&mut out, bundle_type as usize);
            push_compact_size(&mut out, variant as usize);
            push_compact_size(&mut out, payload.len());
            out.extend_from_slice(payload);
        }
    }
    out
}

fn build_v7_sapling_effect(compact: &CompactTransaction) -> Vec<u8> {
    let mut out = Vec::new();
    push_compact_size(&mut out, compact.sapling_spends.len());
    for nf in &compact.sapling_spends {
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(nf);
        out.extend_from_slice(&[0u8; 32]);
    }
    push_compact_size(&mut out, compact.sapling_outputs.len());
    for output in &compact.sapling_outputs {
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&output.cmu);
        out.extend_from_slice(&output.ephemeral_key);
        out.extend_from_slice(&output.ciphertext);
        out.extend_from_slice(&[0u8; 580 - COMPACT_CIPHERTEXT_BYTES + 80]);
    }
    out
}

fn build_v7_orchard_effect(actions: &[CompactShieldedAction], flags: u8) -> Vec<u8> {
    let mut out = Vec::new();
    push_compact_size(&mut out, actions.len());
    for action in actions {
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&action.nullifier);
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&action.commitment);
        out.extend_from_slice(&action.ephemeral_key);
        out.extend_from_slice(&action.ciphertext);
        out.extend_from_slice(&[0u8; 580 - COMPACT_CIPHERTEXT_BYTES + 80]);
    }
    out.push(flags);
    out
}

fn build_v7_pq_effect() -> Vec<u8> {
    let mut out = Vec::new();
    // One PQ input: 36-byte outpoint + 4-byte sequence.
    push_compact_size(&mut out, 1);
    out.extend_from_slice(&[0xaa; 32]);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    // One PQ output: 8-byte value + 1-byte format (0) + 1-byte scheme (1 = Bonsai) + 32-byte hash.
    push_compact_size(&mut out, 1);
    out.extend_from_slice(&100_000u64.to_le_bytes());
    out.push(0x00);
    out.push(0x01);
    out.extend_from_slice(&[0xbb; 32]);
    out
}

fn reference(transaction: &Transaction, index: u64) -> CompactTransaction {
    let sapling_spends =
        transaction.sapling_spends_per_anchor().map(|spend| spend.nullifier.into()).collect();
    let sapling_outputs = transaction
        .sapling_outputs()
        .map(|output| {
            let encrypted: [u8; 580] = output.enc_ciphertext.into();
            CompactSaplingOutput {
                cmu: output.cm_u.to_bytes(),
                ephemeral_key: (&output.ephemeral_key).into(),
                ciphertext: encrypted[..COMPACT_CIPHERTEXT_BYTES].try_into().unwrap(),
            }
        })
        .collect();
    let action = |action: &zakura_chain::orchard::Action| {
        let encrypted: [u8; 580] = action.enc_ciphertext.into();
        let ephemeral_key = (&action.ephemeral_key).into();
        CompactShieldedAction {
            nullifier: action.nullifier.into(),
            commitment: action.cm_x.into(),
            ephemeral_key_shifted: shifted_ephemeral_key(&ephemeral_key),
            ephemeral_key,
            ciphertext: encrypted[..COMPACT_CIPHERTEXT_BYTES].try_into().unwrap(),
        }
    };

    CompactTransaction {
        index,
        txid: transaction.hash(),
        sapling_spends,
        sapling_outputs,
        orchard_actions: transaction.orchard_actions().map(action).collect(),
        ironwood_actions: transaction.ironwood_actions().map(action).collect(),
    }
}
