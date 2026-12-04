use super::*;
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
fn v7_extracts_shielded_bundles_and_skips_pq_transparent_bundle() {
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

    // Bundle (0, 0) legacy transparent + bundle (7, 0) PQ transparent alongside shielded bundles.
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
}

#[test]
fn v7_pq_only_transaction_parses_with_no_shielded_payload() {
    let pq_effect = build_v7_pq_effect();
    let bytes = encode_v7_tx(
        &[((5, 0), 53_000), ((7, 0), 53_000)],
        &[((7, 0), &pq_effect)],
        &[((7, 0), &[0x01, 0x00, 0x01, 0x51])],
    );
    let txid = transaction::Hash([0x42; 32]);
    let actual = parse_transaction(&bytes, txid, 1).unwrap();
    assert!(!actual.has_payload());

    // Stored block skips PQ-only transactions from the shielded compact block while keeping
    // commitment counts accurate.
    let parsed = parse_stored_block(
        10,
        block::Hash([1; 32]),
        block::Hash([2; 32]),
        1_700_000_000,
        [(bytes.as_slice(), txid)],
    )
    .unwrap();
    assert!(parsed.transactions.is_empty());
    assert_eq!(parsed.sapling_additions, 0);
    assert_eq!(parsed.orchard_additions, 0);
    assert_eq!(parsed.ironwood_additions, 0);
}

#[test]
fn v7_rejects_malformed_bundle_maps() {
    let txid = transaction::Hash([0x11; 32]);

    // Zero delta must be omitted.
    let zero_delta = encode_v7_tx(&[((7, 0), 0)], &[((7, 0), &[0, 0])], &[]);
    assert!(matches!(
        parse_transaction(&zero_delta, txid, 0),
        Err(TransactionParseError::InvalidV7Bundle { .. })
    ));

    // Bundle types must be strictly increasing.
    let unsorted = encode_v7_tx(&[], &[((7, 0), &[0]), ((0, 0), &[0])], &[]);
    assert!(matches!(
        parse_transaction(&unsorted, txid, 0),
        Err(TransactionParseError::InvalidV7Bundle { .. })
    ));

    // Variant mismatch across maps.
    let bad_variant = encode_v7_tx(&[((7, 1), 10)], &[((7, 0), &[0])], &[]);
    assert!(matches!(
        parse_transaction(&bad_variant, txid, 0),
        Err(TransactionParseError::InvalidV7Bundle { .. })
    ));

    // Auth without effect.
    let orphan_auth = encode_v7_tx(&[], &[], &[((7, 0), &[0])]);
    assert!(matches!(
        parse_transaction(&orphan_auth, txid, 0),
        Err(TransactionParseError::InvalidV7Bundle { .. })
    ));

    // Shielded bundle missing auth.
    let orchard_block = Block::zcash_deserialize(BLOCK_TESTNET_1842421_BYTES.as_slice()).unwrap();
    let orchard_tx =
        orchard_block.transactions.iter().find(|tx| tx.orchard_actions().next().is_some()).unwrap();
    let orchard_effect = build_v7_orchard_effect(&reference(orchard_tx, 0).orchard_actions, 0x03);
    let missing_auth = encode_v7_tx(&[], &[((3, 0), &orchard_effect)], &[]);
    assert!(matches!(
        parse_transaction(&missing_auth, txid, 0),
        Err(TransactionParseError::InvalidV7Bundle { .. })
    ));

    // Empty Orchard bundle must be omitted.
    let empty_orchard = encode_v7_tx(&[], &[((3, 0), &[0x00, 0x03])], &[((3, 0), &[0x01])]);
    assert!(matches!(
        parse_transaction(&empty_orchard, txid, 0),
        Err(TransactionParseError::InvalidV7Bundle { .. })
    ));

    // Wrong version group ID.
    let mut bad_group = encode_v7_tx(&[], &[], &[]);
    bad_group[4..8].copy_from_slice(&V6_GROUP_ID.to_le_bytes());
    assert!(matches!(
        parse_transaction(&bad_group, txid, 0),
        Err(TransactionParseError::VersionGroup { actual: V6_GROUP_ID, expected: V7_GROUP_ID })
    ));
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
    let mut out = Vec::new();
    // Overwintered v7 header.
    out.extend_from_slice(&(7u32 | (1 << 31)).to_le_bytes());
    out.extend_from_slice(&V7_GROUP_ID.to_le_bytes());
    // nConsensusBranchId, nLockTime, nExpiryHeight.
    out.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&100u32.to_le_bytes());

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
