//! Selective parser for the wallet-scanning fields in Zcash transaction versions 1–7.

mod v7;

use zakura_chain::{block, transaction};

use crate::{
    Digest,
    epk_shift::shifted_ephemeral_key,
    types::{
        CompactSaplingOutput, CompactShieldedAction, CompactTransaction, ParsedCompactBlock,
        RawIndexBlock,
    },
};

pub(crate) const MAX_TRANSACTION_BYTES: usize = 2_000_000;
const MAX_VECTOR_ITEMS: usize = u16::MAX as usize;
const MAX_EQUIHASH_SOLUTION_BYTES: usize = 1_344;
const HEADER_PREFIX_BYTES: usize = 140;
const COMPACT_CIPHERTEXT_BYTES: usize = 52;

const OVERWINTER_GROUP_ID: u32 = 0x03c4_8270;
const SAPLING_GROUP_ID: u32 = 0x892f_2085;
const V5_GROUP_ID: u32 = 0x26a7_270a;
const V6_GROUP_ID: u32 = 0xd884_b698;
const V7_GROUP_ID: u32 = 0xffff_fff7;

const SAPLING_V4_SPEND_BYTES: usize = 384;
const SAPLING_SPEND_PREFIX_BYTES: usize = 96;
const SAPLING_OUTPUT_PREFIX_BYTES: usize = 756;
const SAPLING_V4_OUTPUT_BYTES: usize = 948;
const ORCHARD_ACTION_BYTES: usize = 820;
const BCTV14_JOINSPLIT_BYTES: usize = 1_802;
const GROTH16_JOINSPLIT_BYTES: usize = 1_698;

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum CompactParseError {
    #[error("block {height} has a truncated header")]
    TruncatedHeader { height: u32 },
    #[error("block {height} framing: {source}")]
    Framing {
        height: u32,
        #[source]
        source: TransactionParseError,
    },
    #[error("block {height} contains {transactions} transactions but Zakura supplied {txids} IDs")]
    TransactionCount { height: u32, transactions: usize, txids: usize },
    #[error("block {height} transaction {index}: {source}")]
    Transaction {
        height: u32,
        index: usize,
        #[source]
        source: TransactionParseError,
    },
    #[error("block {height} commitment count exceeds u32")]
    CommitmentCount { height: u32 },
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum TransactionParseError {
    #[error("transaction is larger than {MAX_TRANSACTION_BYTES} bytes")]
    TooLarge,
    #[error("truncated transaction at byte {offset}")]
    Truncated { offset: usize },
    #[error("non-canonical CompactSize at byte {offset}")]
    NonCanonicalCompactSize { offset: usize },
    #[error("count or length at byte {offset} exceeds its bound")]
    LengthLimit { offset: usize },
    #[error("unsupported transaction header {header:#010x}")]
    UnsupportedHeader { header: u32 },
    #[error("wrong version group ID {actual:#010x}, expected {expected:#010x}")]
    VersionGroup { actual: u32, expected: u32 },
    #[error("invalid v7 bundle structure at byte {offset}: {reason}")]
    InvalidV7Bundle { offset: usize, reason: &'static str },
    #[error("trailing bytes at byte {offset}")]
    TrailingBytes { offset: usize },
}

/// The compact transactions of one block, and the commitments that all its transactions add to
/// each pool.
struct BlockTransactions {
    height: u32,
    transactions: Vec<CompactTransaction>,
    sapling_additions: usize,
    orchard_additions: usize,
    ironwood_additions: usize,
}

impl BlockTransactions {
    const fn new(height: u32) -> Self {
        Self {
            height,
            transactions: Vec::new(),
            sapling_additions: 0,
            orchard_additions: 0,
            ironwood_additions: 0,
        }
    }

    /// Adds the commitments of `transaction`. Keeps `transaction` only if it has shielded data.
    fn push(&mut self, transaction: CompactTransaction) -> Result<(), CompactParseError> {
        let overflow = CompactParseError::CommitmentCount { height: self.height };
        self.sapling_additions = self
            .sapling_additions
            .checked_add(transaction.sapling_outputs.len())
            .ok_or(overflow)?;
        self.orchard_additions = self
            .orchard_additions
            .checked_add(transaction.orchard_actions.len())
            .ok_or(overflow)?;
        self.ironwood_additions = self
            .ironwood_additions
            .checked_add(transaction.ironwood_actions.len())
            .ok_or(overflow)?;
        if transaction.has_payload() {
            self.transactions.push(transaction);
        }
        Ok(())
    }

    /// The parsed block with these transactions.
    fn into_block(
        self,
        hash: block::Hash,
        previous_hash: block::Hash,
        time: u32,
    ) -> Result<ParsedCompactBlock, CompactParseError> {
        let height = self.height;
        let overflow = |_| CompactParseError::CommitmentCount { height };
        Ok(ParsedCompactBlock {
            height,
            hash,
            previous_hash,
            time,
            transactions: self.transactions,
            sapling_additions: self.sapling_additions.try_into().map_err(overflow)?,
            orchard_additions: self.orchard_additions.try_into().map_err(overflow)?,
            ironwood_additions: self.ironwood_additions.try_into().map_err(overflow)?,
        })
    }
}

pub fn parse_block(block: &RawIndexBlock) -> Result<ParsedCompactBlock, CompactParseError> {
    let height = block.height.0;
    let mut reader = Reader::new(&block.bytes);
    reader.skip(HEADER_PREFIX_BYTES).map_err(|_| CompactParseError::TruncatedHeader { height })?;
    let solution_bytes = reader
        .compact_size(MAX_EQUIHASH_SOLUTION_BYTES)
        .map_err(|source| CompactParseError::Framing { height, source })?;
    reader.skip(solution_bytes).map_err(|_| CompactParseError::TruncatedHeader { height })?;
    let transaction_count = reader
        .compact_size(MAX_VECTOR_ITEMS)
        .map_err(|source| CompactParseError::Framing { height, source })?;
    if transaction_count != block.txids.len() {
        return Err(CompactParseError::TransactionCount {
            height,
            transactions: transaction_count,
            txids: block.txids.len(),
        });
    }
    let previous_hash = block
        .bytes
        .get(4..36)
        .and_then(|bytes| bytes.try_into().ok())
        .map(block::Hash)
        .ok_or(CompactParseError::TruncatedHeader { height })?;
    let time = u32::from_le_bytes(
        block
            .bytes
            .get(100..104)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(CompactParseError::TruncatedHeader { height })?,
    );

    let mut transactions = BlockTransactions::new(height);
    for (index, txid) in block.txids.iter().enumerate() {
        let start = reader.offset;
        let compact = parse_transaction_from(&mut reader, *txid, index as u64)
            .map_err(|source| CompactParseError::Transaction { height, index, source })?;
        if reader.offset - start > MAX_TRANSACTION_BYTES {
            return Err(CompactParseError::Transaction {
                height,
                index,
                source: TransactionParseError::TooLarge,
            });
        }
        transactions.push(compact)?;
    }
    reader.finish().map_err(|source| CompactParseError::Framing { height, source })?;
    transactions.into_block(block.hash, previous_hash, time)
}

/// Parses a block from its stored parts: the header fields the index keeps and each transaction's
/// raw bytes with its id. This is what a `FinalizedBlockSource` of the indexer
/// calls for every block it sends; it never deserializes the transactions beyond what the compact
/// format needs.
pub fn parse_stored_block<'a>(
    height: u32,
    hash: block::Hash,
    previous_hash: block::Hash,
    time: u32,
    transactions: impl IntoIterator<Item = (&'a [u8], transaction::Hash)>,
) -> Result<ParsedCompactBlock, CompactParseError> {
    let mut compact = BlockTransactions::new(height);
    for (index, (bytes, txid)) in transactions.into_iter().enumerate() {
        let transaction = parse_transaction(bytes, txid, index as u64)
            .map_err(|source| CompactParseError::Transaction { height, index, source })?;
        compact.push(transaction)?;
    }
    compact.into_block(hash, previous_hash, time)
}

pub fn parse_transaction(
    bytes: &[u8],
    txid: transaction::Hash,
    index: u64,
) -> Result<CompactTransaction, TransactionParseError> {
    if bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(TransactionParseError::TooLarge);
    }

    let mut reader = Reader::new(bytes);
    let compact = parse_transaction_from(&mut reader, txid, index)?;
    reader.finish()?;
    Ok(compact)
}

fn parse_transaction_from(
    reader: &mut Reader<'_>,
    txid: transaction::Hash,
    index: u64,
) -> Result<CompactTransaction, TransactionParseError> {
    let header = reader.u32()?;
    let version = header & 0x7fff_ffff;
    let overwintered = header >> 31 != 0;
    let mut compact = CompactTransaction {
        index,
        txid,
        sapling_spends: Vec::new(),
        sapling_outputs: Vec::new(),
        orchard_actions: Vec::new(),
        ironwood_actions: Vec::new(),
    };

    match (version, overwintered) {
        (1, false) => {
            reader.transparent_bundle()?;
            reader.skip(4)?;
        }
        (2, false) => {
            reader.transparent_bundle()?;
            reader.skip(4)?;
            reader.joinsplits(BCTV14_JOINSPLIT_BYTES)?;
        }
        (3, true) => {
            reader.version_group(OVERWINTER_GROUP_ID)?;
            reader.transparent_bundle()?;
            reader.skip(8)?;
            reader.joinsplits(BCTV14_JOINSPLIT_BYTES)?;
        }
        (4, true) => {
            reader.version_group(SAPLING_GROUP_ID)?;
            reader.transparent_bundle()?;
            reader.skip(16)?;
            (compact.sapling_spends, compact.sapling_outputs) = reader.sapling_v4()?;
        }
        (5, true) => {
            reader.version_group(V5_GROUP_ID)?;
            reader.skip(12)?;
            reader.transparent_bundle()?;
            (compact.sapling_spends, compact.sapling_outputs) = reader.sapling_v5()?;
            compact.orchard_actions = reader.actions()?;
        }
        (6, true) => {
            reader.version_group(V6_GROUP_ID)?;
            reader.skip(12)?;
            reader.transparent_bundle()?;
            (compact.sapling_spends, compact.sapling_outputs) = reader.sapling_v5()?;
            compact.orchard_actions = reader.actions()?;
            compact.ironwood_actions = reader.actions()?;
        }
        (7, true) => {
            reader.version_group(V7_GROUP_ID)?;
            reader.skip(12)?;
            v7::parse_v7_bundles(reader, &mut compact)?;
        }
        _ => return Err(TransactionParseError::UnsupportedHeader { header }),
    }

    Ok(compact)
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(crate) const fn offset(&self) -> usize {
        self.offset
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], TransactionParseError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(TransactionParseError::LengthLimit { offset: self.offset })?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(TransactionParseError::Truncated { offset: self.offset })?;
        self.offset = end;
        Ok(bytes)
    }

    pub(crate) fn skip(&mut self, len: usize) -> Result<(), TransactionParseError> {
        self.take(len).map(|_| ())
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], TransactionParseError> {
        Ok(self.take(N)?.try_into().expect("length was checked"))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, TransactionParseError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, TransactionParseError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub(crate) fn compact_size(&mut self, max: usize) -> Result<usize, TransactionParseError> {
        let start = self.offset;
        let first = self.array::<1>()?[0];
        let value = match first {
            0..=252 => u64::from(first),
            253 => {
                let value = u16::from_le_bytes(self.array()?);
                if value < 253 {
                    return Err(TransactionParseError::NonCanonicalCompactSize { offset: start });
                }
                u64::from(value)
            }
            254 => {
                let value = self.u32()?;
                if value <= u32::from(u16::MAX) {
                    return Err(TransactionParseError::NonCanonicalCompactSize { offset: start });
                }
                u64::from(value)
            }
            255 => {
                let value = u64::from_le_bytes(self.array()?);
                if value <= u64::from(u32::MAX) {
                    return Err(TransactionParseError::NonCanonicalCompactSize { offset: start });
                }
                value
            }
        };
        let value = usize::try_from(value)
            .ok()
            .filter(|value| *value <= max)
            .ok_or(TransactionParseError::LengthLimit { offset: start })?;
        Ok(value)
    }

    pub(crate) fn count(&mut self) -> Result<usize, TransactionParseError> {
        self.compact_size(MAX_VECTOR_ITEMS)
    }

    fn skip_items(&mut self, count: usize, size: usize) -> Result<(), TransactionParseError> {
        let bytes = count
            .checked_mul(size)
            .ok_or(TransactionParseError::LengthLimit { offset: self.offset })?;
        self.skip(bytes)
    }

    fn ensure_items(&self, count: usize, size: usize) -> Result<(), TransactionParseError> {
        let bytes = count
            .checked_mul(size)
            .ok_or(TransactionParseError::LengthLimit { offset: self.offset })?;
        if bytes > self.bytes.len() - self.offset {
            return Err(TransactionParseError::Truncated { offset: self.offset });
        }
        Ok(())
    }

    fn version_group(&mut self, expected: u32) -> Result<(), TransactionParseError> {
        let actual = self.u32()?;
        if actual != expected {
            return Err(TransactionParseError::VersionGroup { actual, expected });
        }
        Ok(())
    }

    fn transparent_bundle(&mut self) -> Result<(), TransactionParseError> {
        let inputs = self.count()?;
        for _ in 0..inputs {
            self.skip(36)?;
            let script = self.compact_size(MAX_TRANSACTION_BYTES)?;
            self.skip(script)?;
            self.skip(4)?;
        }
        let outputs = self.count()?;
        for _ in 0..outputs {
            self.skip(8)?;
            let script = self.compact_size(MAX_TRANSACTION_BYTES)?;
            self.skip(script)?;
        }
        Ok(())
    }

    fn joinsplits(&mut self, item_size: usize) -> Result<(), TransactionParseError> {
        let count = self.count()?;
        self.skip_items(count, item_size)?;
        if count > 0 {
            self.skip(96)?;
        }
        Ok(())
    }

    fn sapling_v4(
        &mut self,
    ) -> Result<(Vec<Digest>, Vec<CompactSaplingOutput>), TransactionParseError> {
        let spend_count = self.count()?;
        self.ensure_items(spend_count, SAPLING_V4_SPEND_BYTES)?;
        let mut spends = Vec::with_capacity(spend_count);
        for _ in 0..spend_count {
            self.skip(64)?;
            spends.push(self.array()?);
            self.skip(SAPLING_V4_SPEND_BYTES - 96)?;
        }

        let output_count = self.count()?;
        self.ensure_items(output_count, SAPLING_V4_OUTPUT_BYTES)?;
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            outputs.push(self.sapling_output(true)?);
        }

        self.joinsplits(GROTH16_JOINSPLIT_BYTES)?;
        if spend_count > 0 || output_count > 0 {
            self.skip(64)?;
        }
        Ok((spends, outputs))
    }

    fn sapling_v5(
        &mut self,
    ) -> Result<(Vec<Digest>, Vec<CompactSaplingOutput>), TransactionParseError> {
        let (spends, outputs) = self.sapling_prefixes()?;

        if !spends.is_empty() || !outputs.is_empty() {
            self.skip(8)?;
            if !spends.is_empty() {
                self.skip(32)?;
            }
            self.skip_items(spends.len(), 192 + 64)?;
            self.skip_items(outputs.len(), 192)?;
            self.skip(64)?;
        }
        Ok((spends, outputs))
    }

    pub(crate) fn sapling_prefixes(
        &mut self,
    ) -> Result<(Vec<Digest>, Vec<CompactSaplingOutput>), TransactionParseError> {
        let spend_count = self.count()?;
        self.ensure_items(spend_count, SAPLING_SPEND_PREFIX_BYTES)?;
        let mut spends = Vec::with_capacity(spend_count);
        for _ in 0..spend_count {
            self.skip(32)?;
            spends.push(self.array()?);
            self.skip(SAPLING_SPEND_PREFIX_BYTES - 64)?;
        }

        let output_count = self.count()?;
        self.ensure_items(output_count, SAPLING_OUTPUT_PREFIX_BYTES)?;
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            outputs.push(self.sapling_output(false)?);
        }

        Ok((spends, outputs))
    }

    fn sapling_output(
        &mut self,
        includes_proof: bool,
    ) -> Result<CompactSaplingOutput, TransactionParseError> {
        self.skip(32)?;
        let cmu = self.array()?;
        let ephemeral_key = self.array()?;
        let ciphertext = self.array()?;
        self.skip(580 - COMPACT_CIPHERTEXT_BYTES + 80)?;
        if includes_proof {
            self.skip(SAPLING_V4_OUTPUT_BYTES - SAPLING_OUTPUT_PREFIX_BYTES)?;
        }
        Ok(CompactSaplingOutput { cmu, ephemeral_key, ciphertext })
    }

    fn actions(&mut self) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
        let actions = self.action_prefixes()?;

        if !actions.is_empty() {
            self.skip(1 + 8 + 32)?;
            let proof = self.compact_size(MAX_TRANSACTION_BYTES)?;
            self.skip(proof)?;
            self.skip_items(actions.len(), 64)?;
            self.skip(64)?;
        }
        Ok(actions)
    }

    pub(crate) fn action_prefixes(
        &mut self,
    ) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
        let count = self.count()?;
        self.ensure_items(count, ORCHARD_ACTION_BYTES)?;
        let mut actions = Vec::with_capacity(count);
        for _ in 0..count {
            self.skip(32)?;
            let nullifier = self.array()?;
            self.skip(32)?;
            let commitment = self.array()?;
            let ephemeral_key = self.array()?;
            let ciphertext = self.array()?;
            self.skip(580 - COMPACT_CIPHERTEXT_BYTES + 80)?;
            actions.push(CompactShieldedAction {
                nullifier,
                commitment,
                ephemeral_key_shifted: shifted_ephemeral_key(&ephemeral_key),
                ephemeral_key,
                ciphertext,
            });
        }
        Ok(actions)
    }

    pub(crate) const fn finish(&self) -> Result<(), TransactionParseError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(TransactionParseError::TrailingBytes { offset: self.offset })
        }
    }
}

#[cfg(test)]
mod tests;
