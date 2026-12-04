//! Cursor-based byte reader for selective Zcash transaction parsing.

use crate::{
    Digest,
    epk_shift::shifted_ephemeral_key,
    types::{CompactSaplingOutput, CompactShieldedAction},
};

use super::{
    COMPACT_CIPHERTEXT_BYTES, GROTH16_JOINSPLIT_BYTES, MAX_TRANSACTION_BYTES, MAX_VECTOR_ITEMS,
    TransactionParseError,
};

const SAPLING_V4_SPEND_BYTES: usize = 384;
const SAPLING_SPEND_PREFIX_BYTES: usize = 96;
const SAPLING_OUTPUT_PREFIX_BYTES: usize = 756;
const SAPLING_V4_OUTPUT_BYTES: usize = 948;
const ORCHARD_ACTION_BYTES: usize = 820;

/// Bounds-checked little-endian slice reader with an optional base offset for nested payloads.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    base_offset: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0, base_offset: 0 }
    }

    pub(crate) const fn with_base(bytes: &'a [u8], base_offset: usize) -> Self {
        Self { bytes, offset: 0, base_offset }
    }

    pub(crate) const fn offset(&self) -> usize {
        self.base_offset + self.offset
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], TransactionParseError> {
        let error_offset = self.offset();
        let end = self
            .offset
            .checked_add(len)
            .ok_or(TransactionParseError::LengthLimit { offset: error_offset })?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(TransactionParseError::Truncated { offset: error_offset })?;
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
        let start = self.offset();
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

    pub(crate) fn ensure_items(
        &self,
        count: usize,
        size: usize,
    ) -> Result<(), TransactionParseError> {
        let error_offset = self.offset();
        let bytes = count
            .checked_mul(size)
            .ok_or(TransactionParseError::LengthLimit { offset: error_offset })?;
        if bytes > self.bytes.len() - self.offset {
            return Err(TransactionParseError::Truncated { offset: error_offset });
        }
        Ok(())
    }

    pub(crate) fn version_group(&mut self, expected: u32) -> Result<(), TransactionParseError> {
        let actual = self.u32()?;
        if actual != expected {
            return Err(TransactionParseError::VersionGroup { actual, expected });
        }
        Ok(())
    }

    pub(crate) fn transparent_bundle(&mut self) -> Result<(), TransactionParseError> {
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

    pub(crate) fn joinsplits(&mut self, item_size: usize) -> Result<(), TransactionParseError> {
        let count = self.count()?;
        self.skip_items(count, item_size)?;
        if count > 0 {
            self.skip(96)?;
        }
        Ok(())
    }

    pub(crate) fn sapling_v4(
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

    pub(crate) fn sapling_v5(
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

    pub(crate) fn actions(&mut self) -> Result<Vec<CompactShieldedAction>, TransactionParseError> {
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
            Err(TransactionParseError::TrailingBytes { offset: self.offset() })
        }
    }

    fn skip_items(&mut self, count: usize, size: usize) -> Result<(), TransactionParseError> {
        let bytes = count
            .checked_mul(size)
            .ok_or(TransactionParseError::LengthLimit { offset: self.offset() })?;
        self.skip(bytes)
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
}
