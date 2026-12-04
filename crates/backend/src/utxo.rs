//! Unspent transparent output shapes for legacy and post-quantum coins.

use zakura_chain::{
    amount::{Amount, NonNegative},
    block, transparent,
};

use crate::{PqLock, TransparentAddress};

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

/// The value and locking data of an unspent transparent output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressUtxoOutput {
    /// A legacy P2PKH or P2SH output with its value and lock script.
    Legacy(transparent::Output),
    /// A v7 post-quantum transparent output (which has no legacy `scriptPubKey`).
    Pq {
        /// The output value in zatoshis.
        value: Amount<NonNegative>,
        /// The output's parameter set header and script commitment.
        lock: PqLock,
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
