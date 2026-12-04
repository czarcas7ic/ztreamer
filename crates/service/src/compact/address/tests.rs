use std::{collections::HashSet, ops::RangeInclusive, sync::Arc};

use sapling_crypto::Node as SaplingNode;
use tokio::sync::watch;
use tokio_stream::StreamExt as _;
use zakura_chain::{
    amount::{Amount, NonNegative},
    block, ironwood, orchard,
    parameters::Network,
    serialization::ZcashDeserialize as _,
    subtree::NoteCommitmentSubtreeIndex,
    transaction::{self, Transaction, UnminedTx},
    transparent,
};
use zakura_test::vectors::BLOCK_MAINNET_949496_BYTES;
use ztreamer_backend::{
    AddressUtxo, AddressUtxoOutput, BackendError, BlockHandle, MinedTransaction, PqOutput,
    StandardFee, StateBackend, Submission, Subtrees, TransparentAddress, TreeState,
};
use ztreamer_index::index::Index;
use ztreamer_protocol::proto;
use ztreamer_sync::head::ServingSnapshot;

use crate::{CompactService, test_utils::EmptyChain};

/// Valid Bech32m mainnet PQ transparent address (`tpq1qp...`, 64 chars).
const PQ_MAINNET_ADDRESS: &str = "tpq1qpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqcu3qd";
const LEGACY_MAINNET_ADDRESS: &str = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";

#[derive(Clone)]
struct PqMockBackend {
    pq_enabled: bool,
    utxos: Vec<AddressUtxo>,
    pq_tx: Option<Arc<Transaction>>,
}

#[tonic::async_trait]
impl StateBackend for PqMockBackend {
    fn network(&self) -> Network {
        Network::Mainnet
    }

    fn supports_pq_transparent(&self) -> bool {
        self.pq_enabled
    }

    async fn tip_height(&self) -> Result<Option<block::Height>, BackendError> {
        Ok(Some(block::Height(100)))
    }

    async fn block(&self, hash: block::Hash) -> Result<Option<BlockHandle>, BackendError> {
        EmptyChain.block(hash).await
    }

    async fn block_at_height(
        &self,
        height: block::Height,
    ) -> Result<Option<BlockHandle>, BackendError> {
        EmptyChain.block_at_height(height).await
    }

    async fn transaction(
        &self,
        hash: transaction::Hash,
    ) -> Result<Option<MinedTransaction>, BackendError> {
        Ok(self.pq_tx.as_ref().filter(|tx| tx.hash() == hash).map(|tx| MinedTransaction {
            transaction: Arc::clone(tx).into(),
            height: block::Height(50),
        }))
    }

    async fn tree_state(&self, hash: block::Hash) -> Result<TreeState, BackendError> {
        EmptyChain.tree_state(hash).await
    }

    async fn sapling_subtrees(
        &self,
        start: NoteCommitmentSubtreeIndex,
        limit: Option<NoteCommitmentSubtreeIndex>,
    ) -> Result<Subtrees<SaplingNode>, BackendError> {
        EmptyChain.sapling_subtrees(start, limit).await
    }

    async fn orchard_subtrees(
        &self,
        start: NoteCommitmentSubtreeIndex,
        limit: Option<NoteCommitmentSubtreeIndex>,
    ) -> Result<Subtrees<orchard::tree::Node>, BackendError> {
        EmptyChain.orchard_subtrees(start, limit).await
    }

    async fn ironwood_subtrees(
        &self,
        start: NoteCommitmentSubtreeIndex,
        limit: Option<NoteCommitmentSubtreeIndex>,
    ) -> Result<Subtrees<ironwood::tree::Node>, BackendError> {
        EmptyChain.ironwood_subtrees(start, limit).await
    }

    async fn address_transaction_ids(
        &self,
        address: TransparentAddress,
        _heights: RangeInclusive<block::Height>,
    ) -> Result<Vec<transaction::Hash>, BackendError> {
        if address.is_pq() {
            Ok(self.pq_tx.iter().map(|tx| tx.hash()).collect())
        } else {
            Ok(Vec::new())
        }
    }

    async fn address_balance(
        &self,
        addresses: HashSet<TransparentAddress>,
    ) -> Result<Amount<NonNegative>, BackendError> {
        let total: u64 = self
            .utxos
            .iter()
            .filter(|utxo| addresses.contains(&utxo.address))
            .map(|utxo| u64::from(utxo.output.value()))
            .sum();
        Ok(Amount::try_from(total).unwrap())
    }

    async fn address_utxos(
        &self,
        addresses: HashSet<TransparentAddress>,
    ) -> Result<Vec<AddressUtxo>, BackendError> {
        Ok(self.utxos.iter().filter(|utxo| addresses.contains(&utxo.address)).cloned().collect())
    }

    async fn mempool_transactions(&self) -> Result<Vec<UnminedTx>, BackendError> {
        EmptyChain.mempool_transactions().await
    }

    async fn submit_transaction(
        &self,
        transaction: Transaction,
    ) -> Result<Submission, BackendError> {
        EmptyChain.submit_transaction(transaction).await
    }

    async fn standard_fee(&self) -> Result<StandardFee, BackendError> {
        EmptyChain.standard_fee().await
    }
}

fn service_with_backend(backend: PqMockBackend) -> (CompactService, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let index =
        Arc::new(Index::open(dir.path(), 10 << 20, "Mainnet", block::Hash([9; 32])).unwrap());
    let state = index.state().unwrap();
    let (tx, rx) = watch::channel(ServingSnapshot::from(state));
    tx.send_modify(|snapshot| snapshot.tip_fresh = true);
    let service = CompactService::with_backend(index, rx, "main", backend);
    (service, dir)
}

#[tokio::test]
async fn pq_utxos_balance_and_transactions_work_end_to_end() {
    let block = block::Block::zcash_deserialize(BLOCK_MAINNET_949496_BYTES.as_slice()).unwrap();
    let sample_tx = Arc::clone(&block.transactions[0]);
    let legacy_addr = TransparentAddress::parse(LEGACY_MAINNET_ADDRESS, &Network::Mainnet).unwrap();
    let pq_addr = TransparentAddress::parse(PQ_MAINNET_ADDRESS, &Network::Mainnet).unwrap();
    let txid = transaction::Hash([0x5a; 32]);
    let script_hash = [0x3c; 32];
    let backend = PqMockBackend {
        pq_enabled: true,
        pq_tx: Some(sample_tx),
        utxos: vec![
            AddressUtxo {
                address: legacy_addr,
                outpoint: transparent::OutPoint { hash: txid, index: 0 },
                output: AddressUtxoOutput::Legacy(transparent::Output {
                    value: Amount::try_from(25_000u64).unwrap(),
                    lock_script: transparent::Script::new(&[0x76, 0xa9]),
                }),
                height: block::Height(50),
            },
            AddressUtxo {
                address: pq_addr,
                outpoint: transparent::OutPoint { hash: txid, index: 1 },
                output: AddressUtxoOutput::Pq {
                    value: Amount::try_from(100_000u64).unwrap(),
                    pq: PqOutput { format: 0, scheme: 1, script_hash },
                },
                height: block::Height(50),
            },
        ],
    };
    let (service, _dir) = service_with_backend(backend);

    assert!(service.lightd_info().pq_transparent_support);

    let replies = service
        .address_utxos(proto::GetAddressUtxosArg {
            addresses: vec![LEGACY_MAINNET_ADDRESS.into(), PQ_MAINNET_ADDRESS.into()],
            start_height: 0,
            max_entries: 0,
        })
        .await
        .unwrap();
    assert_eq!(replies.len(), 2);

    assert_eq!(replies[0].address, LEGACY_MAINNET_ADDRESS);
    assert_eq!(replies[0].index, 0);
    assert_eq!(replies[0].script, vec![0x76, 0xa9]);
    assert_eq!(replies[0].value_zat, 25_000);
    assert!(replies[0].pq.is_none());

    assert_eq!(replies[1].address, PQ_MAINNET_ADDRESS);
    assert_eq!(replies[1].index, 1);
    assert!(replies[1].script.is_empty());
    assert_eq!(replies[1].value_zat, 100_000);
    assert_eq!(
        replies[1].pq,
        Some(proto::PqOutputData { format: 0, scheme: 1, script_hash: script_hash.to_vec() })
    );

    let balance = service
        .taddress_balance(vec![LEGACY_MAINNET_ADDRESS.into(), PQ_MAINNET_ADDRESS.into()])
        .await
        .unwrap();
    assert_eq!(balance.value_zat, 125_000);

    let mut stream = service
        .taddress_transactions(proto::TransparentAddressBlockFilter {
            address: PQ_MAINNET_ADDRESS.into(),
            range: Some(proto::BlockRange {
                start: Some(proto::BlockId { height: 1, hash: Vec::new() }),
                end: Some(proto::BlockId { height: 100, hash: Vec::new() }),
                pool_types: Vec::new(),
            }),
        })
        .await
        .unwrap();
    let raw = stream.next().await.unwrap().unwrap();
    assert_eq!(raw.height, 50);
    assert!(!raw.data.is_empty());
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn pq_addresses_return_unimplemented_when_backend_lacks_pq_support() {
    let (service, _dir) =
        service_with_backend(PqMockBackend { pq_enabled: false, utxos: Vec::new(), pq_tx: None });
    assert!(!service.lightd_info().pq_transparent_support);

    let error = service
        .address_utxos(proto::GetAddressUtxosArg {
            addresses: vec![PQ_MAINNET_ADDRESS.into()],
            start_height: 0,
            max_entries: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unimplemented);
}
