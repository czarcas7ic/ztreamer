use std::{future, time::Duration};

use serde_json::json;
use tokio::{task::JoinHandle, time::timeout};
use tonic::transport::Server;
use zakura_chain::{
    block::{Block, Height, genesis::regtest_genesis_block},
    serialization::ZcashDeserializeInto as _,
};
use zakura_test::vectors::BLOCK_TESTNET_GENESIS_BYTES;
use ztreamer_chain::test_utils::grow_chain;
use ztreamer_index::index::SEAL_DEPTH;
use ztreamer_protocol::proto::{Empty, compact_tx_streamer_client::CompactTxStreamerClient};
use ztreamer_remote::{
    Secret,
    test_utils::{MockChain, MockNode, Reply},
};

use super::*;
use crate::{
    DaemonConfig, Mode,
    launcher::Launcher,
    telemetry::GrpcSpan,
    test_utils::{free_addr, latest_block_at, node_with_chain_name, remote_config, remote_mode},
};

/// A `--replicate-from` source that no server serves. The tests here stop before the import
/// fetches from it, or test that the import fails.
const NO_SNAPSHOT: &str = "http://127.0.0.1:1/snapshot";

/// The requests that a warming-up mock answers with [`RpcCode::IN_WARMUP`]. The client sends a
/// call four times before it gives the error, thus the daemon waits at least once.
const WARMUP_REQUESTS: usize = 6;

/// A best chain from mainnet genesis to `tip`.
fn chain(tip: u32) -> Vec<Block> {
    let mut chain = Vec::new();
    grow_chain(&mut chain, tip, 0);
    chain
}

/// The configuration of a daemon on the node at `url` with the index in `dir` and the import of
/// [`NO_SNAPSHOT`].
fn config(dir: &tempfile::TempDir, url: &str) -> DaemonConfig {
    remote_config(dir.path(), url, NO_SNAPSHOT)
}

/// The configuration of a daemon on the node at `url` with the index in `dir` and no
/// `--replicate-from` source.
fn config_without_snapshot(dir: &tempfile::TempDir, url: &str) -> DaemonConfig {
    let mut config = config(dir, url);
    let Mode::Remote(remote) = &mut config.mode else { unreachable!() };
    remote.replicate_from = None;
    config
}

/// A testnet chain from the default testnet genesis to `tip`.
fn testnet_chain(tip: u32) -> Vec<Block> {
    let mut blocks = vec![BLOCK_TESTNET_GENESIS_BYTES.zcash_deserialize_into::<Block>().unwrap()];
    grow_chain(&mut blocks, tip, 0);
    blocks
}

/// The node of `config`, with no default cookie file. Thus a cookie of a local zakura does not
/// change the tests.
fn node(config: &DaemonConfig) -> RemoteNode {
    let remote = remote_mode(config);
    let client = remote.client(Path::new("/nonexistent/zakura/.cookie")).unwrap();
    RemoteNode::new(client, remote.replica())
}

/// Runs the daemon with no signal, until it stops by itself.
async fn run(config: DaemonConfig) -> Result<()> {
    let node = node(&config);
    let daemon = Launcher::new(config, Server::builder().layer(GrpcSpan::layer()))
        .run(node, future::pending());
    timeout(Duration::from_secs(30), daemon).await.expect("the daemon stops by itself")
}

/// The durable tip of the index in `dir`.
async fn durable_tip(dir: &tempfile::TempDir) -> Option<u32> {
    let index = config(dir, "http://127.0.0.1:1").index.open(&Network::Mainnet).await.unwrap();
    index.state().unwrap().durable_tip().map(|tip| tip.height)
}

/// A daemon on a free gRPC port until [`Self::stop`] sends the signal.
struct Daemon {
    signal: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl Daemon {
    fn start(dir: &tempfile::TempDir, url: &str) -> Self {
        let mut config = config(dir, url);
        config.servers.grpc_listen = free_addr();
        let node = node(&config);
        let signal = CancellationToken::new();
        let received = signal.clone().cancelled_owned();
        let daemon = Launcher::new(config, Server::builder().layer(GrpcSpan::layer())).run(
            node,
            async move {
                received.await;
                Ok(())
            },
        );
        Self { signal, task: tokio::spawn(daemon) }
    }

    /// Sends the signal. The daemon must stop without an error.
    async fn stop(self) {
        self.signal.cancel();
        timeout(Duration::from_secs(10), self.task)
            .await
            .expect("the daemon stops after the signal")
            .unwrap()
            .unwrap();
    }
}

/// True when the node got no `getblock` request.
fn read_no_block(mock: &MockNode) -> bool {
    mock.seen().iter().all(|seen| seen.body["method"] != "getblock")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_testnet_node_gives_a_testnet_index_before_the_import() {
    let dir = tempfile::tempdir().unwrap();
    let mock = node_with_chain_name("test", &MockChain::new(&testnet_chain(10))).await;

    // The import of `NO_SNAPSHOT` fails after the daemon opens the index.
    let error = run(config(&dir, &mock.url().to_string())).await.unwrap_err();

    assert_eq!(error.to_string(), "import the sealed ranges");
    let open = async |network| config(&dir, NO_SNAPSHOT).index.open(&network).await;
    assert!(open(Network::new_default_testnet()).await.is_ok());
    assert!(open(Network::Mainnet).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_an_index_of_another_network() {
    let dir = tempfile::tempdir().unwrap();
    drop(config(&dir, NO_SNAPSHOT).index.open(&Network::Mainnet).await.unwrap());
    let mock = node_with_chain_name("test", &MockChain::new(&chain(10))).await;

    let error = run(config(&dir, &mock.url().to_string())).await.unwrap_err();

    let expected = "LMDB network, genesis hash, or fixed index policy does not match";
    assert!(error.chain().any(|cause| cause.to_string() == expected), "{error:?}");
    assert!(read_no_block(&mock));
    assert_eq!(durable_tip(&dir).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_a_node_of_an_unknown_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mock = node_with_chain_name("regtest", &MockChain::new(&chain(10))).await;

    let error = run(config(&dir, &mock.url().to_string())).await.unwrap_err();

    assert!(error.to_string().contains(r#"chain "regtest""#), "{error:?}");
    assert!(read_no_block(&mock));
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none(), "no index is made");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_a_node_with_another_genesis_block() {
    let dir = tempfile::tempdir().unwrap();
    // The chain name is "test", but the genesis block is the one of mainnet.
    let mock = node_with_chain_name("test", &MockChain::new(&chain(10))).await;

    let error = run(config(&dir, &mock.url().to_string())).await.unwrap_err();

    let genesis = Network::new_default_testnet().genesis_hash();
    let expected = format!(
        "remote zakura has genesis block {}, the index needs {genesis}",
        Network::Mainnet.genesis_hash()
    );
    assert!(error.chain().any(|cause| cause.to_string() == expected), "{error:?}");
    assert!(read_no_block(&mock));
}

#[test]
fn regtest_follows_the_activation_heights_of_the_node() {
    let mut info = serde_json::to_value(GetBlockchainInfoResponse::default()).unwrap();
    info["chain"] = json!("test");
    info["upgrades"] = json!({
        "c2d6d0b4": { "name": "NU5", "activationheight": 1, "status": "active" },
        "c8e71055": { "name": "NU6", "activationheight": 3, "status": "pending" },
    });

    let network = regtest_like_node(&serde_json::from_value(info).unwrap()).unwrap();

    assert_eq!(NetworkUpgrade::current(&network, Height(2)), NetworkUpgrade::Nu5);
    assert_eq!(NetworkUpgrade::current(&network, Height(3)), NetworkUpgrade::Nu6);
}

/// A `getblockchaininfo` answer of a Testnet-genesis node that reports `upgrades`.
fn testnet_info(upgrades: serde_json::Value) -> GetBlockchainInfoResponse {
    let mut info = serde_json::to_value(GetBlockchainInfoResponse::default()).unwrap();
    info["chain"] = json!("test");
    info["upgrades"] = upgrades;
    serde_json::from_value(info).unwrap()
}

#[test]
fn public_testnet_heights_keep_the_default_testnet() {
    let nu5 = NetworkUpgrade::Nu5.activation_height(&Network::new_default_testnet()).unwrap();
    let info = testnet_info(json!({
        "c2d6d0b4": { "name": "NU5", "activationheight": nu5.0, "status": "active" },
    }));

    assert!(testnet_like_node(&info).unwrap().is_default_testnet());
}

#[test]
fn a_testnet_fork_follows_the_activation_heights_of_the_node() {
    let public = Network::new_default_testnet();
    let nu7 = NetworkUpgrade::Nu7.activation_height(&public).unwrap();
    // The fork moves NU7 above its public height, as a fork would add NU8 above the tip.
    let fork = Height(nu7.0 + 1000);
    let info = testnet_info(json!({
        "77190ad9": { "name": "NU7", "activationheight": fork.0, "status": "pending" },
    }));

    let network = testnet_like_node(&info).unwrap();

    assert!(!network.is_default_testnet());
    assert_eq!(network.genesis_hash(), public.genesis_hash());
    assert_eq!(NetworkUpgrade::Nu7.activation_height(&network), Some(fork));
    // Every other public Testnet upgrade keeps its height.
    assert_eq!(
        NetworkUpgrade::Nu5.activation_height(&network),
        NetworkUpgrade::Nu5.activation_height(&public)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_regtest_identifies_genesis_and_indexes_without_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let block = regtest_genesis_block();
    let chain = MockChain::new(std::slice::from_ref(block.as_ref()));
    // A Regtest node reports its own upgrade schedule, not the mainnet one of the vector.
    let mock = MockNode::start(move |_, request| match chain.reply(request) {
        Reply::Result(mut info) if request.body["method"] == "getblockchaininfo" => {
            info["chain"] = json!("test");
            info["upgrades"] = json!({
                "c2d6d0b4": { "name": "NU5", "activationheight": 1, "status": "pending" },
            });
            Reply::Result(info)
        }
        reply => reply,
    })
    .await;
    let mut config = config_without_snapshot(&dir, &mock.url().to_string());
    let grpc = free_addr();
    config.servers.grpc_listen = grpc;

    let remote = node(&config);
    let signal = CancellationToken::new();
    let received = signal.clone().cancelled_owned();
    let task = tokio::spawn(Launcher::new(config, Server::builder().layer(GrpcSpan::layer())).run(
        remote,
        async move {
            received.await;
            Ok(())
        },
    ));

    let latest = latest_block_at(grpc, 0, Duration::from_secs(30)).await;
    assert_eq!(latest.hash, block.hash().0);
    let mut client = CompactTxStreamerClient::connect(format!("http://{grpc}")).await.unwrap();
    let info = client.get_lightd_info(Empty {}).await.unwrap().into_inner();
    assert_eq!(info.chain_name, "regtest");

    signal.cancel();
    timeout(Duration::from_secs(10), task).await.unwrap().unwrap().unwrap();

    let regtest = Network::new_regtest(Default::default());
    let index = self::config(&dir, "http://127.0.0.1:1").index.open(&regtest).await.unwrap();
    assert_eq!(index.state().unwrap().durable_tip().map(|tip| tip.height), Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn testnet_without_snapshot_indexes_and_checks_pruning_against_durable_tip() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = testnet_chain(SEAL_DEPTH + 6);
    let pruned_chain = MockChain::new(&blocks);
    let pruned = MockNode::start(move |_, request| match pruned_chain.reply(request) {
        Reply::Result(mut info) if request.body["method"] == "getblockchaininfo" => {
            info["chain"] = json!("test");
            info["pruned"] = json!(true);
            info["pruneheight"] = json!(6);
            Reply::Result(info)
        }
        reply => reply,
    })
    .await;

    // An empty index cannot catch up from a node that pruned block 0.
    let error = run(config_without_snapshot(&dir, &pruned.url().to_string())).await.unwrap_err();
    let expected = "catch-up needs block 0, but the remote zakura node keeps block bodies only \
                    from height 6: use a node that does not prune, or an index that is durable \
                    through height 5 or above";
    assert!(error.chain().any(|cause| cause.to_string() == expected), "{error:?}");
    assert!(read_no_block(&pruned));

    // An unpruned node skips the import and indexes directly to durable height 5 (still unsealed).
    let unpruned =
        node_with_chain_name("test", &MockChain::new(&blocks[..=(SEAL_DEPTH + 5) as usize])).await;
    let mut config = config_without_snapshot(&dir, &unpruned.url().to_string());
    config.sync.index_only = true;
    run(config).await.unwrap();

    let testnet = Network::new_default_testnet();
    let state = self::config(&dir, "http://127.0.0.1:1")
        .index
        .open(&testnet)
        .await
        .unwrap()
        .state()
        .unwrap();
    assert_eq!(state.durable_tip().map(|tip| tip.height), Some(5));
    assert_eq!(state.sealed_through(), None);

    // Resuming against the pruned node (pruneheight = 6) succeeds because next_height() is 6.
    let mut resume = config_without_snapshot(&dir, &pruned.url().to_string());
    resume.sync.index_only = true;
    run(resume).await.unwrap();

    let state = self::config(&dir, "http://127.0.0.1:1")
        .index
        .open(&testnet)
        .await
        .unwrap()
        .state()
        .unwrap();
    assert_eq!(state.durable_tip().map(|tip| tip.height), Some(6));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_a_node_that_pruned_the_next_block() {
    let dir = tempfile::tempdir().unwrap();
    let chain = MockChain::new(&chain(10));
    let mock = MockNode::start(move |_, request| match chain.reply(request) {
        Reply::Result(mut info) if request.body["method"] == "getblockchaininfo" => {
            info["pruned"] = json!(true);
            info["pruneheight"] = json!(5);
            Reply::Result(info)
        }
        reply => reply,
    })
    .await;

    let error = run(config(&dir, &mock.url().to_string())).await.unwrap_err();

    let expected = "the import needs block 0, but the remote zakura node keeps block bodies only \
                    from height 5: use a node that does not prune, or an index that is sealed \
                    through height 4 or above";
    assert!(error.chain().any(|cause| cause.to_string() == expected), "{error:?}");
    assert!(read_no_block(&mock));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waits_for_the_end_of_the_warm_up() {
    let dir = tempfile::tempdir().unwrap();
    let chain = MockChain::new(&chain(10));
    let mock = MockNode::start(move |n, request| match n {
        ..WARMUP_REQUESTS => {
            Reply::Error { code: RpcCode::IN_WARMUP, message: "Loading block index..." }
        }
        _ => chain.reply(request),
    })
    .await;
    let node = node(&config(&dir, &mock.url().to_string()));

    let shutdown = CancellationToken::new();
    let info = node.blockchain_info_when_up(&shutdown);
    let info = timeout(Duration::from_secs(30), info).await.unwrap().unwrap();

    let ControlFlow::Continue(info) = info else { panic!("no shutdown was sent") };
    assert_eq!(info.blocks(), Height(10));
    assert!(mock.seen().len() > WARMUP_REQUESTS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waits_for_an_unreachable_node_until_the_signal() {
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::start(&dir, &format!("http://{}", free_addr()));

    // The client gives up a call after about 1.4 s of retries. The daemon then waits and calls
    // again, thus it is still running after 3 s.
    assert!(timeout(Duration::from_secs(3), &mut daemon.task).await.is_err());
    daemon.stop().await;

    assert_eq!(durable_tip(&dir).await, None);
}

#[test]
fn the_credentials_come_from_the_cookie_the_url_or_the_default_cookie() {
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "__cookie__:secret").unwrap();
    let missing = dir.path().join("missing");
    let remote = |url: &str, cookie: Option<&str>| {
        RemoteConfig::new(
            url.parse().unwrap(),
            cookie.map(PathBuf::from),
            Some("peer:9068".parse().unwrap()),
        )
    };
    let auth = |url, default_cookie: &Path| remote(url, None).unwrap().auth(default_cookie);
    let flag = remote("http://10.0.0.1:8232", Some("/zakura/.cookie")).unwrap();
    assert_eq!(flag.auth(&cookie), Auth::Cookie("/zakura/.cookie".into()));
    let basic = Auth::Basic { user: "user".into(), password: Secret::new("hunter2") };
    assert_eq!(auth("http://user:hunter2@localhost:8232", &cookie), basic);
    let both = remote("http://user:hunter2@localhost:8232", Some("/zakura/.cookie")).unwrap_err();
    assert_eq!(
        both.to_string(),
        "use --remote-rpc-cookie or credentials in the --remote-rpc URL, not both"
    );

    for loopback in ["http://127.0.0.1:8232", "http://localhost:8232", "http://[::1]:8232"] {
        assert_eq!(auth(loopback, &cookie), Auth::Cookie(cookie.clone()));
        assert_eq!(auth(loopback, &missing), Auth::None);
    }
    // The cookie of a local zakura does not go to another host.
    assert_eq!(auth("https://node.example:8232", &cookie), Auth::None);
}

#[tokio::test]
async fn the_node_gets_the_credentials_of_the_url_and_of_the_default_cookie() {
    let dir = tempfile::tempdir().unwrap();
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "__cookie__:secret").unwrap();
    let mock = MockNode::start(|_, _| Reply::Result(json!("00"))).await;
    let port = mock.addr().port();
    let headers = async |url: String| {
        let remote =
            RemoteConfig::new(url.parse().unwrap(), None, Some("peer:9068".parse().unwrap()));
        let client = remote.unwrap().client(&cookie).unwrap();
        assert!(!format!("{client:?}").contains("hunter2"));
        client.rpc().call::<_, String>("getbestblockhash", ()).await.unwrap();
        mock.seen().pop().unwrap().authorization
    };

    let basic = headers(format!("http://us%40er:hunter2@127.0.0.1:{port}")).await;
    assert_eq!(basic.as_deref(), Some("Basic dXNAZXI6aHVudGVyMg=="));
    let cookie = headers(format!("http://127.0.0.1:{port}")).await;
    assert_eq!(cookie.as_deref(), Some("Basic X19jb29raWVfXzpzZWNyZXQ="));
}

#[test]
fn refuses_an_upgrade_without_a_branch_id_in_this_build() {
    let info = testnet_info(json!({
        "42e13092": { "name": "NU8", "activationheight": 5_000_000, "status": "pending" },
    }));

    assert_eq!(check_branch_ids(&info).is_ok(), zakura_chain::parameters::NU8_HAS_BRANCH_ID);
}
