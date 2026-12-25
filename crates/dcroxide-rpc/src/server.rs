// SPDX-License-Identifier: ISC
//! The RPC server scaffold (dcrd internal/rpcserver `Server`/`Config`),
//! carrying the configuration surface the ported command handlers
//! consume.  The chain sits behind the [`RpcChain`] trait standing in
//! for the used subset of dcrd's `Chain` interface, and the other
//! `Config` interfaces the handlers reach (the sync manager, connection
//! manager, mempool, block templater, indexers, and the rest) each have
//! a trait here, implemented by the daemon.

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_dcrjson::RPCError;
use dcroxide_standalone::SubsidyCache;
use dcroxide_uint256::Uint256;
use dcroxide_wire::{BlockHeader, Message, MsgBlock, MsgMixPairReq, MsgTx};

use crate::rpcerrors::rpc_internal_err;

/// The error text a server seam's trait default reports when the
/// daemon has not wired that seam up.
///
/// dcrd has no counterpart: every interface in its `rpcserver.Config`
/// is satisfied by a concrete type at construction, so a seam without
/// an implementation is a build defect rather than a chain failure.
/// Reporting it as an ordinary error value — which the handlers wrap
/// into the JSON-RPC internal error the same way they wrap a chain
/// failure — keeps a request against an unwired seam from unwinding
/// the handler thread, since a remote caller must never be able to
/// panic a handler.
pub(crate) fn unwired_seam(seam: &str) -> String {
    format!("RPC server seam {seam} is not wired in this build")
}

/// The chain operations the ported handlers perform (the used subset
/// of dcrd's `rpcserver.Chain` interface; it grows with each handler
/// slice).
pub trait RpcChain {
    /// The current best chain snapshot (dcrd `BestSnapshot`).
    fn best_snapshot(&self) -> RpcBestState {
        unimplemented!("best_snapshot")
    }
    /// The hash and height of the current best known header (dcrd
    /// `BestHeader`).
    fn best_header(&self) -> (Hash, i64) {
        unimplemented!("best_header")
    }
    /// The block with the given hash (dcrd `BlockByHash`).
    fn block_by_hash(&self, _hash: &Hash) -> Result<MsgBlock, String> {
        Err(unwired_seam("block_by_hash"))
    }
    /// The serialized bytes of the block with the given hash, failing as
    /// [`RpcChain::block_by_hash`] does (dcrd `BlockByHash` then
    /// `Block.Bytes`, the bytes the block was read from).  The default
    /// serializes the decoded block; a store holding the serialization
    /// can hand it over without decoding it only to encode it again.
    fn block_bytes_by_hash(&self, hash: &Hash) -> Result<Vec<u8>, String> {
        self.block_by_hash(hash).map(|block| block.serialize())
    }
    /// The main chain block at the given height (dcrd
    /// `BlockByHeight`).
    fn block_by_height(&self, _height: i64) -> Result<MsgBlock, String> {
        Err(unwired_seam("block_by_height"))
    }
    /// The hash of the main chain block at the given height (dcrd
    /// `BlockHashByHeight`).
    fn block_hash_by_height(&self, _height: i64) -> Result<Hash, String> {
        Err(unwired_seam("block_hash_by_height"))
    }
    /// The hashes of the main chain blocks in the height range
    /// `[start, end)` (dcrd `HeightRange`).
    fn height_range(&self, _start: i64, _end: i64) -> Result<Vec<Hash>, String> {
        Err(unwired_seam("height_range"))
    }
    /// The height of the main chain block with the given hash (dcrd
    /// `BlockHeightByHash`).
    fn block_height_by_hash(&self, _hash: &Hash) -> Result<i64, String> {
        Err(unwired_seam("block_height_by_hash"))
    }
    /// The current chain tips (dcrd `ChainTips`).
    ///
    /// The signature cannot carry a failure, so the unwired default
    /// reports no tips rather than unwinding a handler thread on a
    /// remote request.
    fn chain_tips(&self) -> Vec<RpcChainTip> {
        Vec::new()
    }
    /// The cumulative work of the block with the given hash (dcrd
    /// `ChainWork`).
    fn chain_work(&self, _hash: &Hash) -> Result<Uint256, String> {
        Err(unwired_seam("chain_work"))
    }
    /// The header of the block with the given hash (dcrd
    /// `HeaderByHash`).
    fn header_by_hash(&self, _hash: &Hash) -> Result<BlockHeader, String> {
        Err(unwired_seam("header_by_hash"))
    }
    /// Whether the chain believes it is current (dcrd `IsCurrent`).
    fn is_current(&self) -> bool {
        unimplemented!("is_current")
    }
    /// The headers after the first known block in the provided
    /// locators up to the stop hash (dcrd `LocateHeaders`).
    fn locate_headers(&self, _locators: &[Hash], _hash_stop: &Hash) -> Vec<BlockHeader> {
        unimplemented!("locate_headers")
    }
    /// Whether the block is in the main chain (dcrd
    /// `MainChainHasBlock`).
    fn main_chain_has_block(&self, _hash: &Hash) -> bool {
        unimplemented!("main_chain_has_block")
    }
    /// The maximum allowed block size as of the given block (dcrd
    /// `MaxBlockSize`).
    fn max_block_size(&self, _prev_blk_hash: &Hash) -> Result<i64, String> {
        Err(unwired_seam("max_block_size"))
    }
    /// The past median time of the block with the given hash, as unix
    /// seconds (dcrd `MedianTimeByHash`).
    fn median_time_by_hash(&self, _hash: &Hash) -> Result<i64, String> {
        Err(unwired_seam("median_time_by_hash"))
    }
    /// The next threshold state of the given agenda as of the given
    /// block (dcrd `NextThresholdState`).
    fn next_threshold_state(
        &self,
        _prev_blk_hash: &Hash,
        _deployment_id: &str,
    ) -> Result<crate::helpers::threshold::State, String> {
        unimplemented!("next_threshold_state")
    }
    /// The height the agenda's state last changed (dcrd
    /// `StateLastChangedHeight`).
    fn state_last_changed_height(&self, _hash: &Hash, _deployment_id: &str) -> Result<i64, String> {
        Err(unwired_seam("state_last_changed_height"))
    }
    /// Whether the blake3 proof of work agenda is active (dcrd
    /// `IsBlake3PowAgendaActive`).
    fn is_blake3_pow_agenda_active(&self, _prev_blk_hash: &Hash) -> Result<bool, String> {
        Err(unwired_seam("is_blake3_pow_agenda_active"))
    }
    /// The expected next stake difficulty given a number of new
    /// tickets, or assuming the max possible when set (dcrd
    /// `EstimateNextStakeDifficulty`).
    fn estimate_next_stake_difficulty(
        &self,
        _hash: &Hash,
        _new_tickets: i64,
        _use_max_tickets: bool,
    ) -> Result<i64, String> {
        Err(unwired_seam("estimate_next_stake_difficulty"))
    }
    /// Whether the ticket is currently live (dcrd `CheckLiveTicket`).
    fn check_live_ticket(&self, _hash: &Hash) -> bool {
        unimplemented!("check_live_ticket")
    }
    /// Whether each of the tickets is currently live (dcrd
    /// `CheckLiveTickets`).
    fn check_live_tickets(&self, _hashes: &[Hash]) -> Vec<bool> {
        unimplemented!("check_live_tickets")
    }
    /// The final height of the stake version interval containing the
    /// given height (dcrd `CalcWantHeight`).
    ///
    /// The signature cannot carry a failure, so the unwired default
    /// answers zero rather than unwinding a handler thread; every
    /// caller pairs it with a fallible seam whose unwired default
    /// then fails the request outright.
    fn calc_want_height(&self, _interval: i64, _height: i64) -> i64 {
        0
    }
    /// The stake versions of the count blocks ending at the given hash
    /// (dcrd `GetStakeVersions`).
    fn get_stake_versions(
        &self,
        _hash: &Hash,
        _count: i32,
    ) -> Result<Vec<RpcStakeVersions>, String> {
        Err(unwired_seam("get_stake_versions"))
    }
    /// The agendas for the given vote version as of the given block
    /// (dcrd `GetVoteInfo`).
    fn get_vote_info(
        &self,
        _hash: &Hash,
        _version: u32,
    ) -> Result<Vec<dcroxide_chaincfg::ConsensusDeployment>, VoteInfoFailure> {
        Err(VoteInfoFailure {
            is_unknown_deployment_version: false,
            message: unwired_seam("get_vote_info"),
        })
    }
    /// The total number of votes cast with the given version (dcrd
    /// `CountVoteVersion`).
    fn count_vote_version(&self, _version: u32) -> Result<u32, String> {
        Err(unwired_seam("count_vote_version"))
    }
    /// The cumulative vote counts for the given agenda (dcrd
    /// `GetVoteCounts`).
    fn get_vote_counts(
        &self,
        _version: u32,
        _deployment_id: &str,
    ) -> Result<RpcVoteCounts, String> {
        Err(unwired_seam("get_vote_counts"))
    }
    /// Atomic `getvoteinfo` snapshot: reads the tip, deployments,
    /// version vote count, threshold states, and started agenda counts
    /// against one consistent tip.
    fn vote_info_snapshot(&self, version: u32) -> Result<RpcVoteInfoSnapshot, VoteInfoError> {
        let snapshot = self.best_snapshot();
        let agendas = self
            .get_vote_info(&snapshot.hash, version)
            .map_err(VoteInfoError::GetVoteInfo)?;
        let total_votes = self
            .count_vote_version(version)
            .map_err(|e| VoteInfoError::Internal("Could not count voter versions", e))?;
        let mut entries = Vec::with_capacity(agendas.len());
        for agenda in agendas {
            let state = self
                .next_threshold_state(&snapshot.hash, agenda.vote.id)
                .map_err(|e| VoteInfoError::Internal("Could not fetch next threshold state", e))?;
            let counts = if state == crate::helpers::threshold::State::Started {
                Some(
                    self.get_vote_counts(version, agenda.vote.id)
                        .map_err(|e| VoteInfoError::Internal("Could not obtain vote count", e))?,
                )
            } else {
                None
            };
            entries.push((agenda, state, counts));
        }
        Ok(RpcVoteInfoSnapshot {
            snapshot,
            total_votes,
            entries,
        })
    }
    /// The total value of the live ticket pool (dcrd
    /// `TicketPoolValue`).
    fn ticket_pool_value(&self) -> Result<i64, String> {
        Err(unwired_seam("ticket_pool_value"))
    }
    /// The treasury balance as of the given block (dcrd
    /// `TreasuryBalance`).
    fn treasury_balance(&self, _hash: &Hash) -> Result<RpcTreasuryBalance, TreasuryBalanceFailure> {
        Err(TreasuryBalanceFailure {
            is_unknown_block: false,
            is_no_treasury_balance: false,
            message: unwired_seam("treasury_balance"),
        })
    }
    /// The currently live tickets (dcrd `LiveTickets`).
    fn live_tickets(&self) -> Result<Vec<Hash>, String> {
        Err(unwired_seam("live_tickets"))
    }
    /// The unspent output entry for the outpoint, `None` when it does
    /// not exist (dcrd `FetchUtxoEntry`).
    fn fetch_utxo_entry(
        &self,
        _tx_hash: &Hash,
        _index: u32,
        _tree: i8,
    ) -> Result<Option<RpcUtxoEntry>, String> {
        unimplemented!("fetch_utxo_entry")
    }
    /// Read the chain tip and an unspent output entry atomically against
    /// the same tip so `gettxout` confirmations cannot go non-positive
    /// across a concurrent block connect.
    fn fetch_utxo_entry_with_tip(
        &self,
        tx_hash: &Hash,
        index: u32,
        tree: i8,
    ) -> Result<(RpcBestState, Option<RpcUtxoEntry>), String> {
        let best = self.best_snapshot();
        let entry = self.fetch_utxo_entry(tx_hash, index, tree)?;
        Ok((best, entry))
    }
    /// Statistics on the unspent transaction output set (dcrd
    /// `FetchUtxoStats`).
    fn fetch_utxo_stats(&self) -> Result<RpcUtxoStats, String> {
        Err(unwired_seam("fetch_utxo_stats"))
    }
    /// Read the chain tip and UTXO set statistics atomically against
    /// the same tip (flushing and opening the read snapshot under one
    /// chain lock before walking unlocked).
    fn fetch_utxo_stats_with_tip(&self) -> Result<(RpcBestState, RpcUtxoStats), String> {
        let best = self.best_snapshot();
        let stats = self.fetch_utxo_stats()?;
        Ok((best, stats))
    }
    /// The live tickets paying to the given stake address (dcrd
    /// `TicketsWithAddress`).
    fn tickets_with_address(
        &self,
        _addr: &dcroxide_txscript::stdaddr::Address,
    ) -> Result<Vec<Hash>, String> {
        Err(unwired_seam("tickets_with_address"))
    }
    /// Manually invalidate the block as though it violated a
    /// consensus rule (dcrd `InvalidateBlock`).
    fn invalidate_block(&self, _hash: &Hash) -> Result<(), InvalidateBlockFailure> {
        Err(InvalidateBlockFailure {
            is_unknown_block: false,
            is_invalidate_genesis: false,
            message: unwired_seam("invalidate_block"),
        })
    }
    /// Manually reconsider a previously invalidated block (dcrd
    /// `ReconsiderBlock`).
    fn reconsider_block(&self, _hash: &Hash) -> Result<(), ReconsiderBlockFailure> {
        Err(ReconsiderBlockFailure {
            is_unknown_block: false,
            all_rule_errs: false,
            message: unwired_seam("reconsider_block"),
        })
    }
    /// The header of the main chain block at the given height (dcrd
    /// `HeaderByHeight`; the error text only feeds the wrapped
    /// internal error).
    fn header_by_height(&self, _height: i64) -> Result<BlockHeader, String> {
        Err(unwired_seam("header_by_height"))
    }
    /// Whether the treasury agenda is active as of the block AFTER the
    /// given block (dcrd `IsTreasuryAgendaActive`).
    fn is_treasury_agenda_active(&self, _prev_blk_hash: &Hash) -> Result<bool, String> {
        Err(unwired_seam("is_treasury_agenda_active"))
    }
    /// Whether the DCP0010 subsidy split agenda is active (dcrd
    /// `IsSubsidySplitAgendaActive`).
    fn is_subsidy_split_agenda_active(&self, _prev_blk_hash: &Hash) -> Result<bool, String> {
        Err(unwired_seam("is_subsidy_split_agenda_active"))
    }
    /// Whether the DCP0012 subsidy split agenda is active (dcrd
    /// `IsSubsidySplitR2AgendaActive`).
    fn is_subsidy_split_r2_agenda_active(&self, _prev_blk_hash: &Hash) -> Result<bool, String> {
        Err(unwired_seam("is_subsidy_split_r2_agenda_active"))
    }
    /// Whether the automatic ticket revocations agenda is active as of
    /// the block AFTER the given block (dcrd
    /// `IsAutoRevocationsAgendaActive`).
    fn is_auto_revocations_agenda_active(&self, _prev_blk_hash: &Hash) -> Result<bool, String> {
        Err(unwired_seam("is_auto_revocations_agenda_active"))
    }
    /// The hashes of the blocks a treasury spend was mined in (dcrd
    /// `FetchTSpend`; the error only drives the not-found result).
    fn fetch_tspend(&self, _tspend: &Hash) -> Result<Vec<Hash>, String> {
        Err(unwired_seam("fetch_tspend"))
    }
    /// The entire generation of blocks stemming from the parent of
    /// the current tip (dcrd `TipGeneration`).
    fn tip_generation(&self) -> Vec<Hash> {
        Vec::new()
    }
    /// The winning tickets of the block with the given hash (dcrd
    /// `LotteryDataForBlock`; only the tickets are consumed and the
    /// failure is log-only).
    fn lottery_data_for_block(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
        Err(unwired_seam("lottery_data_for_block"))
    }
    /// The (yes, no) vote tally for the treasury spend counted up to
    /// the given block (dcrd `TSpendCountVotes`; u32 tallies per
    /// dcrd 2.2).
    fn tspend_count_votes(
        &self,
        _check_block: &Hash,
        _tspend: &MsgTx,
    ) -> Result<(u32, u32), TSpendCountVotesFailure> {
        unimplemented!("tspend_count_votes")
    }
}

/// A treasury spend vote count failure with the classification the
/// handler needs.
#[derive(Debug, Clone)]
pub struct TSpendCountVotesFailure {
    /// Whether the failure is dcrd `blockchain.ErrUnknownBlock`.
    pub is_unknown_block: bool,
    /// The error text.
    pub message: String,
}

/// A transaction index entry (the used subset of dcrd
/// `indexers.TxIndexEntry`).
#[derive(Debug, Clone)]
pub struct RpcTxIndexEntry {
    /// The hash of the block containing the transaction.
    pub block_hash: Hash,
    /// The byte offset of the transaction within the serialized block.
    pub offset: u32,
    /// The length of the serialized transaction.
    pub len: u32,
    /// The offset of the transaction within the block's regular tree.
    pub block_index: u32,
}

/// The transaction index operations the ported handlers perform (the
/// used subset of dcrd's `rpcserver.TxIndexer` interface).
pub trait RpcTxIndexer {
    /// The human-readable index name (dcrd `Name`).
    fn name(&self) -> String {
        unimplemented!("name")
    }
    /// The current index tip (dcrd `Tip`).
    fn tip(&self) -> Result<(i64, Hash), String> {
        Err(unwired_seam("tip"))
    }
    /// The index entry for the transaction (dcrd `Entry`; `None` for
    /// an unindexed transaction).
    fn entry(&self, _tx_hash: &Hash) -> Result<Option<RpcTxIndexEntry>, String> {
        Err(unwired_seam("entry"))
    }
    /// Wait for the index to signal synchronization, returning whether
    /// the signal fired before dcrd's three-second timeout (dcrd
    /// selects `WaitForSync` against `syncWait`).
    fn wait_for_sync(&self) -> bool {
        unimplemented!("wait_for_sync")
    }
}

impl RpcTxIndexer for () {}

/// The database operations the ported handlers perform (the used
/// subset of dcrd's `database.DB` config field).
pub trait RpcDb {
    /// Fetch the raw bytes of a block region (dcrd
    /// `Tx.FetchBlockRegion` under `DB.View`).
    fn fetch_block_region(
        &self,
        _block_hash: &Hash,
        _offset: u32,
        _len: u32,
    ) -> Result<Vec<u8>, String> {
        unimplemented!("fetch_block_region")
    }
}

impl RpcDb for () {}

/// A version 2 filter with its header commitment proof (the used
/// subset of dcrd `gcs.FilterV2` + `blockchain.HeaderProof`).
#[derive(Debug, Clone)]
pub struct RpcFilterProof {
    /// The serialized filter bytes.
    pub filter_bytes: Vec<u8>,
    /// The leaf index of the filter in the header commitment.
    pub proof_index: u32,
    /// The inclusion proof hashes.
    pub proof_hashes: Vec<Hash>,
}

/// A filter lookup failure with the classification the handler needs
/// (dcrd `blockchain.ErrNoFilter`).
#[derive(Debug, Clone)]
pub struct FilterFailure {
    /// Whether the failure is dcrd `blockchain.ErrNoFilter`.
    pub is_no_filter: bool,
    /// The error text.
    pub message: String,
}

/// The version 2 filter source (the used subset of dcrd's
/// `rpcserver.FiltererV2` interface).
pub trait RpcFiltererV2 {
    /// The filter and its commitment proof for the given block (dcrd
    /// `FilterByBlockHash`).
    fn filter_by_block_hash(&self, _hash: &Hash) -> Result<RpcFilterProof, FilterFailure> {
        unimplemented!("filter_by_block_hash")
    }
}

impl RpcFiltererV2 for () {}

/// An unspent transaction output entry (the used subset of dcrd
/// `blockchain.UtxoEntry`).
#[derive(Debug, Clone)]
pub struct RpcUtxoEntry {
    /// The output amount in atoms.
    pub amount: i64,
    /// The output script version.
    pub script_version: u16,
    /// The output script.
    pub pk_script: Vec<u8>,
    /// The height of the block containing the output.
    pub block_height: i64,
    /// Whether the containing transaction is a coinbase.
    pub is_coinbase: bool,
    /// Whether the output is spent by a main chain transaction.
    pub is_spent: bool,
    /// The stake type of the transaction containing the output (dcrd
    /// `UtxoEntry.TransactionType`).
    pub tx_type: dcroxide_stake::TxType,
    /// The minimal outputs of the containing ticket purchase, `None`
    /// when unavailable (dcrd `UtxoEntry.TicketMinimalOutputs`).
    pub ticket_minimal_outputs: Option<Vec<dcroxide_stake::MinimalOutput>>,
}

/// Unspent transaction output set statistics (the used subset of
/// dcrd `blockchain.UtxoStats`).
#[derive(Debug, Clone)]
pub struct RpcUtxoStats {
    /// The number of unspent outputs.
    pub utxos: i64,
    /// The number of transactions with unspent outputs.
    pub transactions: i64,
    /// The serialized size of the set.
    pub size: i64,
    /// The total amount in atoms.
    pub total: i64,
    /// The hash of the serialized set.
    pub serialized_hash: Hash,
}

/// The configuration fields the ported handlers consume (the used
/// subset of dcrd's `rpcserver.Config`).
pub struct Config<C> {
    /// The chain the server operates on.
    pub chain: C,
    /// The network parameters.
    pub chain_params: Params,
    /// The subsidy cache over the same parameters.
    pub subsidy_cache: std::sync::Mutex<SubsidyCache<Params>>,
    /// The minimum relay fee in atoms (dcrd `MinRelayTxFee`).
    pub min_relay_tx_fee: i64,
    /// The maximum protocol version the server supports (drives
    /// message serialization).
    pub max_protocol_version: u32,
    /// The sync manager (dcrd `SyncMgr`).
    pub sync_mgr: Box<dyn RpcSyncManager + Send + Sync>,
    /// The connection manager (dcrd `ConnMgr`).
    pub conn_mgr: Box<dyn RpcConnManager + Send + Sync>,
    /// The mempool (dcrd `TxMempooler`).
    pub tx_mempooler: Box<dyn RpcTxMempooler + Send + Sync>,
    /// The clock (dcrd `Clock`).
    pub clock: Box<dyn RpcClock + Send + Sync>,
    /// The local network interface lookup used by address
    /// normalization (dcrd resolves interface names live).
    pub interfaces: Box<dyn crate::helpers::InterfaceLookup + Send + Sync>,
    /// The random nonce source (dcrd uses the global math/rand).
    pub rand_u64: Box<dyn Fn() -> u64 + Send + Sync>,
    /// The optional transaction index (dcrd `TxIndexer`, nil when
    /// disabled).
    pub tx_indexer: Option<Box<dyn RpcTxIndexer + Send + Sync>>,
    /// The block database (dcrd `DB`).
    pub db: Box<dyn RpcDb + Send + Sync>,
    /// The version 2 filter source (dcrd `FiltererV2`).
    pub filterer_v2: Box<dyn RpcFiltererV2 + Send + Sync>,
    /// The optional exists-address index (dcrd `ExistsAddresser`, nil
    /// when disabled).
    pub exists_addresser: Option<Box<dyn RpcExistsAddresser + Send + Sync>>,
    /// The log manager (dcrd `LogManager`).
    pub log_manager: Box<dyn RpcLogManager + Send + Sync>,
    /// The smart fee estimator (dcrd `FeeEstimator`).
    pub fee_estimator: Box<dyn RpcFeeEstimator + Send + Sync>,
    /// The optional background block templater (dcrd
    /// `BlockTemplater`, nil when mining is not configured).
    pub block_templater: Option<Box<dyn RpcBlockTemplater + Send + Sync>>,
    /// The block sanity checker (dcrd `SanityChecker`).
    pub sanity_checker: Box<dyn RpcSanityChecker + Send + Sync>,
    /// The median time source (dcrd `TimeSource`).
    pub time_source: Box<dyn RpcTimeSource + Send + Sync>,
    /// The configured proxy address, empty when none (dcrd `Proxy`).
    pub proxy: String,
    /// Whether the server runs on a test network (dcrd `TestNet`).
    pub test_net: bool,
    /// The language runtime version string reported by the version
    /// command (dcrd embeds Go's `runtime.Version()`).
    pub runtime_version: String,
    /// The CPU miner (dcrd `CPUMiner`).
    pub cpu_miner: Box<dyn RpcCpuMiner + Send + Sync>,
    /// The mixing message pool (dcrd `MixPooler`).
    pub mix_pooler: Box<dyn RpcMixPooler + Send + Sync>,
    /// The profile server manager (dcrd `ProfilerMgr`).
    pub profiler_mgr: Box<dyn RpcProfilerManager + Send + Sync>,
    /// The address manager (dcrd `AddrManager`).
    pub addr_manager: Box<dyn RpcAddrManager + Send + Sync>,
    /// The configured mining payment addresses (dcrd `MiningAddrs`).
    pub mining_addrs: Vec<dcroxide_txscript::stdaddr::Address>,
    /// The user agent version string (dcrd `UserAgentVersion`).
    pub user_agent_version: String,
    /// The per-network reachability descriptions (dcrd `NetInfo`).
    pub net_info: Vec<RpcNetworkInfo>,
    /// The services the server advertises (dcrd `Services`).
    pub services: u64,
    /// Request a graceful server shutdown (dcrd's non-blocking send
    /// on the server's `requestProcessShutdown` channel).
    pub request_shutdown: Box<dyn Fn() + Send + Sync>,
    /// Whether mining is allowed without being connected and synced
    /// (dcrd `AllowUnsyncedMining`).
    pub allow_unsynced_mining: bool,
    /// Whether the transport itself requires and verifies a TLS
    /// client certificate (`--authtype=clientcert`).  dcrd leaves the
    /// Basic auth MACs zero in that mode and relies entirely on the
    /// TLS layer, so the zero-MAC acceptance is only sound when this
    /// is set.
    pub client_cert_auth: bool,
    /// The admin RPC username (dcrd `RPCUser`).
    pub rpc_user: String,
    /// The admin RPC password (dcrd `RPCPass`).
    pub rpc_pass: String,
    /// The limited RPC username (dcrd `RPCLimitUser`).
    pub rpc_limit_user: String,
    /// The limited RPC password (dcrd `RPCLimitPass`).
    pub rpc_limit_pass: String,
}

/// A per-network reachability description (dcrd carries
/// `types.NetworksResult` values directly in its config).
#[derive(Debug, Clone)]
pub struct RpcNetworkInfo {
    /// The network name.
    pub name: String,
    /// Whether the network is limited.
    pub limited: bool,
    /// Whether the network is reachable.
    pub reachable: bool,
    /// The proxy used for the network, empty when none.
    pub proxy: String,
    /// Whether proxy credentials are randomized.
    pub proxy_randomize_credentials: bool,
}

/// A CPU mining failure with the classification the generate handler
/// needs.
#[derive(Debug, Clone)]
pub struct GenerateFailure {
    /// Whether the request context was canceled (dcrd `ctx.Err()`).
    pub is_ctx_err: bool,
    /// Whether the failure is dcrd
    /// `cpuminer.ErrCancelDiscreteMining`.
    pub is_cancel_discrete: bool,
    /// The error text.
    pub message: String,
}

/// The CPU miner operations the ported handlers perform (the used
/// subset of dcrd's `rpcserver.CPUMiner` interface).
pub trait RpcCpuMiner {
    /// Mine the requested number of blocks onto the main chain (dcrd
    /// `GenerateNBlocks`).
    fn generate_n_blocks(&self, _n: u32) -> Result<Vec<Hash>, GenerateFailure> {
        unimplemented!("generate_n_blocks")
    }
    /// Whether the miner is currently running (dcrd `IsMining`).
    fn is_mining(&self) -> bool {
        unimplemented!("is_mining")
    }
    /// The current hashes per second, zero when not mining (dcrd
    /// `HashesPerSecond`).
    fn hashes_per_second(&self) -> f64 {
        unimplemented!("hashes_per_second")
    }
    /// The number of mining worker goroutines (dcrd `NumWorkers`).
    fn num_workers(&self) -> i32 {
        unimplemented!("num_workers")
    }
    /// Set the number of mining workers, negative meaning the default
    /// (dcrd `SetNumWorkers`).
    fn set_num_workers(&self, _workers: i32) {
        unimplemented!("set_num_workers")
    }
}

impl RpcCpuMiner for () {}

/// The mixing pool operations the ported handlers perform (dcrd's
/// `rpcserver.MixPooler` interface).
pub trait RpcMixPooler {
    /// All current mixing pair request messages (dcrd `MixPRs`).
    ///
    /// The signature cannot carry a failure, so the unwired default
    /// reports an empty pool rather than unwinding a handler thread
    /// on a remote request.
    fn mix_prs(&self) -> Vec<MsgMixPairReq> {
        Vec::new()
    }
    /// The mixing message with the given hash (dcrd `Message`; the
    /// error only drives the not-found result).
    fn message(&self, _query: &Hash) -> Result<Message, String> {
        Err(unwired_seam("message"))
    }
}

impl RpcMixPooler for () {}

/// The profile server operations the ported handlers perform (dcrd's
/// `rpcserver.ProfilerManager` interface).
pub trait RpcProfilerManager {
    /// Start the profile server on the given address (dcrd `Start`).
    fn start(&self, _listen_addr: &str, _allow_non_loopback: bool) -> Result<(), String> {
        Err(unwired_seam("start"))
    }
    /// Stop the profile server (dcrd `Stop`).
    fn stop(&self) -> Result<(), String> {
        Err(unwired_seam("stop"))
    }
    /// The listener addresses the profile server is bound to, empty
    /// when not running (dcrd `Listeners`).
    ///
    /// The signature cannot carry a failure; an unwired seam has no
    /// profile server running, which is exactly what the empty
    /// default reports, so it never unwinds a handler thread.
    fn listeners(&self) -> Vec<String> {
        Vec::new()
    }
}

impl RpcProfilerManager for () {}

/// The address manager operations the ported handlers perform (the
/// used subset of dcrd's `rpcserver.AddrManager` interface).
pub trait RpcAddrManager {
    /// The local addresses as (address, port) pairs (dcrd
    /// `LocalAddresses`).
    fn local_addresses(&self) -> Vec<(String, u16)> {
        unimplemented!("local_addresses")
    }
}

impl RpcAddrManager for () {}

/// The block sanity checker the verifychain handler consults (the
/// used subset of dcrd's `rpcserver.SanityChecker` interface).
pub trait RpcSanityChecker {
    /// Perform the basic chain sanity checks on the block (dcrd
    /// `CheckBlockSanity`).
    fn check_block_sanity(&self, _block: &MsgBlock) -> Result<(), String> {
        Err(unwired_seam("check_block_sanity"))
    }
}

impl RpcSanityChecker for () {}

/// The median time source the ported handlers read (the used subset
/// of dcrd's `blockchain.MedianTimeSource` interface).
pub trait RpcTimeSource {
    /// The offset between the local clock and the network-adjusted
    /// time, in nanoseconds (dcrd `Offset`).
    fn offset_nanos(&self) -> i64 {
        unimplemented!("offset_nanos")
    }
}

impl RpcTimeSource for () {}

/// The sync manager operations the ported handlers perform (the used
/// subset of dcrd's `rpcserver.SyncManager` interface).
pub trait RpcSyncManager {
    /// The latest known block height being synced to (dcrd
    /// `SyncHeight`).
    fn sync_height(&self) -> i64 {
        unimplemented!("sync_height")
    }
    /// The id of the current sync peer, zero when none (dcrd
    /// `SyncPeerID`).
    fn sync_peer_id(&self) -> i32 {
        unimplemented!("sync_peer_id")
    }
    /// Relay/validate the transaction through the mempool, returning
    /// the hashes of all newly accepted transactions (dcrd
    /// `ProcessTransaction`).
    fn process_transaction(
        &self,
        _tx: &MsgTx,
        _allow_orphan: bool,
        _allow_high_fees: bool,
        _tag: u64,
    ) -> Result<Vec<Hash>, SendTxFailure> {
        unimplemented!("process_transaction")
    }
    /// Whether the transaction was confirmed in a recent block (dcrd
    /// `RecentlyConfirmedTxn`).
    fn recently_confirmed_txn(&self, _hash: &Hash) -> bool {
        unimplemented!("recently_confirmed_txn")
    }
    /// Submit the block to the network after processing it locally
    /// (dcrd `SubmitBlock`).
    fn submit_block(&self, _block: &MsgBlock) -> Result<(), SubmitBlockFailure> {
        unimplemented!("submit_block")
    }
    /// Submit the mixing message to the mixpool, with the local node
    /// as the source (dcrd `AcceptMixMessage`).
    fn accept_mix_message(&self, _msg: &Message) -> Result<(), String> {
        Err(unwired_seam("accept_mix_message"))
    }
}

/// A transaction relay failure with the classification the handler
/// needs (dcrd `mempool.RuleError` plus the duplicate kinds).
#[derive(Debug, Clone)]
pub struct SendTxFailure {
    /// Whether the failure is a mempool rule error.
    pub is_rule_error: bool,
    /// Whether the failure is dcrd `mempool.ErrDuplicate` or
    /// `mempool.ErrAlreadyExists`.
    pub is_duplicate: bool,
    /// The error text.
    pub message: String,
}

/// A block submission failure with the classification the getwork
/// handler needs (dcrd `blockchain.RuleError` detection).
#[derive(Debug, Clone)]
pub struct SubmitBlockFailure {
    /// Whether the failure is a blockchain rule error.
    pub is_rule_error: bool,
    /// The error text.
    pub message: String,
}

/// An invalidate-block failure with the classification the handler
/// needs.
#[derive(Debug, Clone)]
pub struct InvalidateBlockFailure {
    /// Whether the failure is dcrd `blockchain.ErrUnknownBlock`.
    pub is_unknown_block: bool,
    /// Whether the failure is dcrd
    /// `blockchain.ErrInvalidateGenesisBlock`.
    pub is_invalidate_genesis: bool,
    /// The error text.
    pub message: String,
}

/// A reconsider-block failure with the classification the handler
/// needs.
#[derive(Debug, Clone)]
pub struct ReconsiderBlockFailure {
    /// Whether the failure is dcrd `blockchain.ErrUnknownBlock`.
    pub is_unknown_block: bool,
    /// Whether every wrapped failure is a chain rule error (dcrd's
    /// `allRuleErrs` walk over the possible multi-error).
    pub all_rule_errs: bool,
    /// The error text.
    pub message: String,
}

/// The log manager operations the ported handlers perform (the used
/// subset of dcrd's `rpcserver.LogManager` interface).
pub trait RpcLogManager {
    /// The supported logging subsystems (dcrd `SupportedSubsystems`).
    fn supported_subsystems(&self) -> Vec<String> {
        unimplemented!("supported_subsystems")
    }
    /// Parse and apply a debug level specification (dcrd
    /// `ParseAndSetDebugLevels`).
    fn parse_and_set_debug_levels(&self, _level_spec: &str) -> Result<(), String> {
        Err(unwired_seam("parse_and_set_debug_levels"))
    }
}

impl RpcLogManager for () {}

/// The fee estimator operations the ported handlers perform (the
/// used subset of dcrd's `rpcserver.FeeEstimator` interface).
pub trait RpcFeeEstimator {
    /// The estimated fee rate in atoms per kB for confirmation within
    /// the given target (dcrd `EstimateFee`).
    fn estimate_fee(&self, _target_confirmations: i32) -> Result<i64, String> {
        Err(unwired_seam("estimate_fee"))
    }
}

impl RpcFeeEstimator for () {}

/// The background block templater operations the ported handlers
/// perform (the used subset of dcrd's `rpcserver.BlockTemplater`
/// interface).
pub trait RpcBlockTemplater {
    /// Ask the templater to generate a new template immediately (dcrd
    /// `ForceRegen`).
    fn force_regen(&self) {
        unimplemented!("force_regen")
    }
    /// The current template block, `Ok(None)` during a chain
    /// reorganization (dcrd `CurrentTemplate`; the handlers only read
    /// the template's block).
    fn current_template(&self) -> Result<Option<MsgBlock>, String> {
        Err(unwired_seam("current_template"))
    }
    /// The error [`RpcBlockTemplater::current_template`] would return,
    /// without copying the template out: `handleGetWorkRequest` calls
    /// dcrd `CurrentTemplate` first only for its error and discards the
    /// template, a shared pointer there but a deep copy here.  The
    /// default asks for the template and drops it.
    fn current_template_err(&self) -> Result<(), String> {
        self.current_template().map(|_| ())
    }
    /// Subscribe to block template updates (dcrd `Subscribe`; the
    /// subscription immediately delivers the current template).
    fn subscribe(&self) -> Box<dyn RpcTemplateSubscription + Send> {
        unimplemented!("subscribe")
    }
    /// Update the timestamp in the passed header to the current time
    /// while taking the consensus rules into account (dcrd
    /// `UpdateBlockTime`).
    fn update_block_time(&self, _header: &mut BlockHeader) {
        unimplemented!("update_block_time")
    }
}

impl RpcBlockTemplater for () {}

/// The outcome of waiting on a template subscription.
#[derive(Debug, Clone)]
pub enum TemplateRecv {
    /// A template notification arrived; only its block is consumed
    /// (boxed to keep the variant sizes balanced).
    Template(Box<MsgBlock>),
    /// The bounded wait timed out (dcrd's 5.5 second known-template
    /// timeout).
    Timeout,
    /// The request context was canceled.
    Canceled,
}

/// A block template subscription (dcrd `TemplateSubber`).
pub trait RpcTemplateSubscription {
    /// Wait for the next template notification (dcrd `<-C()` against
    /// the request context).
    fn recv(&self) -> TemplateRecv {
        unimplemented!("recv")
    }
    /// Wait for the next template notification with dcrd's known-
    /// template timeout.
    fn recv_with_timeout(&self) -> TemplateRecv {
        unimplemented!("recv_with_timeout")
    }
    /// Wait with dcrd's known-template timeout, giving up early when
    /// `cancel` is raised as well as on the request's own cancellation.
    ///
    /// dcrd's discrete mining selects on a context that a concurrent
    /// `generate 0` cancels (`cpuminer.go:845-851`), which a
    /// thread-local cannot express because that call arrives on another
    /// connection's thread. The flag is passed instead. The default
    /// ignores it, so an implementation with no notion of cancellation
    /// -- the test doubles, and anything driving handlers directly --
    /// needs no change.
    fn recv_with_timeout_until(&self, _cancel: &std::sync::atomic::AtomicBool) -> TemplateRecv {
        self.recv_with_timeout()
    }
    /// Stop the subscription (dcrd `Stop`).
    fn stop(&self) {
        unimplemented!("stop")
    }
}

impl RpcTemplateSubscription for () {}

/// The stand-in for a sync manager a caller never reaches, as the test
/// servers use it.  It is not a no-op: every method but
/// `accept_mix_message` keeps its `unimplemented!` default, which aborts
/// a release build, so it must never back a server clients can reach.
impl RpcSyncManager for () {}

/// The error [`RpcConnManager::connect`] returns for a connection
/// attempt that was canceled.  The text is Go's `context.Canceled`,
/// and the `addnode` and `node connect` handlers answer it with dcrd's
/// cancel error.
pub const CONNECT_CANCELED: &str = "context canceled";

/// The error [`RpcConnManager::connect`] returns for a connection
/// attempt that ran out its dial timeout.  The text is Go's
/// `context.DeadlineExceeded`, and the `addnode` and `node connect`
/// handlers answer it with dcrd's timeout error.
pub const CONNECT_DEADLINE_EXCEEDED: &str = "context deadline exceeded";

/// The connection manager operations the ported handlers perform
/// (the used subset of dcrd's `rpcserver.ConnManager` interface).
pub trait RpcConnManager {
    /// The number of currently connected peers (dcrd
    /// `ConnectedCount`).
    fn connected_count(&self) -> i32 {
        unimplemented!("connected_count")
    }
    /// The total bytes received and sent across all peers (dcrd
    /// `NetTotals`).
    fn net_totals(&self) -> (u64, u64) {
        unimplemented!("net_totals")
    }
    /// Add the address as a persistent or one-try peer (dcrd
    /// `Connect`).  A canceled attempt fails with [`CONNECT_CANCELED`]
    /// and a timed-out one with [`CONNECT_DEADLINE_EXCEEDED`], the
    /// errors dcrd's handlers test with `errors.Is`.
    fn connect(&self, _addr: &str, _permanent: bool) -> Result<(), String> {
        Err(unwired_seam("connect"))
    }
    /// Remove the persistent peer with the given id (dcrd
    /// `RemoveByID`).
    fn remove_by_id(&self, _id: i32) -> Result<(), String> {
        Err(unwired_seam("remove_by_id"))
    }
    /// Remove the persistent peer with the given address (dcrd
    /// `RemoveByAddr`).
    fn remove_by_addr(&self, _addr: &str) -> Result<(), String> {
        Err(unwired_seam("remove_by_addr"))
    }
    /// Disconnect the peer with the given id (dcrd `DisconnectByID`).
    fn disconnect_by_id(&self, _id: i32) -> Result<(), String> {
        Err(unwired_seam("disconnect_by_id"))
    }
    /// Disconnect the peer with the given address (dcrd
    /// `DisconnectByAddr`).
    fn disconnect_by_addr(&self, _addr: &str) -> Result<(), String> {
        Err(unwired_seam("disconnect_by_addr"))
    }
    /// The currently connected peers (the subset of dcrd
    /// `ConnectedPeers` the ported handlers read).
    fn connected_peers(&self) -> Vec<RpcPeerInfo> {
        unimplemented!("connected_peers")
    }
    /// The persistent (added) peers (the subset of dcrd
    /// `PersistentPeers` the ported handlers read).
    fn persistent_peers(&self) -> Vec<RpcAddedNode> {
        unimplemented!("persistent_peers")
    }
    /// DNS-resolve the host to its addresses rendered as strings
    /// (dcrd `Lookup`).
    fn lookup(&self, _host: &str) -> Result<Vec<String>, String> {
        Err(unwired_seam("lookup"))
    }
    /// Broadcast the message to all connected peers (dcrd
    /// `BroadcastMessage`).
    ///
    /// The signature cannot carry a failure, so the unwired default
    /// drops the broadcast rather than unwinding a handler thread on
    /// a remote request.
    fn broadcast_message(&self, _msg: &dcroxide_wire::Message) {}
    /// Relay inventory vectors for newly accepted transactions (dcrd
    /// `RelayTransactions`).
    fn relay_transactions(&self, _tx_hashes: &[Hash]) {
        unimplemented!("relay_transactions")
    }
    /// Track a transaction for rebroadcast until it confirms (dcrd
    /// `AddRebroadcastInventory`).
    fn add_rebroadcast_inventory(&self, _tx_hash: &Hash, _tx: &MsgTx) {
        unimplemented!("add_rebroadcast_inventory")
    }
    /// Relay the mixing messages to peers (dcrd `RelayMixMessages`).
    ///
    /// The signature cannot carry a failure, so the unwired default
    /// drops the relay rather than unwinding a handler thread; the
    /// only caller first passes the message through
    /// [`RpcSyncManager::accept_mix_message`], whose unwired default
    /// already fails the request outright.
    fn relay_mix_messages(&self, _msgs: &[Message]) {}
}

impl RpcConnManager for () {}

/// A connected peer as the ported handlers read it (the used subset
/// of dcrd `rpcserver.Peer` plus its `peer.StatsSnap`).
#[derive(Debug, Clone)]
pub struct RpcPeerInfo {
    /// The unique peer id.
    pub id: i32,
    /// The peer address.
    pub addr: String,
    /// The local address of the connection, when known.
    pub local_addr: Option<String>,
    /// The services the peer advertised.
    pub services: u64,
    /// Whether the peer has disabled transaction relay.
    pub tx_relay_disabled: bool,
    /// The last send time as unix seconds.
    pub last_send_unix: i64,
    /// The last receive time as unix seconds.
    pub last_recv_unix: i64,
    /// The total bytes sent.
    pub bytes_sent: u64,
    /// The total bytes received.
    pub bytes_recv: u64,
    /// The connection time as unix seconds.
    pub conn_time_unix: i64,
    /// The peer's time offset.
    pub time_offset: i64,
    /// The negotiated protocol version.
    pub version: u32,
    /// The peer's user agent.
    pub user_agent: String,
    /// Whether the peer is inbound.
    pub inbound: bool,
    /// The height the peer advertised at connect time.
    pub starting_height: i64,
    /// The latest block height the peer is known to have.
    pub last_block: i64,
    /// The peer's current ban score.
    pub ban_score: u32,
    /// The nonce of the outstanding ping, zero when none.
    pub last_ping_nonce: u64,
    /// When the outstanding ping was sent, as unix nanoseconds.
    pub last_ping_time_unix_nanos: i64,
    /// The last measured round trip in microseconds.
    pub last_ping_micros: i64,
    /// Whether the peer is currently connected.
    pub connected: bool,
}

/// A persistent (added) peer as the ported handlers read it.
#[derive(Debug, Clone)]
pub struct RpcAddedNode {
    /// The peer address.
    pub addr: String,
    /// Whether the peer is currently connected.
    pub connected: bool,
    /// Whether the peer is inbound.
    pub inbound: bool,
}

/// The exists-address index operations the ported handlers perform
/// (the used subset of dcrd's `rpcserver.ExistsAddresser`
/// interface).
pub trait RpcExistsAddresser {
    /// The human-readable index name (dcrd `Name`).
    fn name(&self) -> String {
        unimplemented!("name")
    }
    /// The current index tip (dcrd `Tip`).
    fn tip(&self) -> Result<(i64, Hash), String> {
        Err(unwired_seam("tip"))
    }
    /// Wait for the index to signal synchronization, returning whether
    /// the signal fired before dcrd's three-second timeout.
    fn wait_for_sync(&self) -> bool {
        unimplemented!("wait_for_sync")
    }
    /// Whether the address has ever been seen on chain (dcrd
    /// `ExistsAddress`).
    fn exists_address(&self, _addr: &dcroxide_txscript::stdaddr::Address) -> Result<bool, String> {
        Err(unwired_seam("exists_address"))
    }
    /// Whether each of the addresses has ever been seen on chain
    /// (dcrd `ExistsAddresses`).
    fn exists_addresses(
        &self,
        _addrs: &[dcroxide_txscript::stdaddr::Address],
    ) -> Result<Vec<bool>, String> {
        unimplemented!("exists_addresses")
    }
}

impl RpcExistsAddresser for () {}

/// A mempool transaction descriptor (the used subset of dcrd
/// `mempool.TxDesc`).  The handlers read only the transaction's
/// serialized size, never the transaction itself, so the adapter
/// carries the size rather than a copy of the transaction: dcrd hands
/// out descriptor pointers, and deep-copying every pool transaction
/// for a fee-stats call is a cost dcrd does not pay.
#[derive(Debug, Clone)]
pub struct RpcMempoolTx {
    /// The serialized size of the transaction in bytes (dcrd
    /// `desc.Tx.MsgTx().SerializeSize()`).
    pub serialize_size: usize,
    /// The transaction hash the pool cached at admission (dcrd reads
    /// `TxDesc.Tx.Hash()`, cached on the `dcrutil.Tx`).
    pub tx_hash: Hash,
    /// The stake type of the transaction.
    pub tx_type: dcroxide_stake::TxType,
    /// The fee the transaction pays in atoms (dcrd `TxDesc.Fee`).
    pub fee: i64,
}

/// A verbose mempool transaction descriptor (the used subset of dcrd
/// `mempool.VerboseTxDesc`), carrying the serialized size in place of
/// the transaction for the same reason as [`RpcMempoolTx`].
#[derive(Debug, Clone)]
pub struct RpcVerboseMempoolTx {
    /// The serialized size of the transaction in bytes (dcrd
    /// `desc.Tx.MsgTx().SerializeSize()`).
    pub serialize_size: usize,
    /// The transaction hash the pool cached at admission.
    pub tx_hash: Hash,
    /// The stake type of the transaction.
    pub tx_type: dcroxide_stake::TxType,
    /// When the transaction was added to the pool, as unix seconds.
    pub added_unix: i64,
    /// The block height when the transaction was added.
    pub height: i64,
    /// The total fee in atoms.
    pub fee: i64,
    /// The hashes of unconfirmed pool transactions this one redeems,
    /// one per redeeming input (dcrd `VerboseTxDesc.Depends`, which
    /// repeats a parent the transaction spends more than one output
    /// of).
    pub depends: Vec<Hash>,
}

/// The mempool operations the ported handlers perform (the used
/// subset of dcrd's `rpcserver.TxMempooler` interface).
pub trait RpcTxMempooler {
    /// The descriptors for all pool transactions (dcrd `TxDescs`).
    fn tx_descs(&self) -> Vec<RpcMempoolTx> {
        unimplemented!("tx_descs")
    }
    /// The number of transactions in the pool (dcrd `Count`).
    fn count(&self) -> i64 {
        unimplemented!("count")
    }
    /// The hashes of the treasury spends currently in the pool (dcrd
    /// `TSpendHashes`).
    fn tspend_hashes(&self) -> Vec<Hash> {
        Vec::new()
    }
    /// The verbose descriptors for all pool transactions (dcrd
    /// `VerboseTxDescs`).
    fn verbose_tx_descs(&self) -> Vec<RpcVerboseMempoolTx> {
        unimplemented!("verbose_tx_descs")
    }
    /// Whether each of the transactions is in the pool (dcrd
    /// `HaveTransactions`).
    fn have_transactions(&self, _hashes: &[Hash]) -> Vec<bool> {
        unimplemented!("have_transactions")
    }
    /// The pool transaction with the given hash along with the tree
    /// it lives in (dcrd `FetchTransaction`; the error text is
    /// discarded by the handlers).
    fn fetch_transaction(&self, _tx_hash: &Hash) -> Result<(MsgTx, i8), String> {
        Err(unwired_seam("fetch_transaction"))
    }
}

impl RpcTxMempooler for () {}

/// The clock the ported handlers read (the used subset of dcrd's
/// `rpcserver.Clock` interface).
pub trait RpcClock {
    /// The current time as unix milliseconds (dcrd `Clock.Now` through
    /// the handler's millisecond conversion).
    fn now_unix_millis(&self) -> i64 {
        unimplemented!("now_unix_millis")
    }
    /// The nanoseconds elapsed since the given unix-nanosecond time
    /// (dcrd `Clock.Since`).
    fn since_nanos(&self, _t_unix_nanos: i64) -> i64 {
        unimplemented!("since_nanos")
    }
}

impl RpcClock for () {}

/// The best chain snapshot fields the ported handlers consume (a
/// growing subset of dcrd's `blockchain.BestState`).
#[derive(Debug, Clone)]
pub struct RpcBestState {
    /// The hash of the best block.
    pub hash: Hash,
    /// The previous block hash.
    pub prev_hash: Hash,
    /// The height of the best block.
    pub height: i64,
    /// The difficulty bits of the best block.
    pub bits: u32,
    /// The next stake difficulty.
    pub next_stake_diff: i64,
    /// The total subsidy issued by the chain.
    pub total_subsidy: i64,
    /// The size of the best block in bytes.
    pub block_size: u64,
    /// The number of transactions in the best block.
    pub num_txns: u64,
}

/// A per-block stake versions record (dcrd
/// `blockchain.StakeVersions`).
#[derive(Debug, Clone)]
pub struct RpcStakeVersions {
    /// The block hash.
    pub hash: Hash,
    /// The block height.
    pub height: i64,
    /// The block header version.
    pub block_version: i32,
    /// The block header stake version.
    pub stake_version: u32,
    /// The votes in the block as (version, bits) pairs.
    pub votes: Vec<(u32, u16)>,
}

/// Cumulative vote counts for an agenda (dcrd
/// `blockchain.VoteCounts`).
#[derive(Debug, Clone)]
pub struct RpcVoteCounts {
    /// The total number of votes.
    pub total: u32,
    /// The number of abstaining votes.
    pub total_abstain: u32,
    /// Per-choice vote counts, parallel to the agenda's choices.
    pub vote_choices: Vec<u32>,
}

/// Consistent snapshot returned by [`RpcChain::vote_info_snapshot`].
#[derive(Debug, Clone)]
pub struct RpcVoteInfoSnapshot {
    /// Chain tip the vote info was computed against.
    pub snapshot: RpcBestState,
    /// Total votes cast with the queried vote version.
    pub total_votes: u32,
    /// Deployments paired with their threshold state and (when
    /// `Started`) vote counts.
    pub entries: Vec<(
        dcroxide_chaincfg::ConsensusDeployment,
        crate::helpers::threshold::State,
        Option<RpcVoteCounts>,
    )>,
}

/// Error returned by [`RpcChain::vote_info_snapshot`].
#[derive(Debug, Clone)]
pub enum VoteInfoError {
    /// Deployment lookup failure (may be unknown deployment version).
    GetVoteInfo(VoteInfoFailure),
    /// Internal failure with its dcrd RPC context message and detail.
    Internal(&'static str, String),
}

/// Treasury balance information (dcrd
/// `blockchain.TreasuryBalanceInfo`).
#[derive(Debug, Clone)]
pub struct RpcTreasuryBalance {
    /// The height of the queried block.
    pub block_height: i64,
    /// The balance in atoms.
    pub balance: u64,
    /// The balance updates over the recent blocks.
    pub updates: Vec<i64>,
}

/// A treasury balance failure with the classification the handler
/// needs (dcrd `ErrUnknownBlock`/`ErrNoTreasuryBalance`).
#[derive(Debug, Clone)]
pub struct TreasuryBalanceFailure {
    /// Whether the failure is dcrd `blockchain.ErrUnknownBlock`.
    pub is_unknown_block: bool,
    /// Whether the failure is dcrd `blockchain.ErrNoTreasuryBalance`.
    pub is_no_treasury_balance: bool,
    /// The error text (log only otherwise).
    pub message: String,
}

/// A vote info failure with the classification the handler needs
/// (dcrd `ErrUnknownDeploymentVersion`).
#[derive(Debug, Clone)]
pub struct VoteInfoFailure {
    /// Whether the failure is dcrd
    /// `blockchain.ErrUnknownDeploymentVersion`.
    pub is_unknown_deployment_version: bool,
    /// The error text.
    pub message: String,
}

/// A chain tip description (dcrd `blockchain.ChainTipInfo`).
#[derive(Debug, Clone)]
pub struct RpcChainTip {
    /// The height of the tip.
    pub height: i64,
    /// The hash of the tip block.
    pub hash: Hash,
    /// The length of the branch off the main chain.
    pub branch_len: i64,
    /// The tip status string.
    pub status: String,
}

/// The RPC server core (dcrd `Server`): the handler host.
pub struct Server<C> {
    /// The configuration, treated as immutable after creation like
    /// dcrd's.
    pub cfg: Config<C>,
    /// The getwork state (dcrd `workState`), guarded field by field the
    /// way dcrd's embedded `sync.Mutex` guards it.
    pub(crate) work_state: std::sync::Mutex<WorkState>,
    /// Serializes whole `getwork` invocations — both work requests and
    /// submissions — against each other, as dcrd's single-item
    /// `workState.workSem` does (`rpcserver.go:568`, `makeSemaphore(1)`
    /// at `:595`, acquired at `:4171` and released at `:4175`).  The
    /// per-field `work_state` lock alone is not enough: the request path
    /// releases it across the template wait, so without this two
    /// invocations could interleave their four critical sections and one
    /// could clear `wait_for_updated_template` after another re-armed it
    /// for a newer tip, handing the next caller a template built on the
    /// stale parent.  It is a condvar semaphore rather than a mutex so a
    /// queued caller can give up when its request is cancelled, which a
    /// mutex cannot express; see [`crate::worksem`] for what does and
    /// does not raise that signal.
    pub(crate) work_sem: crate::worksem::WorkSem,
    /// The command registry (dcrd registers commands globally in the
    /// dcrjson package).
    pub registry: dcroxide_dcrjson::Registry,
    /// The help text cacher (dcrd `helpCacher`).
    pub(crate) help_cacher: crate::help::HelpCacher,
    /// The random key for the auth HMAC (dcrd draws it from
    /// crypto/rand at construction).
    pub(crate) hmac_key: [u8; 32],
    /// The HMAC of the admin Basic auth string (dcrd `authsha`).
    pub(crate) authsha: [u8; 32],
    /// The HMAC of the limited-user Basic auth string (dcrd
    /// `limitauthsha`).
    pub(crate) limitauthsha: [u8; 32],
    /// The websocket notification manager (dcrd builds `ntfnMgr` in
    /// `New`; the daemon replaces the default with the real fan-out).
    pub ntfn_mgr: Box<dyn crate::websocket::RpcNtfnManager + Send + Sync>,
}

/// The getwork request/submission state (dcrd `workState`).
#[derive(Default)]
pub(crate) struct WorkState {
    /// The previous best known chain tip (dcrd `prevBestHash`).
    pub(crate) prev_best_hash: Option<Hash>,
    /// Whether the next request should block until a new template
    /// arrives (dcrd `waitForUpdatedTemplate`).
    pub(crate) wait_for_updated_template: bool,
    /// The templates returned to clients, keyed by the merkle and
    /// stake root pair so full blocks can be reconstructed from
    /// submissions (dcrd `templatePool`).
    pub(crate) template_pool: std::collections::HashMap<[u8; 64], MsgBlock>,
}

impl<C: RpcChain> Server<C> {
    /// A new server over the given configuration (the used subset of
    /// dcrd `New`).
    pub fn new(cfg: Config<C>) -> Server<C> {
        let cfg = cfg;
        let mut registry = dcroxide_dcrjson::Registry::new();
        dcroxide_rpctypes::register_all(&mut registry);

        // The auth HMAC key, drawn the way dcrd draws it: one
        // `rand.Read` of thirty-two bytes from the package generator
        // (`internal/rpcserver/rpcserver.go:6238-6239`).  Not taken
        // through `cfg.rand_u64` -- dcrd does not inject this one, and
        // assembling it from four `u64` draws took the generator's
        // lock four times where dcrd takes it once, leaving room for
        // another thread's draws to interleave.  The key is never
        // compared across processes: the stored MACs only ever check
        // against MACs made under this same key, so nothing observes
        // it and nothing needs to inject it.
        let mut hmac_key = [0u8; 32];
        dcroxide_crypto::rand::read(&mut hmac_key);
        let mut server = Server {
            cfg,
            work_state: std::sync::Mutex::new(WorkState::default()),
            work_sem: crate::worksem::WorkSem::new(),
            registry,
            help_cacher: crate::help::HelpCacher::new(),
            hmac_key,
            authsha: [0u8; 32],
            limitauthsha: [0u8; 32],
            ntfn_mgr: Box::new(()),
        };
        if !server.cfg.rpc_user.is_empty() && !server.cfg.rpc_pass.is_empty() {
            let login = format!("{}:{}", server.cfg.rpc_user, server.cfg.rpc_pass);
            let auth = format!("Basic {}", crate::http::base64_std_encode(login.as_bytes()));
            server.authsha = crate::http::auth_mac(&server.hmac_key, auth.as_bytes());
        }
        if !server.cfg.rpc_limit_user.is_empty() && !server.cfg.rpc_limit_pass.is_empty() {
            let login = format!(
                "{}:{}",
                server.cfg.rpc_limit_user, server.cfg.rpc_limit_pass
            );
            let auth = format!("Basic {}", crate::http::base64_std_encode(login.as_bytes()));
            server.limitauthsha = crate::http::auth_mac(&server.hmac_key, auth.as_bytes());
        }
        server
    }

    /// Whether the treasury agenda is active as of the block AFTER the
    /// given block, with chain failures wrapped as internal errors
    /// (dcrd `Server.isTreasuryAgendaActive`).
    pub(crate) fn is_treasury_agenda_active(&self, prev_blk_hash: &Hash) -> Result<bool, RPCError> {
        self.cfg
            .chain
            .is_treasury_agenda_active(prev_blk_hash)
            .map_err(|e| {
                rpc_internal_err(
                    &e,
                    &format!("Could not obtain treasury agenda status for block {prev_blk_hash}"),
                )
            })
    }

    /// dcrd `Server.isSubsidySplitAgendaActive`.
    pub(crate) fn is_subsidy_split_agenda_active(
        &self,
        prev_blk_hash: &Hash,
    ) -> Result<bool, RPCError> {
        self.cfg
            .chain
            .is_subsidy_split_agenda_active(prev_blk_hash)
            .map_err(|e| rpc_internal_err(&e, &format!("Could not obtain modified subsidy split agenda status for block {prev_blk_hash}")))
    }

    /// dcrd `Server.isBlake3PowAgendaActive`.
    pub(crate) fn is_blake3_pow_agenda_active(
        &self,
        prev_blk_hash: &Hash,
    ) -> Result<bool, RPCError> {
        self.cfg
            .chain
            .is_blake3_pow_agenda_active(prev_blk_hash)
            .map_err(|e| rpc_internal_err(&e, &format!("Could not obtain blake3 proof of work agenda status for block {prev_blk_hash}")))
    }

    /// dcrd `Server.isSubsidySplitR2AgendaActive`.
    pub(crate) fn is_subsidy_split_r2_agenda_active(
        &self,
        prev_blk_hash: &Hash,
    ) -> Result<bool, RPCError> {
        self.cfg
            .chain
            .is_subsidy_split_r2_agenda_active(prev_blk_hash)
            .map_err(|e| {
                rpc_internal_err(
                    &e,
                    &format!(
                        "Could not obtain modified subsidy split round 2 agenda status for block \
                     {prev_blk_hash}"
                    ),
                )
            })
    }

    /// dcrd `Server.isAutoRevocationsAgendaActive`.
    pub(crate) fn is_auto_revocations_agenda_active(
        &self,
        prev_blk_hash: &Hash,
    ) -> Result<bool, RPCError> {
        self.cfg
            .chain
            .is_auto_revocations_agenda_active(prev_blk_hash)
            .map_err(|e| {
                rpc_internal_err(
                    &e,
                    &format!(
                        "Could not obtain automatic ticket revocations agenda status for block \
                     {prev_blk_hash}"
                    ),
                )
            })
    }
}
