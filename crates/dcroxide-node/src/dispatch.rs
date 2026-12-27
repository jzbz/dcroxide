// SPDX-License-Identifier: ISC
//! The server-handler dispatch for served peers — the daemon wiring of
//! dcrd `server.go`'s `serverPeer` message callbacks (`OnGetHeaders`,
//! `OnGetBlocks`, `OnGetData`) over the ported decision cores and the
//! shared chain.
//!
//! Each served connection gets a [`ServerPeerHandler`] holding the
//! per-peer server state dcrd keeps on `serverPeer` (the decaying ban
//! score, the getblocks continuation hash), sharing the daemon-wide
//! [`ServerContext`].  The handler runs on the peer's input thread and
//! queues responses through the peer's [`OutboundQueue`], so all writes
//! stay serialized on the output loop exactly like dcrd's `QueueMessage`.
//!
//! getdata is the one exception: like dcrd, each served peer gets a
//! dedicated serve worker (dcrd's `serveGetData` goroutine) fed by a
//! bounded batch queue (`getDataQueue`), so the intake gates on the
//! input thread see the real pending-batch and pending-item counts,
//! the chain lock is taken per item rather than per batch, and the
//! send pipeline stays bounded by dcrd's `maxPendingSend` slots.
//!
//! The rest of dcrd's listeners are here too: the address exchange
//! (`OnGetAddr`, `OnAddr`, `OnAddrV2`), inventory relay and block
//! announcements, the committed-filter and initial-state requests, the
//! sync-manager forwards (`OnInv`, `OnHeaders`, `OnBlock`, `OnTx`,
//! `OnNotFound`, the mix messages), and the mempool and mixpool-backed
//! fetches.  Messages without a handler are ignored, matching a dcrd
//! node whose subsystems simply have nothing to do.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dcroxide_addrmgr::AddrManager;
use dcroxide_blockchain::process::Chain;
use dcroxide_chainhash::Hash;
use dcroxide_database::Database;
use dcroxide_netsync::manager::{Action, LogLevel as SyncLogLevel, SyncMixPool, SyncTxPool};
use dcroxide_peer::{Peer, PeerEnv};
use dcroxide_uint256::Uint256;
use dcroxide_wire::{
    INIT_STATE_HEAD_BLOCK_VOTES, INIT_STATE_HEAD_BLOCKS, INIT_STATE_TSPENDS, InvType, InvVect,
    Message, MsgBlock, MsgCFilterV2, MsgHeaders, MsgInitState, MsgInv, MsgNotFound,
};

use crate::peerconn::NodePeerEnv;
use crate::peerloop::{OutboundQueue, ServeSignal};
use crate::server::{
    GetAddrFacts, GetDataResolution, GetHeadersResponse, InitStateWants, MAX_BLOCKS_PER_MSG,
    MAX_CONCURRENT_GETDATA_REQS, MAX_PENDING_SEND, OnAddrFacts, OnAddrOutcome, OnGetDataOutcome,
    OnGetInitStateOutcome, OnGetMiningStateOutcome, OnInvOutcome, PushAddrOutcome, SendPipeline,
    ServeGetDataItemAction, ServerPeerAddrState, build_get_blocks_response,
    build_get_headers_response, get_init_state_gate, get_mining_state_gate, natf_supported,
    on_addr, on_get_addr, on_get_data, on_get_init_state, on_get_mining_state, on_inv_classify,
    serve_get_data_item,
};
use crate::sync::{ArrivedBlock, NodeSyncManager};

/// The configured name resolver the server hands the external-address
/// subsystem (dcrd's `dcrdLookup`, a package-level function there).
pub type ServerLookupFn = Box<dyn Fn(&str) -> Result<Vec<std::net::IpAddr>, String> + Send + Sync>;

/// The daemon-wide state the server handlers consult, shared across
/// every served peer (the relevant slice of dcrd's `server`).
pub struct ServerContext {
    /// The chain instance answering block locator and fetch queries.
    pub chain: Arc<Mutex<Chain>>,
    /// The minimum known chain work from the network parameters; a
    /// best tip with less cumulative work answers getheaders with an
    /// empty message (dcrd `server.minKnownWork`, zero when the
    /// network defines none).
    pub min_known_work: Option<Uint256>,
    /// Whether banning misbehaving peers is disabled (`--nobanning`).
    pub disable_banning: bool,
    /// The ban score threshold (`--banthreshold`).
    pub ban_threshold: u32,
    /// The parsed whitelisted networks (`--whitelist`); peers matching
    /// one are exempt from banning.
    pub whitelists: Vec<crate::config::IpPrefix>,
    /// The banned hosts and the times the bans lift on
    /// [`crate::server::ban_clock_nanos`] (dcrd `peerState.banned`), fed
    /// by the misbehavior handlers and consulted by the pre-handshake
    /// inbound admission.
    pub banned_hosts: Mutex<std::collections::BTreeMap<String, i64>>,
    /// How long misbehaving peers stay banned, in nanoseconds
    /// (`--banduration`).
    pub ban_duration_nanos: i64,
    /// The address manager the addr exchange consults and feeds.
    pub addr_manager: Arc<Mutex<AddrManager>>,
    /// The network's stake validation height; a best tip below it
    /// answers getinitstate with an empty message.
    pub stake_validation_height: i64,
    /// The network parameters (dcrd's `server.chainParams`); the
    /// eligible-parent sorting consults the tickets per block.
    pub params: dcroxide_chaincfg::Params,
    /// Whether transaction and mix relay is disabled (`--blocksonly`);
    /// peers announcing either are disconnected.
    pub blocks_only: bool,
    /// Whether the simulation or regression test network is active;
    /// both suppress the address exchange entirely.
    pub sim_or_reg_net: bool,
    /// The configured outbound connection target (dcrd
    /// `server.targetOutbound`), consulted by the version handler's
    /// mix-capable preference check.
    pub target_outbound: u32,
    /// The sync manager tracking the header and block download state.
    pub sync_manager: Arc<Mutex<NodeSyncManager>>,
    /// The live peers' outbound queues and socket handles, keyed by
    /// the peer's id, so the manager's actions can reach any peer
    /// (dcrd resolves the same through its peer references).
    pub sync_peers: SyncPeers,
    /// Whether the daemon accepts incoming connections (`--nolisten`);
    /// gates the local-address advertisement to outbound peers.
    pub disable_listen: bool,
    /// Candidates for the server's own external address, scored by how
    /// many outbound peers report seeing them (dcrd's
    /// `server.externalAddrCandidates`, `server.go:424-427`,
    /// constructed once in `newServer` at `:3947`).
    ///
    /// One cache for the process, behind its own mutex rather than the
    /// peer state's, exactly as dcrd separates the two.  The guard is
    /// held across the address-manager calls inside
    /// `resolve_external_address`, which is dcrd's lock order.
    pub external_addr_candidates: Mutex<crate::server::ExternalAddrCandidateCache>,
    /// The configuration the external-address subsystem reads (dcrd's
    /// `cfg` globals and `server.services`).
    pub external_addr_facts: crate::server::ExternalAddrFacts,
    /// The configured name resolver (dcrd's `dcrdLookup`, which routes
    /// through the proxy when one is set).  Reached only if a
    /// candidate's host is ever not an IP literal, which
    /// `resolve_external_address` does not currently produce; it is
    /// wired rather than stubbed so that stays true by construction
    /// instead of by assumption.
    pub lookup: ServerLookupFn,
    /// The server-wide wire byte totals every peer transport feeds
    /// (dcrd's `bytesReceived`/`bytesSent` pair; getnettotals serves
    /// them).
    pub net_totals: Arc<crate::transport::NetByteTotals>,
    /// The shared transaction memory pool the getdata and mempool
    /// handlers serve from.
    pub tx_pool: Arc<Mutex<crate::txmempool::NodeTxPool>>,
    /// The websocket notification manager fed on transaction
    /// acceptance; absent when the RPC server is disabled (dcrd's nil
    /// rpcServer checks).
    pub ntfn: Option<crate::websocket::NodeNtfnMgr>,
    /// Recently advertised transactions, kept servable briefly after
    /// leaving the pool (dcrd `recentlyAdvertisedTxns`).
    pub recently_advertised: Arc<Mutex<dcroxide_containers::lru::Map<Hash, dcroxide_wire::MsgTx>>>,
    /// The mixing pool the getdata serve path reads, shared with the
    /// sync manager that accepts mix messages (dcrd `server.mixMsgPool`).
    pub mix_pool: Arc<Mutex<crate::mixnode::NodeMixPool>>,
    /// Whether the sync peer's connection is read ahead of its block
    /// handler during the initial chain sync ([`crate::readahead`]),
    /// which dcrd does not do.  `false` leaves every connection to be
    /// read by its input thread alone.
    pub read_ahead: bool,
}

/// The maximum number of recently advertised transactions to track
/// (dcrd `maxRecentlyAdvertisedTxns`).
pub const MAX_RECENTLY_ADVERTISED_TXNS: u32 = 4500;

/// How long advertised transactions stay servable, in nanoseconds
/// (dcrd `recentlyAdvertisedTxnsTTL`).
pub const RECENTLY_ADVERTISED_TXNS_TTL_NANOS: i64 = 45 * 1_000_000_000;

/// A fresh recently-advertised transaction cache.
pub fn new_recently_advertised()
-> Arc<Mutex<dcroxide_containers::lru::Map<Hash, dcroxide_wire::MsgTx>>> {
    Arc::new(Mutex::new(
        dcroxide_containers::lru::Map::new_with_default_ttl(
            MAX_RECENTLY_ADVERTISED_TXNS,
            RECENTLY_ADVERTISED_TXNS_TTL_NANOS,
        ),
    ))
}

/// A registered peer's handles: the outbound queue for sends, the
/// socket for disconnects, the relay state the inventory fan-out
/// consults, the shared peer for live stat snapshots (`getpeerinfo`),
/// and the local connection address.
struct SyncPeerHandles {
    outbound: OutboundQueue,
    socket: Option<crate::transport::Teardown>,
    relay: Arc<Mutex<RelayPeerState>>,
    peer: Arc<Mutex<Peer>>,
    local_addr: Option<String>,
    /// The remote address of the connection, for the address-keyed
    /// manual peer-control RPCs (dcrd resolves the same off the peer).
    remote_addr: Option<String>,
    /// Whether the connection is a persistent (permanent) outbound peer
    /// — dcrd's `persistentPeers` set, listed by `getaddednodeinfo` and
    /// exempt from `node disconnect`.
    permanent: bool,
    /// The outbound connection manager's request id (dcrd's
    /// `serverPeer.connReq`), so `node remove` can stop a persistent
    /// peer's redial; `None` for inbound peers.
    conn_req_id: Option<u64>,
    /// The peer's dynamic ban score, shared with the abuse-control
    /// handlers so `getpeerinfo` reports the live decaying value (dcrd
    /// reading `sp.banScore.Int()` off the serverPeer).
    ban_score: Option<Arc<Mutex<dcroxide_connmgr::DynamicBanScore>>>,
    /// The highest last known block height the sync manager has
    /// learned for the peer since it registered
    /// ([`Action::UpdateLastBlockHeight`]), `None` until the first
    /// rise.  dcrd's netsync raises the embedded `peer.Peer`'s own
    /// `lastBlock`; the port's action executor runs under the registry
    /// lock, and no peer lock is taken under that lock (see
    /// [`SyncPeers::connected_peer_infos`]), so the rise is kept here
    /// and `getpeerinfo` folds it into the peer's version-message
    /// height.
    last_block: Option<i64>,
}

/// The per-peer relay state (dcrd's `serverPeer` fields the relay
/// reads, and the inventory half of the peer's `queueHandler`): the
/// handshake facts, the last announced block, the known-inventory set
/// that both dedups our announcements and prevents echoing inventory
/// the peer itself announced, and the trickle queue with its timer.
pub struct RelayPeerState {
    facts: crate::server::RelayPeerFacts,
    announced_block: Option<Hash>,
    known_inventory: dcroxide_containers::lru::Set<InvVect>,
    /// Inventory waiting for the peer's next trickle, in the order it
    /// was queued (dcrd `queueHandler`'s `invSendQueue`, fed by
    /// `QueueInventory`).  [`flush_trickle`] drains it.
    inv_send_queue: Vec<InvVect>,
    /// When the peer's trickle timer next fires (dcrd's `trickleTimer`),
    /// or `None` until the trickle thread first sees the peer and arms
    /// it ([`SyncPeers::trickle_tick`]).
    next_trickle: Option<Instant>,
}

impl RelayPeerState {
    /// Whether the peer disabled transaction relay in its version
    /// message (dcrd's `serverPeer.disableRelayTx`, reported inverted as
    /// `relaytxes` by `getpeerinfo`).
    pub(crate) fn tx_relay_disabled(&self) -> bool {
        self.facts.disable_relay_tx
    }

    /// The relay state for a freshly handshaken peer.
    pub(crate) fn new(facts: crate::server::RelayPeerFacts) -> RelayPeerState {
        RelayPeerState {
            facts,
            announced_block: None,
            known_inventory: dcroxide_containers::lru::Set::new_with_default_ttl(
                dcroxide_peer::MAX_KNOWN_INVENTORY,
                dcroxide_peer::MAX_KNOWN_INVENTORY_TTL,
            ),
            inv_send_queue: Vec::new(),
            next_trickle: None,
        }
    }
}

/// The registry resolving sync-manager peer ids to their handles so
/// the manager's actions can reach any live peer.
#[derive(Clone, Default)]
pub struct SyncPeers {
    inner: Arc<Mutex<HashMap<i32, SyncPeerHandles>>>,
    /// The command channel of the header-sync stall timer, once it is
    /// started ([`start_stall_timer`] wires it back here).
    stall: Arc<Mutex<Option<mpsc::Sender<StallCommand>>>>,
    /// The periodic sync progress logger the manager's accumulation
    /// actions feed (dcrd's `progressLogger` on the sync manager).
    progress: Arc<Mutex<crate::progresslog::ProgressLogger>>,
    /// The peer id currently authorized for IBD read-ahead (`0` when no
    /// sync peer is active or initial chain sync is complete).  Read
    /// lock-free by read-ahead workers so sync-peer rotation immediately
    /// disables stale read-ahead on the prior sync peer.
    active_read_ahead_peer: Arc<std::sync::atomic::AtomicI32>,
}

impl SyncPeers {
    /// An empty registry.
    pub fn new() -> SyncPeers {
        SyncPeers::default()
    }

    /// Snapshot the current read-ahead sync peer id from `manager`.
    pub(crate) fn update_sync_peer(&self, manager: &NodeSyncManager) {
        let active = if manager.initial_chain_sync_done() {
            0
        } else {
            manager.sync_peer_id()
        };
        self.active_read_ahead_peer
            .store(active, std::sync::atomic::Ordering::Relaxed);
    }

    /// Live predicate reporting whether `peer_id` is still the active
    /// IBD read-ahead sync peer.
    pub(crate) fn read_ahead_guard(&self, peer_id: i32) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let active = Arc::clone(&self.active_read_ahead_peer);
        Arc::new(move || active.load(std::sync::atomic::Ordering::Relaxed) == peer_id)
    }

    /// Whether no peer is registered.
    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .expect("sync peers mutex poisoned")
            .is_empty()
    }

    /// The number of registered, handshaken peers (dcrd
    /// `server.ConnectedCount` over its `peerState`).
    pub fn len(&self) -> usize {
        self.inner.lock().expect("sync peers mutex poisoned").len()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register(
        &self,
        id: i32,
        outbound: OutboundQueue,
        socket: Option<crate::transport::Teardown>,
        relay: Arc<Mutex<RelayPeerState>>,
        peer: Arc<Mutex<Peer>>,
        local_addr: Option<String>,
        permanent: bool,
        conn_req_id: Option<u64>,
        // The remote address, supplied by the caller from the accept or
        // dial (dcrd's `Peer.Addr()`) rather than derived from the
        // stored socket handle, so the address-keyed control RPCs match
        // even for a peer whose socket clone failed.
        remote_addr: Option<String>,
        ban_score: Option<Arc<Mutex<dcroxide_connmgr::DynamicBanScore>>>,
    ) {
        self.inner
            .lock()
            .expect("sync peers mutex poisoned")
            .insert(
                id,
                SyncPeerHandles {
                    outbound,
                    socket,
                    relay,
                    peer,
                    local_addr,
                    remote_addr,
                    permanent,
                    conn_req_id,
                    ban_score,
                    last_block: None,
                },
            );
    }

    /// Count the registered outbound peers and how many negotiated a
    /// mix-capable protocol version (dcrd `forAllOutboundPeers` inside
    /// `OnVersion`'s mix preference check).  The map lock is released
    /// before any peer lock is taken, matching the snapshot methods.
    pub(crate) fn outbound_mix_counts(&self) -> (u32, u32) {
        let peers: Vec<Arc<Mutex<Peer>>> = {
            let registry = self.inner.lock().expect("sync peers mutex poisoned");
            registry.values().map(|h| Arc::clone(&h.peer)).collect()
        };
        let mut num_outbound = 0u32;
        let mut num_mix_capable = 0u32;
        for peer in peers {
            let Ok(peer) = peer.lock() else { continue };
            if peer.inbound() {
                continue;
            }
            num_outbound = num_outbound.saturating_add(1);
            if peer.protocol_version() >= dcroxide_wire::MIX_VERSION {
                num_mix_capable = num_mix_capable.saturating_add(1);
            }
        }
        (num_outbound, num_mix_capable)
    }

    /// Queue the message to every registered peer (dcrd
    /// `server.BroadcastMessage` driving `handleBroadcastMsg`, which
    /// queues it to every connected peer; a registered peer is connected
    /// by construction, and no caller excludes any).  The queues are
    /// cloned out under the registry lock and fed after it is released.
    /// A full queue drops this peer's copy and reports it, as every
    /// producer that tolerates a drop does.  A ping is not stamped here:
    /// the peer's output loop stamps every ping as it writes it, as
    /// dcrd's `outHandler` does, so the `ping` RPC's pongs are timed like
    /// the keepalive's.
    pub(crate) fn broadcast_message(&self, msg: &Message) {
        let queues: Vec<OutboundQueue> = {
            let registry = self.inner.lock().expect("sync peers mutex poisoned");
            registry.values().map(|h| h.outbound.clone()).collect()
        };
        for queue in queues {
            queue.try_queue(msg.clone());
        }
    }

    /// Snapshot every registered peer as an RPC peer-info record (dcrd's
    /// `rpcConnManager.ConnectedPeers` over the server's `peerState`).
    /// The registry lock is released before any peer or relay lock is
    /// taken — the entries are cloned out under the map lock, then each
    /// `Peer` and `RelayPeerState` is locked one at a time — so this
    /// never nests the map lock inside a peer lock and cannot invert the
    /// input thread's `Peer -> map -> relay` lock order; each per-peer
    /// lock is held only for the lock-free stat snapshot.
    pub(crate) fn connected_peer_infos(&self) -> Vec<dcroxide_rpc::server::RpcPeerInfo> {
        #[allow(clippy::type_complexity)]
        let entries: Vec<(
            i32,
            Arc<Mutex<Peer>>,
            Arc<Mutex<RelayPeerState>>,
            Option<String>,
            Option<Arc<Mutex<dcroxide_connmgr::DynamicBanScore>>>,
            Option<i64>,
        )> = {
            let registry = self.inner.lock().expect("sync peers mutex poisoned");
            registry
                .iter()
                .map(|(id, handles)| {
                    (
                        *id,
                        Arc::clone(&handles.peer),
                        Arc::clone(&handles.relay),
                        handles.local_addr.clone(),
                        handles.ban_score.clone(),
                        handles.last_block,
                    )
                })
                .collect()
        };

        let now = now_unix();
        entries
            .into_iter()
            .filter_map(
                |(id, peer, relay, local_addr, ban_score, raised_last_block)| {
                    // Skip a peer whose mutex is poisoned — its input thread
                    // panicked, so it is effectively dead — rather than
                    // propagating the poison and making every `getpeerinfo`
                    // call panic (caught as an internal error) forever.
                    let peer = peer.lock().ok()?;
                    let snap = peer.stats_snapshot();
                    // Read the wall and monotonic clocks together here,
                    // per peer, so the restated time carries no gap spent
                    // reaching this peer in the loop.
                    let last_ping_time_unix_nanos =
                        snap.last_ping_time_on_wall_clock(&mut NodePeerEnv::new());
                    // dcrd's `getpeerinfo` reports the version the peer
                    // advertised, not the negotiated (capped) one.
                    let advertised_version = peer.advertised_proto_ver();
                    drop(peer);
                    let tx_relay_disabled = relay
                        .lock()
                        .map(|relay| relay.tx_relay_disabled())
                        .unwrap_or(false);
                    Some(dcroxide_rpc::server::RpcPeerInfo {
                        // The registry key, which is the peer's own id
                        // (dcrd's `ID: statsSnap.ID`, `rpcserver.go:2826`).
                        id,
                        addr: snap.addr,
                        local_addr,
                        services: snap.services.0,
                        tx_relay_disabled,
                        // The peer tracks these as unix nanoseconds; the RPC
                        // result reports unix seconds.  The serving loops feed
                        // them (and the byte counters) per message, like dcrd
                        // updating the peer's counters on every read and write.
                        last_send_unix: snap.last_send_nanos / 1_000_000_000,
                        last_recv_unix: snap.last_recv_nanos / 1_000_000_000,
                        bytes_sent: snap.bytes_sent,
                        bytes_recv: snap.bytes_recv,
                        conn_time_unix: snap.connected_nanos / 1_000_000_000,
                        time_offset: snap.time_offset,
                        version: advertised_version,
                        // `StatsSnap.version` is the user-agent string (dcrd's
                        // `subver`).
                        user_agent: snap.version,
                        inbound: snap.inbound,
                        starting_height: snap.starting_height,
                        // dcrd's `CurrentHeight: statsSnap.LastBlock`, the
                        // field netsync raises as the peer announces blocks;
                        // the manager's rises only ever exceed the
                        // version-message height the peer recorded.
                        last_block: raised_last_block
                            .map_or(snap.last_block, |height| height.max(snap.last_block)),
                        // The live decaying score off the shared abuse-control
                        // state (dcrd's `sp.banScore.Int()`), poison-tolerant
                        // like the other per-peer locks; a peer registered
                        // without one (tests) scores zero.
                        ban_score: ban_score
                            .and_then(|score| score.lock().ok().map(|score| score.int_at(now)))
                            .unwrap_or(0),
                        last_ping_nonce: snap.last_ping_nonce,
                        // The handler feeds this straight to `clock.since_nanos`,
                        // so it stays in nanoseconds, restated from the ping's
                        // monotonic reading so pingwait is measured on the
                        // monotonic clock, as dcrd's `Clock.Since` measures it.
                        last_ping_time_unix_nanos,
                        last_ping_micros: snap.last_ping_micros,
                        connected: true,
                    })
                },
            )
            .collect()
    }

    /// Flip the peer's preference for header announcements (dcrd's
    /// `sendHeadersPreferred`, consulted as `WantsHeaders` by the
    /// relay).
    pub(crate) fn set_wants_headers(&self, id: i32) {
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        if let Some(handles) = registry.get(&id) {
            let mut relay = handles.relay.lock().expect("relay state poisoned");
            relay.facts.wants_headers = true;
        }
    }

    /// Mark inventory as known to the peer so the relay never echoes
    /// it back (dcrd `AddKnownInventory` on intake).
    pub(crate) fn mark_known_inventory(&self, id: i32, inv: InvVect) {
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        if let Some(handles) = registry.get(&id) {
            handles
                .relay
                .lock()
                .expect("relay state poisoned")
                .known_inventory
                .put(inv);
        }
    }

    /// Mark a whole announcement's inventory as known to the peer
    /// (dcrd `AddKnownInventory` per vector inside
    /// `SyncManager.OnInv`, `internal/netsync/manager.go:1909`,
    /// `:1918`, `:1943`).
    ///
    /// The registry handle is cloned out and the map lock released
    /// before any put -- as [`SyncPeers::outbound_mix_counts`] does --
    /// so an announcement costs one registry acquisition instead of
    /// one per vector; the per-vector lookup is the port's own
    /// addition, since dcrd reaches the peer directly and has no
    /// registry on this path.  The relay lock is then taken and
    /// released per put rather than held across the batch, which is
    /// exactly what dcrd does (`peer/peer.go:578` into
    /// `container/lru/map.go:284`: one mutex, locked and unlocked per
    /// item).  Holding it across a remote-sized batch would also
    /// stall the registry transitively, because the relay fan-out
    /// takes the map lock and then blocks on each peer's relay lock
    /// in turn (see `relay_to_peers`).
    pub(crate) fn mark_known_inventory_batch(
        &self,
        id: i32,
        invs: impl IntoIterator<Item = InvVect>,
    ) {
        let relay = {
            let registry = self.inner.lock().expect("sync peers mutex poisoned");
            let Some(handles) = registry.get(&id) else {
                return;
            };
            Arc::clone(&handles.relay)
        };
        for inv in invs {
            relay
                .lock()
                .expect("relay state poisoned")
                .known_inventory
                .put(inv);
        }
    }

    /// The peer's relay state, whose known-inventory set a getblocks
    /// response is filtered against (dcrd `IsKnownInventory`), cloned
    /// out so the registry lock is released before the set is read.  An
    /// unregistered peer has none, and knows nothing.
    pub(crate) fn relay_state(&self, id: i32) -> Option<Arc<Mutex<RelayPeerState>>> {
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        registry.get(&id).map(|handles| Arc::clone(&handles.relay))
    }

    /// Whether the peer already knows this inventory (dcrd
    /// `IsKnownInventory`).  An unregistered peer knows nothing.
    #[cfg(test)]
    pub(crate) fn is_known_inventory(&self, id: i32, inv: &InvVect) -> bool {
        self.relay_state(id).is_some_and(|relay| {
            relay
                .lock()
                .expect("relay state poisoned")
                .known_inventory
                .contains(inv)
        })
    }

    /// Queue inventory for the peer's next trickle (dcrd `QueueInventory`
    /// for each vector, as `OnMemPool` calls it): what the peer already
    /// knows is dropped, the rest waits in the trickle queue for
    /// [`flush_trickle`].  An unregistered peer takes nothing.
    ///
    /// Nothing is marked known here.  dcrd marks a vector only as its
    /// trickle batches it into an inv message, and so does the port's
    /// flush, after the message is queued.
    pub(crate) fn queue_inventory(&self, id: i32, invs: Vec<InvVect>) {
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        let Some(handles) = registry.get(&id) else {
            return;
        };
        let mut relay = handles.relay.lock().expect("relay state poisoned");
        let RelayPeerState {
            known_inventory,
            inv_send_queue,
            ..
        } = &mut *relay;
        // `contains` refreshes the LRU recency, as dcrd's does.
        inv_send_queue.extend(
            invs.into_iter()
                .filter(|inv| !known_inventory.contains(inv)),
        );
    }

    /// One pass of the trickle thread at `now`: every registered peer
    /// whose trickle timer is due has its trickle queue flushed
    /// ([`flush_trickle`]) and its timer re-armed with a fresh random
    /// period from `timeout`, and a peer the pass sees for the first
    /// time has its timer armed.  Returns the earliest deadline still
    /// set, `None` with no peer registered.
    ///
    /// dcrd gives each peer a `trickleTimer` of its own, in the peer's
    /// `queueHandler`, armed when the handler starts and reset after
    /// every fire, whether or not anything was queued; the deadline
    /// each peer's relay state keeps is that timer, run by one thread
    /// for every peer.  dcrd's fire sends nothing while the peer is
    /// disconnecting.  Here a disconnecting peer's socket is already
    /// shut, so a batch queued before the peer leaves the registry is
    /// never written, and the queue refuses batches once the peer's
    /// output loop has ended.
    pub(crate) fn trickle_tick(
        &self,
        now: Instant,
        timeout: &mut dyn FnMut() -> Duration,
    ) -> Option<Instant> {
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        let mut earliest: Option<Instant> = None;
        for handles in registry.values() {
            let mut relay = handles.relay.lock().expect("relay state poisoned");
            match relay.next_trickle {
                Some(at) if now < at => {}
                Some(_) => {
                    flush_trickle(&mut relay, &handles.outbound);
                    relay.next_trickle = now.checked_add(timeout());
                }
                None => relay.next_trickle = now.checked_add(timeout()),
            }
            if let Some(at) = relay.next_trickle {
                earliest = Some(earliest.map_or(at, |e| e.min(at)));
            }
        }
        earliest
    }

    /// Relay inventory to every registered peer that should receive it
    /// (dcrd `RelayInventory` driving `handleRelayPeerInvMsg`); the
    /// known-inventory set dedups repeated announcements.  Inventory
    /// that is not immediate waits in each peer's trickle queue for the
    /// peer's next trickle (`flush_trickle`), and immediate inventory
    /// is queued at once as its own message, as dcrd's `QueueInventory`
    /// and `QueueInventoryImmediate` do.
    /// Returns whether at least one peer was eligible to receive the
    /// advertisement — i.e. a connected peer with the required services
    /// and, for a transaction, relaying enabled.  A transaction relay's
    /// caller records the transaction in the recently-advertised cache
    /// exactly when this is true, matching dcrd's per-peer
    /// `recentlyAdvertisedTxns.Put` inside `handleRelayPeerInvMsg`
    /// (which never fires when no peer qualifies).
    pub fn relay_inventory(&self, msg: &crate::server::RelayInvFacts) -> bool {
        self.relay_to_peers(msg, None)
    }

    /// Announce a block to every registered peer with the required
    /// services (dcrd `RelayBlockAnnouncement` driving
    /// `handleRelayPeerInvMsg` with the header as the message data):
    /// peers that asked for headers get the header itself, the rest
    /// get the immediate inventory.
    pub fn relay_block_announcement(
        &self,
        header: &dcroxide_wire::BlockHeader,
        req_services: dcroxide_wire::ServiceFlag,
    ) {
        let msg = crate::server::RelayInvFacts {
            inv_type: InvType::BLOCK,
            inv_hash: header.block_hash(),
            req_services,
            immediate: true,
            data_is_block_header: true,
            data_is_tx: false,
        };
        self.relay_to_peers(&msg, Some(header));
    }

    fn relay_to_peers(
        &self,
        msg: &crate::server::RelayInvFacts,
        header: Option<&dcroxide_wire::BlockHeader>,
    ) -> bool {
        let mut advertised = false;
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        for handles in registry.values() {
            let mut relay = handles.relay.lock().expect("relay state poisoned");
            let RelayPeerState {
                facts,
                announced_block,
                known_inventory,
                inv_send_queue,
                ..
            } = &mut *relay;
            let outcome = crate::server::handle_relay_peer_inv(announced_block, facts, msg);
            // dcrd records the transaction as recently advertised for
            // every peer that clears the relay gate, before the
            // known-inventory dedup below; track that any peer qualified.
            if outcome.advertised_tx.is_some() {
                advertised = true;
            }
            match outcome.action {
                crate::server::RelayPeerAction::Ignore => {}
                crate::server::RelayPeerAction::QueueHeaders => {
                    // The decision core only asks for headers when the
                    // announcement carries the header data (dcrd sends
                    // the headers message directly, bypassing the
                    // inventory queue and its known-inventory set).
                    if let Some(header) = header {
                        let queued = handles.outbound.try_queue(Message::Headers(
                            dcroxide_wire::MsgHeaders {
                                headers: vec![*header],
                            },
                        ));
                        if !queued {
                            // The announcement never went out, so undo
                            // the marker the decision core set: leaving
                            // it would make the next announcement of
                            // this block look like a duplicate and get
                            // dropped as well.  dcrd cannot reach this
                            // state with the peer still connected — its
                            // enqueue fails only past the 40 MiB
                            // `maxQueuedOutputBytes`, and then it
                            // disconnects — so the marker is simply put
                            // back the way an unannounced block leaves
                            // it.
                            *announced_block = None;
                        }
                    }
                }
                crate::server::RelayPeerAction::QueueInventory => {
                    let inv = InvVect {
                        inv_type: msg.inv_type,
                        hash: msg.inv_hash,
                    };
                    // dcrd `QueueInventory`: inventory the peer is known
                    // to have is ignored, and the rest waits for the
                    // peer's next trickle, which checks again before
                    // sending ([`flush_trickle`]).
                    if !known_inventory.contains(&inv) {
                        inv_send_queue.push(inv);
                    }
                }
                crate::server::RelayPeerAction::QueueInventoryImmediate => {
                    let inv = InvVect {
                        inv_type: msg.inv_type,
                        hash: msg.inv_hash,
                    };
                    if known_inventory.contains(&inv) {
                        continue;
                    }
                    // Record the item as known to the peer only once it
                    // is really on its way.  dcrd's
                    // `QueueInventoryImmediate` marks it and then queues
                    // the message, and a failed queueing there
                    // disconnects the peer (past the 40 MiB
                    // `maxQueuedOutputBytes`), so for any peer still
                    // connected marking and queueing are one step.
                    // Marking first here would permanently convince this
                    // peer it knows an item it was never told about, and
                    // the announcement would never be retried.
                    if handles.outbound.try_queue(Message::Inv(MsgInv {
                        inv_list: vec![inv],
                    })) {
                        known_inventory.put(inv);
                    } else if inv.inv_type == InvType::BLOCK {
                        // Same undo as the headers branch above, which
                        // this path was missing: a block announcement
                        // that never went out must not leave the marker
                        // set, or the second announcement pass (every
                        // block is offered twice: once from the
                        // NTNewTipBlockChecked callback, once from the
                        // accepted-block drain) reads
                        // it as a duplicate and drops it too — so a peer
                        // that prefers inv over headers would never
                        // learn the block from us at all.
                        *announced_block = None;
                    }
                }
            }
        }
        advertised
    }

    fn deregister(&self, id: i32) {
        self.inner
            .lock()
            .expect("sync peers mutex poisoned")
            .remove(&id);
    }

    /// Fire every registered peer's trickle timer now, whatever its
    /// deadline: one pass of the trickle thread once every timer is due.
    #[cfg(test)]
    pub(crate) fn fire_trickles(&self) {
        let now = Instant::now();
        for handles in self.inner.lock().expect("registry").values() {
            handles.relay.lock().expect("relay").next_trickle = Some(now);
        }
        self.trickle_tick(now, &mut || Duration::from_millis(100));
    }

    /// The persistent (permanent) peers, for `getaddednodeinfo` (dcrd's
    /// `rpcConnManager.PersistentPeers` over the server's
    /// `persistentPeers` set).  Registered post-handshake and dropped on
    /// disconnect, so every entry is a currently-connected outbound peer
    /// — always `connected = true`, `inbound = false`, exactly as dcrd
    /// reports them.
    pub(crate) fn persistent_peers(&self) -> Vec<dcroxide_rpc::server::RpcAddedNode> {
        let registry = self.inner.lock().expect("sync peers mutex poisoned");
        registry
            .values()
            .filter(|handles| handles.permanent)
            // A permanent peer whose socket clone failed has no remote
            // address; skip it rather than reporting the empty string
            // dcrd never produces.
            .filter_map(|handles| {
                handles
                    .remote_addr
                    .clone()
                    .map(|addr| dcroxide_rpc::server::RpcAddedNode {
                        addr,
                        connected: true,
                        inbound: false,
                    })
            })
            .collect()
    }

    /// Disconnect the non-permanent peer with the given id by shutting
    /// its socket and removing it from the registry, returning whether
    /// such a peer was found (dcrd's `rpcConnManager.disconnectNode` by
    /// id, which scans inbound and non-persistent outbound peers only).
    /// A permanent peer, an absent peer, or one without a socket handle
    /// is treated as not found, so the handler emits dcrd's "use remove"
    /// hint.  The entry is deleted synchronously, as release-v2.1.5's
    /// `disconnectPeer` did, so a second `node disconnect` for the same
    /// peer answers "peer not found".  The pin's `disconnectNode` only
    /// calls `Disconnect` and leaves the entry for `DonePeer`, so there a
    /// repeat that arrives before the peer's teardown still succeeds.
    pub(crate) fn disconnect_by_id(&self, id: i32) -> bool {
        let mut registry = self.inner.lock().expect("sync peers mutex poisoned");
        let disconnectable = matches!(
            registry.get(&id),
            Some(handles) if !handles.permanent && handles.socket.is_some()
        );
        if !disconnectable {
            return false;
        }
        if let Some(handles) = registry.remove(&id)
            && let Some(socket) = &handles.socket
        {
            socket.disconnect();
        }
        true
    }

    /// Disconnect every non-permanent peer whose remote address matches,
    /// shutting each socket and removing the entry synchronously,
    /// returning whether any were found (dcrd's `disconnectNode` by
    /// address).  dcrd stops after the first matching inbound peer and
    /// otherwise disconnects all matching outbound peers; because an
    /// inbound peer's remote address is its unique ephemeral endpoint
    /// while outbound peers can share a dial target, the two are
    /// equivalent for every realistic address, so the port disconnects
    /// all matching non-permanent peers.
    pub(crate) fn disconnect_by_addr(&self, addr: &str) -> bool {
        let mut registry = self.inner.lock().expect("sync peers mutex poisoned");
        let ids: Vec<i32> = registry
            .iter()
            .filter(|(_, handles)| {
                !handles.permanent
                    && handles.socket.is_some()
                    && handles.remote_addr.as_deref() == Some(addr)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            if let Some(handles) = registry.remove(id)
                && let Some(socket) = &handles.socket
            {
                socket.disconnect();
            }
        }
        !ids.is_empty()
    }

    /// Remove the first persistent peer matching the predicate: shut
    /// its socket and delete the entry, returning its
    /// connection-request id so the caller can stop the redial (the
    /// shared body of dcrd's `rpcConnManager.removeNode`, which scans
    /// the persistent peers with the same compare function and stops at
    /// the first match).  Only permanent peers match — a temporary or
    /// absent peer is `None` ("peer not found"), so the handler emits
    /// dcrd's "use disconnect" hint for a connected temporary peer.
    /// Unlike `node disconnect`, a peer without a socket handle is
    /// still removable (dcrd's `removeNode` has no such precondition):
    /// the entry deletion and redial stop matter even when the
    /// connection itself can only wind down on its own.  The
    /// outbound-group count releases when the serving thread unwinds
    /// (its drop guard); release-v2.1.5 decremented it in the
    /// `disconnectPeer` callback, and the pin's connection manager
    /// releases it when `Remove` drops the persistent entry.
    fn remove_persistent_where(
        &self,
        matches: impl Fn(i32, &SyncPeerHandles) -> bool,
    ) -> Option<Option<u64>> {
        let mut registry = self.inner.lock().expect("sync peers mutex poisoned");
        let id = registry
            .iter()
            .find(|(id, handles)| handles.permanent && matches(**id, handles))
            .map(|(id, _)| *id)?;
        let handles = registry.remove(&id).expect("found above");
        if let Some(socket) = &handles.socket {
            socket.disconnect();
        }
        Some(handles.conn_req_id)
    }

    /// Remove the persistent peer with the given id (dcrd's
    /// `RemoveByID` compare function over `removeNode`).
    pub(crate) fn remove_persistent_by_id(&self, id: i32) -> Option<Option<u64>> {
        self.remove_persistent_where(|peer_id, _| peer_id == id)
    }

    /// Remove the first persistent peer whose remote address matches
    /// (dcrd's `RemoveByAddr` compare function).  `None` when no
    /// persistent peer matches — the caller then falls back to
    /// cancelling a pending connection, like dcrd's `RemoveByAddr`.
    pub(crate) fn remove_persistent_by_addr(&self, addr: &str) -> Option<Option<u64>> {
        self.remove_persistent_where(|_, handles| handles.remote_addr.as_deref() == Some(addr))
    }

    /// Forward a timer command to the stall timer when one is running
    /// (a closed or absent timer means shutdown is in progress).
    fn send_stall(&self, command: StallCommand) {
        if let Some(sender) = self.stall.lock().expect("stall sender poisoned").as_ref() {
            let _ = sender.send(command);
        }
    }

    /// Execute the sync manager's actions, handing every request a full
    /// outbound queue refused back to the manager
    /// ([`dcroxide_netsync::SyncManager::on_request_not_sent`]) so it is
    /// re-requested from another holder or forgotten instead of staying
    /// recorded against a peer that was never asked.  The manager lock
    /// is taken only once the registry lock is released, and every
    /// peer that refuses is excluded from the retries that follow, so
    /// the rounds end once no untried holder remains.
    fn execute_sync(
        &self,
        manager: &Mutex<NodeSyncManager>,
        actions: Vec<Action>,
        mut stall_epoch: u64,
    ) {
        let mut refused_by: BTreeSet<i32> = BTreeSet::new();
        let mut pending = actions;
        loop {
            let refused = self.execute_with_stall_epoch(pending, stall_epoch);
            if refused.is_empty() {
                return;
            }
            refused_by.extend(refused.iter().map(|(peer, _)| *peer));
            let mut manager = manager.lock().expect("sync manager poisoned");
            pending = Vec::new();
            for (peer, message) in &refused {
                pending.extend(manager.on_request_not_sent(*peer, message, &refused_by));
            }
            self.update_sync_peer(&manager);
            stall_epoch = manager.header_sync_stall_epoch();
        }
    }

    /// Execute the sync manager's actions: queue messages on the
    /// targeted peers' outbound queues and interrupt disconnected
    /// peers' reads by shutting their sockets down.  The stall-timer
    /// actions are handled by the header-sync timer piece.
    ///
    /// Returns the requests a full queue refused that the manager
    /// recorded as sent -- getdata and getheaders, whose request maps and
    /// duplicate filter track them, and the once-per-peer initial state
    /// request -- with the peer each was meant for; [`Self::execute_sync`]
    /// hands them back to the manager.
    #[cfg(test)]
    fn execute(&self, actions: Vec<Action>) -> Vec<(i32, Message)> {
        self.execute_with_stall_epoch(actions, 0)
    }

    fn execute_with_stall_epoch(
        &self,
        actions: Vec<Action>,
        stall_epoch: u64,
    ) -> Vec<(i32, Message)> {
        enum PostAction {
            ReportFull {
                outbound: OutboundQueue,
                command: &'static str,
                remote_addr: Option<String>,
            },
            MarkKnownInventory {
                relay: Arc<Mutex<RelayPeerState>>,
                invs: Vec<InvVect>,
            },
            Other(Action),
        }

        let mut refused = Vec::new();
        let mut post_actions = Vec::new();
        let needs_registry = actions.iter().any(|a| {
            matches!(
                a,
                Action::QueueMessage { .. }
                    | Action::Disconnect { .. }
                    | Action::MarkKnownInventory { .. }
                    | Action::UpdateLastBlockHeight { .. }
            )
        });

        if needs_registry {
            let mut registry = self.inner.lock().expect("sync peers mutex poisoned");
            for action in actions {
                match action {
                    Action::QueueMessage { peer, message } => {
                        if let Some(handles) = registry.get(&peer) {
                            let command = message.command();
                            // The queue hands a refused message back, so a
                            // request is never copied in case it is refused;
                            // a transaction getdata carries up to 50,000
                            // items, about 1.8 MB.
                            match handles.outbound.queue_message_or_return(message) {
                                Ok(()) => {}
                                // The output loop already stopped, so the
                                // connection is tearing down and the sync
                                // manager will be told through the ordinary
                                // disconnect path.
                                Err((crate::peerloop::QueueError::Closed, _)) => {}
                                Err((crate::peerloop::QueueError::Full, message)) => {
                                    // Do NOT disconnect here.  dcrd does, but
                                    // only once 40 MiB is queued for the peer
                                    // (`maxQueuedOutputBytes`, `queueOutMsg`);
                                    // this queue refuses at 4 MiB or 128
                                    // messages, far below that, and the
                                    // *Per-peer outbound queue* row of
                                    // PARITY.md keeps the drop deliberately.
                                    // Severing the connection at this depth
                                    // punishes an honest peer for transient
                                    // congestion — post-sync, relay queues inv
                                    // messages for every peer on each trickle
                                    // and one per block announcement, so a
                                    // peer on a slow link can accumulate the
                                    // whole queue while we are pushing it a
                                    // block it asked for, and the next
                                    // sync request would kill it.  A peer
                                    // whose socket never drains is torn down
                                    // by the output loop's per-message write
                                    // deadline.
                                    //
                                    // The refused request was never written,
                                    // so it arms no stall deadline and the
                                    // peer can never answer it.  It goes
                                    // back to the manager, which re-requests
                                    // the data from another holder or forgets
                                    // the request so the next announcement or
                                    // fetch asks again.
                                    //
                                    // The queue's own warning is latched to one
                                    // line per congestion episode; this one is
                                    // per request, so it stays at debug, or a
                                    // peer holding its queue full would turn
                                    // every inv it sends into a warning.  dcrd
                                    // queues the request and logs nothing.
                                    post_actions.push(PostAction::ReportFull {
                                        outbound: handles.outbound.clone(),
                                        command,
                                        remote_addr: handles.remote_addr.clone(),
                                    });
                                    if matches!(
                                        *message,
                                        Message::GetData(_)
                                            | Message::GetHeaders(_)
                                            | Message::GetInitState(_)
                                            | Message::GetMiningState
                                    ) {
                                        refused.push((peer, *message));
                                    }
                                }
                            }
                        }
                    }
                    Action::Disconnect { peer } => {
                        if let Some(SyncPeerHandles {
                            socket: Some(socket),
                            ..
                        }) = registry.get(&peer)
                        {
                            socket.disconnect();
                        }
                    }
                    Action::MarkKnownInventory { peer, invs } => {
                        // Clone the per-peer relay Arc under the registry lock
                        // and update it after releasing `self.inner` so relay
                        // locking never nests under the global peer registry.
                        if let Some(handles) = registry.get(&peer) {
                            post_actions.push(PostAction::MarkKnownInventory {
                                relay: Arc::clone(&handles.relay),
                                invs,
                            });
                        }
                    }
                    Action::UpdateLastBlockHeight { peer, height } => {
                        // The registry lock is already held and the peer
                        // lock must not be taken under it (see
                        // `SyncPeerHandles::last_block`); dcrd's
                        // `UpdateLastBlockHeight` ignores anything lower.
                        if let Some(handles) = registry.get_mut(&peer) {
                            handles.last_block =
                                Some(handles.last_block.map_or(height, |h| h.max(height)));
                        }
                    }
                    other => post_actions.push(PostAction::Other(other)),
                }
            }
        } else {
            post_actions.extend(actions.into_iter().map(PostAction::Other));
        }

        // Run logging, progress accounting, per-peer relay updates, and
        // stall-timer commands with `self.inner` released so I/O and inner
        // mutexes never block concurrent P2P relay or RPC peer snapshots.
        for post in post_actions {
            match post {
                PostAction::ReportFull {
                    outbound,
                    command,
                    remote_addr,
                } => {
                    outbound.report_full(command);
                    crate::logging::debug(
                        "SYNC",
                        &format!(
                            "Outbound queue for peer {} is full -- dropping the \
                             {command} request",
                            remote_addr.as_deref().unwrap_or("unknown")
                        ),
                    );
                }
                PostAction::MarkKnownInventory { relay, invs } => {
                    let mut relay = relay.lock().expect("relay state poisoned");
                    for inv in invs {
                        relay.known_inventory.put(inv);
                    }
                }
                PostAction::Other(Action::Log { level, message }) => match level {
                    SyncLogLevel::Info => crate::logging::info("SYNC", &message),
                    SyncLogLevel::Warn => crate::logging::warn("SYNC", &message),
                    SyncLogLevel::Error => crate::logging::error("SYNC", &message),
                },
                PostAction::Other(Action::LogBlockProgress {
                    num_txs,
                    num_tickets,
                    num_votes,
                    num_revocations,
                    height,
                    force,
                    verify_progress,
                }) => {
                    let line = self
                        .progress
                        .lock()
                        .expect("progress logger poisoned")
                        .log_block_progress_at(
                            num_txs,
                            num_tickets,
                            num_votes,
                            num_revocations,
                            height,
                            force,
                            verify_progress,
                            std::time::Instant::now(),
                        );
                    if let Some(line) = line {
                        crate::logging::info("SYNC", &line);
                    }
                }
                PostAction::Other(Action::LogHeaderProgress {
                    count,
                    force,
                    progress,
                }) => {
                    let line = self
                        .progress
                        .lock()
                        .expect("progress logger poisoned")
                        .log_header_progress_at(count, force, progress, std::time::Instant::now());
                    if let Some(line) = line {
                        crate::logging::info("SYNC", &line);
                    }
                }
                PostAction::Other(Action::ResetProgressLogTime) => {
                    self.progress
                        .lock()
                        .expect("progress logger poisoned")
                        .set_last_log_time(std::time::Instant::now());
                }
                PostAction::Other(Action::ResetHeaderSyncStallTimeout) => {
                    self.send_stall(StallCommand::Reset(stall_epoch))
                }
                PostAction::Other(Action::StopHeaderSyncStallTimeout) => {
                    self.send_stall(StallCommand::Stop(stall_epoch))
                }
                PostAction::Other(
                    Action::QueueMessage { .. }
                    | Action::Disconnect { .. }
                    | Action::MarkKnownInventory { .. }
                    | Action::UpdateLastBlockHeight { .. },
                ) => {
                    unreachable!("registry actions handled above");
                }
            }
        }
        refused
    }
}

/// A command for the header-sync stall timer.
enum StallCommand {
    /// (Re)arm the timer for the given manager epoch (dcrd
    /// `headerSyncState.ResetStallTimeout`).
    Reset(u64),
    /// Disarm the timer as of the given manager epoch (dcrd
    /// `headerSyncState.StopStallTimeout`).
    Stop(u64),
}

/// The running header-sync stall timer; dropping it (or calling
/// [`StallTimer::shutdown`]) stops the thread.
pub struct StallTimer {
    sender: mpsc::Sender<StallCommand>,
    /// The registry's sender slot, cleared on shutdown so every sender
    /// is gone and the thread's receive fails promptly.
    stall: Arc<Mutex<Option<mpsc::Sender<StallCommand>>>>,
    thread: Option<JoinHandle<()>>,
}

impl StallTimer {
    /// Stop the timer thread and wait for it to finish.
    pub fn shutdown(mut self) {
        self.stop_thread();
    }

    fn stop_thread(&mut self) {
        // Dropping every sender — the registry's clone and this
        // handle's own — makes the thread's receive fail, ending its
        // loop even while parked.
        *self.stall.lock().expect("stall sender poisoned") = None;
        let (closed, _) = mpsc::channel();
        self.sender = closed;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for StallTimer {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

/// Start the header-sync stall timer: a thread that, once armed by the
/// manager's reset action, fires the manager's stall handler after
/// `timeout` unless rearmed or stopped first, executing the disconnect
/// it decides (dcrd arms the same timeout around its `stallHandler`).
/// The timeout is injected so tests can shorten it; the daemon passes
/// [`dcroxide_netsync::manager::HEADER_SYNC_STALL_TIMEOUT_SECS`].
pub fn start_stall_timer(
    manager: Arc<Mutex<NodeSyncManager>>,
    peers: SyncPeers,
    timeout: Duration,
) -> StallTimer {
    let (sender, receiver) = mpsc::channel();
    let peers_stall = Arc::clone(&peers.stall);
    *peers_stall.lock().expect("stall sender poisoned") = Some(sender.clone());
    let thread = thread::spawn(move || {
        // Parked until a command arrives; armed while a deadline is set.
        let mut deadline: Option<(Instant, u64)> = None;
        let mut latest_epoch: u64 = 0;
        let apply_cmd = |cmd: StallCommand,
                         deadline: &mut Option<(Instant, u64)>,
                         latest_epoch: &mut u64| match cmd {
            StallCommand::Reset(epoch) if epoch >= *latest_epoch => {
                *latest_epoch = epoch;
                *deadline = Instant::now().checked_add(timeout).map(|at| (at, epoch));
            }
            StallCommand::Stop(epoch) if epoch >= *latest_epoch => {
                *latest_epoch = epoch;
                *deadline = None;
            }
            StallCommand::Reset(_) | StallCommand::Stop(_) => {}
        };
        loop {
            let wait = match deadline {
                Some((at, _)) => at.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(3600),
            };
            match receiver.recv_timeout(wait) {
                Ok(cmd) => apply_cmd(cmd, &mut deadline, &mut latest_epoch),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // Drain any commands that raced with the timeout before
                    // firing.
                    loop {
                        match receiver.try_recv() {
                            Ok(cmd) => apply_cmd(cmd, &mut deadline, &mut latest_epoch),
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => return,
                        }
                    }
                    // Fire only when still armed at the same manager epoch.
                    if let Some((at, armed_epoch)) = deadline
                        && Instant::now() >= at
                    {
                        deadline = None;
                        let (actions, stall_epoch) = {
                            let mut manager = manager.lock().expect("sync manager poisoned");
                            if manager.header_sync_stall_epoch() == armed_epoch {
                                let actions = manager.on_header_sync_stall_timeout();
                                (actions, manager.header_sync_stall_epoch())
                            } else {
                                (Vec::new(), manager.header_sync_stall_epoch())
                            }
                        };
                        if !actions.is_empty() {
                            peers.execute_sync(&manager, actions, stall_epoch);
                        }
                    }
                }
                // All senders dropped: the daemon is shutting down.
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    });
    StallTimer {
        sender,
        stall: Arc::clone(&peers_stall),
        thread: Some(thread),
    }
}

/// A peer's trickle timer firing (dcrd `queueHandler` on
/// `trickleTimer.C`, `peer/peer.go:1661-1707`): the trickle queue is
/// drained into inv messages of at most `maxInvTrickleSize` (1000)
/// vectors, in the order the vectors were queued, skipping inventory
/// the peer has come to know since it was queued.
///
/// dcrd marks each vector known as it batches it, and a refused
/// queueing there disconnects the peer (past the 40 MiB
/// `maxQueuedOutputBytes`).  The port's queue refuses a message and
/// keeps the peer, so a batch is marked only once it is queued, as
/// every other announcement here is.  A refused batch ends the firing,
/// and what was not yet sent is dropped unmarked: the queue is full, so
/// the rest would be refused too, and unmarked vectors are announced
/// again by a later relay, rebroadcast or mempool request.  Marking
/// after queueing leaves a vector queued twice unseen by the known set
/// within one firing, so the firing also skips a vector it has already
/// placed.  That is stricter than dcrd: its marking as it batches
/// catches a repeat only while the first copy is still among the 1000
/// vectors the known set keeps, and its check sees the evictions that
/// its own marks in the same message made, so it can send a repeat, or
/// a vector the peer announced, that the port skips.
pub(crate) fn flush_trickle(relay: &mut RelayPeerState, outbound: &OutboundQueue) {
    let queued = std::mem::take(&mut relay.inv_send_queue);
    if queued.is_empty() {
        return;
    }
    let mut placed: HashSet<InvVect> = HashSet::with_capacity(queued.len());
    let mut batch: Vec<InvVect> =
        Vec::with_capacity(queued.len().min(dcroxide_peer::MAX_INV_TRICKLE_SIZE));
    for inv in queued {
        if relay.known_inventory.contains(&inv) || !placed.insert(inv) {
            continue;
        }
        batch.push(inv);
        if batch.len() >= dcroxide_peer::MAX_INV_TRICKLE_SIZE
            && !send_trickle_batch(relay, outbound, &mut batch)
        {
            return;
        }
    }
    if !batch.is_empty() {
        send_trickle_batch(relay, outbound, &mut batch);
    }
}

/// Queue one trickle batch as an inv message and mark its vectors known
/// to the peer, emptying `batch`; returns `false`, marking nothing, if
/// the queue refused it.
fn send_trickle_batch(
    relay: &mut RelayPeerState,
    outbound: &OutboundQueue,
    batch: &mut Vec<InvVect>,
) -> bool {
    if !outbound.try_queue(Message::Inv(MsgInv {
        inv_list: batch.clone(),
    })) {
        return false;
    }
    for inv in batch.drain(..) {
        relay.known_inventory.put(inv);
    }
    true
}

/// A trickle period: dcrd's `trickleTimeout`, a uniform draw from
/// `minInvTrickleTimeout` (100 ms) up to `maxInvTrickleTimeout`
/// (500 ms) (`peer/peer.go:1628-1631`).
fn trickle_timeout() -> Duration {
    let span = dcroxide_peer::MAX_INV_TRICKLE_TIMEOUT - dcroxide_peer::MIN_INV_TRICKLE_TIMEOUT;
    let nanos = dcroxide_peer::MIN_INV_TRICKLE_TIMEOUT
        .saturating_add(dcroxide_crypto::rand::duration(span));
    Duration::from_nanos(u64::try_from(nanos).expect("a trickle period is positive"))
}

/// The running inventory trickle thread; dropping it (or calling
/// [`InvTrickler::shutdown`]) stops the thread.
pub struct InvTrickler {
    /// The thread's only stop signal; dropping it ends the thread's wait.
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl InvTrickler {
    /// Stop the trickle thread and wait for it to finish.
    pub fn shutdown(mut self) {
        self.stop_thread();
    }

    fn stop_thread(&mut self) {
        self.stop = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for InvTrickler {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

/// Start the inventory trickle thread over the registry: it runs every
/// registered peer's trickle timer (`SyncPeers::trickle_tick`),
/// waking for whichever deadline is due next.  dcrd runs one timer per
/// peer, in the peer's `queueHandler` goroutine; goroutines cost
/// nothing, while each thread here counts against the process's thread
/// limit, so one thread serves every peer.
pub fn start_inv_trickler(peers: SyncPeers) -> InvTrickler {
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        // A peer registered while the thread waits is armed on the next
        // pass, so no wait is longer than the shortest period.
        let longest_wait = Duration::from_nanos(dcroxide_peer::MIN_INV_TRICKLE_TIMEOUT as u64);
        loop {
            let now = Instant::now();
            let wait = peers
                .trickle_tick(now, &mut trickle_timeout)
                .map_or(longest_wait, |at| {
                    at.saturating_duration_since(now).min(longest_wait)
                });
            match stopped.recv_timeout(wait) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                // Stop requested, or the handle dropped.
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    });
    InvTrickler {
        stop: Some(stop),
        thread: Some(thread),
    }
}

/// The per-connection server state and message dispatch (the message
/// handling slice of dcrd's `serverPeer`).
pub struct ServerPeerHandler {
    ctx: Arc<ServerContext>,
    /// The peer's address-and-abuse bookkeeping (dcrd's per-peer
    /// `knownAddresses`/`banScore` state).
    addr_state: ServerPeerAddrState,
    /// The block hash of the final inventory of a full getblocks
    /// response; serving that block triggers a best-tip inventory to
    /// prompt the next batch (dcrd `serverPeer.continueHash`, an
    /// atomic pointer there because the serve goroutine clears it
    /// while the input goroutine sets it).
    continue_hash: Arc<Mutex<Option<Hash>>>,
    /// The clock-and-randomness environment for the handlers.
    env: NodePeerEnv,
    /// The address the remote peer said it saw for this connection,
    /// taken from its version message (dcrd
    /// `serverPeer.reportedLocalAddr`, stored in `OnVersion` at
    /// `server.go:1038`).  An atomic pointer there because dcrd's
    /// version handler and peer-state goroutine differ; here both run
    /// on the connection's own thread, so a plain field says the same
    /// thing.
    reported_local_addr: Option<dcroxide_wire::NetAddress>,
    /// Whether the init state was already sent on this connection
    /// (dcrd `serverPeer.initStateSent`).
    init_state_sent: bool,
    /// Whether the legacy mining state was already sent on this
    /// connection (dcrd `serverPeer.getMiningStateSent`).
    mining_state_sent: bool,
    /// Whether an initial state message (initstate or the legacy
    /// miningstate) was already received on this connection (dcrd
    /// 2.2's `serverPeer.initStateReceived`; repeats ban).
    init_state_received: bool,
    /// The sync-manager peer id once registered (dcrd `sp.syncMgrPeer`).
    sync_peer_id: Option<i32>,
    /// A socket handle handed to the registry so disconnect actions
    /// can interrupt this peer's read.
    socket: Option<crate::transport::Teardown>,
    /// Whether this is a persistent outbound peer (dcrd's
    /// `serverPeer.persistent`); recorded in the registry so
    /// `getaddednodeinfo` lists it and `node disconnect` skips it.
    permanent: bool,
    /// The connection manager's request id for an outbound peer (dcrd's
    /// `serverPeer.connReq`); recorded in the registry so `node remove`
    /// can stop the request's redial.
    conn_req_id: Option<u64>,
    /// The connection's remote address, known from the accept or dial
    /// independently of the registry's socket handle (dcrd's
    /// `Peer.Addr()`, stored at peer creation), so the address-keyed
    /// control RPCs match even when the socket clone failed.
    remote_addr: String,
    /// Whether the connection is inbound (dcrd `Peer.Inbound`), for the
    /// direction the misbehavior log lines print.  Taken from the
    /// connection manager's request id at construction (outbound peers
    /// carry one) and confirmed from the peer at `on_version`.
    inbound: bool,
    /// The shared peer handle, kept so the getdata serve worker can
    /// read the send accounting the output loop maintains and pace
    /// its pipeline against it.  Set at `on_connected`.  The handlers
    /// lock the peer they are handed, briefly, around the state they
    /// read; the serve worker, on its own thread, locks this handle.
    peer_handle: Option<Arc<Mutex<Peer>>>,
    /// The peer's getdata serve queue and its pending-request
    /// counters, created on the first getdata (dcrd creates the
    /// channel in `newServerPeer` and starts the goroutine in `Run`).
    getdata_serve: Option<GetDataServe>,
    /// Whether the connection should be read ahead of this handler, as
    /// of the last block it handled ([`Self::read_ahead_wanted`]).
    read_ahead_wanted: bool,
}

/// How often the serve worker re-reads the peer's send accounting
/// while its send pipeline is full or its outbound queue refuses a
/// reply.
const GETDATA_SEND_POLL: Duration = Duration::from_millis(2);

/// The per-peer getdata serve queue: dcrd's `serverPeer.getDataQueue`
/// channel, its `numPendingGetDataItemReqs` counter, and the handle
/// used to stop the `serveGetData` goroutine.
struct GetDataServe {
    /// Batches handed to the serve worker.  The capacity is dcrd's
    /// `maxConcurrentGetDataReqs`, so the intake gate that rejects the
    /// (`maxConcurrentGetDataReqs` + 1)-th batch is exactly the check
    /// that keeps this send from ever blocking.
    queue: mpsc::SyncSender<Vec<InvVect>>,
    /// Batches queued but not yet taken by the worker (dcrd's
    /// `len(sp.getDataQueue)`).
    pending_batches: Arc<AtomicUsize>,
    /// Item requests accepted but not yet served (dcrd's
    /// `numPendingGetDataItemReqs`).
    pending_items: Arc<AtomicU32>,
    /// Set when the peer is going away so the worker stops (dcrd's
    /// `sp.quit`).
    quit: Arc<AtomicBool>,
}

impl Drop for ServerPeerHandler {
    fn drop(&mut self) {
        self.stop_get_data_serve();
    }
}

/// The state the getdata serve worker owns for one peer (the captured
/// receiver side of dcrd's `serveGetData` goroutine).
struct GetDataWorker {
    ctx: Arc<ServerContext>,
    outbound: OutboundQueue,
    continue_hash: Arc<Mutex<Option<Hash>>>,
    peer_handle: Option<Arc<Mutex<Peer>>>,
    pending_batches: Arc<AtomicUsize>,
    pending_items: Arc<AtomicU32>,
    quit: Arc<AtomicBool>,
}

impl GetDataWorker {
    /// Serve queued getdata batches until the peer goes away (dcrd
    /// `serverPeer.serveGetData`, whose loop ends only on `sp.quit`).
    fn run(self, batches: mpsc::Receiver<Vec<InvVect>>) {
        let mut pipeline = SendPipeline::new();
        let mut last_sent = self.peer_bytes_sent().unwrap_or(0);
        while let Ok(batch) = batches.recv() {
            decrement_usize(&self.pending_batches, 1);
            if self.quit.load(Ordering::SeqCst) {
                return;
            }
            if !self.serve_batch(&batch, &mut pipeline, &mut last_sent) {
                return;
            }
        }
    }

    /// Serve one batch item by item (dcrd
    /// `serverPeer.handleServeGetData`), returning false only once the
    /// peer is going away.
    fn serve_batch(
        &self,
        batch: &[InvVect],
        pipeline: &mut SendPipeline,
        last_sent: &mut u64,
    ) -> bool {
        // Repeated inventory items are resolved and served once.
        //
        // Divergence from dcrd, which serves a duplicate as many times
        // as it was requested: 50,000 copies of one hash is 1.8 MB on
        // the wire and would otherwise cost 50,000 database loads and
        // deserializations of the same block.  A repeat is still
        // charged the pending-item decrement it would have been
        // charged had it been served, and unknown inventory types are
        // left out of the dedupe entirely, so the pending-item
        // accounting stays bit-for-bit dcrd's.
        let mut seen: HashSet<InvVect> = HashSet::with_capacity(batch.len());
        let mut not_found: Vec<InvVect> = Vec::new();
        for iv in batch {
            if self.quit.load(Ordering::SeqCst) {
                return false;
            }
            let known_type = matches!(iv.inv_type, InvType::BLOCK | InvType::TX | InvType::MIX);
            if known_type && !seen.insert(*iv) {
                decrement_u32(&self.pending_items, 1);
                continue;
            }

            let continue_hash = *self.continue_hash.lock().expect("continue hash poisoned");
            let (message, best_hash) = self.resolve(*iv, continue_hash);
            let resolution = match iv.inv_type {
                _ if message.is_some() => GetDataResolution::Found,
                InvType::BLOCK | InvType::TX | InvType::MIX => GetDataResolution::NotFound,
                _ => GetDataResolution::UnknownType,
            };
            let outcome = serve_get_data_item(*iv, resolution, continue_hash, best_hash);
            decrement_u32(&self.pending_items, outcome.pending_decrement);
            if outcome.cleared_continue_hash {
                let mut stored = self.continue_hash.lock().expect("continue hash poisoned");
                if *stored == Some(iv.hash) {
                    *stored = None;
                }
            }

            let mut message = message;
            for action in outcome.actions {
                let queued = match action {
                    ServeGetDataItemAction::QueueData(_) => {
                        let msg = message.take().expect("a found item resolved to a message");
                        let bytes = message_payload_bytes(&msg);
                        self.queue_data(msg, bytes, pipeline, last_sent)
                    }
                    // The continuation inventory and the consolidated
                    // notfound are queued outside the send pipeline,
                    // exactly as dcrd passes them a nil done channel.
                    ServeGetDataItemAction::QueueContinueInv(best) => {
                        self.queue_reply(Message::Inv(MsgInv {
                            inv_list: vec![InvVect {
                                inv_type: InvType::BLOCK,
                                hash: best,
                            }],
                        }))
                    }
                    ServeGetDataItemAction::AccumulateNotFound(iv) => {
                        not_found.push(iv);
                        true
                    }
                };
                if !queued {
                    return false;
                }
            }
        }

        if !not_found.is_empty() {
            return self.queue_reply(Message::NotFound(MsgNotFound {
                inv_list: not_found,
            }));
        }
        true
    }

    /// Resolve one inventory item to its data message, plus the best
    /// tip hash when this item is the advertised continuation.
    ///
    /// The chain lock is taken for this single item and released
    /// before anything else is touched: it is the node-wide lock
    /// netsync, the miner, the template generator and every chain RPC
    /// contend for, so a batch of attacker-chosen hashes must never
    /// hold it across more than one fetch.  Releasing it before the
    /// mempool fetch is also required for correctness — the
    /// transaction intake path locks the tx pool and then the chain,
    /// so nesting the pool fetch inside the chain lock would form a
    /// lock-order cycle and deadlock the node.
    fn resolve(&self, iv: InvVect, continue_hash: Option<Hash>) -> (Option<Message>, Hash) {
        match iv.inv_type {
            InvType::BLOCK => {
                // dcrd's `BlockByHash` takes no chain lock at all.  The
                // index lookup and a recent-window copy need it here, but
                // a database read and its deserialization happen after it
                // is released ([`BlockRead`]).
                let (read, best) = {
                    let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
                    let read = BlockRead::locate(&chain, &iv.hash);
                    // dcrd reads `BestSnapshot()` at the moment it queues
                    // the continuation inventory; it is only needed then.
                    let best = if read.is_some() && continue_hash == Some(iv.hash) {
                        chain.best_snapshot().hash
                    } else {
                        Hash([0u8; 32])
                    };
                    (read, best)
                };
                let block = read.and_then(|read| read.fetch(&iv.hash));
                (block.map(Message::Block), best)
            }
            InvType::TX => {
                // Transactions serve from the recently-advertised
                // cache first, then the pool, so announcements stay
                // servable briefly after leaving it (dcrd's
                // `handleServeGetData` order); confirmed transactions
                // are deliberately not servable.
                let advertised = self
                    .ctx
                    .recently_advertised
                    .lock()
                    .expect("recently advertised poisoned")
                    .get(&iv.hash);
                let fetched = advertised.or_else(|| {
                    let pool = self.ctx.tx_pool.lock().expect("tx pool mutex poisoned");
                    pool.fetch_transaction(&iv.hash)
                });
                (fetched.map(Message::Tx), Hash([0u8; 32]))
            }
            InvType::MIX => {
                // dcrd's `s.mixMsgPool.RecentMessage` also consults the
                // LRU of messages just removed from the pool, so a peer
                // that advertised a now-confirmed message is still
                // served it; a message the pool has never seen misses.
                let fetched = self
                    .ctx
                    .mix_pool
                    .lock()
                    .expect("mix pool mutex poisoned")
                    .recent_message(&iv.hash);
                (
                    fetched.map(crate::mixnode::pool_to_wire_message),
                    Hash([0u8; 32]),
                )
            }
            _ => (None, Hash([0u8; 32])),
        }
    }

    /// Queue one resolved data message behind the send pipeline (dcrd
    /// acquiring a `maxPendingSend` semaphore slot before
    /// `QueueMessage`), returning false once the peer is going away.
    ///
    /// Like dcrd's semaphore wait this has no timeout.  Every payload is
    /// charged its real framed size, so the pipeline drains whenever the
    /// peer reads; a peer that stops reading is torn down by the output
    /// loop's write deadline, and the disconnect path raises the quit
    /// flag this loop watches.
    fn queue_data(
        &self,
        msg: Message,
        bytes: u64,
        pipeline: &mut SendPipeline,
        last_sent: &mut u64,
    ) -> bool {
        loop {
            self.record_send_progress(pipeline, last_sent);
            if pipeline.has_room(MAX_PENDING_SEND) {
                break;
            }
            if self.quit.load(Ordering::SeqCst) {
                return false;
            }
            thread::sleep(GETDATA_SEND_POLL);
        }
        if !self.queue_reply(msg) {
            return false;
        }
        pipeline.record_queued(bytes);
        true
    }

    /// Queue a reply the peer asked for through [`queue_reply`].
    fn queue_reply(&self, msg: Message) -> bool {
        queue_reply(&self.outbound, &self.quit, self.peer_handle.as_ref(), msg)
    }

    /// Fold the bytes the output loop has written since the last check
    /// into the send pipeline, retiring the sends they completed (dcrd
    /// draining `sendDoneChan` to release semaphore slots).
    fn record_send_progress(&self, pipeline: &mut SendPipeline, last_sent: &mut u64) {
        let Some(sent) = self.peer_bytes_sent() else {
            // A peer that never registered has no send accounting to
            // observe; the outbound queue's own depth stays the bound.
            pipeline.record_sent(u64::MAX);
            return;
        };
        let delta = sent.wrapping_sub(*last_sent);
        *last_sent = sent;
        if delta > 0 {
            pipeline.record_sent(delta);
        }
    }

    /// The peer's cumulative sent bytes, or `None` without a handle.
    fn peer_bytes_sent(&self) -> Option<u64> {
        peer_bytes_sent(self.peer_handle.as_ref())
    }
}

/// Answer a mempool request with the pool's inventory (dcrd `OnMemPool`
/// queueing each transaction through `QueueInventory`): for a
/// registered peer, what it knows is dropped and the rest goes out on
/// its next trickle.  A handler that never registered has no relay
/// state to queue on, so the batches the trickle would send are queued
/// at once.
fn reply_mem_pool(
    sync_peers: &SyncPeers,
    sync_peer_id: Option<i32>,
    invs: Vec<InvVect>,
    outbound: &OutboundQueue,
) {
    match sync_peer_id {
        Some(id) => sync_peers.queue_inventory(id, invs),
        None => {
            for chunk in mem_pool_inv_batches(&invs) {
                if !outbound.try_queue(Message::Inv(MsgInv {
                    inv_list: chunk.to_vec(),
                })) {
                    break;
                }
            }
        }
    }
}

/// Split a mempool reply into the inv messages dcrd's trickle queue
/// would send: at most `maxInvTrickleSize` vectors each
/// (`peer/peer.go:1684-1692`), not the wire's 50,000 per message.
fn mem_pool_inv_batches(invs: &[InvVect]) -> std::slice::Chunks<'_, InvVect> {
    invs.chunks(dcroxide_peer::MAX_INV_TRICKLE_SIZE)
}

/// The peer's cumulative sent bytes, or `None` without a handle.  One
/// lock and a counter read, so the serve worker's 2 ms poll allocates
/// nothing.
fn peer_bytes_sent(peer_handle: Option<&Arc<Mutex<Peer>>>) -> Option<u64> {
    peer_handle.map(|handle| handle.lock().expect("peer mutex poisoned").bytes_sent())
}

/// Queue a getdata reply the peer asked for, waiting out a full outbound
/// queue rather than dropping it, and return false only once the peer is
/// going away (`quit` raised or the output loop gone).
///
/// dcrd's `QueueMessage` never refuses, so everything its serve
/// goroutine queues is eventually sent and its `serveGetData` loop runs
/// until the peer quits.  The port's queue is bounded (PARITY *Per-peer
/// outbound queue*) and relay traffic can fill it while a slow peer is
/// being served; dropping the reply, or ending the worker over it, would
/// leave the peer waiting on data it asked for and never gets.  The send
/// pipeline already holds the data path to `MAX_PENDING_SEND` unwritten
/// payloads, so a refusal means other producers filled the queue.  A
/// refused reply is retried only after the output loop has written
/// something since, so a congested peer costs one refused attempt per
/// completed write, and a peer that stops reading is torn down by the
/// write deadline, which ends the wait.  The queue hands a refused reply
/// back, so no attempt copies it.
fn queue_reply(
    outbound: &OutboundQueue,
    quit: &AtomicBool,
    peer_handle: Option<&Arc<Mutex<Peer>>>,
    mut msg: Message,
) -> bool {
    let mut refused_at: Option<Option<u64>> = None;
    loop {
        if quit.load(Ordering::SeqCst) {
            return false;
        }
        let sent = peer_bytes_sent(peer_handle);
        // Without a handle there is no progress to observe, so every
        // poll retries.
        let retry = match refused_at {
            None => true,
            Some(at) => sent.is_none() || at != sent,
        };
        if retry {
            match outbound.queue_message_or_return(msg) {
                Ok(()) => return true,
                Err((crate::peerloop::QueueError::Closed, _)) => return false,
                Err((crate::peerloop::QueueError::Full, refused)) => {
                    msg = *refused;
                    // The reply is delayed, not dropped, so it does not
                    // go through the queue's "-- dropping" warning, whose
                    // once-per-episode latch stays free for a producer
                    // that really does drop.
                    if refused_at.is_none() {
                        crate::logging::debug(
                            "PEER",
                            &format!(
                                "Outbound queue for peer {} is full -- waiting to send {}",
                                outbound.peer_label(),
                                msg.command()
                            ),
                        );
                    }
                    refused_at = Some(sent);
                }
            }
        }
        thread::sleep(GETDATA_SEND_POLL);
    }
}

/// The payload bytes charged to the send pipeline for a queued data
/// message: exactly what the output loop writes after the message
/// header, so a mark retires once its own payload has been written.
///
/// Every message takes its serialized size (dcrd's `SerializeSize`),
/// worked out from its fields without encoding it, so a served mix
/// message is serialized once, by the output loop.  A flat nominal
/// charge for mix messages never reconciled with the real write, so
/// small mix messages left marks the counter could only reach through
/// other traffic, and the pipeline stalled.  A message the codec refuses
/// is charged its fields' size all the same, which is moot: the output
/// loop's write fails on the same error and ends the connection, and
/// the disconnect raises the quit flag that ends any wait on the mark.
fn message_payload_bytes(msg: &Message) -> u64 {
    msg.serialize_size() as u64
}

/// A block resolved under the chain lock (the index half of dcrd
/// `BlockChain.BlockByHash` and `BlockByHeight`), with any database read
/// left for after the lock is released.  Getdata serving and the RPC
/// block fetches (`rpcrun.rs` `NodeRpcChain`) both go through it.
///
/// The chain lock is the node-wide exclusive mutex that block
/// processing, template generation, transaction intake and every chain
/// RPC wait on, where dcrd's `BlockByHash` and `BlockByHeight` hold no
/// chain lock at all.  Stored blocks are immutable per hash, so reading
/// one after the lock is released returns what [`Chain::block_by_hash`]
/// and [`Chain::block_by_height`] would have.
pub(crate) enum BlockRead {
    /// The block was in the chain's recent in-memory window, shared with
    /// it rather than copied under the lock.
    Cached(Arc<MsgBlock>),
    /// The block has data, held only by the database, with the height
    /// that keys it there.
    Stored(Option<Database>, u32),
}

impl BlockRead {
    /// Look the block up under the chain lock: `None` when it is unknown
    /// or its data is not available, as [`Chain::block_by_hash`] answers.
    pub(crate) fn locate(chain: &Chain, hash: &Hash) -> Option<BlockRead> {
        let node = chain.index.lookup_node(hash)?;
        if !chain.index.node_status(&chain.store, node).have_data() {
            return None;
        }
        Some(BlockRead::at(chain, node))
    }

    /// Look up the main-chain block at a height under the chain lock,
    /// with its hash: `None` when the main chain does not reach it, as
    /// [`Chain::block_by_height`] answers.
    pub(crate) fn locate_main_chain(chain: &Chain, height: i64) -> Option<(Hash, BlockRead)> {
        let node = chain.best_chain.node_by_height(height)?;
        let hash = chain.store.node(node).hash;
        Some((hash, BlockRead::at(chain, node)))
    }

    /// The recent-window copy of a node's block, or the database to
    /// read it from.
    fn at(chain: &Chain, node: dcroxide_blockchain::blockindex::NodeId) -> BlockRead {
        let node = chain.store.node(node);
        match chain.blocks.get(&node.hash.0) {
            Some(block) => BlockRead::Cached(Arc::clone(block)),
            None => BlockRead::Stored(chain.db.clone(), node.height as u32),
        }
    }

    /// The block, reading the database with no chain lock held (dcrd
    /// `fetchBlockByNode`'s `db.View`).
    pub(crate) fn fetch(self, hash: &Hash) -> Option<MsgBlock> {
        let (db, height) = match self {
            BlockRead::Cached(block) => return Some(Arc::unwrap_or_clone(block)),
            BlockRead::Stored(db, height) => (db?, height),
        };
        let mut found = None;
        let _ = db.view(|tx| {
            if let Ok(raw) = tx.fetch_block(hash, height)
                && let Ok((block, _)) = MsgBlock::from_bytes(&raw)
            {
                found = Some(block);
            }
            Ok(())
        });
        found
    }

    /// The block's serialized bytes, as [`BlockRead::fetch`] would find
    /// them: serialized from the shared recent-window copy, or read from
    /// the database as stored (dcrd's `Block.Bytes`).
    ///
    /// The chain stores only `MsgBlock::serialize` output and the read
    /// verifies the block file's checksum, so the stored bytes are exactly
    /// what `fetch` would decode and a serialize would re-encode; handing
    /// them over skips both.
    pub(crate) fn fetch_bytes(self, hash: &Hash) -> Option<Vec<u8>> {
        let (db, height) = match self {
            BlockRead::Cached(block) => return Some(block.serialize()),
            BlockRead::Stored(db, height) => (db?, height),
        };
        let mut found = None;
        let _ = db.view(|tx| {
            found = tx.fetch_block(hash, height).ok();
            Ok(())
        });
        found
    }
}

/// Committed filters resolved under the chain lock (the index half of
/// dcrd `BlockChain.LocateCFiltersV2` and `FilterByBlockHash`), with the
/// database reads and the copies of the filters' bytes left for after
/// the lock is released.  The getcfilterv2 and getcfsv2 handlers and the
/// getcfilterv2 RPC (`rpcrun.rs` `NodeRpcFiltererV2`) go through it.
///
/// dcrd's `LocateCFiltersV2` walks the index under `chainLock.RLock`,
/// releases it, and only then reads the filters and header commitments
/// in one `db.View` and copies them into its reply; `FilterByBlockHash`
/// takes no chain lock at all.  The port's chain lock is exclusive, so
/// reading or copying up to [`dcroxide_wire::MAX_CFILTERS_V2_PER_BATCH`]
/// filters under it would hold off block processing and every other
/// chain user for an 88-byte request: under the lock it takes only a
/// shared reference to each filter the chain's recent window holds, and
/// a clone of the commitment leaves it holds, one hash a block once the
/// header commitments agenda is active.  Filters and commitments are
/// immutable per block hash once stored, so the reads after the lock is
/// released return what [`Chain::locate_cfilters_v2`] and
/// [`Chain::filter_by_block_hash`] would have, their errors included: a
/// failed read, or a filter or commitments row that does not decode, is
/// the database error dcrd returns, never a missing filter or a proof
/// over no leaves.
pub(crate) struct FilterReads {
    db: Option<Database>,
    /// Whether the stored filters are served as stored, without being
    /// decoded: a getcfsv2 range, which dcrd's `LocateCFiltersV2` reads
    /// with `dbFetchRawGCSFilter`, where `FilterByBlockHash` decodes its
    /// one filter with `dbFetchGCSFilter`.
    raw: bool,
    /// The blocks, oldest first.
    blocks: Vec<FilterRead>,
}

/// Why [`FilterReads::fetch`] served nothing: what dcrd's
/// `FilterByBlockHash` and `LocateCFiltersV2` return from their
/// `db.View`, with the texts [`Chain::filter_by_block_hash`] and
/// [`Chain::locate_cfilters_v2`] carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FilterFetchError {
    /// A block's filter is not stored (dcrd `ErrNoFilter`).
    NoFilter(String),
    /// A failed read, or a filter or commitments row that does not
    /// decode: the database error dcrd returns as is.
    Db(String),
}

impl std::fmt::Display for FilterFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FilterFetchError::NoFilter(text) | FilterFetchError::Db(text) => f.write_str(text),
        }
    }
}

/// One block's committed filter data, as far as the chain's recent
/// in-memory window held it.
struct FilterRead {
    hash: Hash,
    /// The block's height, which keys its rows in the database.
    height: u32,
    /// The filter: the window's own, when it held it, or the bytes read
    /// from the database.
    filter: Option<FilterBytes>,
    /// The header commitment leaves, when the window held them.
    leaves: Option<Vec<Hash>>,
}

impl FilterRead {
    /// Read what the window did not hold, in dcrd's order: the filter,
    /// then its commitments.
    fn read(
        &mut self,
        tx: &dcroxide_database::Transaction,
        raw: bool,
    ) -> Result<(), FilterFetchError> {
        use dcroxide_blockchain::chaindb::{
            db_fetch_gcs_filter, db_fetch_header_commitments, db_fetch_raw_gcs_filter,
        };
        let db_error = |err: dcroxide_blockchain::chaindb::ChainDbError| {
            FilterFetchError::Db(format!("{err}"))
        };
        if self.filter.is_none() {
            let filter = if raw {
                db_fetch_raw_gcs_filter(tx, &self.hash, self.height).map_err(db_error)?
            } else {
                db_fetch_gcs_filter(tx, &self.hash, self.height)
                    .map_err(db_error)?
                    .map(|filter| filter.bytes().to_vec())
            };
            let Some(filter) = filter else {
                return Err(no_filter(&self.hash));
            };
            self.filter = Some(FilterBytes::Read(filter));
        }
        if self.leaves.is_none() {
            self.leaves =
                Some(db_fetch_header_commitments(tx, &self.hash, self.height).map_err(db_error)?);
        }
        Ok(())
    }
}

/// A block's filter as [`FilterReads`] holds it until the reply is made.
enum FilterBytes {
    /// The chain's recent window's own filter, shared, so taking it
    /// under the chain lock copies nothing.
    Window(dcroxide_blockchain::process::SharedFilter),
    /// The serialized filter read from the database.
    Read(Vec<u8>),
}

impl FilterBytes {
    /// The serialized filter, copied out of the window's filter where
    /// it is shared.
    fn into_vec(self) -> Vec<u8> {
        match self {
            FilterBytes::Window(filter) => filter.bytes().to_vec(),
            FilterBytes::Read(bytes) => bytes,
        }
    }
}

/// dcrd's `ErrNoFilter` for a block, with its text.
fn no_filter(hash: &Hash) -> FilterFetchError {
    FilterFetchError::NoFilter(format!("no filter available for block {hash}"))
}

impl FilterReads {
    /// What the recent window holds for the given blocks (each hash with
    /// its height), taken under the chain lock: a shared reference to
    /// each filter and a clone of each block's commitment leaves.
    fn from_window(
        chain: &Chain,
        blocks: impl IntoIterator<Item = (Hash, u32)>,
        raw: bool,
    ) -> FilterReads {
        let blocks = blocks
            .into_iter()
            .map(|(hash, height)| FilterRead {
                hash,
                height,
                filter: chain
                    .filters
                    .get(&hash.0)
                    .map(|filter| FilterBytes::Window(Arc::clone(filter))),
                leaves: chain.header_commitments.get(&hash.0).cloned(),
            })
            .collect();
        FilterReads {
            db: chain.db.clone(),
            raw,
            blocks,
        }
    }

    /// The range of a getcfsv2 request, validated exactly as
    /// [`Chain::locate_cfilters_v2`] does: `None` for any range it
    /// refuses (an unknown block, a start that is not an ancestor of the
    /// end, or more blocks than one batch carries).
    fn locate_range(chain: &Chain, start_hash: &Hash, end_hash: &Hash) -> Option<FilterReads> {
        let start_node = chain.index.lookup_node(start_hash)?;
        let end_node = chain.index.lookup_node(end_hash)?;
        if !chain.store.is_ancestor_of(start_node, end_node) {
            return None;
        }
        let nb = chain
            .store
            .node(end_node)
            .height
            .saturating_sub(chain.store.node(start_node).height)
            .saturating_add(1);
        if nb > i64::try_from(dcroxide_wire::MAX_CFILTERS_V2_PER_BATCH).unwrap_or(i64::MAX) {
            return None;
        }

        // Fetch the block hashes, with their heights, for the range by
        // walking parents back from the end node.
        let mut blocks = Vec::with_capacity(usize::try_from(nb).unwrap_or(0));
        let mut node = Some(end_node);
        for _ in 0..nb {
            let id = node.expect("the range is bounded by the ancestor check");
            let n = chain.store.node(id);
            blocks.push((n.hash, n.height as u32));
            node = n.parent;
        }
        blocks.reverse();
        Some(FilterReads::from_window(chain, blocks, true))
    }

    /// The single block of a getcfilterv2 request: `None` when its data,
    /// and so its filter, is not available, as
    /// [`Chain::filter_by_block_hash`] answers.
    pub(crate) fn locate_block(chain: &Chain, hash: &Hash) -> Option<FilterReads> {
        let node = chain.index.lookup_node(hash)?;
        if !chain.index.node_status(&chain.store, node).have_data() {
            return None;
        }
        let height = chain.store.node(node).height as u32;
        Some(FilterReads::from_window(chain, [(*hash, height)], false))
    }

    /// The filters with their header commitment inclusion proofs, reading
    /// what the window did not hold in one database view, and copying
    /// what it did, with no chain lock held, block by block in order as
    /// dcrd's `db.View` does: the first missing filter is
    /// [`FilterFetchError::NoFilter`], and the first failed read or
    /// undecodable row is [`FilterFetchError::Db`].
    /// Without a database, a filter the window did not hold is missing
    /// and absent commitments prove against no leaves, as the chain's
    /// own lookups answer.
    pub(crate) fn fetch(self) -> Result<Vec<MsgCFilterV2>, FilterFetchError> {
        let FilterReads {
            db,
            raw,
            mut blocks,
        } = self;
        if blocks
            .iter()
            .any(|read| read.filter.is_none() || read.leaves.is_none())
            && let Some(db) = &db
        {
            let mut read = Ok(());
            db.view(|tx| {
                read = blocks.iter_mut().try_for_each(|block| block.read(tx, raw));
                Ok(())
            })
            .map_err(|err| FilterFetchError::Db(format!("{err}")))?;
            read?;
        }

        // Prepare the response.
        let proof_index = dcroxide_blockchain::process::HEADER_CMT_FILTER_INDEX;
        blocks
            .into_iter()
            .map(|read| {
                let data = read.filter.ok_or_else(|| no_filter(&read.hash))?.into_vec();
                let leaves = read.leaves.unwrap_or_default();
                Ok(MsgCFilterV2 {
                    block_hash: read.hash,
                    data,
                    proof_index,
                    proof_hashes: dcroxide_standalone::generate_inclusion_proof(
                        &leaves,
                        proof_index,
                    ),
                })
            })
            .collect()
    }
}

/// Subtract from a counter without ever wrapping below zero.
fn decrement_usize(counter: &AtomicUsize, by: usize) {
    if by == 0 {
        return;
    }
    let _ = counter.try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
        Some(current.saturating_sub(by))
    });
}

/// Subtract from a counter without ever wrapping below zero.
fn decrement_u32(counter: &AtomicU32, by: u32) {
    if by == 0 {
        return;
    }
    let _ = counter.try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
        Some(current.saturating_sub(by))
    });
}

impl ServerPeerHandler {
    /// Fresh per-peer server state (dcrd `newServerPeer`).
    pub fn new(
        ctx: Arc<ServerContext>,
        is_whitelisted: bool,
        socket: Option<crate::transport::Teardown>,
        permanent: bool,
        conn_req_id: Option<u64>,
        remote_addr: String,
    ) -> ServerPeerHandler {
        let inbound = conn_req_id.is_none();
        let mut addr_state = ServerPeerAddrState::new(is_whitelisted);
        addr_state.peer_label = peer_label(&remote_addr, inbound);
        ServerPeerHandler {
            ctx,
            addr_state,
            continue_hash: Arc::new(Mutex::new(None)),
            env: NodePeerEnv::new(),
            reported_local_addr: None,
            init_state_sent: false,
            mining_state_sent: false,
            init_state_received: false,
            sync_peer_id: None,
            socket,
            permanent,
            conn_req_id,
            remote_addr,
            inbound,
            peer_handle: None,
            getdata_serve: None,
            read_ahead_wanted: false,
        }
    }

    /// The peer's getdata serve queue, starting its worker on first
    /// use (dcrd's `serveGetData` goroutine, launched from
    /// `serverPeer.Run`).  A worker that cannot be spawned yields
    /// `None` and the request is dropped.
    fn get_data_serve(&mut self, outbound: &OutboundQueue) -> Option<&GetDataServe> {
        if self.getdata_serve.is_none() {
            let (queue, batches) = mpsc::sync_channel(MAX_CONCURRENT_GETDATA_REQS);
            let pending_batches = Arc::new(AtomicUsize::new(0));
            let pending_items = Arc::new(AtomicU32::new(0));
            let quit = Arc::new(AtomicBool::new(false));
            let worker = GetDataWorker {
                ctx: Arc::clone(&self.ctx),
                outbound: outbound.clone(),
                continue_hash: Arc::clone(&self.continue_hash),
                peer_handle: self.peer_handle.clone(),
                pending_batches: Arc::clone(&pending_batches),
                pending_items: Arc::clone(&pending_items),
                quit: Arc::clone(&quit),
            };
            thread::Builder::new()
                .name("getdata-serve".to_string())
                .spawn(move || worker.run(batches))
                .ok()?;
            self.getdata_serve = Some(GetDataServe {
                queue,
                pending_batches,
                pending_items,
                quit,
            });
        }
        self.getdata_serve.as_ref()
    }

    /// Stop the getdata serve worker (dcrd closing `sp.quit`).
    ///
    /// This must happen while the connection is winding down and
    /// before the peer's output loop is joined: the worker holds a
    /// clone of the outbound queue's sender, and the output loop only
    /// ends once every sender is dropped.  Dropping the batch channel
    /// ends the worker's receive loop; the flag stops it mid-batch.
    fn stop_get_data_serve(&mut self) {
        if let Some(serve) = self.getdata_serve.take() {
            serve.quit.store(true, Ordering::SeqCst);
            drop(serve.queue);
        }
    }

    /// Record a ban for this peer's host in the shared banned map and
    /// log it with dcrd's lines (dcrd `server.BanPeer` reached from the
    /// misbehavior handlers with `reason`; the disconnect itself rides
    /// the returned serve signal, and whitelisted peers and disabled
    /// banning are no-ops inside [`crate::server::ban_peer`]).
    fn ban_peer_now(&mut self, reason: &str) -> crate::server::BanPeerOutcome {
        let outcome = {
            let mut banned = self
                .ctx
                .banned_hosts
                .lock()
                .expect("banned-hosts mutex poisoned");
            crate::server::ban_peer(
                &mut banned,
                &self.remote_addr,
                self.addr_state.is_whitelisted,
                self.ctx.disable_banning,
                self.ctx.ban_duration_nanos,
                crate::server::ban_clock_nanos(),
            )
        };
        for (level, line) in ban_peer_log_lines(
            &outcome,
            &self.addr_state.peer_label,
            &self.remote_addr,
            self.inbound,
            self.ctx.disable_banning,
            self.ctx.ban_duration_nanos,
            reason,
        ) {
            crate::logging::log("SRVR", level, &line);
        }
        outcome
    }

    /// The peer sent bytes that failed wire decoding (dcrd `OnRead`
    /// banning "sent malformed wire message: %s"): record and log the
    /// ban, and report whether it disconnected the peer.  dcrd's
    /// `BanPeer` calls `Disconnect` itself, inside `readMessage`, so
    /// `inHandler` does not log the failed read after a ban; after a
    /// whitelisted peer's or with banning disabled it does.  The read
    /// loop ends either way.  BanPeer's whitelist and disabled-banning
    /// no-ops live inside [`crate::server::ban_peer`].
    pub(crate) fn on_wire_violation(&mut self, err: &str) -> ServeSignal {
        self.ban_peer_or_continue(format!("sent malformed wire message: {err}").into())
    }

    /// Route a direct ban whose disconnect happens only inside dcrd
    /// `BanPeer`: a whitelisted peer or disabled banning keeps the
    /// connection (dcrd's handlers just return), everything else
    /// drops it with the given reason.
    fn ban_peer_or_continue(&mut self, reason: std::borrow::Cow<'static, str>) -> ServeSignal {
        match self.ban_peer_now(&reason) {
            crate::server::BanPeerOutcome::Ignored => ServeSignal::Continue,
            crate::server::BanPeerOutcome::Banned { .. }
            | crate::server::BanPeerOutcome::DisconnectOnly => ServeSignal::Disconnect(reason),
        }
    }

    /// The remote's version message arrived during the handshake
    /// (dcrd `serverPeer.OnVersion`, fired from inside dcrd 2.2's
    /// handshake); an error rejects the peer before the verack
    /// exchange with dcrd's exact message.
    pub fn on_version(
        &mut self,
        peer: &Peer,
        msg: &dcroxide_wire::MsgVersion,
    ) -> Result<(), String> {
        // What the remote says it sees for this connection, kept for
        // the external-address candidate consideration that runs once
        // the handshake completes (dcrd `server.go:1038`).
        self.reported_local_addr = Some(msg.addr_you);

        // The peer knows its own direction; the log label follows it.
        self.inbound = peer.inbound();
        self.addr_state.peer_label = peer_label(&self.remote_addr, self.inbound);

        // Only an outbound peer below the mixing version consults the
        // counts, and only then does dcrd walk its outbound peers
        // (`server.go:1002`), so no other handshake waits on them.
        let (num_outbound, num_mix_capable_outbound) =
            if !peer.inbound() && msg.protocol_version < dcroxide_wire::MIX_VERSION as i32 {
                self.ctx.sync_peers.outbound_mix_counts()
            } else {
                (0, 0)
            };
        let facts = crate::server::OnVersionFacts {
            inbound: peer.inbound(),
            sim_or_reg_net: self.ctx.sim_or_reg_net,
            num_outbound,
            num_mix_capable_outbound,
            target_outbound: self.ctx.target_outbound,
            remote_na: crate::server::wire_v2_to_addrmgr_net_address(peer.na())
                .expect("the peer net address is well formed"),
        };
        let outcome = {
            let mut mgr = self
                .ctx
                .addr_manager
                .lock()
                .expect("addrmgr mutex poisoned");
            crate::server::on_version(
                &mut mgr,
                &facts,
                msg.protocol_version,
                msg.services,
                msg.disable_relay_tx,
            )
        };
        // dcrd logs the address manager's refusal of the advertised
        // services and carries on, ahead of every rejection
        // (`server.go:987-990`).  The manager takes no address that is
        // not routable (`addrmgr/addrmanager.go:300-304`), so it does
        // not hold an outbound peer on a loopback or private address,
        // the usual --connect or --addpeer target on the same host or
        // LAN, and such a peer logs this at every handshake, between
        // the dial's `Marking address as attempted failed` and the
        // admission's `Marking address as good failed`.
        if let Some(err) = &outcome.set_services_error {
            crate::logging::error(
                "SRVR",
                &format!("Setting services for address failed: {err}"),
            );
        }
        if let Some(rejection) = outcome.rejected {
            return Err(crate::server::version_rejection_text(
                &facts, msg, rejection,
            ));
        }

        // Add the remote peer time as a sample for creating an offset
        // against the local clock to keep the network time in sync (dcrd
        // `server.go:1043-1045`, after every rejection has passed).
        crate::mediantime::server_time_source().add_time_sample(&self.remote_addr, msg.timestamp);
        Ok(())
    }

    /// Register the handshaken peer with the sync manager and execute
    /// the actions it decides — for a data-serving peer on a stale
    /// chain this is where the header sync begins (dcrd `AddPeer`
    /// signalling `OnPeerConnected`).
    pub fn on_connected(
        &mut self,
        peer: &Arc<Mutex<Peer>>,
        outbound: &OutboundQueue,
        remote_disable_relay_tx: bool,
    ) {
        // The handshake facts read below, taken under one short lock.
        // The peer is not held across the rest, as dcrd's `AddPeer`
        // holds no peer lock: its output loop is already running, the
        // registration below makes it visible to `getpeerinfo` and to
        // every outbound handshake's mixing count, and the sync manager
        // wait at the end lasts as long as another peer's block
        // validation or a chain flush.
        let (id, inbound, na, pver, services, wants_headers, last_block, user_agent) = {
            let peer = peer.lock().expect("peer mutex poisoned");
            (
                peer.id(),
                peer.inbound(),
                peer.na().clone(),
                peer.protocol_version(),
                peer.services(),
                peer.wants_headers(),
                peer.last_block(),
                peer.user_agent().to_string(),
            )
        };

        // Update the address manager and request known addresses for
        // outbound connections, skipped on the simulation and
        // regression test networks (dcrd `handleAddPeer`'s outbound
        // branch, `server.go:2639-2666`).
        if !self.ctx.sim_or_reg_net && !inbound {
            let remote = crate::server::wire_v2_to_addrmgr_net_address(&na)
                .expect("the peer net address is well formed");

            // Advertise the local address when the server accepts
            // incoming connections and believes itself to be close to
            // the best known tip.  The sync state is read before the
            // address manager is locked, with dcrd's short circuit: dcrd
            // holds no address-manager lock across `IsCurrent`, whose
            // manager and chain locks block for as long as a block is
            // being processed, and every other peer's addr traffic and
            // the dialer's address selection would wait behind them.
            let advertise_local = !self.ctx.disable_listen
                && self
                    .ctx
                    .sync_manager
                    .lock()
                    .expect("sync manager poisoned")
                    .is_current();
            let mut mgr = self
                .ctx
                .addr_manager
                .lock()
                .expect("addrmgr mutex poisoned");
            if advertise_local {
                let lna = mgr.get_best_local_address(&remote, natf_supported(pver));
                if lna.is_routable() {
                    // The push reads and fills the peer's known-address
                    // filter, so the peer is locked for it alone.  Taking
                    // it inside the address manager's lock cannot
                    // deadlock: the only path that holds this peer while
                    // waiting on the address manager is the addr handlers,
                    // on this peer's own input thread, which is the thread
                    // running this.
                    let pushed = crate::server::push_addr_msg(
                        &mut self.addr_state,
                        &mut peer.lock().expect("peer mutex poisoned"),
                        &mut self.env,
                        pver,
                        &[lna],
                    );
                    if let PushAddrOutcome::Queued(msg) = pushed {
                        // A dropped local-address announcement costs the
                        // peer one address it would have learned; the
                        // queue cannot be full this early in a
                        // connection, and the drop is reported if it
                        // ever is.
                        outbound.try_queue(*msg);
                    }
                } else {
                    crate::logging::debug(
                        "SRVR",
                        &format!(
                            "Local address {} is not routable and will not be \
                             broadcast to outbound peer {}",
                            lna.key(),
                            self.remote_addr
                        ),
                    );
                }
            }

            // Request known addresses if the manager needs more.
            if mgr.need_more_addresses() {
                // Best effort: `need_more_addresses` stays true, so the
                // next handshake asks again.
                outbound.try_queue(Message::GetAddr);
            }

            // Mark the address as a known good address.  An address the
            // manager does not know, a --connect or --addpeer target say,
            // fails, and dcrd logs that at error level.
            if let Err(err) = mgr.good(&remote) {
                crate::logging::error("SRVR", &format!("Marking address as good failed: {err}"));
            }
        }

        // Consider the address the remote reported for this connection
        // as a candidate for the server's own external address (dcrd
        // `handleAddPeer` calling `considerReportedAddr`,
        // `server.go:2670`).  Unconditional: the block above is
        // outbound-only, this is not, and dcrd runs it for inbound
        // peers too -- where, per QK-0013, its lookup can never hit.
        // Above the peer-state insert, as upstream is.
        //
        // The candidate cache lock is taken before the address manager
        // and held across `resolve_external_address`'s calls into it,
        // which is dcrd's order.
        if let Some(reported) = self.reported_local_addr {
            let remote_na = crate::server::wire_v2_to_addrmgr_net_address(&na)
                .expect("the peer net address is well formed");
            let mut cache = self
                .ctx
                .external_addr_candidates
                .lock()
                .expect("external address candidates poisoned");
            let mut mgr = self
                .ctx
                .addr_manager
                .lock()
                .expect("addrmgr mutex poisoned");
            crate::server::consider_reported_addr(
                &mut cache,
                &mut mgr,
                Some(&reported),
                inbound,
                &remote_na,
                &self.ctx.external_addr_facts,
                &|host| (self.ctx.lookup)(host),
                self.env.now_nanos() / 1_000_000_000,
            );
        }

        // The peer's own id, assigned from the process-wide counter
        // as its version message was read (dcrd `readRemoteVersionMsg`,
        // `peer/peer.go:2037`), so a peer rejected after that read has
        // still used one up.  It keys the registry, the sync manager
        // and the orphan tags, as `sp.ID()` and `peer.ID()` do in dcrd.
        self.sync_peer_id = Some(id);
        // The relay facts snapshot the handshake (dcrd reads them off
        // the live serverPeer; the headers preference is refreshed if
        // the peer later sends sendheaders).
        let relay = Arc::new(Mutex::new(RelayPeerState::new(
            crate::server::RelayPeerFacts {
                connected: true,
                services,
                wants_headers,
                disable_relay_tx: remote_disable_relay_tx,
                protocol_version: pver,
            },
        )));
        // Capture the local connection address before the socket is
        // taken (getpeerinfo's `addrlocal`), and register the shared peer
        // for live stat snapshots.
        let local_addr = self
            .socket
            .as_ref()
            .and_then(|socket| socket.get_ref().local_addr().ok())
            .map(|addr| addr.to_string());
        // The getdata serve worker paces its send pipeline against the
        // byte accounting the output loop keeps on this same handle.
        self.peer_handle = Some(Arc::clone(peer));
        self.ctx.sync_peers.register(
            id,
            outbound.clone(),
            self.socket.take(),
            relay,
            Arc::clone(peer),
            local_addr,
            self.permanent,
            self.conn_req_id,
            Some(self.remote_addr.clone()),
            Some(Arc::clone(&self.addr_state.ban_score)),
        );
        // dcrd `AddPeer`: `srvrLog.Infof("New valid peer %s (%s)", sp,
        // sp.UserAgent())`, immediately before signalling the sync manager,
        // with the peer printed by `Peer.String` (the address and the
        // direction).  Without peer-lifecycle lines a stalled sync gives no
        // way to tell from the log whether peers were lost or merely quiet.
        crate::logging::info(
            "SRVR",
            &format!(
                "New valid peer {} ({user_agent})",
                self.addr_state.peer_label
            ),
        );
        let (actions, stall_epoch) = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            let actions = manager.on_peer_connected(dcroxide_netsync::manager::Peer::new(
                id,
                self.remote_addr.clone(),
                inbound,
                services,
                pver,
                last_block,
            ));
            self.ctx.sync_peers.update_sync_peer(&manager);
            (actions, manager.header_sync_stall_epoch())
        };
        self.ctx
            .sync_peers
            .execute_sync(&self.ctx.sync_manager, actions, stall_epoch);
    }

    /// Deregister the departing peer from the sync manager, executing
    /// the re-request and sync-peer handoff actions it decides (dcrd
    /// `DonePeer` signalling `OnPeerDisconnected`).
    pub fn on_disconnected(&mut self, _peer: &Mutex<Peer>) {
        // Stop the serve worker before anything else: the caller joins
        // the peer's output loop right after this returns and the
        // worker holds one of that queue's senders.
        self.stop_get_data_serve();

        let Some(id) = self.sync_peer_id.take() else {
            return;
        };

        // dcrd `DonePeer`: `srvrLog.Debugf("Removed peer %s", sp)`, for a
        // peer `AddPeer` accepted, printed by `Peer.String` -- debug, not
        // info, so a churning network does not flood the log at the
        // default level.
        crate::logging::debug(
            "SRVR",
            &format!("Removed peer {}", self.addr_state.peer_label),
        );
        let (actions, stall_epoch) = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            let actions = manager.on_peer_disconnected(id);
            self.ctx.sync_peers.update_sync_peer(&manager);
            (actions, manager.header_sync_stall_epoch())
        };
        self.ctx.sync_peers.deregister(id);
        self.ctx
            .sync_peers
            .execute_sync(&self.ctx.sync_manager, actions, stall_epoch);

        // Evict every orphan the departing peer contributed, freeing its
        // slots in the shared orphan pool immediately rather than leaving
        // them to age out (dcrd `serverPeer.Run` calling
        // `txMemPool.RemoveOrphansByTag(mempool.Tag(sp.ID()))` after
        // `DonePeer`).  The tag matches the one netsync tx intake records
        // (`peer_id as u64`); reaching here means the peer was registered,
        // which mirrors dcrd's `VersionKnown` gate on the same call.
        let num_evicted = self
            .ctx
            .tx_pool
            .lock()
            .expect("tx pool mutex poisoned")
            .remove_orphans_by_tag(id as u64);
        if let Some(line) = evicted_orphans_log_line(num_evicted, &self.addr_state.peer_label, id) {
            crate::logging::debug("SRVR", &line);
        }
    }

    /// Run netsync's transaction intake for this registered peer,
    /// returning what the mempool accepted (dcrd `SyncManager.OnTx`).
    ///
    /// The sync-manager lock is held only for the bookkeeping on either
    /// side of the mempool's validation, never across it: dcrd's `OnTx`
    /// runs `ProcessTransaction` under the mempool's own mutex, with
    /// `requestMtx` taken only for the request-map delete afterwards.
    /// Holding the manager across the validation made every other
    /// peer's block, header and inventory intake wait behind one
    /// peer's script checks.
    fn on_tx_intake(
        &mut self,
        tx: &dcroxide_wire::MsgTx,
        tx_hash: &Hash,
    ) -> Vec<(Hash, dcroxide_wire::MsgTx)> {
        let Some(id) = self.sync_peer_id else {
            return Vec::new();
        };
        let admitted = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            manager
                .begin_tx(id, tx_hash)
                .map(|allow_orphans| (allow_orphans, manager.tx_mem_pool_handle()))
        };
        let Some((allow_orphans, mut pool)) = admitted else {
            return Vec::new();
        };
        let result = pool.process_transaction_accepted(tx, allow_orphans, true, id as u64);
        let (accepted, actions, stall_epoch) = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            let (accepted, actions) = manager.finish_tx(tx_hash, result);
            (accepted, actions, manager.header_sync_stall_epoch())
        };
        self.ctx
            .sync_peers
            .execute_sync(&self.ctx.sync_manager, actions, stall_epoch);
        accepted
    }

    /// Run a sync-manager intake for this registered peer and execute
    /// the actions it decides.
    fn drive_sync(&mut self, intake: impl FnOnce(&mut NodeSyncManager, i32) -> Vec<Action>) {
        let Some(id) = self.sync_peer_id else {
            return;
        };
        let (actions, stall_epoch) = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            let actions = intake(&mut manager, id);
            self.ctx.sync_peers.update_sync_peer(&manager);
            (actions, manager.header_sync_stall_epoch())
        };
        self.ctx
            .sync_peers
            .execute_sync(&self.ctx.sync_manager, actions, stall_epoch);
    }

    /// Hand a block the peer delivered to the sync manager (dcrd
    /// `serverPeer.OnBlock`).
    ///
    /// The block is shared by reference count from here to the chain,
    /// which keeps this allocation: dcrd passes one `*dcrutil.Block`
    /// the same way, and nothing on the way copies the block.  It comes
    /// plain from a message this thread read itself, and with its hashes
    /// and its block-file record from the connection's reader thread;
    /// everything decided about it is decided here and below, the same
    /// way for both.
    fn handle_block(&mut self, block: ArrivedBlock) -> ServeSignal {
        // The block the peer delivered is known to it, so the
        // announcement fan-out never echoes the inventory back (dcrd
        // `OnBlock`'s `AddKnownInventory` before the sync-manager
        // hand-off).
        if let Some(id) = self.sync_peer_id {
            self.ctx.sync_peers.mark_known_inventory(
                id,
                InvVect {
                    inv_type: dcroxide_wire::InvType::BLOCK,
                    hash: block.hash(),
                },
            );
        }
        // Whether the messages behind this block should be read ahead is
        // settled here, under the sync-manager lock the hand-off already
        // holds and once the block has been processed: only for the
        // current sync peer, and only until the initial chain sync is
        // done.  A peer that is not registered never asks.
        let read_ahead = self.ctx.read_ahead;
        let mut wanted = false;
        self.drive_sync(|manager, id| {
            let actions = manager.on_block(id, &block);
            wanted =
                read_ahead && manager.sync_peer_id() == id && !manager.initial_chain_sync_done();
            actions
        });
        self.read_ahead_wanted = wanted;
        if let ArrivedBlock::Hashed(hashed) = block {
            dcroxide_blockchain::retire_hashed_block(hashed);
        }
        ServeSignal::Continue
    }

    /// Handle a block the connection's reader thread read, ahead of the
    /// input thread or in turn, and hashed
    /// ([`crate::peerloop::ServeHooks::on_block`]): exactly what
    /// a `block` message gets from [`Self::handle_message`], with the
    /// hashes the block carries handed to the chain so it does not
    /// compute them again, and with them the payload the block was read
    /// in, laid out as its block-file record, so the chain does not
    /// serialize the block to store it, and the verdict of its data
    /// sanity checks ([`Self::data_sanity_params`]), which the chain
    /// returns where it would have made them.
    pub fn on_block(&mut self, block: dcroxide_blockchain::HashedBlock) -> ServeSignal {
        self.handle_block(ArrivedBlock::Hashed(block))
    }

    /// Whether the connection should be read ahead of this handler from
    /// here on, as of the last block it handled
    /// ([`crate::peerloop::ServeHooks::read_ahead_wanted`]): the setting
    /// is on, this peer is the sync manager's sync peer and the initial
    /// chain sync is not done.
    ///
    /// Only the sync peer's connection is worth another thread: its
    /// input thread is the one connecting blocks.  A peer other than the
    /// sync peer can deliver blocks too, ones it announced in its
    /// initial state or ones moved to it when another peer left, and its
    /// connection is read as dcrd reads every connection.
    pub fn read_ahead_wanted(&self) -> bool {
        self.read_ahead_wanted
    }

    /// Whether mixing messages are accepted by this node (`!blocks_only`).
    pub fn accepts_mix_messages(&self) -> bool {
        !self.ctx.blocks_only
    }

    /// Live predicate reporting whether this peer is still the active
    /// IBD read-ahead sync peer.
    pub fn read_ahead_guard(&self) -> Option<Arc<dyn Fn() -> bool + Send + Sync>> {
        self.sync_peer_id
            .map(|id| self.ctx.sync_peers.read_ahead_guard(id))
    }

    /// The values of the chain parameters the connection's reader thread
    /// makes the data sanity checks of each block it hashes with
    /// ([`crate::peerloop::ServeHooks::data_sanity_params`]): those of
    /// the network's parameters, which the sync chain processes the
    /// blocks with too, so that it returns the verdict each block
    /// arrives with where it would have made the checks.
    pub fn data_sanity_params(&self) -> Option<dcroxide_blockchain::validate::DataSanityParams> {
        Some(dcroxide_blockchain::validate::DataSanityParams::of(
            &self.ctx.params,
        ))
    }

    /// Dispatch one incoming message to its server handler, queueing
    /// any responses to the peer (the `serverPeer` message listeners
    /// dcrd registers on the peer).  `mix_hash` is the mixing identity
    /// hash the input loop computed as it read a mix message (dcrd's
    /// cached `Hash()`), or `None` when it has none to give.
    ///
    /// The peer arrives unlocked and is locked only around the state an
    /// arm reads, as dcrd's listeners read it through the peer's short
    /// `flagsMtx` sections: a block or transaction arm can wait out
    /// another peer's validation, and nothing else may wait on this
    /// peer meanwhile (see [`crate::peerloop::ServeHooks::on_message`]).
    pub fn handle_message(
        &mut self,
        peer: &Mutex<Peer>,
        msg: Message,
        mix_hash: Option<Hash>,
        outbound: &OutboundQueue,
    ) -> ServeSignal {
        let lock_peer = || peer.lock().expect("peer mutex poisoned");
        // A block is taken out of the message by value, so that the
        // allocation it was decoded into is the one the chain keeps.
        let msg = match msg {
            Message::Block(block) => {
                return self.handle_block(ArrivedBlock::Plain(Arc::new(block)));
            }
            msg => msg,
        };
        match &msg {
            Message::GetHeaders(get_headers) => {
                self.on_get_headers(&get_headers.0, outbound);
                ServeSignal::Continue
            }
            Message::GetBlocks(get_blocks) => {
                self.on_get_blocks(&get_blocks.0, outbound);
                ServeSignal::Continue
            }
            Message::GetData(get_data) => self.on_get_data(&get_data.inv_list, outbound),
            Message::GetAddr => {
                self.on_get_addr(&mut lock_peer(), outbound);
                ServeSignal::Continue
            }
            Message::Addr(addr) => self.on_addr(&mut lock_peer(), &addr.addr_list),
            Message::AddrV2(addr) => self.on_addr_v2(&mut lock_peer(), &addr.addr_list),
            Message::GetCFilterV2(get_cf) => {
                self.on_get_cfilter_v2(get_cf.block_hash, outbound);
                ServeSignal::Continue
            }
            Message::GetCFsV2(get_cfs) => {
                self.on_get_cfilters_v2(get_cfs.start_hash, get_cfs.end_hash, outbound);
                ServeSignal::Continue
            }
            Message::GetInitState(get_init) => self.on_get_init_state(&get_init.types, outbound),
            Message::GetMiningState => {
                let pver = lock_peer().protocol_version();
                self.on_get_mining_state(pver, outbound)
            }
            Message::MiningState(state) => {
                // dcrd 2.2 bans peers sending the legacy state once the
                // protocol version makes it a knowing violation, and
                // peers repeating an initial state message.
                let pver = lock_peer().protocol_version();
                if pver >= dcroxide_wire::INIT_STATE_VERSION {
                    let reason = format!(
                        "sent miningstate with protocol version {pver} >= {}",
                        dcroxide_wire::INIT_STATE_VERSION
                    );
                    let _ = self.ban_peer_now(&reason);
                    return ServeSignal::Disconnect(reason.into());
                }
                if self.init_state_received {
                    const REASON: &str = "sent more than one initial state message (miningstate)";
                    let _ = self.ban_peer_now(REASON);
                    return ServeSignal::Disconnect(REASON.into());
                }
                self.init_state_received = true;

                // Request the advertised blocks and votes through the
                // sync manager (dcrd `OnMiningState` calling
                // `RequestFromPeer` with no treasury spends).
                self.drive_sync(|manager, id| {
                    manager.request_from_peer(id, &state.block_hashes, &state.vote_hashes, &[])
                });
                ServeSignal::Continue
            }
            Message::InitState(state) => {
                // dcrd 2.2 bans peers repeating an initial state
                // message; the first one forwards its hashes to the
                // sync manager (dcrd `OnInitState`).
                if self.init_state_received {
                    const REASON: &str = "sent more than one initial state message (initstate)";
                    let _ = self.ban_peer_now(REASON);
                    return ServeSignal::Disconnect(REASON.into());
                }
                self.init_state_received = true;
                self.drive_sync(|manager, id| {
                    manager.request_from_peer(
                        id,
                        &state.block_hashes,
                        &state.vote_hashes,
                        &state.tspend_hashes,
                    )
                });
                ServeSignal::Continue
            }
            // The eight mixing messages all submit to the mixpool (dcrd's
            // OnMix* handlers each forwarding to `onMixMessage`); the
            // message moves on rather than being copied.
            Message::MixPairReq(_)
            | Message::MixKeyExchange(_)
            | Message::MixCiphertexts(_)
            | Message::MixSlotReserve(_)
            | Message::MixDCNet(_)
            | Message::MixConfirm(_)
            | Message::MixFactoredPoly(_)
            | Message::MixSecrets(_) => {
                let services = lock_peer().services();
                self.on_mix_message(msg, mix_hash, services)
            }
            Message::Inv(inv) => self.on_inv(inv),
            Message::Headers(headers) => {
                // Stage-0 header sync pipelining: when a full 2,000-header
                // batch arrives from the sync peer before headers are synced,
                // dispatch the next `getheaders` immediately so network RTT
                // overlaps local PoW validation and block-index persistence.
                if let Some(id) = self.sync_peer_id {
                    let spec_msg = {
                        let mut manager =
                            self.ctx.sync_manager.lock().expect("sync manager poisoned");
                        manager.speculative_next_getheaders(id, headers)
                    };
                    if let Some(msg) = spec_msg
                        && !outbound.try_queue(msg.clone())
                    {
                        let mut exclude = std::collections::BTreeSet::new();
                        exclude.insert(id);
                        let mut manager =
                            self.ctx.sync_manager.lock().expect("sync manager poisoned");
                        let _ = manager.on_request_not_sent(id, &msg, &exclude);
                    }
                }
                self.drive_sync(|manager, id| manager.on_headers(id, headers));
                ServeSignal::Continue
            }
            Message::Tx(tx) => {
                // Blocks-only mode ignores an unsolicited transaction push
                // entirely (dcrd `OnTx`'s bare return under
                // `cfg.BlocksOnly`): no pooling, notification, or relay.
                if self.ctx.blocks_only {
                    return ServeSignal::Continue;
                }
                // The delivered transaction is known to the source peer, so
                // the relay fan-out never echoes it back — marked up front
                // with the delivered hash regardless of the acceptance
                // outcome (dcrd `OnTx`'s `AddKnownInventory` before the
                // sync-manager hand-off), mirroring `handle_block` above.
                let tx_hash = tx.tx_hash();
                if let Some(id) = self.sync_peer_id {
                    self.ctx.sync_peers.mark_known_inventory(
                        id,
                        InvVect {
                            inv_type: InvType::TX,
                            hash: tx_hash,
                        },
                    );
                }
                let accepted = self.on_tx_intake(tx, &tx_hash);
                // dcrd's AnnounceNewTransactions: the websocket
                // notification half; the peer inventory relay follows.
                // The pairs copy every transaction, so they are built
                // only while a websocket client could receive them.
                if !accepted.is_empty()
                    && let Some(ntfn) = &self.ctx.ntfn
                    && ntfn.has_clients()
                {
                    // Announce from the values the accept returned, not
                    // from a second pool lookup.  dcrd carries the
                    // `*dcrutil.Tx` through, so nothing it accepted can
                    // go unannounced; re-fetching meant a transaction
                    // evicted between the accept and this lock was
                    // dropped from the notification without a trace.
                    let pairs: Vec<(dcroxide_wire::MsgTx, i8)> = accepted
                        .iter()
                        .map(|(_, tx)| {
                            let tree = if dcroxide_stake::determine_tx_type(tx)
                                == dcroxide_stake::TxType::Regular
                            {
                                dcroxide_wire::TX_TREE_REGULAR
                            } else {
                                dcroxide_wire::TX_TREE_STAKE
                            };
                            (tx.clone(), tree)
                        })
                        .collect();
                    ntfn.notify_new_transactions(pairs);
                }
                // The inventory half of dcrd's AnnounceNewTransactions:
                // every accepted transaction (the delivered one plus any
                // orphan it releases) joins the recently-advertised cache
                // and fans out.  Only the delivered transaction is marked
                // known to the source peer (done up front above); a
                // released orphan is not, so it still relays to the peer
                // that supplied its parent — matching dcrd.
                for (hash, tx) in &accepted {
                    let advertised =
                        self.ctx
                            .sync_peers
                            .relay_inventory(&crate::server::RelayInvFacts {
                                inv_type: InvType::TX,
                                inv_hash: *hash,
                                req_services: dcroxide_wire::ServiceFlag(0),
                                immediate: false,
                                data_is_block_header: false,
                                data_is_tx: true,
                            });
                    // Only cache the transaction as recently advertised
                    // when a peer actually qualified for the relay, as
                    // dcrd's per-peer `recentlyAdvertisedTxns.Put` does.
                    if advertised {
                        self.ctx
                            .recently_advertised
                            .lock()
                            .expect("recently advertised poisoned")
                            .put(*hash, tx.clone());
                    }
                }
                ServeSignal::Continue
            }
            Message::MemPool => {
                // Serve the pool's inventory (dcrd `OnMemPool`); the
                // flood guard applies its decaying ban score before the
                // pool is snapshotted, so a banned peer costs no pool
                // enumeration.
                match crate::server::on_mem_pool(
                    &mut self.addr_state,
                    || {
                        self.ctx
                            .tx_pool
                            .lock()
                            .expect("tx pool mutex poisoned")
                            .tx_hashes()
                    },
                    self.ctx.disable_banning,
                    self.ctx.ban_threshold,
                    now_unix(),
                ) {
                    crate::server::OnMemPoolOutcome::Banned => {
                        let _ = self.ban_peer_now(BAN_SCORE_EXCEEDED);
                        ServeSignal::Disconnect(BAN_SCORE_EXCEEDED.into())
                    }
                    crate::server::OnMemPoolOutcome::Inventory(invs) => {
                        reply_mem_pool(&self.ctx.sync_peers, self.sync_peer_id, invs, outbound);
                        ServeSignal::Continue
                    }
                }
            }
            Message::SendHeaders => {
                // The peer prefers header announcements over invs from
                // now on (dcrd's peer marking `sendHeadersPreferred`
                // on the sendheaders message).
                if let Some(id) = self.sync_peer_id {
                    self.ctx.sync_peers.set_wants_headers(id);
                }
                ServeSignal::Continue
            }
            msg @ (Message::GetCFilter(_) | Message::GetCFHeaders(_) | Message::GetCFTypes) => {
                // The daemon advertises no committed-filter service, so a
                // v1 committed-filter request is a deliberate protocol
                // violation: dcrd 2.2 bans the peer directly when it
                // negotiated NodeCFVersion and banning is enabled, and
                // disconnects regardless (dcrd `enforceNodeCFFlag`).
                let pver = lock_peer().protocol_version();
                match crate::server::enforce_node_cf_flag(
                    pver,
                    self.ctx.disable_banning,
                    msg.command(),
                ) {
                    crate::server::CfFlagOutcome::BanAndDisconnect { reason } => {
                        let _ = self.ban_peer_now(&reason);
                        ServeSignal::Disconnect(reason.into())
                    }
                    crate::server::CfFlagOutcome::DisconnectOnly => ServeSignal::Disconnect(
                        "sent an unsupported committed filter request".into(),
                    ),
                }
            }
            Message::NotFound(not_found) => {
                // Score excessive notfound messages (dcrd
                // `serverPeer.OnNotFound` applying the per-type ban
                // scores) and forward the survivors to the sync
                // manager.
                match crate::server::on_not_found(
                    &mut self.addr_state,
                    true,
                    &not_found.inv_list,
                    self.ctx.disable_banning,
                    self.ctx.ban_threshold,
                    now_unix(),
                ) {
                    crate::server::OnNotFoundOutcome::Banned(_) => {
                        let _ = self.ban_peer_now(BAN_SCORE_EXCEEDED);
                        ServeSignal::Disconnect(BAN_SCORE_EXCEEDED.into())
                    }
                    crate::server::OnNotFoundOutcome::DisconnectInvalidType => {
                        ServeSignal::Disconnect("sent an invalid notfound inventory type".into())
                    }
                    crate::server::OnNotFoundOutcome::Ignored => ServeSignal::Continue,
                    crate::server::OnNotFoundOutcome::Forward => {
                        self.drive_sync(|manager, id| {
                            manager.on_not_found(id, not_found);
                            Vec::new()
                        });
                        ServeSignal::Continue
                    }
                }
            }
            _ => ServeSignal::Continue,
        }
    }

    /// Answer a getheaders request with the located headers, or with an
    /// empty headers message when the local best tip has too little
    /// cumulative work to be worth following (dcrd
    /// `serverPeer.OnGetHeaders`).
    fn on_get_headers(&self, locator: &dcroxide_wire::BlockLocator, outbound: &OutboundQueue) {
        // The header walk only runs once the low-work gate has passed,
        // so a tip below the minimum known work (this node's own initial
        // sync) answers without walking up to 2000 headers under the
        // chain lock, as dcrd returns before `LocateHeaders`.
        let response = {
            let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
            let best_hash = chain.best_snapshot().hash;
            let work = chain.chain_work(&best_hash);
            let min_known_work = self.ctx.min_known_work.unwrap_or_default();
            let tip_work_below_min = work.map(|work| work < min_known_work).unwrap_or(false);
            build_get_headers_response(work.is_none(), tip_work_below_min, || {
                chain.locate_headers(&locator.block_locator_hashes, &locator.hash_stop)
            })
        };
        let headers = match response {
            GetHeadersResponse::Empty => Vec::new(),
            GetHeadersResponse::Headers(headers) => headers,
        };
        // A reply the peer is waiting on.  A full queue means the peer is
        // not draining its socket; the response is dropped and reported
        // rather than costing the peer its connection.  The queue is
        // shared with relay and mempool announcements, so disconnecting
        // here would let a burst of those to a momentarily slow but
        // honest peer make its next legitimate request fatal — the exact
        // shape of security fix that breaks honest users.  A peer that
        // has really stopped reading is ended by the writer's per-message
        // write deadline, and in the meantime it drops us over its own
        // missing response.  dcrd never drops the reply at all: its
        // enqueue blocks on a 5000-slot channel backed by an unbounded
        // pending slice.  The other request/reply sites below take the
        // same decision for the same reason.
        outbound.try_queue(Message::Headers(MsgHeaders { headers }));
    }

    /// Answer a getblocks request with the located block inventory,
    /// recording the continuation hash when the response fills an
    /// entire message (dcrd `serverPeer.OnGetBlocks`).
    fn on_get_blocks(&mut self, locator: &dcroxide_wire::BlockLocator, outbound: &OutboundQueue) {
        let located = {
            let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
            chain.locate_blocks(
                &locator.block_locator_hashes,
                &locator.hash_stop,
                MAX_BLOCKS_PER_MSG as u32,
            )
        };
        // Filter located blocks against the peer's known-inventory set
        // (dcrd `OnGetBlocks`'s `IsKnownInventory` check), the same
        // per-peer set intake and relay fan-out populate.  The chain lock
        // is released above, so there is no lock-order cycle.  The
        // peer's handle is resolved once, and each check takes only the
        // set's own lock, as dcrd's per-item `IsKnownInventory` does; up
        // to 500 registry lookups per request bought nothing.
        let relay = self
            .sync_peer_id
            .and_then(|id| self.ctx.sync_peers.relay_state(id));
        let response = build_get_blocks_response(&located, |iv| {
            relay.as_ref().is_some_and(|relay| {
                relay
                    .lock()
                    .expect("relay state poisoned")
                    .known_inventory
                    .contains(iv)
            })
        });
        if let Some(continue_hash) = response.continue_hash {
            *self.continue_hash.lock().expect("continue hash poisoned") = Some(continue_hash);
        }
        if !response.inv.is_empty() {
            // A reply the peer is waiting on; a full queue drops it and
            // reports it rather than disconnecting (see `on_get_headers`).
            outbound.try_queue(Message::Inv(MsgInv {
                inv_list: response.inv,
            }));
        }
    }

    /// Gate a getdata request and hand it to the peer's serve worker:
    /// apply dcrd's intake gates (ban empty requests, the decaying
    /// oversized-request ban score, the concurrent-batch and pending-item
    /// limits against the live counters), bump those counters, and queue
    /// the batch (dcrd `serverPeer.OnGetData`).  The worker resolves and
    /// queues each item, one chain-lock acquisition and one send-pipeline
    /// slot at a time (dcrd `handleServeGetData` on the `serveGetData`
    /// goroutine).
    fn on_get_data(&mut self, inv_list: &[InvVect], outbound: &OutboundQueue) -> ServeSignal {
        // The live pending-request counters dcrd's gates read:
        // `len(sp.getDataQueue)`, the batches accepted but not yet taken
        // by the serve goroutine, and `numPendingGetDataItemReqs`, the
        // individual item requests accepted but not yet served.  Before
        // the first getdata there is no worker and both are zero,
        // exactly as on a freshly constructed serverPeer.
        let (pending_getdata_reqs, pending_item_reqs) = match &self.getdata_serve {
            Some(serve) => (
                serve.pending_batches.load(Ordering::SeqCst),
                serve.pending_items.load(Ordering::SeqCst),
            ),
            None => (0, 0),
        };
        let outcome = on_get_data(
            &mut self.addr_state,
            inv_list.len() as u32,
            pending_getdata_reqs,
            pending_item_reqs,
            self.ctx.disable_banning,
            self.ctx.ban_threshold,
            now_unix(),
        );
        match outcome {
            // The ban outcomes record the host in the shared banned map
            // and drop the connection.
            OnGetDataOutcome::BanEmpty => {
                // dcrd only disconnects inside BanPeer here.
                return self.ban_peer_or_continue("sent an empty getdata request".into());
            }
            OnGetDataOutcome::BanScore => {
                let _ = self.ban_peer_now(BAN_SCORE_EXCEEDED);
                return ServeSignal::Disconnect(BAN_SCORE_EXCEEDED.into());
            }
            OnGetDataOutcome::DisconnectConcurrent => {
                return ServeSignal::Disconnect("too many concurrent getdata requests".into());
            }
            OnGetDataOutcome::DisconnectPendingItems => {
                return ServeSignal::Disconnect("too many pending getdata item requests".into());
            }
            OnGetDataOutcome::Enqueue { .. } => {}
        }

        // Account for the request and queue it for the serve worker
        // (dcrd's `numPendingGetDataItemReqs.Add` followed by the
        // buffered `getDataQueue` send).  The gates above guarantee the
        // channel has room, so this never blocks the input thread; the
        // batch itself is only inventory vectors, and the pending-item
        // limit caps how many of those can be outstanding at once.
        let new_items = inv_list.len() as u32;
        let Some(serve) = self.get_data_serve(outbound) else {
            // The serve worker could not be started; nothing can be
            // served on this connection.
            return ServeSignal::Disconnect("getdata serve worker unavailable".into());
        };
        serve.pending_batches.fetch_add(1, Ordering::SeqCst);
        serve.pending_items.fetch_add(new_items, Ordering::SeqCst);
        if serve.queue.try_send(inv_list.to_vec()).is_err() {
            // The worker stopped, which only happens once the peer is
            // being torn down; the input loop observes it on the next
            // read.
            decrement_usize(&serve.pending_batches, 1);
            decrement_u32(&serve.pending_items, new_items);
        }
        ServeSignal::Continue
    }
}

impl ServerPeerHandler {
    /// Answer a getaddr request with a randomized subset of the address
    /// cache, once per connection and only for inbound peers (dcrd
    /// `serverPeer.OnGetAddr` over `pushAddrMsg`).
    fn on_get_addr(&mut self, peer: &mut Peer, outbound: &OutboundQueue) {
        let facts = GetAddrFacts {
            sim_or_reg_net: self.ctx.sim_or_reg_net,
            inbound: peer.inbound(),
        };
        // Gate BEFORE building the cache, as dcrd does (`OnGetAddr`
        // returns on each of these before touching the address manager).
        // `address_cache` is O(all known addresses) and runs under the
        // global addrmgr mutex -- the same lock the outbound dialer and
        // addr intake need -- so building it first let an unauthenticated
        // peer flood `getaddr` and saturate that lock even though every
        // one of those requests was going to be dropped.
        //
        // This must NOT set `addrs_sent`: the pinned decision core below
        // re-reads it (server.rs:669), so mutating here would make every
        // getaddr look already-answered and the node would stop replying
        // at all. All state changes stay in the core.
        if facts.sim_or_reg_net || !facts.inbound || self.addr_state.addrs_sent {
            return;
        }
        let addr_cache = {
            let mut mgr = self
                .ctx
                .addr_manager
                .lock()
                .expect("addrmgr mutex poisoned");
            mgr.address_cache(natf_supported(peer.protocol_version()))
        };
        if let Some(PushAddrOutcome::Queued(msg)) = on_get_addr(
            &mut self.addr_state,
            peer,
            &mut self.env,
            &facts,
            &addr_cache,
        ) {
            // A reply the peer is waiting on; a full queue drops it and
            // reports it rather than disconnecting (see `on_get_headers`).
            outbound.try_queue(*msg);
        }
    }

    /// Track and forward v2 advertised addresses to the address
    /// manager, banning a peer whose claimed address types do not
    /// convert (dcrd `serverPeer.OnAddrV2`).
    fn on_addr_v2(
        &mut self,
        peer: &mut Peer,
        addr_list: &[dcroxide_wire::NetAddressV2],
    ) -> ServeSignal {
        let facts = OnAddrFacts {
            sim_or_reg_net: self.ctx.sim_or_reg_net,
            connected: true,
            peer_na: crate::server::wire_v2_to_addrmgr_net_address(peer.na())
                .expect("the peer net address is well formed"),
        };
        let now_nanos = self.env.now_nanos();
        let mut mgr = self
            .ctx
            .addr_manager
            .lock()
            .expect("addrmgr mutex poisoned");
        match crate::server::on_addr_v2(
            &mut self.addr_state,
            &mut mgr,
            &facts,
            addr_list,
            now_nanos,
        ) {
            crate::server::OnAddrV2Outcome::BanInvalid => {
                // dcrd only disconnects inside BanPeer here.
                drop(mgr);
                self.ban_peer_or_continue("sent invalid addrv2 message".into())
            }
            crate::server::OnAddrV2Outcome::Ignored | crate::server::OnAddrV2Outcome::Processed => {
                ServeSignal::Continue
            }
        }
    }

    /// Track and forward advertised addresses to the address manager,
    /// banning a peer that sends an empty list (dcrd
    /// `serverPeer.OnAddr`).
    fn on_addr(&mut self, peer: &mut Peer, addr_list: &[dcroxide_wire::NetAddress]) -> ServeSignal {
        let facts = OnAddrFacts {
            sim_or_reg_net: self.ctx.sim_or_reg_net,
            // The synchronous handler runs on the connection's own
            // input thread, so the peer is connected by construction.
            connected: true,
            peer_na: crate::server::wire_v2_to_addrmgr_net_address(peer.na())
                .expect("the peer net address is well formed"),
        };
        let now_nanos = self.env.now_nanos();
        let mut mgr = self
            .ctx
            .addr_manager
            .lock()
            .expect("addrmgr mutex poisoned");
        match on_addr(&mut self.addr_state, &mut mgr, &facts, addr_list, now_nanos) {
            // The ban outcome records the host in the shared banned map
            // and drops the connection.
            OnAddrOutcome::BanEmptyList => {
                // dcrd only disconnects inside BanPeer here.
                drop(mgr);
                self.ban_peer_or_continue("sent an empty address list".into())
            }
            OnAddrOutcome::Ignored | OnAddrOutcome::Processed => ServeSignal::Continue,
        }
    }
}

/// The vectors from an announcement that enter the peer's
/// known-inventory set, in announcement order (dcrd's
/// `SyncManager.OnInv` calling `AddKnownInventory` inside its block,
/// transaction and mixing cases only -- `internal/netsync/manager.go`
/// `:1909`, `:1918`, `:1943`).
pub(crate) fn announcement_known_inventory(inv: &MsgInv) -> impl Iterator<Item = InvVect> + '_ {
    inv.inv_list
        .iter()
        .copied()
        .filter(|iv| crate::server::inv_is_marked_known(iv.inv_type))
}

impl ServerPeerHandler {
    /// Gate an inventory announcement: ban empty announcements, and in
    /// blocks-only mode disconnect peers announcing transactions or
    /// mix messages (dcrd `serverPeer.OnInv`).  Announcements that
    /// pass forward to the sync manager.
    fn on_inv(&mut self, inv: &MsgInv) -> ServeSignal {
        match on_inv_classify(&inv.inv_list, self.ctx.blocks_only) {
            // The ban outcome records the host in the shared banned map
            // and drops the connection.
            OnInvOutcome::BanEmpty => {
                // dcrd only disconnects inside BanPeer here.
                self.ban_peer_or_continue("sent empty inventory announcement".into())
            }
            OnInvOutcome::DisconnectAnnouncement("transactions") => {
                ServeSignal::Disconnect("announcing transactions in blocks-only mode".into())
            }
            OnInvOutcome::DisconnectAnnouncement(_) => {
                ServeSignal::Disconnect("announcing mix messages in blocks-only mode".into())
            }
            OnInvOutcome::Forward => {
                // The announced inventory is known to the peer, so the
                // relay never echoes it back.  dcrd records it inside
                // `SyncManager.OnInv` (`internal/netsync/manager.go`
                // `:1909`, `:1918`, `:1943`), which is reached only
                // after the two gates above return
                // (`server.go:1382`, `:1402`), and only for the three
                // types that switch handles -- it has no default arm,
                // so an error, filtered-block or unknown vector is
                // forwarded without entering the set.  The registry
                // lock is taken once for the announcement and released
                // before any put, so nothing is held when `drive_sync`
                // re-enters the registry to apply the manager's
                // actions.
                if let Some(id) = self.sync_peer_id {
                    self.ctx
                        .sync_peers
                        .mark_known_inventory_batch(id, announcement_known_inventory(inv));
                }
                self.drive_sync(|manager, id| manager.on_inv(id, inv));
                ServeSignal::Continue
            }
        }
    }

    /// Serve a version 2 committed filter with its inclusion proof,
    /// silently ignoring requests for unknown blocks or missing
    /// filters (dcrd `serverPeer.OnGetCFilterV2`).
    fn on_get_cfilter_v2(&self, block_hash: Hash, outbound: &OutboundQueue) {
        // The chain lock covers the index lookup and what the chain's
        // recent window holds for the block, a shared reference to its
        // filter and a clone of its commitment leaves; the copy and the
        // database reads run after it is released ([`FilterReads`]).
        let located = {
            let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
            FilterReads::locate_block(&chain, &block_hash)
        };
        // Any failure, a read error included, sends nothing, as dcrd's
        // handler returns on every `FilterByBlockHash` error.
        let Some(filter) = located
            .and_then(|located| located.fetch().ok())
            .and_then(|mut filters| filters.pop())
        else {
            return;
        };
        // A reply the peer is waiting on; a full queue drops it and
        // reports it rather than disconnecting (see `on_get_headers`).
        outbound.try_queue(Message::CFilterV2(filter));
    }

    /// Serve the batched committed filters for an ancestry range,
    /// silently ignoring invalid ranges (dcrd
    /// `serverPeer.OnGetCFiltersV2`).
    fn on_get_cfilters_v2(&self, start_hash: Hash, end_hash: Hash, outbound: &OutboundQueue) {
        // The chain lock covers the range walk and what the chain's
        // recent window holds for the range, shared references to its
        // filters and clones of their commitment leaves; the up to 100
        // filter copies and database reads run after it is released, as
        // dcrd's `LocateCFiltersV2` releases its `chainLock` before its
        // `db.View` ([`FilterReads`]).
        let located = {
            let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
            FilterReads::locate_range(&chain, &start_hash, &end_hash)
        };
        // As dcrd's handler returns on every `LocateCFiltersV2` error.
        let Some(cfilters) = located.and_then(|located| located.fetch().ok()) else {
            return;
        };
        // A reply the peer is waiting on; a full queue drops it and
        // reports it rather than disconnecting (see `on_get_headers`).
        outbound.try_queue(Message::CFiltersV2(dcroxide_wire::MsgCFiltersV2 {
            cfilters,
        }));
    }

    /// Answer a getinitstate request once per connection (dcrd
    /// `serverPeer.OnGetInitState`).  Before stake validation the
    /// response is the empty message; past it, the eligible head blocks
    /// (the tip generation), their mempool votes, and the mempool
    /// treasury spends, matching dcrd's filled response.
    fn on_get_init_state(&mut self, types: &[String], outbound: &OutboundQueue) -> ServeSignal {
        let wants = InitStateWants {
            blocks: types.iter().any(|t| t == INIT_STATE_HEAD_BLOCKS),
            votes: types.iter().any(|t| t == INIT_STATE_HEAD_BLOCK_VOTES),
            tspends: types.iter().any(|t| t == INIT_STATE_TSPENDS),
        };
        // dcrd bans a repeated request before it reads the chain at
        // all, and answers an early chain blank before it touches the
        // tip generation or the mempool; only a request past both gates
        // pays for the lookups below.
        let gated = get_init_state_gate(
            self.init_state_sent,
            || {
                let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
                chain.best_snapshot().height
            },
            self.ctx.stake_validation_height,
        );
        let outcome = match gated {
            ControlFlow::Break(outcome) => outcome,
            ControlFlow::Continue(best_height) => {
                // The eligible head blocks are the tip generation sorted
                // and filtered by their mempool votes (dcrd's
                // `mining.SortParentsByVotes`); they key both the block
                // list and the vote lookup, so fetch them when either is
                // requested.  The chain lock is released before the
                // mempool lookups (the sort's vote metadata included), so
                // there is no lock-order cycle with tx intake's
                // pool->chain order.
                let (best_height, eligible_blocks) = if wants.blocks || wants.votes {
                    self.eligible_tip_blocks()
                } else {
                    (best_height, Vec::new())
                };
                let tspends = if wants.tspends {
                    self.ctx
                        .tx_pool
                        .lock()
                        .expect("tx pool mutex poisoned")
                        .tspend_hashes()
                } else {
                    Vec::new()
                };
                on_get_init_state(
                    self.init_state_sent,
                    best_height,
                    self.ctx.stake_validation_height,
                    wants,
                    &eligible_blocks,
                    |block_hash| {
                        self.ctx
                            .tx_pool
                            .lock()
                            .expect("tx pool mutex poisoned")
                            .vote_hashes_for_block(block_hash)
                    },
                    &tspends,
                )
            }
        };
        if let OnGetInitStateOutcome::Ban(reason) = outcome {
            // dcrd 2.2 bans peers repeating the request and
            // disconnects explicitly regardless of the ban outcome.
            let _ = self.ban_peer_now(&reason);
            return ServeSignal::Disconnect(reason.into());
        }
        // dcrd marks the state sent right after the gate, before any
        // reply is built, so even a dropped over-limit response counts.
        self.init_state_sent = true;
        let msg = match outcome {
            OnGetInitStateOutcome::Ban(_) => unreachable!("handled above"),
            OnGetInitStateOutcome::Blank => MsgInitState::default(),
            OnGetInitStateOutcome::Filled {
                block_hashes,
                vote_hashes,
                tspend_hashes,
            } => MsgInitState {
                block_hashes,
                vote_hashes,
                tspend_hashes,
            },
            OnGetInitStateOutcome::BuildError => return ServeSignal::Continue,
        };
        // A reply the peer is waiting on; a full queue drops it and
        // reports it rather than disconnecting (see `on_get_headers`).
        outbound.try_queue(Message::InitState(msg));
        ServeSignal::Continue
    }

    /// The best height and the tip generation sorted to the blocks
    /// eligible to build on (dcrd `chain.TipGeneration()` fed through
    /// `mining.SortParentsByVotes` over the mempool's vote metadata).
    /// The chain lock is released before the mempool lookup so there is
    /// no lock-order cycle with tx intake's pool->chain order.
    fn eligible_tip_blocks(&self) -> (i64, Vec<Hash>) {
        let (best_hash, best_height, children) = {
            let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
            let best = chain.best_snapshot();
            (best.hash, best.height, chain.tip_generation())
        };
        let eligible = dcroxide_mining::sort_parents_by_votes(
            |hashes| {
                self.ctx
                    .tx_pool
                    .lock()
                    .expect("tx pool mutex poisoned")
                    .votes_for_blocks(hashes)
            },
            best_hash,
            &children,
            &self.ctx.params,
        );
        (best_height, eligible)
    }

    /// Serve a getminingstate request, the legacy sibling of the init
    /// state exchange (dcrd `OnGetMiningState`): the eligible head
    /// blocks and their votes, or nothing early in the chain, with no
    /// eligible block, or when an eligible block is missing vote
    /// metadata.
    fn on_get_mining_state(
        &mut self,
        protocol_version: u32,
        outbound: &OutboundQueue,
    ) -> ServeSignal {
        // dcrd bans the protocol-version violation (almost every modern
        // peer that sends this) and a repeated request before it reads
        // the chain at all, and sends nothing early in the chain before
        // it touches the tip generation or the mempool; only a request
        // past those gates pays for the vote sort.
        let gated = get_mining_state_gate(
            protocol_version,
            self.mining_state_sent,
            || {
                let chain = self.ctx.chain.lock().expect("chain mutex poisoned");
                chain.best_snapshot().height
            },
            self.ctx.stake_validation_height,
        );
        let outcome = match gated {
            ControlFlow::Break(outcome) => outcome,
            ControlFlow::Continue(_) => {
                let (best_height, eligible_blocks) = self.eligible_tip_blocks();
                on_get_mining_state(
                    protocol_version,
                    self.mining_state_sent,
                    best_height,
                    self.ctx.stake_validation_height,
                    &eligible_blocks,
                    |block_hash| {
                        self.ctx
                            .tx_pool
                            .lock()
                            .expect("tx pool mutex poisoned")
                            .vote_hashes_for_block(block_hash)
                    },
                )
            }
        };
        if let OnGetMiningStateOutcome::Ban(reason) = outcome {
            // dcrd 2.2 bans protocol-version violations and repeats,
            // disconnecting explicitly regardless of the ban outcome.
            let _ = self.ban_peer_now(&reason);
            return ServeSignal::Disconnect(reason.into());
        }
        // dcrd marks the state sent right after the gate, before any
        // response is assembled, so a dropped response counts too.
        self.mining_state_sent = true;
        if let OnGetMiningStateOutcome::Filled {
            height,
            block_hashes,
            vote_hashes,
        } = outcome
        {
            // A reply the peer is waiting on; a full queue drops it and
            // reports it rather than disconnecting (see `on_get_headers`).
            // `mining_state_sent` was already set above, deliberately: dcrd
            // marks the state sent right after the gate, so a dropped
            // response counts as the one allowed reply.
            outbound.try_queue(Message::MiningState(dcroxide_wire::MsgMiningState {
                // dcrd's NewMsgMiningState fixes the version at one.
                version: 1,
                height,
                block_hashes,
                vote_hashes,
            }));
        }
        ServeSignal::Continue
    }

    /// Submit a received mixing message to the mixpool (dcrd's OnMix*
    /// handlers over `onMixMessage`): announce every accepted message to
    /// the peers, request the missing pair request when an orphan key
    /// exchange references an unknown one, and disconnect a peer whose
    /// message is a bannable protocol violation (dcrd `BanPeer`).
    /// `mix_hash` is the identity hash the input loop already computed,
    /// if any.
    fn on_mix_message(
        &mut self,
        msg: Message,
        mix_hash: Option<Hash>,
        services: dcroxide_wire::ServiceFlag,
    ) -> ServeSignal {
        // dcrd `onMixMessage` ignores mix traffic entirely under
        // --blocksonly (server.go), before it touches the pool or the
        // peer's known inventory.
        if self.ctx.blocks_only {
            return ServeSignal::Continue;
        }
        let Some(pool_msg) = crate::mixnode::wire_to_pool_message(msg) else {
            return ServeSignal::Continue;
        };
        let Some(id) = self.sync_peer_id else {
            return ServeSignal::Continue;
        };

        // Carry the hash the input loop computed as it read the message,
        // as dcrd caches the hash on the message when it is read: the
        // sync manager, the pool and the relay below all read it, and a
        // mix message can run to megabytes.  The signature is verified
        // later, only once the rejected-message filter and the pool's
        // already-accepted check have passed it, and with no lock held
        // (`NodeSyncMixPool::accept_message`), as dcrd verifies inside
        // `AcceptMessage` (`mixpool.go:1205-1214`).  No peer lock is held
        // here either, as dcrd's `inHandler` holds none.  Without a hash
        // from the loop (hashing failed there, or a caller that computes
        // none), the message is hashed here.
        let pool_msg = match mix_hash {
            Some(hash) => dcroxide_mixing::HashedMessage::with_hash(pool_msg, hash),
            None => dcroxide_mixing::HashedMessage::new(pool_msg),
        };

        // Mark the message known to the sending peer before processing
        // (dcrd `sp.AddKnownInventory`), so the accept-time relay below
        // never echoes the inventory back to the peer that just sent it.
        if let Ok(hash) = pool_msg.hash() {
            self.ctx.sync_peers.mark_known_inventory(
                id,
                InvVect {
                    inv_type: InvType::MIX,
                    hash,
                },
            );
        }

        // The sync manager's rejected-message and request bookkeeping
        // wraps the pool's acceptance, but its lock is not held across
        // the acceptance itself: dcrd's `OnMixMsg` runs `AcceptMessage`
        // under the mixpool's own mutex, with `requestMtx` taken only
        // for the request-map delete afterwards.  The missing-PR request
        // is issued under the same lock as that bookkeeping, as dcrd's
        // server runs both against the sync manager.
        enum MixOutcome {
            Accepted(Vec<dcroxide_mixing::HashedMessage>),
            Ban(String),
            Nothing,
        }
        let admitted = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            manager
                .begin_mix_msg(id, &pool_msg)
                .map(|mix_hash| (mix_hash, manager.mix_pool_handle()))
        };
        let Some((mix_hash, mut pool)) = admitted else {
            return ServeSignal::Continue;
        };
        let result = pool.accept_message(&pool_msg, id as u64);
        let outcome = {
            let mut manager = self.ctx.sync_manager.lock().expect("sync manager poisoned");
            match manager.finish_mix_msg(&mix_hash, result) {
                Ok(accepted) => MixOutcome::Accepted(accepted),
                Err(dcroxide_mixing::PoolError::MissingOwnPR(missing)) => {
                    // Request the referenced pair request from the peer
                    // (dcrd `RequestMixMsgFromPeer`); a normal orphan.
                    let actions = manager.request_mix_msg_from_peer(id, &missing);
                    let stall_epoch = manager.header_sync_stall_epoch();
                    drop(manager);
                    self.ctx
                        .sync_peers
                        .execute_sync(&self.ctx.sync_manager, actions, stall_epoch);
                    MixOutcome::Nothing
                }
                Err(err) => {
                    if err.is_bannable(services) {
                        MixOutcome::Ban(format!("sent malformed mix message: {err}"))
                    } else {
                        MixOutcome::Nothing
                    }
                }
            }
        };

        match outcome {
            MixOutcome::Accepted(accepted) => {
                // Announce every accepted message to the peers (dcrd
                // `AnnounceMixMessages` → `relayMixMessages`), so they can
                // request it — the pool already holds it for the getdata
                // serve path.  The accepted slice carries the delivered
                // message plus any orphan its acceptance un-orphaned.
                for msg in &accepted {
                    if let Ok(hash) = msg.hash() {
                        self.ctx
                            .sync_peers
                            .relay_inventory(&crate::server::RelayInvFacts {
                                inv_type: InvType::MIX,
                                inv_hash: hash,
                                req_services: dcroxide_wire::ServiceFlag(0),
                                immediate: false,
                                data_is_block_header: false,
                                data_is_tx: false,
                            });
                    }
                }
                // The websocket half of `AnnounceMixMessages` (dcrd
                // `s.rpcServer.NotifyMixMessages`): push every accepted
                // message to the subscribed clients (a no-op under
                // --norpc, exactly as dcrd's nil-rpcServer check).
                if let Some(ntfn) = &self.ctx.ntfn {
                    ntfn.notify_mix_messages(
                        accepted
                            .into_iter()
                            .map(|msg| crate::mixnode::pool_to_wire_message(msg.into_message()))
                            .collect(),
                    );
                }
                ServeSignal::Continue
            }
            MixOutcome::Ban(reason) => {
                // dcrd bans "sent malformed mix message: %s" and only
                // disconnects inside BanPeer.
                self.ban_peer_or_continue(reason.into())
            }
            MixOutcome::Nothing => ServeSignal::Continue,
        }
    }
}

/// The lines dcrd's `server.BanPeer` logs for a ban decision: nothing
/// when banning is disabled, a debug line for a whitelisted peer, the
/// split failure and a disconnect warning when the address has no port,
/// and otherwise the ban warning naming the host, the direction and the
/// ban duration.  `label` is the peer as dcrd's `Peer.String` prints it.
fn ban_peer_log_lines(
    outcome: &crate::server::BanPeerOutcome,
    label: &str,
    remote_addr: &str,
    inbound: bool,
    disable_banning: bool,
    ban_duration_nanos: i64,
    reason: &str,
) -> Vec<(crate::logsubsys::LogLevel, String)> {
    use crate::logsubsys::LogLevel;
    match outcome {
        // No warning is logged when banning is disabled.
        crate::server::BanPeerOutcome::Ignored if disable_banning => Vec::new(),
        crate::server::BanPeerOutcome::Ignored => vec![(
            LogLevel::Debug,
            format!("Misbehaving whitelisted peer {label}: {reason}"),
        )],
        crate::server::BanPeerOutcome::DisconnectOnly => {
            let mut lines = Vec::with_capacity(2);
            if let Err(err) = crate::gostd::split_host_port(remote_addr) {
                lines.push((
                    LogLevel::Debug,
                    format!("can't split ban peer {label}: {err}"),
                ));
            }
            lines.push((
                LogLevel::Warn,
                format!("Misbehaving peer {label}: {reason} -- disconnecting"),
            ));
            lines
        }
        crate::server::BanPeerOutcome::Banned { host, .. } => vec![(
            LogLevel::Warn,
            format!(
                "Misbehaving peer {host} ({}): {reason} -- banned for {}",
                crate::peerloop::direction_string(inbound),
                crate::gostd::go_duration_string(ban_duration_nanos)
            ),
        )],
    }
}

/// The line dcrd's `serverPeer.Run` logs at debug after evicting a
/// departing peer's mempool orphans, or `None` when there were none to
/// evict.  `label` is the peer as dcrd's `Peer.String` prints it.
fn evicted_orphans_log_line(num_evicted: u64, label: &str, id: i32) -> Option<String> {
    (num_evicted > 0).then(|| {
        format!(
            "Evicted {num_evicted} mempool {} from peer {label} (id {id})",
            crate::server::pick_noun(num_evicted, "orphan", "orphans")
        )
    })
}

/// The reason dcrd's `addBanScore` hands `BanPeer` once the score
/// crosses the threshold.
const BAN_SCORE_EXCEEDED: &str = "ban score exceeds threshold";

/// A peer as dcrd's `Peer.String` prints it: the remote address and the
/// connection direction (the handler's counterpart of
/// [`crate::peerloop::peer_log_label`], from the facts it keeps).
fn peer_label(remote_addr: &str, inbound: bool) -> String {
    format!(
        "{remote_addr} ({})",
        crate::peerloop::direction_string(inbound)
    )
}

/// The current unix time in seconds for the decaying ban score (dcrd's
/// `time.Now()` at the score sites).
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    fn relay_facts(disable_relay_tx: bool) -> crate::server::RelayPeerFacts {
        crate::server::RelayPeerFacts {
            connected: true,
            services: dcroxide_wire::ServiceFlag(0),
            wants_headers: false,
            disable_relay_tx,
            protocol_version: dcroxide_wire::PROTOCOL_VERSION,
        }
    }

    /// A shared inbound peer with no I/O, standing in for a live
    /// connection's `Arc<Mutex<Peer>>` in the registry.
    fn test_peer_handle() -> Arc<Mutex<Peer>> {
        Arc::new(Mutex::new(Peer::new_inbound(
            dcroxide_peer::Config::default(),
        )))
    }

    fn tx_inv(byte: u8) -> InvVect {
        InvVect {
            inv_type: InvType::TX,
            hash: Hash([byte; 32]),
        }
    }

    /// Register a peer with a relay state the caller keeps a handle to.
    fn register_relay(peers: &SyncPeers, id: i32, relay: Arc<Mutex<RelayPeerState>>) {
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            id,
            queue,
            None,
            relay,
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        // The receiver is dropped: these tests read the known-inventory
        // set, never the outbound queue.
    }

    /// Announced vectors of a type dcrd ignores never enter the set, so
    /// they cannot evict what dcrd would still remember.
    ///
    /// dcrd's `SyncManager.OnInv` switch calls `AddKnownInventory` in
    /// its block, transaction and mixing cases only and has no default
    /// arm (`internal/netsync/manager.go:1896-1962`).  The set holds
    /// `dcroxide_peer::MAX_KNOWN_INVENTORY` entries, so marking every
    /// announced type -- as this port did -- lets a peer flush its own
    /// record with vectors upstream would have skipped.
    ///
    /// The honest limit of this pin: it covers the helper the Inv arm
    /// calls, not the arm's use of it. `is_known_inventory` is
    /// `pub(crate)` and the end-to-end harness cannot read the relay
    /// set, so that wiring is held by review.
    #[test]
    fn announced_junk_types_never_evict_known_inventory() {
        let peers = SyncPeers::new();
        let relay = Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false))));
        register_relay(&peers, 1, relay);

        let remembered = tx_inv(0x01);
        peers.mark_known_inventory(1, remembered);

        // One more than the cache holds, every hash distinct, so
        // marking them would evict `remembered` rather than merely
        // refresh a handful of repeated keys.
        let msg = MsgInv {
            inv_list: (0..=dcroxide_peer::MAX_KNOWN_INVENTORY)
                .map(|i| {
                    let mut hash = [0u8; 32];
                    hash[..4].copy_from_slice(&i.to_le_bytes());
                    InvVect {
                        inv_type: InvType::FILTERED_BLOCK,
                        hash: Hash(hash),
                    }
                })
                .collect(),
        };
        peers.mark_known_inventory_batch(1, announcement_known_inventory(&msg));

        assert!(
            peers.is_known_inventory(1, &remembered),
            "a type dcrd ignores must not evict a transaction dcrd would remember"
        );
        assert!(
            !peers.is_known_inventory(1, &msg.inv_list[0]),
            "a filtered-block vector must never enter the set at all"
        );
    }

    /// The batch records every vector, and tolerates an unregistered
    /// peer exactly as the single-vector sibling does.
    #[test]
    fn mark_known_inventory_batch_records_every_vector() {
        let peers = SyncPeers::new();
        let relay = Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false))));
        register_relay(&peers, 1, relay);

        let invs = [tx_inv(0xa1), tx_inv(0xa2), tx_inv(0xa3)];
        peers.mark_known_inventory_batch(1, invs);
        for iv in &invs {
            assert!(peers.is_known_inventory(1, iv), "every vector is recorded");
        }

        // An unregistered peer is a silent no-op, as `mark_known_inventory`
        // and `queue_inventory` already are.
        peers.mark_known_inventory_batch(9, [tx_inv(0xb1)]);
        assert!(
            !peers.is_known_inventory(9, &tx_inv(0xb1)),
            "an unregistered peer records nothing"
        );
    }

    /// Neither lock is held between two puts.
    ///
    /// This is dcrd's shape: `AddKnownInventory` takes the LRU's own
    /// mutex and releases it per item (`peer/peer.go:578` into
    /// `container/lru/map.go:284-286`), and there is no registry on
    /// that path at all.  Holding either lock across a remote-sized
    /// batch would stall the relay fan-out, which takes the map lock
    /// and then blocks on each peer's relay lock in turn.
    ///
    /// Probed from the iterator rather than from a second thread, so
    /// there is no start-order race and no timeout.  `try_lock` on a
    /// `std::sync::Mutex` already held by this thread returns
    /// `WouldBlock` rather than deadlocking, which is what makes the
    /// probe safe.
    #[test]
    fn mark_known_inventory_batch_holds_no_lock_between_puts() {
        struct Probe<'a> {
            peers: &'a SyncPeers,
            relay: Arc<Mutex<RelayPeerState>>,
            left: Vec<InvVect>,
            free: Vec<bool>,
        }
        impl Iterator for Probe<'_> {
            type Item = InvVect;
            fn next(&mut self) -> Option<InvVect> {
                let iv = self.left.pop()?;
                let registry_free = self.peers.inner.try_lock().is_ok();
                let relay_free = self.relay.try_lock().is_ok();
                self.free.push(registry_free && relay_free);
                Some(iv)
            }
        }

        let peers = SyncPeers::new();
        let relay = Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false))));
        register_relay(&peers, 1, Arc::clone(&relay));

        let mut probe = Probe {
            peers: &peers,
            relay: Arc::clone(&relay),
            left: vec![tx_inv(0xc1), tx_inv(0xc2), tx_inv(0xc3)],
            free: Vec::new(),
        };
        peers.mark_known_inventory_batch(1, &mut probe);

        assert_eq!(probe.free.len(), 3, "every vector was drawn from the probe");
        assert!(
            probe.free.iter().all(|free| *free),
            "neither the registry nor the relay lock may be held between \
             puts, saw {:?}",
            probe.free
        );
    }

    fn tx_relay_msg(inv: &InvVect) -> crate::server::RelayInvFacts {
        crate::server::RelayInvFacts {
            inv_type: inv.inv_type,
            inv_hash: inv.hash,
            req_services: dcroxide_wire::ServiceFlag(0),
            immediate: false,
            data_is_block_header: false,
            data_is_tx: true,
        }
    }

    /// The fan-out relays a transaction announcement to relay-enabled
    /// peers only, on each peer's next trickle, dedups repeats through
    /// the known-inventory set, and never echoes inventory a peer
    /// already knows.
    #[test]
    fn relays_tx_inventory_with_dedup_and_relay_preference() {
        let peers = SyncPeers::new();
        let (queue_a, rx_a) = crate::peerloop::OutboundQueue::channel();
        let (queue_b, rx_b) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            1,
            queue_a,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        peers.register(
            2,
            queue_b,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(true)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );

        // Relay reaches the relay-enabled peer only, and reports the
        // transaction as advertised because that peer cleared the gate.
        let inv = tx_inv(0x01);
        assert!(
            peers.relay_inventory(&tx_relay_msg(&inv)),
            "a relay-enabled peer marks the tx advertised"
        );
        assert!(
            rx_a.try_recv().is_err(),
            "the inv waits for the peer's next trickle"
        );
        peers.fire_trickles();
        match rx_a.try_recv().expect("peer 1 receives the inv") {
            Message::Inv(msg) => assert_eq!(msg.inv_list, vec![inv]),
            other => panic!("expected inv, got {other:?}"),
        }
        assert!(rx_b.try_recv().is_err(), "relay-disabled peer gets nothing");

        // Repeats dedup through the known-inventory set but still count
        // as advertised — dcrd's per-peer Put fires before the dedup.
        assert!(
            peers.relay_inventory(&tx_relay_msg(&inv)),
            "the tx is still advertised even when the queue dedups it"
        );
        peers.fire_trickles();
        assert!(rx_a.try_recv().is_err(), "repeat announcements dedup");

        // Inventory the peer announced itself is never echoed back, yet
        // the peer still cleared the relay gate so it is advertised.
        let echoed = tx_inv(0x02);
        peers.mark_known_inventory(1, echoed);
        assert!(
            peers.relay_inventory(&tx_relay_msg(&echoed)),
            "a known inventory still counts as advertised"
        );
        peers.fire_trickles();
        assert!(rx_a.try_recv().is_err(), "announced inventory not echoed");
    }

    /// A transaction relay reports "not advertised" when no peer clears
    /// the relay gate, so the caller skips the recently-advertised cache
    /// exactly as dcrd's per-peer `recentlyAdvertisedTxns.Put` never
    /// fires (an empty registry, or every peer with relaying disabled).
    #[test]
    fn tx_relay_not_advertised_without_an_eligible_peer() {
        let peers = SyncPeers::new();
        let inv = tx_inv(0x03);
        assert!(
            !peers.relay_inventory(&tx_relay_msg(&inv)),
            "no peers means the tx is not advertised"
        );

        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            1,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(true)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        assert!(
            !peers.relay_inventory(&tx_relay_msg(&inv)),
            "a relay-disabled peer does not advertise the tx"
        );
    }

    /// `connected_peer_infos` snapshots each registered peer for
    /// `getpeerinfo`: the id is the registry key (which the server sets
    /// to the peer's own id), the nanosecond stat times fold to unix seconds,
    /// the byte counters pass through, the local address is carried, and
    /// tx-relay-disabled is read from the relay facts.
    #[test]
    fn connected_peer_infos_snapshots_registered_peers() {
        let peers = SyncPeers::new();
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();

        let handle = test_peer_handle();
        {
            let mut peer = handle.lock().expect("peer");
            peer.record_send(1000, 5_000_000_000);
            peer.record_recv(2000, 9_000_000_000);
        }

        // The shared abuse-control score the input thread would bump; a
        // persistent bump never decays, so the assertion below is
        // time-independent.
        let ban_score = Arc::new(Mutex::new(dcroxide_connmgr::DynamicBanScore::default()));
        ban_score
            .lock()
            .expect("ban score")
            .increase_at(50, 0, now_unix());

        // Register under an id other than the snapshot's (this peer
        // never read a version message, so its own id is zero) to prove
        // the reported id is the registry key.
        peers.register(
            42,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(true)))),
            handle,
            Some("127.0.0.1:9108".to_string()),
            false,
            None,
            None,
            Some(Arc::clone(&ban_score)),
        );

        let infos = peers.connected_peer_infos();
        assert_eq!(infos.len(), 1);
        let info = &infos[0];
        assert_eq!(info.id, 42, "id is the registry key, not the snapshot's 0");
        assert_eq!(info.local_addr.as_deref(), Some("127.0.0.1:9108"));
        assert!(info.tx_relay_disabled, "read from the relay facts");
        assert_eq!(info.bytes_sent, 1000);
        assert_eq!(info.bytes_recv, 2000);
        assert_eq!(info.last_send_unix, 5, "5e9 nanoseconds folds to 5 seconds");
        assert_eq!(info.last_recv_unix, 9);
        assert!(info.inbound, "a new_inbound peer");
        assert!(info.connected);
        assert_eq!(
            info.ban_score, 50,
            "the live score off the shared abuse-control state"
        );
        // `version` is the numeric advertised protocol version (0 here,
        // never negotiated), and `user_agent` is the version string — the
        // two are not swapped.  A fresh peer's negotiated protocol version
        // defaults nonzero, so a zero here proves the advertised field is
        // the source.
        assert_eq!(info.version, 0, "the advertised protocol version");
        assert_eq!(info.user_agent, "", "the user-agent string");
    }

    /// A deregistered peer vanishes from `getpeerinfo`: the disconnect
    /// path removes the whole registry entry, dropping its `Arc<Peer>` so
    /// it is neither reported nor kept alive.
    #[test]
    fn deregister_removes_the_peer_from_connected_peer_infos() {
        let peers = SyncPeers::new();
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            9,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        assert_eq!(
            peers.connected_peer_infos().len(),
            1,
            "the peer is reported"
        );

        peers.deregister(9);
        assert!(
            peers.connected_peer_infos().is_empty(),
            "a departed peer vanishes from getpeerinfo"
        );
    }

    /// `getpeerinfo`'s `currentheight` follows the heights the sync
    /// manager learns from the peer's announcements, while
    /// `startingheight` keeps the version message's.  dcrd's netsync
    /// raises the one `lastBlock` field `StatsSnapshot` reads; before
    /// the manager's rises reached the daemon, `currentheight` stayed
    /// at `startingheight` for the life of every connection.
    #[test]
    fn getpeerinfo_currentheight_follows_the_sync_manager() {
        let peers = SyncPeers::new();
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            7,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        let heights = |peers: &SyncPeers| {
            let infos = peers.connected_peer_infos();
            (infos[0].starting_height, infos[0].last_block)
        };
        assert_eq!(heights(&peers), (0, 0), "the version message's height");

        peers.execute(vec![Action::UpdateLastBlockHeight {
            peer: 7,
            height: 10,
        }]);
        assert_eq!(
            heights(&peers),
            (0, 10),
            "currentheight rises with the manager; startingheight does not"
        );

        // dcrd's `UpdateLastBlockHeight` ignores a lower height, and an
        // action for a departed peer is dropped.
        peers.execute(vec![
            Action::UpdateLastBlockHeight { peer: 7, height: 4 },
            Action::UpdateLastBlockHeight {
                peer: 8,
                height: 99,
            },
        ]);
        assert_eq!(heights(&peers), (0, 10));
    }

    use std::io::Read as _;
    use std::net::TcpListener;

    // Register `id` over a loopback connection, returning the client
    // end, the remote address and the registered handle's flag, so a
    // test can watch the teardown from outside the registry.
    fn register_watched(
        peers: &SyncPeers,
        listener: &TcpListener,
        id: i32,
        permanent: bool,
    ) -> (TcpStream, String, crate::transport::Cancel) {
        let bound = listener.local_addr().expect("addr");
        let client = TcpStream::connect(bound).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let remote = server.peer_addr().expect("peer addr").to_string();
        let conn = crate::transport::Teardown::new(server);
        let flag = conn.cancel();
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            id,
            queue,
            Some(conn),
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            permanent,
            None,
            Some(remote.clone()),
            None,
        );
        (client, remote, flag)
    }

    /// Every server-side disconnect ends the connection through its
    /// teardown handle, raising the flag the reader polls as well as
    /// shutting the socket.
    ///
    /// Written as a flag assertion rather than a latency one on
    /// purpose: on Linux `shutdown` already cuts the read, so a
    /// latency test would have passed before the fix. What it cannot
    /// pin is the Windows behaviour the flag exists for.
    #[test]
    fn every_server_disconnect_path_ends_the_connection_through_its_teardown() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let peers = SyncPeers::new();

        let (c1, _a1, f1) = register_watched(&peers, &listener, 1, false);
        let (c2, a2, f2) = register_watched(&peers, &listener, 2, false);
        let (c3, _a3, f3) = register_watched(&peers, &listener, 3, true);
        let (c4, _a4, f4) = register_watched(&peers, &listener, 4, false);
        // A bystander, never targeted: proves each raise is aimed
        // rather than a registry-wide sweep.
        let (c5, _a5, f5) = register_watched(&peers, &listener, 5, false);

        for (n, f) in [(1, &f1), (2, &f2), (3, &f3), (4, &f4), (5, &f5)] {
            assert!(!f.is_cancelled(), "peer {n} starts undisturbed");
        }

        assert!(peers.disconnect_by_id(1), "peer 1 is disconnectable");
        assert!(peers.disconnect_by_addr(&a2), "peer 2 matches by address");
        assert!(
            peers.remove_persistent_by_id(3).is_some(),
            "peer 3 is a persistent peer"
        );
        peers.execute(vec![Action::Disconnect { peer: 4 }]);

        for (n, f, c) in [(1, &f1, &c1), (2, &f2, &c2), (3, &f3, &c3), (4, &f4, &c4)] {
            assert!(f.is_cancelled(), "peer {n}'s flag must be raised");
            let mut buf = [0u8; 1];
            assert_eq!(
                (&*c).read(&mut buf).expect("read"),
                0,
                "peer {n} must still get its FIN: the shutdown is additive"
            );
        }
        assert!(!f5.is_cancelled(), "an untargeted peer must be left alone");
        drop(c5);
    }

    /// `getaddednodeinfo` lists only the permanent peers, and `node
    /// disconnect` shuts the non-permanent peer's socket, deletes it
    /// synchronously (so a repeat is "not found"), and treats a permanent
    /// peer as "not found" so the handler emits its "use remove" hint.
    #[test]
    fn persistent_peers_and_disconnect_seams() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        // Register `id` (permanent per `permanent`) over a fresh loopback
        // connection, returning the client end and the remote address.
        fn register_conn(
            peers: &SyncPeers,
            listener: &TcpListener,
            id: i32,
            permanent: bool,
        ) -> (TcpStream, String) {
            let bound = listener.local_addr().expect("addr");
            let client = TcpStream::connect(bound).expect("connect");
            let (server, _) = listener.accept().expect("accept");
            let remote = server.peer_addr().expect("peer addr").to_string();
            let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
            peers.register(
                id,
                queue,
                Some(crate::transport::Teardown::new(server)),
                Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
                test_peer_handle(),
                None,
                permanent,
                None,
                Some(remote.clone()),
                None,
            );
            // A read timeout so a broken shutdown fails the EOF check
            // instead of hanging the test forever.
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            (client, remote)
        }

        let peers = SyncPeers::new();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");

        // A permanent peer (id 1), a temporary peer for the by-id path
        // (id 2), and a temporary peer for the by-addr path (id 3).
        let (_perm_client, perm_remote) = register_conn(&peers, &listener, 1, true);
        let (mut temp_client, _temp_remote) = register_conn(&peers, &listener, 2, false);
        let (mut addr_client, addr_remote) = register_conn(&peers, &listener, 3, false);
        // A temporary peer whose socket clone failed (no socket handle).
        let (q4, _r4) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            4,
            q4,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );

        // getaddednodeinfo lists only the permanent peer, as a connected
        // outbound node.
        let persistent = peers.persistent_peers();
        assert_eq!(persistent.len(), 1, "only the permanent peer is listed");
        assert_eq!(persistent[0].addr, perm_remote);
        assert!(persistent[0].connected && !persistent[0].inbound);

        // node disconnect by id: permanent, unknown, and socketless peers
        // are "not found"; the temporary peer is disconnected.
        assert!(
            !peers.disconnect_by_id(1),
            "a permanent peer is not disconnectable by id"
        );
        assert!(!peers.disconnect_by_id(99), "an unknown id is not found");
        assert!(
            !peers.disconnect_by_id(4),
            "a peer without a socket handle cannot be disconnected"
        );
        assert!(
            peers.disconnect_by_id(2),
            "a temporary peer is disconnected"
        );
        // The delete is synchronous, so a repeat is "not found" (dcrd's
        // second `node disconnect` behaviour).
        assert!(
            !peers.disconnect_by_id(2),
            "the disconnected peer was removed synchronously"
        );
        // Its socket was shut, so the client end reads EOF.
        let mut buf = [0u8; 1];
        assert_eq!(
            temp_client.read(&mut buf).expect("read the shut socket"),
            0,
            "the by-id disconnected socket is shut"
        );

        // node disconnect by address: the temporary peer matches (and its
        // socket is shut), a repeat is not found, the permanent peer's
        // address is skipped, and an unknown address is not found.
        assert!(peers.disconnect_by_addr(&addr_remote), "temp addr matches");
        assert!(
            !peers.disconnect_by_addr(&addr_remote),
            "the by-addr disconnected peer was removed synchronously"
        );
        assert_eq!(
            addr_client.read(&mut buf).expect("read the shut socket"),
            0,
            "the by-addr disconnected socket is shut"
        );
        assert!(
            !peers.disconnect_by_addr(&perm_remote),
            "the permanent peer's address is skipped"
        );
        assert!(
            !peers.disconnect_by_addr("203.0.113.9:9108"),
            "an unknown address is not found"
        );
    }

    /// `node remove` scans the persistent peers only (dcrd's
    /// `removeNode`): a permanent peer is removed — socket shut, entry
    /// deleted, connection-request id handed back for the connmgr
    /// remove — while temporary and unknown peers are "not found".  A
    /// permanent peer without a socket handle is still removable, by id
    /// or by its registered address (dcrd's `removeNode` has no socket
    /// precondition).
    #[test]
    fn remove_persistent_seams() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        // Register `id` over a fresh loopback connection with the given
        // permanence and connection-request id.
        fn register_conn(
            peers: &SyncPeers,
            listener: &TcpListener,
            id: i32,
            permanent: bool,
            conn_req_id: Option<u64>,
        ) -> (TcpStream, String) {
            let bound = listener.local_addr().expect("addr");
            let client = TcpStream::connect(bound).expect("connect");
            let (server, _) = listener.accept().expect("accept");
            let remote = server.peer_addr().expect("peer addr").to_string();
            let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
            peers.register(
                id,
                queue,
                Some(crate::transport::Teardown::new(server)),
                Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
                test_peer_handle(),
                None,
                permanent,
                conn_req_id,
                Some(remote.clone()),
                None,
            );
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            (client, remote)
        }

        let peers = SyncPeers::new();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");

        let (mut perm_client, _) = register_conn(&peers, &listener, 1, true, Some(7));
        let (_temp_client, temp_remote) = register_conn(&peers, &listener, 2, false, None);
        let (_addr_client, addr_remote) = register_conn(&peers, &listener, 3, true, Some(9));
        // A permanent peer whose socket clone failed (no socket handle).
        let (q4, _r4) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            4,
            q4,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            true,
            Some(11),
            // The remote address is known from the dial even when the
            // socket clone failed, so the by-addr control still matches.
            Some("203.0.113.7:9108".to_string()),
            None,
        );

        // Temporary and unknown peers are not removable.
        assert_eq!(peers.remove_persistent_by_id(2), None, "temporary");
        assert_eq!(peers.remove_persistent_by_id(99), None, "unknown");
        assert_eq!(
            peers.remove_persistent_by_addr(&temp_remote),
            None,
            "a temporary peer's address never matches"
        );
        // A permanent peer without a socket handle is still removable —
        // dcrd's removeNode has no socket precondition, and the entry
        // deletion plus redial stop matter even when the connection can
        // only wind down on its own.  Its registered dial address keys
        // the by-addr form despite the missing socket.
        assert_eq!(
            peers.remove_persistent_by_addr("203.0.113.7:9108"),
            Some(Some(11)),
            "socketless by addr"
        );
        assert_eq!(
            peers.remove_persistent_by_id(4),
            None,
            "the socketless peer was already removed by address"
        );

        // Removing the permanent peer by id shuts its socket, deletes
        // the entry synchronously, and returns its request id.
        assert_eq!(peers.remove_persistent_by_id(1), Some(Some(7)));
        assert_eq!(
            peers.remove_persistent_by_id(1),
            None,
            "the removed peer was deleted synchronously"
        );
        let mut buf = [0u8; 1];
        assert_eq!(
            perm_client.read(&mut buf).expect("read the shut socket"),
            0,
            "the removed peer's socket is shut"
        );

        // The by-address form matches the other permanent peer.
        assert_eq!(peers.remove_persistent_by_addr(&addr_remote), Some(Some(9)));
        assert_eq!(peers.remove_persistent_by_addr(&addr_remote), None);
    }

    fn full_node_facts() -> crate::server::RelayPeerFacts {
        crate::server::RelayPeerFacts {
            connected: true,
            services: dcroxide_wire::ServiceFlag::NODE_NETWORK,
            wants_headers: false,
            disable_relay_tx: false,
            protocol_version: dcroxide_wire::PROTOCOL_VERSION,
        }
    }

    fn announce_header() -> dcroxide_wire::BlockHeader {
        dcroxide_wire::BlockHeader {
            version: 1,
            prev_block: Hash([0x11; 32]),
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 0,
            final_state: [0u8; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: 0,
            sbits: 0,
            height: 5,
            size: 0,
            timestamp: 0,
            nonce: 0,
            extra_data: [0u8; 32],
            stake_version: 0,
        }
    }

    /// Block announcements honor the required services, the headers
    /// preference, the per-peer announced-block toggle across the
    /// checked and accepted passes, and the known-inventory dedup
    /// (dcrd's `handleRelayPeerInvMsg` block branch).
    #[test]
    fn announces_blocks_with_headers_preference_and_dedup() {
        let peers = SyncPeers::new();
        let (queue_inv, rx_inv) = crate::peerloop::OutboundQueue::channel();
        let (queue_hdr, rx_hdr) = crate::peerloop::OutboundQueue::channel();
        let (queue_lite, rx_lite) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            1,
            queue_inv,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(full_node_facts()))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        peers.register(
            2,
            queue_hdr,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(full_node_facts()))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        peers.register(
            3,
            queue_lite,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        peers.set_wants_headers(2);

        let header = announce_header();
        let block_hash = header.block_hash();
        let inv = InvVect {
            inv_type: dcroxide_wire::InvType::BLOCK,
            hash: block_hash,
        };

        // The checked pass reaches full nodes only: the inv peer gets
        // the immediate inventory, the headers peer the header itself.
        peers.relay_block_announcement(&header, dcroxide_wire::ServiceFlag::NODE_NETWORK);
        match rx_inv.try_recv().expect("full node receives the inv") {
            Message::Inv(msg) => assert_eq!(msg.inv_list, vec![inv]),
            other => panic!("expected inv, got {other:?}"),
        }
        match rx_hdr.try_recv().expect("headers peer receives headers") {
            Message::Headers(msg) => assert_eq!(msg.headers, vec![header]),
            other => panic!("expected headers, got {other:?}"),
        }
        assert!(
            rx_lite.try_recv().is_err(),
            "peer without the required services skipped"
        );

        // The accepted pass reaches everyone; the already-announced
        // peers dedup through the announced-block toggle.
        peers.relay_block_announcement(&header, dcroxide_wire::ServiceFlag(0));
        assert!(rx_inv.try_recv().is_err(), "announced toggle suppresses");
        assert!(rx_hdr.try_recv().is_err(), "announced toggle suppresses");
        match rx_lite.try_recv().expect("light peer now receives the inv") {
            Message::Inv(msg) => assert_eq!(msg.inv_list, vec![inv]),
            other => panic!("expected inv, got {other:?}"),
        }

        // A third announcement of the same block toggles the marker
        // back on: the inv peers dedup through known inventory while
        // the headers path, which never records inventory, sends the
        // headers again (dcrd's toggle semantics kept bug for bug).
        peers.relay_block_announcement(&header, dcroxide_wire::ServiceFlag(0));
        assert!(rx_inv.try_recv().is_err(), "known inventory dedups");
        match rx_hdr.try_recv().expect("headers peer receives again") {
            Message::Headers(msg) => assert_eq!(msg.headers, vec![header]),
            other => panic!("expected headers, got {other:?}"),
        }
        assert!(rx_lite.try_recv().is_err(), "announced toggle suppresses");
    }

    /// Fill a peer's outbound queue to its cap, the way a peer that has
    /// stopped reading its socket does.
    fn fill_queue(queue: &crate::peerloop::OutboundQueue) {
        for i in 0..crate::peerloop::MAX_OUTBOUND_QUEUE_DEPTH {
            queue
                .queue_message(Message::GetAddr)
                .unwrap_or_else(|e| panic!("filler {i} within the cap must be accepted: {e}"));
        }
        assert!(
            matches!(
                queue.queue_message(Message::GetAddr),
                Err(crate::peerloop::QueueError::Full)
            ),
            "the queue must refuse the message past its cap"
        );
    }

    /// An unregistered handler's mempool reply is split into dcrd's
    /// trickle batches of at most `maxInvTrickleSize` (1000) vectors, in
    /// pool order: 2,500 transactions are three inv messages of 1000,
    /// 1000 and 500, where the wire limit would have sent one of 2,500.
    #[test]
    fn mem_pool_replies_batch_at_the_trickle_size() {
        let invs: Vec<InvVect> = (0..2500u32)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..4].copy_from_slice(&i.to_le_bytes());
                InvVect {
                    inv_type: InvType::TX,
                    hash: Hash(hash),
                }
            })
            .collect();
        let batches: Vec<&[InvVect]> = mem_pool_inv_batches(&invs).collect();
        assert_eq!(
            batches.iter().map(|b| b.len()).collect::<Vec<_>>(),
            vec![1000, 1000, 500]
        );
        assert_eq!(batches.concat(), invs, "every vector, once, in order");
        assert_eq!(
            mem_pool_inv_batches(&[]).count(),
            0,
            "an empty pool sends nothing"
        );
    }

    /// Register one relaying peer and return the receiving end of its
    /// outbound queue.
    fn register_trickle_peer(peers: &SyncPeers, id: i32) -> crate::peerloop::OutboundReceiver {
        let (queue, rx) = crate::peerloop::OutboundQueue::channel();
        peers.register(
            id,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        rx
    }

    /// The inv messages waiting in a peer's outbound queue, in order.
    fn queued_invs(rx: &crate::peerloop::OutboundReceiver) -> Vec<Vec<InvVect>> {
        let mut invs = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Message::Inv(inv) => invs.push(inv.inv_list),
                other => panic!("expected inv, got {other:?}"),
            }
        }
        invs
    }

    /// `n` distinct transaction vectors, numbered from zero.
    fn numbered_tx_invs(n: u32) -> Vec<InvVect> {
        (0..n)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..4].copy_from_slice(&i.to_le_bytes());
                InvVect {
                    inv_type: InvType::TX,
                    hash: Hash(hash),
                }
            })
            .collect()
    }

    /// A block header for the announcement tests.
    fn trickle_test_header() -> dcroxide_wire::BlockHeader {
        dcroxide_wire::BlockHeader {
            version: 1,
            prev_block: Hash([0; 32]),
            merkle_root: Hash([1; 32]),
            stake_root: Hash([2; 32]),
            vote_bits: 0,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: 0,
            sbits: 0,
            height: 1,
            size: 0,
            timestamp: 0,
            nonce: 0,
            extra_data: [0; 32],
            stake_version: 0,
        }
    }

    /// A registered peer's trickle queue, as it stands.
    fn trickle_queue(peers: &SyncPeers, id: i32) -> Vec<InvVect> {
        let registry = peers.inner.lock().expect("registry");
        let relay = registry[&id].relay.lock().expect("relay");
        relay.inv_send_queue.clone()
    }

    /// When a registered peer's trickle timer next fires.
    fn next_trickle(peers: &SyncPeers, id: i32) -> Option<Instant> {
        let registry = peers.inner.lock().expect("registry");
        let relay = registry[&id].relay.lock().expect("relay");
        relay.next_trickle
    }

    /// Queued inventory waits for the peer's trickle timer, which the
    /// trickle thread arms on its first pass over the peer and which
    /// fires no earlier than its deadline (dcrd's `trickleTimer`).  The
    /// firing sends the queue in inv messages of at most
    /// `maxInvTrickleSize` vectors, in the order they were queued, marks
    /// each vector known, and re-arms the timer with a fresh period
    /// whether or not anything was queued.
    #[test]
    fn trickled_inventory_waits_for_the_timer_and_goes_out_in_batches() {
        let peers = SyncPeers::new();
        let rx = register_trickle_peer(&peers, 1);
        let ms = Duration::from_millis;
        let t0 = Instant::now();

        let invs = numbered_tx_invs(2500);
        peers.queue_inventory(1, invs.clone());
        assert_eq!(
            peers.trickle_tick(t0, &mut || ms(100)),
            Some(t0 + ms(100)),
            "the first pass arms the timer"
        );
        assert!(queued_invs(&rx).is_empty(), "arming sends nothing");
        assert_eq!(
            peers.trickle_tick(t0 + ms(99), &mut || ms(300)),
            Some(t0 + ms(100)),
            "a pass before the deadline leaves the timer alone"
        );
        assert!(queued_invs(&rx).is_empty(), "nothing goes out early");

        assert_eq!(
            peers.trickle_tick(t0 + ms(100), &mut || ms(300)),
            Some(t0 + ms(400)),
            "the firing re-arms the timer with a fresh period"
        );
        let sent = queued_invs(&rx);
        assert_eq!(
            sent.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1000, 1000, 500]
        );
        assert_eq!(sent.concat(), invs, "every vector, once, in order");
        // Each sent vector is marked known; the set keeps the most recent
        // `MAX_KNOWN_INVENTORY` (1000), as dcrd's does.
        assert!(
            invs[1500..]
                .iter()
                .all(|inv| peers.is_known_inventory(1, inv)),
            "the sent vectors are marked known"
        );

        // An empty queue still re-arms the timer when it fires.
        assert_eq!(
            peers.trickle_tick(t0 + ms(400), &mut || ms(200)),
            Some(t0 + ms(600))
        );
        assert!(queued_invs(&rx).is_empty());
        assert_eq!(
            SyncPeers::new().trickle_tick(t0, &mut || ms(100)),
            None,
            "no peer, no deadline"
        );
    }

    /// The firing skips what the peer came to know while the vector
    /// waited (dcrd checks the known set again before sending), and a
    /// vector queued twice goes out once.  What the peer already knew
    /// is not queued at all.
    #[test]
    fn the_trickle_skips_inventory_the_peer_came_to_know() {
        let peers = SyncPeers::new();
        let rx = register_trickle_peer(&peers, 1);
        let (a, b, c, d) = (tx_inv(0x31), tx_inv(0x32), tx_inv(0x33), tx_inv(0x34));
        peers.mark_known_inventory(1, d);
        peers.queue_inventory(1, vec![a, b, a, d]);
        assert_eq!(trickle_queue(&peers, 1), vec![a, b, a], "d is never queued");
        assert!(peers.relay_inventory(&tx_relay_msg(&c)));
        assert!(peers.relay_inventory(&tx_relay_msg(&d)));
        assert_eq!(
            trickle_queue(&peers, 1),
            vec![a, b, a, c],
            "a relay of known inventory is not queued either"
        );
        // The peer announces `b` to us before our trickle fires.
        peers.mark_known_inventory(1, b);
        peers.fire_trickles();
        assert_eq!(queued_invs(&rx), vec![vec![a, c]]);
    }

    /// A batch the full outbound queue refuses ends the firing and is
    /// dropped unmarked, with the rest of the trickle queue: nothing is
    /// recorded as known that the peer was never sent, so a later relay
    /// still announces it.
    #[test]
    fn a_refused_trickle_batch_is_dropped_unmarked() {
        let peers = SyncPeers::new();
        let (queue, rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        peers.register(
            1,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        let invs = numbered_tx_invs(1500);
        peers.queue_inventory(1, invs.clone());
        peers.fire_trickles();
        assert!(
            invs.iter().all(|inv| !peers.is_known_inventory(1, inv)),
            "no refused vector may be recorded as known"
        );
        for _ in 0..crate::peerloop::MAX_OUTBOUND_QUEUE_DEPTH {
            assert_eq!(rx.try_recv().expect("filler"), Message::GetAddr);
        }
        peers.fire_trickles();
        assert!(
            queued_invs(&rx).is_empty(),
            "the refused firing dropped the rest of the queue"
        );
        peers.queue_inventory(1, invs[..1].to_vec());
        peers.fire_trickles();
        assert_eq!(queued_invs(&rx), vec![invs[..1].to_vec()]);
    }

    /// Block announcements are immediate (dcrd `RelayBlockAnnouncement`
    /// relays with `immediate` set): they bypass the trickle queue and
    /// are queued at once as their own message.
    #[test]
    fn block_announcements_skip_the_trickle() {
        let peers = SyncPeers::new();
        let rx = register_trickle_peer(&peers, 1);
        let header = trickle_test_header();
        peers.relay_block_announcement(&header, dcroxide_wire::ServiceFlag(0));
        assert_eq!(
            queued_invs(&rx),
            vec![vec![InvVect {
                inv_type: InvType::BLOCK,
                hash: header.block_hash(),
            }]]
        );
    }

    /// A registered peer's mempool reply waits for its trickle and drops
    /// what the peer knows, as dcrd's `OnMemPool` queues each transaction
    /// through `QueueInventory`; nothing goes straight to the handler's
    /// queue.  A handler that never registered gets the batches at once.
    #[test]
    fn mem_pool_replies_take_a_registered_peers_trickle() {
        let peers = SyncPeers::new();
        let rx = register_trickle_peer(&peers, 1);
        let (handler_queue, handler_rx) = crate::peerloop::OutboundQueue::channel();
        let (a, b) = (tx_inv(0x51), tx_inv(0x52));
        peers.mark_known_inventory(1, b);
        reply_mem_pool(&peers, Some(1), vec![a, b], &handler_queue);
        assert!(
            queued_invs(&rx).is_empty(),
            "the reply waits for the trickle"
        );
        assert!(handler_rx.try_recv().is_err(), "nothing is sent at once");
        peers.fire_trickles();
        assert_eq!(queued_invs(&rx), vec![vec![a]]);

        reply_mem_pool(&peers, None, numbered_tx_invs(1500), &handler_queue);
        assert_eq!(
            queued_invs(&handler_rx)
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            vec![1000, 500]
        );
    }

    /// An immediate block announcement the full queue refuses is not
    /// recorded as known, and its announced-block marker is put back, so
    /// the second announcement pass delivers it once the peer drains.
    /// dcrd marks the block and queues it in one step for any peer still
    /// connected (`QueueInventoryImmediate`), so marking first here would
    /// keep the block from the peer for good.
    #[test]
    fn a_refused_block_announcement_is_announced_again() {
        let peers = SyncPeers::new();
        let (queue, rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        peers.register(
            1,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );
        let header = trickle_test_header();
        let inv = InvVect {
            inv_type: InvType::BLOCK,
            hash: header.block_hash(),
        };
        peers.relay_block_announcement(&header, dcroxide_wire::ServiceFlag(0));
        assert!(
            !peers.is_known_inventory(1, &inv),
            "a refused announcement must not be recorded as known"
        );
        for _ in 0..crate::peerloop::MAX_OUTBOUND_QUEUE_DEPTH {
            assert_eq!(rx.try_recv().expect("filler"), Message::GetAddr);
        }
        peers.relay_block_announcement(&header, dcroxide_wire::ServiceFlag(0));
        assert_eq!(queued_invs(&rx), vec![vec![inv]]);
        assert!(peers.is_known_inventory(1, &inv));
    }

    /// A trickle period is a uniform draw from dcrd's 100 ms up to 500 ms
    /// (`peer/peer.go:1628-1631`).
    #[test]
    fn trickle_periods_fall_in_dcrds_window() {
        let ms = Duration::from_millis;
        let draws: Vec<Duration> = (0..4096).map(|_| trickle_timeout()).collect();
        assert!(
            draws.iter().all(|d| (ms(100)..ms(500)).contains(d)),
            "every period lies in [100 ms, 500 ms)"
        );
        assert!(draws.iter().any(|d| *d < ms(300)));
        assert!(draws.iter().any(|d| *d >= ms(300)));
    }

    /// A pass returns the earliest deadline over every registered peer,
    /// and fires only the peers that are due.
    #[test]
    fn a_trickle_pass_fires_only_due_peers_and_returns_the_earliest_deadline() {
        let peers = SyncPeers::new();
        let rx1 = register_trickle_peer(&peers, 1);
        let rx2 = register_trickle_peer(&peers, 2);
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut periods = [ms(100), ms(300)].into_iter();
        assert_eq!(
            peers.trickle_tick(t0, &mut || periods.next().expect("one period each")),
            Some(t0 + ms(100))
        );
        let (early, late) = if next_trickle(&peers, 1) == Some(t0 + ms(100)) {
            (&rx1, &rx2)
        } else {
            (&rx2, &rx1)
        };
        peers.queue_inventory(1, vec![tx_inv(0x61)]);
        peers.queue_inventory(2, vec![tx_inv(0x62)]);
        assert_eq!(
            peers.trickle_tick(t0 + ms(100), &mut || ms(400)),
            Some(t0 + ms(300)),
            "the late peer's deadline is now the earliest"
        );
        assert_eq!(queued_invs(early).len(), 1, "the due peer fires");
        assert!(queued_invs(late).is_empty(), "the other waits");
    }

    /// The trickle thread sends a relayed inventory no sooner than the
    /// shortest trickle period after it starts, and stops when shut down
    /// (the ten-second wait only guards against a hang).
    #[test]
    fn the_trickle_thread_sends_relayed_inventory_and_stops() {
        let peers = SyncPeers::new();
        let rx = register_trickle_peer(&peers, 1);
        let started = Instant::now();
        let trickler = start_inv_trickler(peers.clone());
        let inv = tx_inv(0x41);
        assert!(peers.relay_inventory(&tx_relay_msg(&inv)));
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Message::Inv(msg)) => assert_eq!(msg.inv_list, vec![inv]),
            other => panic!("expected the trickled inv, got {other:?}"),
        }
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "the inv must wait at least the shortest trickle period"
        );
        trickler.shutdown();
    }

    /// An announcement that could not be queued must not leave the peer
    /// marked as knowing the inventory: the item would then never be
    /// announced again, so the peer would never learn about a
    /// transaction or block that the rest of the network has.  Once the
    /// peer drains its queue the retry gets through, which is only
    /// possible because the dropped attempt left the known-inventory set
    /// alone.
    #[test]
    fn a_dropped_announcement_is_not_recorded_as_known() {
        let peers = SyncPeers::new();
        let (queue, rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        peers.register(
            1,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );

        // The relay gate still clears (a connected, relaying peer), so
        // the transaction counts as advertised, but the announcement
        // itself could not be queued.
        let inv = tx_inv(0x11);
        assert!(
            peers.relay_inventory(&tx_relay_msg(&inv)),
            "the peer clears the relay gate"
        );
        peers.fire_trickles();
        assert!(
            !peers.is_known_inventory(1, &inv),
            "an announcement that was never sent must not be recorded as known"
        );

        // The peer starts reading again.
        for i in 0..crate::peerloop::MAX_OUTBOUND_QUEUE_DEPTH {
            match rx.try_recv() {
                Ok(Message::GetAddr) => {}
                other => panic!("expected filler {i}, got {other:?}"),
            }
        }

        // The retry reaches it, and only now is the item recorded.
        assert!(peers.relay_inventory(&tx_relay_msg(&inv)));
        peers.fire_trickles();
        match rx
            .try_recv()
            .expect("the retried announcement is delivered")
        {
            Message::Inv(msg) => assert_eq!(msg.inv_list, vec![inv]),
            other => panic!("expected inv, got {other:?}"),
        }
        assert!(
            peers.is_known_inventory(1, &inv),
            "a delivered announcement is recorded as known"
        );
    }

    /// A sync request refused by a full queue is dropped, and the peer
    /// is left connected.
    ///
    /// Disconnecting here looked like the recovery path, but it severs
    /// honest peers. Post-sync, relay queues inv messages for every peer
    /// on each trickle, so a peer on a slow link fills the queue while we are
    /// pushing it a block it asked for, and the next sync request would
    /// kill it.
    ///
    /// The refused request is handed back to the sync manager instead
    /// (see `a_refused_sync_request_is_handed_back_for_the_manager`), and
    /// a socket that never drains is ended by the output loop's absolute
    /// per-message write deadline.
    #[test]
    fn a_full_queue_drops_the_sync_request_without_disconnecting_the_peer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback socket");
        let addr = listener.local_addr().expect("the bound address");
        let ours = TcpStream::connect(addr).expect("connect to the loopback listener");
        let (mut theirs, _) = listener.accept().expect("accept the loopback connection");
        // Short, because we are proving the absence of a disconnect: a
        // still-open socket has nothing to read, so this must time out.
        theirs
            .set_read_timeout(Some(std::time::Duration::from_millis(250)))
            .expect("bound the remote read");

        let peers = SyncPeers::new();
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        peers.register(
            7,
            queue,
            Some(crate::transport::Teardown::new(ours)),
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            Some(addr.to_string()),
            None,
        );

        peers.execute(vec![Action::QueueMessage {
            peer: 7,
            message: Message::GetHeaders(dcroxide_wire::MsgGetHeaders(
                dcroxide_wire::BlockLocator {
                    protocol_version: dcroxide_wire::PROTOCOL_VERSION,
                    block_locator_hashes: Vec::new(),
                    hash_stop: Hash::ZERO,
                },
            )),
        }]);

        // A clean `Ok(0)` is end of stream, i.e. our end was shut down.
        // Anything else — a timeout, or bytes — means still connected.
        let mut buf = [0u8; 1];
        let read = std::io::Read::read(&mut theirs, &mut buf);
        assert!(
            !matches!(read, Ok(0)),
            "a sync request refused by a full queue must not disconnect an \
             otherwise healthy peer, but the remote saw end of stream"
        );
    }

    /// The getdata and getheaders requests a full queue refuses come back
    /// out of `execute` with the peer they were meant for, so the manager
    /// can release what it recorded as sent; other refused messages do
    /// not, since the manager records nothing for them.
    ///
    /// Before this, a refused getdata left its blocks, transactions or
    /// mix messages recorded against a peer that was never asked, so
    /// every later announcement of the same item was skipped and nothing
    /// ever re-requested it.
    #[test]
    fn a_refused_sync_request_is_handed_back_for_the_manager() {
        let peers = SyncPeers::new();
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        peers.register(
            7,
            queue,
            None,
            Arc::new(Mutex::new(RelayPeerState::new(relay_facts(false)))),
            test_peer_handle(),
            None,
            false,
            None,
            None,
            None,
        );

        let get_data = Message::GetData(dcroxide_wire::MsgGetData {
            inv_list: vec![tx_inv(0x31)],
        });
        let get_headers =
            Message::GetHeaders(dcroxide_wire::MsgGetHeaders(dcroxide_wire::BlockLocator {
                protocol_version: 0,
                block_locator_hashes: vec![Hash([0x32; 32])],
                hash_stop: Hash::ZERO,
            }));
        // The manager records its once-per-peer initial state request as
        // made, so a refused one goes back too.
        let get_init_state = Message::GetInitState(dcroxide_wire::MsgGetInitState {
            types: vec!["tspends".to_string()],
        });
        let refused = peers.execute(vec![
            Action::QueueMessage {
                peer: 7,
                message: get_data.clone(),
            },
            Action::QueueMessage {
                peer: 7,
                message: Message::GetAddr,
            },
            Action::QueueMessage {
                peer: 7,
                message: get_headers.clone(),
            },
            Action::QueueMessage {
                peer: 7,
                message: get_init_state.clone(),
            },
            Action::QueueMessage {
                peer: 7,
                message: Message::GetMiningState,
            },
        ]);
        assert_eq!(
            refused,
            vec![
                (7, get_data),
                (7, get_headers),
                (7, get_init_state),
                (7, Message::GetMiningState)
            ]
        );
    }

    /// A mix message shaped like a small secrets reveal.
    fn small_mix_message() -> Message {
        Message::MixSecrets(dcroxide_wire::MsgMixSecrets {
            signature: [1; 64],
            identity: [2; 33],
            session_id: [3; 32],
            run: 0,
            seed: [4; 32],
            slot_reserve_msgs: vec![vec![5; 20]],
            dc_net_msgs: Vec::new(),
            seen_secrets: Vec::new(),
        })
    }

    /// Every served payload is charged exactly what the output loop
    /// writes after the header, so the send pipeline's marks retire as
    /// the payloads are written (dcrd releases the slot on the send-done
    /// signal for that exact message).
    ///
    /// Mix messages used to be charged a flat 32 KiB.  The real
    /// messages are a few hundred bytes to a few KiB, so every one served
    /// left a gap only unrelated traffic could fill.
    #[test]
    fn served_payloads_are_charged_their_framed_size() {
        let pver = dcroxide_wire::PROTOCOL_VERSION;
        for msg in [
            small_mix_message(),
            Message::Tx(dcroxide_wire::MsgTx::default()),
        ] {
            let framed =
                dcroxide_wire::write_message(&msg, pver, dcroxide_wire::CurrencyNet::MAIN_NET)
                    .expect("the message frames")
                    .len() as u64;
            assert_eq!(
                message_payload_bytes(&msg) + crate::server::MESSAGE_HEADER_SIZE,
                framed,
                "{} charged differently from what is written",
                msg.command()
            );
        }
    }

    /// Serving small mix messages to a peer on an otherwise quiet
    /// connection never waits: each written frame retires its own mark.
    ///
    /// With the flat charge, three served messages left marks the peer's
    /// sent-byte counter could not reach, and the fourth waited (then,
    /// after a minute, the serve worker gave up for good).
    #[test]
    fn small_mix_replies_never_stall_the_send_pipeline() {
        let msg = small_mix_message();
        let charge = message_payload_bytes(&msg);
        let framed = charge + crate::server::MESSAGE_HEADER_SIZE;
        let mut pipeline = SendPipeline::new();
        for served in 0..8 {
            assert!(
                pipeline.has_room(MAX_PENDING_SEND),
                "reply {served} must not wait on bytes that will never be written"
            );
            pipeline.record_queued(charge);
            // The output loop writes exactly that frame and nothing else.
            pipeline.record_sent(framed);
        }
        assert_eq!(pipeline.pending(), 0);
    }

    /// Bytes other producers wrote while nothing of the pipeline's was
    /// outstanding do not pre-pay payloads queued afterwards; banked
    /// credit let a long-lived connection's relay traffic switch the
    /// `maxPendingSend` bound off entirely.
    #[test]
    fn earlier_traffic_does_not_pre_pay_later_payloads() {
        let mut pipeline = SendPipeline::new();
        // Relay traffic written before the first getdata.
        pipeline.record_sent(10 * 1024 * 1024);
        for _ in 0..MAX_PENDING_SEND {
            pipeline.record_queued(1_000);
        }
        // One small unrelated write lands.
        pipeline.record_sent(1);
        assert!(
            !pipeline.has_room(MAX_PENDING_SEND),
            "unwritten payloads must keep their slots"
        );
    }

    /// A reply refused by a full outbound queue waits for the peer to
    /// drain it and is then queued, rather than being dropped along with
    /// the serve worker (dcrd's `QueueMessage` never refuses, and its
    /// `serveGetData` loop ends only when the peer quits).
    #[test]
    fn a_refused_reply_waits_for_the_queue_to_drain() {
        let (queue, rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        let quit = Arc::new(AtomicBool::new(false));
        let reply = Message::NotFound(MsgNotFound {
            inv_list: vec![tx_inv(0x41)],
        });
        let worker = {
            let queue = queue.clone();
            let quit = Arc::clone(&quit);
            let reply = reply.clone();
            thread::spawn(move || queue_reply(&queue, &quit, None, reply))
        };

        // The peer reads one message, making room.
        thread::sleep(Duration::from_millis(20));
        assert!(matches!(rx.try_recv(), Ok(Message::GetAddr)));
        assert!(
            worker.join().expect("the serve thread"),
            "the reply is queued once there is room"
        );
        let mut last = None;
        while let Ok(msg) = rx.try_recv() {
            last = Some(msg);
        }
        assert_eq!(last, Some(reply), "the refused reply reaches the peer");
    }

    /// The wait for queue room ends only when the peer goes away.
    #[test]
    fn a_refused_reply_is_abandoned_only_when_the_peer_goes_away() {
        let (queue, _rx) = crate::peerloop::OutboundQueue::channel();
        fill_queue(&queue);
        let quit = Arc::new(AtomicBool::new(false));
        let worker = {
            let queue = queue.clone();
            let quit = Arc::clone(&quit);
            thread::spawn(move || {
                queue_reply(
                    &queue,
                    &quit,
                    None,
                    Message::NotFound(MsgNotFound {
                        inv_list: vec![tx_inv(0x42)],
                    }),
                )
            })
        };
        thread::sleep(Duration::from_millis(50));
        assert!(
            !worker.is_finished(),
            "a full queue alone must not end the wait"
        );
        quit.store(true, Ordering::SeqCst);
        assert!(!worker.join().expect("the serve thread"));
    }

    /// A genesis chain over a fresh database, with the recent in-memory
    /// window emptied so every block and filter read has to come from
    /// the database.
    fn database_only_genesis_chain() -> (tempfile::TempDir, Arc<Mutex<Chain>>, Hash) {
        let params = dcroxide_chaincfg::testnet3_params();
        let dir = tempfile::tempdir().expect("temp dir");
        let opts = dcroxide_database::Options::new(dir.path().join("blocks"), params.net.0);
        let db = Database::create(&opts).expect("create database");
        let mut chain =
            Chain::open(db, &params, params.assume_valid, false, 0).expect("open chain");
        chain.blocks.clear();
        chain.filters.clear();
        chain.header_commitments.clear();
        (dir, Arc::new(Mutex::new(chain)), params.genesis_hash)
    }

    /// Block and committed-filter serving read the database with the
    /// chain lock released, answering exactly what the chain's own
    /// lookups answer.  dcrd's `BlockByHash` and `BlockByHeight` take no
    /// chain lock, and its `LocateCFiltersV2` releases the lock before its
    /// `db.View`; the port held its exclusive chain mutex across up to 200
    /// database reads per 88-byte getcfsv2, holding off block processing
    /// and every other chain user.
    #[test]
    fn serving_reads_the_database_outside_the_chain_lock() {
        let (_dir, chain, genesis) = database_only_genesis_chain();
        let (want_block, want_height_block, (want_filter, want_proof), want_range) = {
            let chain = chain.lock().expect("chain mutex");
            (
                chain
                    .block_by_hash(&genesis)
                    .expect("the genesis block from the database"),
                chain
                    .block_by_height(0)
                    .expect("the main-chain block at height zero"),
                chain
                    .filter_by_block_hash(&genesis)
                    .expect("the genesis filter from the database"),
                chain
                    .locate_cfilters_v2(&genesis, &genesis)
                    .expect("the genesis range"),
            )
        };

        // The index half runs under the chain lock and reads nothing.
        let (block_read, (height_hash, height_read), filter_read, range_read) = {
            let chain = chain.lock().expect("chain mutex");
            assert!(matches!(
                BlockRead::locate(&chain, &genesis),
                Some(BlockRead::Stored(Some(_), 0))
            ));
            assert!(BlockRead::locate_main_chain(&chain, 1).is_none());
            assert!(FilterReads::locate_range(&chain, &Hash([7; 32]), &genesis).is_none());
            assert!(FilterReads::locate_block(&chain, &Hash([7; 32])).is_none());
            (
                BlockRead::locate(&chain, &genesis).expect("genesis has data"),
                BlockRead::locate_main_chain(&chain, 0).expect("the main chain has height 0"),
                FilterReads::locate_block(&chain, &genesis).expect("genesis has data"),
                FilterReads::locate_range(&chain, &genesis, &genesis).expect("a valid range"),
            )
        };
        assert_eq!(height_hash, genesis);

        // The database half completes while something else, block
        // processing say, holds the chain lock.
        let held = chain.lock().expect("chain mutex");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send((
                block_read.fetch(&genesis),
                height_read.fetch(&height_hash),
                filter_read.fetch(),
                range_read.fetch(),
            ));
        });
        let (block, height_block, filter, range) = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the database reads must not wait on the chain lock");
        drop(held);

        assert_eq!(block, Some(want_block));
        assert_eq!(height_block, Some(want_height_block));
        assert_eq!(
            filter,
            Ok(vec![MsgCFilterV2 {
                block_hash: genesis,
                data: want_filter.bytes().to_vec(),
                proof_index: want_proof.proof_index,
                proof_hashes: want_proof.proof_hashes,
            }])
        );
        assert_eq!(range, Ok(want_range.cfilters));
    }

    /// The RPC block and filter fetches go through the same split, so
    /// they answer what the chain's own lookups answer, misses included:
    /// the block by hash and by height, and the filter with its proof.
    #[test]
    fn rpc_fetches_split_at_the_chain_lock_like_serving() {
        use dcroxide_rpc::server::{RpcChain, RpcFiltererV2};

        let (_dir, chain, genesis) = database_only_genesis_chain();
        let params = dcroxide_chaincfg::testnet3_params();
        let rpc_chain = crate::rpcrun::NodeRpcChain::new(Arc::clone(&chain), params);
        let rpc_filters = crate::rpcrun::NodeRpcFiltererV2::new(Arc::clone(&chain));
        let (want_block, (want_filter, want_proof)) = {
            let chain = chain.lock().expect("chain mutex");
            (
                chain.block_by_hash(&genesis).expect("the genesis block"),
                chain
                    .filter_by_block_hash(&genesis)
                    .expect("the genesis filter"),
            )
        };

        assert_eq!(rpc_chain.block_by_hash(&genesis), Ok(want_block.clone()));
        assert_eq!(rpc_chain.block_by_height(0), Ok(want_block));
        let unknown = Hash([7; 32]);
        // dcrd's `unknownBlockError` and `errNotInMainChainByHeight`.
        assert_eq!(
            rpc_chain.block_by_hash(&unknown),
            Err(format!("block {unknown} is not known"))
        );
        assert_eq!(
            rpc_chain.block_by_height(1),
            Err("no block at height 1 exists".to_string())
        );

        let proof = rpc_filters
            .filter_by_block_hash(&genesis)
            .expect("the genesis filter");
        assert_eq!(proof.filter_bytes, want_filter.bytes().to_vec());
        assert_eq!(proof.proof_index, want_proof.proof_index);
        assert_eq!(proof.proof_hashes, want_proof.proof_hashes);
        let miss = rpc_filters
            .filter_by_block_hash(&unknown)
            .expect_err("no filter for an unknown block");
        let want_miss = chain
            .lock()
            .expect("chain mutex")
            .filter_by_block_hash(&unknown)
            .expect_err("no filter for an unknown block");
        assert!(miss.is_no_filter, "a missing filter is ErrNoFilter");
        assert_eq!(miss.message, want_miss.to_string());
    }

    /// The first `count` main chain blocks of dcrd's full block battery
    /// connected to a regnet chain over a database, and the main chain's
    /// hashes, genesis first.
    fn database_battery_chain(count: usize) -> (tempfile::TempDir, Arc<Mutex<Chain>>, Vec<Hash>) {
        let params = dcroxide_chaincfg::regnet_params();
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../dcroxide-blockchain/tests/data/fullblock_vectors.txt"
        );
        let data = std::fs::read_to_string(path).expect("fullblock vectors");
        let mut now: i64 = 0;
        let mut hashes = vec![params.genesis_hash];
        let mut blocks = Vec::new();
        for line in data.lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("generation time"),
                "accept" if blocks.len() < count => {
                    let raw = dcroxide_testutil::unhex(f[4]);
                    let (block, _) = MsgBlock::from_bytes(&raw).expect("block");
                    if f[2] == "true" && Some(&block.header.prev_block) == hashes.last() {
                        hashes.push(block.header.block_hash());
                        blocks.push(block);
                    }
                }
                _ => {}
            }
        }
        assert_eq!(blocks.len(), count, "the battery provides the prefix");
        let dir = tempfile::tempdir().expect("temp dir");
        let opts = dcroxide_database::Options::new(dir.path().join("blocks"), params.net.0);
        let db = Database::create(&opts).expect("create database");
        let mut chain =
            Chain::open(db, &params, params.assume_valid, false, 0).expect("open chain");
        for block in &blocks {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "battery block must accept: {errs:?}");
        }
        (dir, Arc::new(Mutex::new(chain)), hashes)
    }

    /// Filter serving reads a filter and its commitments the window no
    /// longer holds under the block's own height, which keys both rows
    /// (ADR-0010), and answers what the window answered: getcfilterv2
    /// from a peer and over RPC, and getcfsv2 ranges, from genesis and
    /// from above it.  The genesis-only chain above reads height zero
    /// alone, where a wrong height would go unnoticed.
    #[test]
    fn serving_reads_filters_outside_the_window_under_each_blocks_height() {
        use dcroxide_rpc::server::RpcFiltererV2;

        let (_dir, chain, hashes) = database_battery_chain(40);
        // The battery predates header commitments, so give every block a
        // two-leaf commitments row, in the window and the database, for
        // the proofs to be read from.
        {
            let mut chain = chain.lock().expect("chain mutex");
            let leaves =
                |height: usize| vec![Hash([height as u8; 32]), Hash([!(height as u8); 32])];
            let db = chain.db.clone().expect("a database");
            db.update(|tx| {
                for (height, hash) in hashes.iter().enumerate() {
                    dcroxide_blockchain::chaindb::db_put_header_commitments(
                        tx,
                        hash,
                        height as u32,
                        &leaves(height),
                    )
                    .unwrap_or_else(|e| panic!("commitments for {hash}: {e:?}"));
                }
                Ok(())
            })
            .expect("write the commitments");
            for (height, hash) in hashes.iter().enumerate() {
                chain.header_commitments.insert(hash.0, leaves(height));
            }
        }

        // What the window serves.
        let (want, want_range) = {
            let chain = chain.lock().expect("chain mutex");
            let want: Vec<MsgCFilterV2> = hashes
                .iter()
                .map(|hash| {
                    let (filter, proof) = chain.filter_by_block_hash(hash).expect("a filter");
                    MsgCFilterV2 {
                        block_hash: *hash,
                        data: filter.bytes().to_vec(),
                        proof_index: proof.proof_index,
                        proof_hashes: proof.proof_hashes,
                    }
                })
                .collect();
            let tip = hashes.last().expect("a tip");
            let range = chain
                .locate_cfilters_v2(&hashes[0], tip)
                .expect("the range");
            (want, range.cfilters)
        };
        assert!(want.iter().all(|filter| !filter.proof_hashes.is_empty()));
        assert_eq!(want_range, want, "a range serves what single fetches do");

        // Only the database holds them now.
        {
            let mut chain = chain.lock().expect("chain mutex");
            chain.blocks.clear();
            chain.filters.clear();
            chain.header_commitments.clear();
        }
        let rpc = crate::rpcrun::NodeRpcFiltererV2::new(Arc::clone(&chain));
        for (height, (hash, want)) in hashes.iter().zip(&want).enumerate() {
            let (filter, block, own) = {
                let chain = chain.lock().expect("chain mutex");
                (
                    FilterReads::locate_block(&chain, hash).expect("the block has data"),
                    BlockRead::locate(&chain, hash).expect("the block has data"),
                    chain
                        .filter_by_block_hash(hash)
                        .expect("the chain's own read"),
                )
            };
            assert!(
                matches!(block, BlockRead::Stored(Some(_), h) if h as usize == height),
                "block {hash} is read under height {height}"
            );
            assert_eq!(
                block.fetch(hash).map(|block| block.header.block_hash()),
                Some(*hash)
            );
            assert_eq!(
                filter.fetch(),
                Ok(vec![want.clone()]),
                "getcfilterv2 at {height}"
            );
            let proof = rpc.filter_by_block_hash(hash).expect("the RPC filter");
            assert_eq!(proof.filter_bytes, want.data, "RPC filter at {height}");
            assert_eq!(
                proof.proof_hashes, want.proof_hashes,
                "RPC proof at {height}"
            );
            assert_eq!(own.0.bytes(), want.data.as_slice(), "the chain at {height}");
            assert_eq!(
                own.1.proof_hashes, want.proof_hashes,
                "the chain at {height}"
            );
        }
        for (start, end) in [(0, hashes.len() - 1), (17, 29), (39, 40)] {
            let range = {
                let chain = chain.lock().expect("chain mutex");
                FilterReads::locate_range(&chain, &hashes[start], &hashes[end])
                    .expect("a valid range")
            };
            assert_eq!(
                range.fetch(),
                Ok(want[start..=end].to_vec()),
                "getcfsv2 from {start} to {end}"
            );
        }
    }

    /// A getcfsv2 range the chain's recent window holds takes each of
    /// its filters under the chain lock as a shared reference, which the
    /// strong counts show, and copies the bytes in `fetch`, which holds
    /// no chain lock, as dcrd's `LocateCFiltersV2` copies its filters
    /// into the reply after releasing its `chainLock`.  The port copied
    /// up to 100 filters with its exclusive chain mutex held, which block
    /// processing waits on.
    #[test]
    fn a_range_in_the_window_copies_its_filters_after_the_chain_lock() {
        let (_dir, chain, hashes) = database_battery_chain(40);
        assert!(hashes.len() > 2, "a range of more than one block");
        let tip = hashes.last().expect("a tip");
        let (range, want) = {
            let chain = chain.lock().expect("chain mutex");
            assert!(
                hashes
                    .iter()
                    .all(|hash| chain.filters.contains_key(&hash.0)),
                "the window holds every filter of the range"
            );
            let want = chain
                .locate_cfilters_v2(&hashes[0], tip)
                .expect("the range")
                .cfilters;
            let range = FilterReads::locate_range(&chain, &hashes[0], tip).expect("a valid range");
            for hash in &hashes {
                assert_eq!(
                    Arc::strong_count(&chain.filters[&hash.0]),
                    2,
                    "block {hash}: its filter is taken without a copy"
                );
            }
            (range, want)
        };

        // The reply is made with no chain lock held, and keeps no
        // reference to the window.
        let served = range.fetch();
        let chain = chain.lock().expect("chain mutex");
        for hash in &hashes {
            assert_eq!(
                Arc::strong_count(&chain.filters[&hash.0]),
                1,
                "block {hash}: the reply holds no reference to the window"
            );
        }
        assert_eq!(served, Ok(want), "the range serves what the chain does");
    }

    /// Overwrite a block's row in a chain database bucket, as a disk
    /// fault or an unclean shutdown might leave it.
    fn set_chain_row(chain: &Mutex<Chain>, bucket: &[u8], hash: &Hash, row: &[u8]) {
        let chain = chain.lock().expect("chain mutex");
        // The row is keyed by the block's height and hash.
        let node = chain.index.lookup_node(hash).expect("indexed block");
        let key =
            dcroxide_blockchain::chaindb::block_row_key(hash, chain.store.node(node).height as u32);
        chain
            .db
            .as_ref()
            .expect("a database")
            .update(|tx| {
                let meta = tx.metadata();
                meta.bucket(bucket).expect("bucket").put(&key, row)
            })
            .expect("rewrite the row");
    }

    /// The single-block and range fetches, located under the chain lock.
    fn fetch_genesis_filters(
        chain: &Mutex<Chain>,
        genesis: &Hash,
    ) -> (
        Result<Vec<MsgCFilterV2>, FilterFetchError>,
        Result<Vec<MsgCFilterV2>, FilterFetchError>,
    ) {
        let (block, range) = {
            let chain = chain.lock().expect("chain mutex");
            (
                FilterReads::locate_block(&chain, genesis).expect("genesis has data"),
                FilterReads::locate_range(&chain, genesis, genesis).expect("a valid range"),
            )
        };
        (block.fetch(), range.fetch())
    }

    /// A filter row that does not decode fails getcfilterv2, peer and
    /// RPC alike, with the database error the chain's own lookup returns
    /// (dcrd `dbFetchGCSFilter`), not as a missing filter, while a
    /// getcfsv2 range serves the stored bytes undecoded, as dcrd's
    /// `LocateCFiltersV2` does with `dbFetchRawGCSFilter`.  The serving
    /// copy used to read the row as no filter, dropping the range reply
    /// and answering the RPC with "Block not found".
    #[test]
    fn a_corrupt_filter_row_is_served_as_the_chain_answers() {
        use dcroxide_rpc::server::RpcFiltererV2;

        let (_dir, chain, genesis) = database_only_genesis_chain();
        // An entry count whose varint needs eight more bytes.
        set_chain_row(
            &chain,
            dcroxide_blockchain::chaindb::GCS_FILTER_BUCKET_NAME,
            &genesis,
            &[0xff],
        );
        let (want_block, want_range) = {
            let chain = chain.lock().expect("chain mutex");
            (
                chain
                    .filter_by_block_hash(&genesis)
                    .expect_err("a corrupt filter row fails the chain lookup"),
                chain
                    .locate_cfilters_v2(&genesis, &genesis)
                    .expect("the raw filter bytes are served"),
            )
        };
        assert!(
            want_block
                .description
                .starts_with(&format!("corrupt filter for {genesis}: ")),
            "{want_block:?}"
        );

        let (block, range) = fetch_genesis_filters(&chain, &genesis);
        assert_eq!(
            block,
            Err(FilterFetchError::Db(want_block.description.clone()))
        );
        let range = range.expect("the raw filter bytes are served");
        assert_eq!(range, want_range.cfilters);
        assert_eq!(range[0].data, vec![0xff]);

        let failure = crate::rpcrun::NodeRpcFiltererV2::new(Arc::clone(&chain))
            .filter_by_block_hash(&genesis)
            .expect_err("a corrupt filter row fails the RPC");
        assert!(!failure.is_no_filter, "an internal error, not ErrNoFilter");
        assert_eq!(failure.message, want_block.to_string());
    }

    /// A header commitments row that does not decode fails every filter
    /// path with the database error (dcrd `dbFetchHeaderCommitments`),
    /// where the serving copy had proved the filter over no leaves.
    #[test]
    fn a_corrupt_commitments_row_fails_every_filter_path() {
        use dcroxide_rpc::server::RpcFiltererV2;

        let (_dir, chain, genesis) = database_only_genesis_chain();
        // Five commitments promised, none present.
        set_chain_row(
            &chain,
            dcroxide_blockchain::chaindb::HEADER_CMTS_BUCKET_NAME,
            &genesis,
            &[0x05],
        );
        let (want_block, want_range) = {
            let chain = chain.lock().expect("chain mutex");
            (
                chain
                    .filter_by_block_hash(&genesis)
                    .expect_err("a corrupt commitments row fails the chain lookup"),
                chain
                    .locate_cfilters_v2(&genesis, &genesis)
                    .expect_err("a corrupt commitments row fails the chain batch"),
            )
        };

        let (block, range) = fetch_genesis_filters(&chain, &genesis);
        assert_eq!(block, Err(FilterFetchError::Db(want_block.description)));
        assert_eq!(range, Err(FilterFetchError::Db(want_range.description)));

        let failure = crate::rpcrun::NodeRpcFiltererV2::new(Arc::clone(&chain))
            .filter_by_block_hash(&genesis)
            .expect_err("a corrupt commitments row fails the RPC");
        assert!(!failure.is_no_filter, "an internal error, not ErrNoFilter");
    }

    /// A departing peer's orphan eviction logs dcrd's `serverPeer.Run`
    /// line, with `pickNoun`'s singular or plural and the peer as
    /// `Peer.String` prints it, and nothing when there was nothing to
    /// evict; the port used to drop the count.
    #[test]
    fn orphan_eviction_logs_dcrds_line() {
        let label = peer_label("10.0.0.1:9108", false);
        assert_eq!(evicted_orphans_log_line(0, &label, 3), None);
        assert_eq!(
            evicted_orphans_log_line(1, &label, 3).as_deref(),
            Some("Evicted 1 mempool orphan from peer 10.0.0.1:9108 (outbound) (id 3)")
        );
        assert_eq!(
            evicted_orphans_log_line(2, &label, 3).as_deref(),
            Some("Evicted 2 mempool orphans from peer 10.0.0.1:9108 (outbound) (id 3)")
        );
    }

    /// A ban logs dcrd's `BanPeer` lines, and a rising ban score logs
    /// `addBanScore`'s warning; the port used to ban silently.
    #[test]
    fn bans_log_dcrds_lines() {
        use crate::logsubsys::LogLevel;
        use crate::server::BanPeerOutcome;

        const DAY_NANOS: i64 = 24 * 60 * 60 * 1_000_000_000;
        let addr = "52.91.30.7:9108";
        let label = peer_label(addr, true);
        assert_eq!(label, "52.91.30.7:9108 (inbound)");

        let banned = BanPeerOutcome::Banned {
            host: "52.91.30.7".to_string(),
            until_nanos: 0,
        };
        assert_eq!(
            ban_peer_log_lines(
                &banned,
                &label,
                addr,
                true,
                false,
                DAY_NANOS,
                "sent empty inventory announcement"
            ),
            vec![(
                LogLevel::Warn,
                "Misbehaving peer 52.91.30.7 (inbound): sent empty inventory announcement -- \
                 banned for 24h0m0s"
                    .to_string()
            )]
        );
        assert_eq!(
            ban_peer_log_lines(
                &BanPeerOutcome::Ignored,
                &label,
                addr,
                true,
                false,
                DAY_NANOS,
                "why"
            ),
            vec![(
                LogLevel::Debug,
                "Misbehaving whitelisted peer 52.91.30.7:9108 (inbound): why".to_string()
            )]
        );
        assert!(
            ban_peer_log_lines(
                &BanPeerOutcome::Ignored,
                &label,
                addr,
                true,
                true,
                DAY_NANOS,
                "why"
            )
            .is_empty(),
            "no warning is logged when banning is disabled"
        );
        let portless = peer_label("52.91.30.7", false);
        assert_eq!(
            ban_peer_log_lines(
                &BanPeerOutcome::DisconnectOnly,
                &portless,
                "52.91.30.7",
                false,
                false,
                DAY_NANOS,
                "why"
            ),
            vec![
                (
                    LogLevel::Debug,
                    "can't split ban peer 52.91.30.7 (outbound): address 52.91.30.7: missing \
                     port in address"
                        .to_string()
                ),
                (
                    LogLevel::Warn,
                    "Misbehaving peer 52.91.30.7 (outbound): why -- disconnecting".to_string()
                ),
            ]
        );

        let mut state = ServerPeerAddrState::new(false);
        state.peer_label = label.clone();
        assert_eq!(
            crate::server::ban_score_warning(&state, "mempool", 66),
            "Misbehaving peer 52.91.30.7:9108 (inbound): mempool -- ban score increased to 66"
        );
        state.is_whitelisted = true;
        assert_eq!(
            crate::server::ban_score_warning(&state, "getdata", 51),
            "Misbehaving whitelisted peer 52.91.30.7:9108 (inbound): getdata -- ban score \
             increased to 51"
        );
    }
}
