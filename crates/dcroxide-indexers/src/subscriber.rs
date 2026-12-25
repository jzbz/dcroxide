// SPDX-License-Identifier: ISC
//! The index update subscriber (dcrd indexers `indexsubscriber.go`
//! plus the notification processing from `common.go`): subscriptions
//! with prerequisite/dependent relationships, the expected-height
//! update state machine, catch-up to the main chain tip, and index
//! recovery.  dcrd delivers notifications through a buffered channel
//! serviced by goroutines and checks sync subscribers on a periodic
//! ticker.  The subscriber here has neither: it processes one
//! notification per [`IndexSubscriber::notify`] call, on the caller's
//! thread, with dcrd's state transitions.  The channel and the thread
//! that serves it are the daemon's (`dcroxide-node`'s `IndexThread`: a
//! bounded queue of dcrd's depth, and one index thread that calls
//! `notify` for each entry), and nothing runs the ticker: the daemon's
//! RPC seams poll the index tip instead.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;

use dcroxide_wire::MsgBlock;

use crate::common::{
    ChainQueryer, INTERRUPT_MSG, Indexer, Interrupt, interrupt_requested, make_db_err,
    maybe_notify_subscribers,
};
use crate::error::{ErrorKind, IdxError, indexer_error};
use crate::log::{LogLevel, LogSink, log_line};
use crate::progresslog::BlockProgressLogger;

/// An index notification type (dcrd `IndexNtfnType`).  dcrd models
/// this as a plain integer and the update path reports unknown
/// values, so the raw value is kept accessible.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IndexNtfnType(pub i32);

/// The notification signals a block connected to the main chain
/// (dcrd `ConnectNtfn`).
pub const CONNECT_NTFN: IndexNtfnType = IndexNtfnType(0);

/// The notification signals a block disconnected from the main chain
/// (dcrd `DisconnectNtfn`).
pub const DISCONNECT_NTFN: IndexNtfnType = IndexNtfnType(1);

/// No index prerequisites (dcrd `noPrereqs`).
pub const NO_PREREQS: &str = "none";

/// An index notification detailing a block connection or
/// disconnection (dcrd `IndexNtfn`).  It has no `Done` channel:
/// [`IndexSubscriber::notify`] returns once the notification has been
/// processed, and where the daemon queues notifications for its index
/// thread, a barrier entry of that queue does what `Done` does.
#[derive(Clone)]
pub struct IndexNtfn {
    /// The notification type.
    pub ntfn_type: IndexNtfnType,
    /// The block the notification is for.
    pub block: Arc<MsgBlock>,
    /// The parent of the block.
    pub parent: Arc<MsgBlock>,
    /// Whether the treasury agenda is active at the block.
    pub is_treasury_enabled: bool,
}

/// The height of a block as the indexers see it (dcrd
/// `dcrutil.Block.Height()`, which reads the header).
pub(crate) fn block_height(block: &MsgBlock) -> i64 {
    i64::from(block.header.height)
}

/// A shared, mutably borrowable indexer handle.
pub type IndexerHandle = Arc<Mutex<dyn Indexer>>;

/// A subscription chain: the first entry is the prerequisite-free
/// index, each following entry is the dependent of the one before
/// it (dcrd links these through `IndexSubscription.dependent`).
struct SubEntry {
    chain: Vec<(String, IndexerHandle)>,
}

/// Subscribes indexes for update notifications (dcrd
/// `IndexSubscriber`).
pub struct IndexSubscriber {
    interrupt: Interrupt,
    log: Option<LogSink>,
    subscriptions: BTreeMap<String, SubEntry>,
    subscribers: u32,
    cancelled: bool,
}

impl IndexSubscriber {
    /// Create a new index subscriber (dcrd `NewIndexSubscriber`).
    ///
    /// `log` stands in for the package logger dcrd installs with
    /// `indexers.UseLogger` (see [`LogSink`]): the subscriber's
    /// catch-up, recovery and relay lines go to it, and so do those of
    /// the indexes created over it, including an interrupted drop they
    /// resume.  `None` logs nothing, as dcrd's disabled default does.
    pub fn new(interrupt: Interrupt, log: Option<LogSink>) -> IndexSubscriber {
        IndexSubscriber {
            interrupt,
            log,
            subscriptions: BTreeMap::new(),
            subscribers: 0,
            cancelled: false,
        }
    }

    /// The shared interrupt flag.
    pub fn interrupt(&self) -> Interrupt {
        self.interrupt.clone()
    }

    /// The sink the subscriber and its indexes log to.
    pub(crate) fn log(&self) -> Option<&LogSink> {
        self.log.as_ref()
    }

    /// Whether a notification error has cancelled the subscriber
    /// (dcrd cancels its context; queried by tests).
    pub fn cancelled(&self) -> bool {
        self.cancelled
    }

    /// Subscribe an index for updates (dcrd
    /// `IndexSubscriber.Subscribe`).
    pub fn subscribe(&mut self, id: &str, idx: IndexerHandle, prereq: &str) -> Result<(), String> {
        if prereq != NO_PREREQS {
            // Find the prerequisite and set the subscription as its
            // dependent.
            let entry = self
                .subscriptions
                .values_mut()
                .find(|entry| entry.chain.iter().any(|(cid, _)| cid == prereq))
                .ok_or_else(|| format!("no subscription found with id {prereq}"))?;
            let last = entry.chain.last().expect("nonempty chain");
            if last.0 != prereq {
                let pos = entry
                    .chain
                    .iter()
                    .position(|(cid, _)| cid == prereq)
                    .expect("prereq position");
                return Err(format!(
                    "{} already has a dependent set: {}",
                    prereq,
                    entry.chain[pos.saturating_add(1)].0
                ));
            }
            entry.chain.push((id.to_string(), idx));
            self.subscribers = self.subscribers.saturating_add(1);
            return Ok(());
        }

        self.subscriptions.insert(
            id.to_string(),
            SubEntry {
                chain: vec![(id.to_string(), idx)],
            },
        );
        self.subscribers = self.subscribers.saturating_add(1);
        Ok(())
    }

    /// Stop a subscription (dcrd `IndexSubscription.stop`): a
    /// dependent is unlinked from its prerequisite (dropping any
    /// deeper dependents with it), while a prerequisite-free
    /// subscription is removed entirely along with its dependents.
    pub fn stop(&mut self, id: &str) -> Result<(), String> {
        if self.subscriptions.contains_key(id) {
            self.subscriptions.remove(id);
            return Ok(());
        }
        for entry in self.subscriptions.values_mut() {
            if let Some(pos) = entry.chain.iter().position(|(cid, _)| cid == id) {
                entry.chain.truncate(pos);
                return Ok(());
            }
        }
        Err(format!("no subscription found with id {id}"))
    }

    /// Locate the subscription chain containing the provided id and
    /// return the handles from that id onward (the index itself plus
    /// its dependent tail).
    fn chain_from(&self, id: &str) -> Option<Vec<(String, IndexerHandle)>> {
        for entry in self.subscriptions.values() {
            if let Some(pos) = entry.chain.iter().position(|(cid, _)| cid == id) {
                return Some(
                    entry
                        .chain
                        .iter()
                        .skip(pos)
                        .map(|(cid, h)| (cid.clone(), h.clone()))
                        .collect(),
                );
            }
        }
        None
    }

    /// Process the notification for the provided index and relay it
    /// along the dependent chain (dcrd `updateIndex` +
    /// `notifyDependent`).
    pub fn update_index(&mut self, id: &str, ntfn: &IndexNtfn) -> Result<(), IdxError> {
        let chain = self.chain_from(id).ok_or_else(|| {
            indexer_error(
                ErrorKind::FetchSubscription,
                format!("{id}: no index update subscription found"),
            )
        })?;
        self.update_chain(&chain, ntfn)
    }

    /// The recursive body of [`update_index`](Self::update_index)
    /// over an explicit chain slice.
    fn update_chain(
        &mut self,
        chain: &[(String, IndexerHandle)],
        ntfn: &IndexNtfn,
    ) -> Result<(), IdxError> {
        let (name, idx) = &chain[0];
        let (tip, _) = idx
            .lock()
            .expect("indexer lock poisoned")
            .tip()
            .map_err(|err| {
                indexer_error(
                    ErrorKind::FetchTip,
                    format!("{name}: unable to fetch index tip: {err}"),
                )
            })?;

        let expected_height = match ntfn.ntfn_type {
            CONNECT_NTFN => tip.saturating_add(1),
            DISCONNECT_NTFN => tip,
            other => {
                return Err(indexer_error(
                    ErrorKind::InvalidNotificationType,
                    format!("{name}: unknown notification type received: {}", other.0),
                ));
            }
        };

        let ntfn_height = block_height(&ntfn.block);
        if ntfn_height < expected_height {
            // Relay the notification to the dependent since it is
            // possible for a dependent to have a lower tip height
            // than its prerequisite.  dcrd discards the relay error
            // on this path.
            log_line(
                self.log.as_ref(),
                LogLevel::Trace,
                &format!("{name}: relaying notification for height {ntfn_height} to dependent"),
            );
            let _ = self.notify_dependent(chain, ntfn);
        } else if ntfn_height > expected_height {
            // Receiving a notification with a height higher than the
            // expected implies a missed index update.
            return Err(indexer_error(
                ErrorKind::MissingNotification,
                format!(
                    "{name}: missing index notification, expected notification for \
                     height {expected_height}, got {ntfn_height}"
                ),
            ));
        } else {
            // Take the indexer guard BEFORE the write transaction, not
            // after.  `Database::begin(true)` claims the writer
            // semaphore, and every database commit in the daemon queues
            // behind it — so acquiring it first and only then blocking on
            // this mutex hands any holder of the mutex the power to stall
            // every write in the process for as long as it likes.  In
            // this order the semaphore is claimed last and released with
            // the transaction, so nothing waits on another lock while
            // holding it.
            //
            // Pinned by the exists address index's tests
            // (`existsaddr/tests.rs`): an update that waits for the
            // writer behind another transaction holds this mutex while it
            // waits.
            let mut guard = idx.lock().expect("indexer lock poisoned");
            let db = guard.db();
            // Between the two, whatever part of the update the index can
            // do without a transaction (dcrd does all of it inside the
            // `dbTx`): block connection opens several write transactions
            // a block on another thread, and index work done with the
            // writer held is time that thread may spend waiting for it.
            // The guard is held from here until the index has used the
            // result or the update has failed, and the result goes
            // nowhere else: a `begin` that fails drops it.
            //
            // The same tests hold this place and that hold: a queued
            // connect is prepared while another transaction still has the
            // writer, and no other thread finds the index's lock free
            // between a prepare and the connect it was made for.
            let prepared = guard.prepare_notification(ntfn);
            let db_tx = db.begin(true)?;
            match guard.process_prepared_notification(&db_tx, ntfn, prepared) {
                Ok(()) => {
                    drop(guard);
                    if let Err(err) = db_tx.commit() {
                        idx.lock()
                            .expect("indexer lock poisoned")
                            .rollback_uncommitted();
                        return Err(err.into());
                    }
                }
                Err(err) => {
                    drop(guard);
                    let _ = db_tx.rollback();
                    return Err(err);
                }
            }

            self.notify_dependent(chain, ntfn)?;

            // dcrd's `maybeNotifySubscribers` reads the chain tip and the
            // index tip only to decide whether to signal the index's sync
            // waiters, and signalling none is a no-op.  The daemon
            // registers none (its RPC seams poll the index tip instead),
            // so without a waiter only the interrupt check runs, sparing
            // every update a read transaction and the chain lock.  The
            // tip read's error, which dcrd could return here, would need
            // the database to fail right after this update committed; the
            // next update reads the tip first and reports it then.
            let queryer = {
                let guard = idx.lock().expect("indexer lock poisoned");
                guard.has_sync_subscribers().then(|| guard.queryer())
            };
            let Some(queryer) = queryer else {
                if interrupt_requested(&self.interrupt) {
                    return Err(indexer_error(ErrorKind::InterruptRequested, INTERRUPT_MSG));
                }
                return Ok(());
            };

            // Read the chain tip before taking the indexer lock again:
            // the queryer locks the chain, and holding the index mutex
            // while that waits would stall every reader of the index
            // (dcrd's readers take no index-wide lock at all) for as
            // long as a block validation holds the chain.
            let best = queryer.best();
            maybe_notify_subscribers(
                &self.interrupt,
                &mut *idx.lock().expect("indexer lock poisoned"),
                best,
            )?;
        }

        Ok(())
    }

    /// Relay the provided notification to the dependent of the first
    /// index in the chain, if there is one (dcrd `notifyDependent`).
    fn notify_dependent(
        &mut self,
        chain: &[(String, IndexerHandle)],
        ntfn: &IndexNtfn,
    ) -> Result<(), IdxError> {
        if interrupt_requested(&self.interrupt) {
            return Err(indexer_error(ErrorKind::InterruptRequested, INTERRUPT_MSG));
        }

        if chain.len() > 1 {
            self.update_chain(&chain[1..], ntfn)?;
        }
        Ok(())
    }

    /// Relay an index notification to the subscribed indexes (dcrd
    /// `Notify` + the `handleIndexUpdates` loop body): each
    /// prerequisite-free subscription processes the notification in
    /// turn; the first error cancels the subscriber and stops
    /// processing, mirroring dcrd's handler.
    pub fn notify(&mut self, ntfn: &IndexNtfn) -> Result<(), IdxError> {
        // Only relay notifications when there are subscribed indexes
        // to be notified.
        if self.subscribers == 0 {
            return Ok(());
        }

        let ids: Vec<String> = self.subscriptions.keys().cloned().collect();
        for id in ids {
            if let Err(err) = self.update_index(&id, ntfn) {
                self.cancelled = true;
                return Err(err);
            }
        }
        Ok(())
    }

    /// Process a consecutive slice of queued `CONNECT_NTFN` notifications as a
    /// single database write transaction when the subscriber has a single
    /// prerequisite-free subscription that supports connect batching
    /// ([`Indexer::can_batch_connects`]), falling back to per-notification
    /// delivery whenever heights, interrupts, or subscriptions require it.
    pub fn notify_connect_batch(
        &mut self,
        ntfns: &[IndexNtfn],
        copies: &mut [Option<crate::ExistsAddrOverlayCopy>],
        unconfirmed: Option<&crate::ExistsAddrUnconfirmed>,
        mut on_err: impl FnMut(IdxError),
    ) {
        debug_assert_eq!(ntfns.len(), copies.len());
        let mut fallback = false;
        if ntfns.len() <= 1
            || self.subscribers == 0
            || self.subscriptions.len() != 1
            || interrupt_requested(&self.interrupt)
        {
            fallback = true;
        }

        let single_idx = if !fallback {
            self.subscriptions.values().next().and_then(|entry| {
                (entry.chain.len() == 1)
                    .then(|| (entry.chain[0].0.clone(), Arc::clone(&entry.chain[0].1)))
            })
        } else {
            None
        };

        if let Some((name, idx)) = single_idx {
            let tip_and_can_batch = {
                let guard = idx.lock().expect("indexer lock poisoned");
                guard.can_batch_connects().then(|| guard.tip())
            };
            if let Some(Ok((tip, _))) = tip_and_can_batch {
                let consecutive = ntfns.iter().enumerate().all(|(i, ntfn)| {
                    ntfn.ntfn_type == CONNECT_NTFN
                        && block_height(&ntfn.block)
                            == tip.saturating_add(1i64.saturating_add(i as i64))
                }) && copies.iter().all(Option::is_some);

                if consecutive {
                    let mut guard = idx.lock().expect("indexer lock poisoned");
                    let db = guard.db();
                    let prepared = guard.prepare_connect_batch(ntfns, copies);
                    match db.begin(true).map_err(IdxError::from) {
                        Ok(db_tx) => {
                            match guard.process_prepared_connect_batch(&db_tx, ntfns, prepared) {
                                Ok(()) => {
                                    drop(guard);
                                    if let Err(err) = db_tx.commit().map_err(IdxError::from) {
                                        self.cancelled = true;
                                        on_err(err);
                                        return;
                                    }
                                }
                                Err(err) => {
                                    drop(guard);
                                    let _ = db_tx.rollback();
                                    self.cancelled = true;
                                    on_err(err);
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            drop(guard);
                            self.cancelled = true;
                            on_err(err);
                            return;
                        }
                    }

                    let queryer = {
                        let guard = idx.lock().expect("indexer lock poisoned");
                        guard.has_sync_subscribers().then(|| guard.queryer())
                    };
                    if let Some(queryer) = queryer {
                        let best = queryer.best();
                        if let Err(err) = maybe_notify_subscribers(
                            &self.interrupt,
                            &mut *idx.lock().expect("indexer lock poisoned"),
                            best,
                        ) {
                            self.cancelled = true;
                            on_err(err);
                        }
                    } else if interrupt_requested(&self.interrupt) {
                        self.cancelled = true;
                        on_err(indexer_error(ErrorKind::InterruptRequested, INTERRUPT_MSG));
                    }
                    let _ = name;
                    return;
                }
            }
        }

        for (ntfn, copy_slot) in ntfns.iter().zip(copies.iter_mut()) {
            let updated = match (unconfirmed, copy_slot.take()) {
                (Some(u), Some(copy)) => u.with_copy(copy, || self.notify(ntfn)),
                _ => self.notify(ntfn),
            };
            if let Err(err) = updated {
                on_err(err);
            }
        }
    }

    /// Determine the lowest index tip height among the subscribed
    /// indexes and their dependents (dcrd
    /// `findLowestIndexTipHeight`).  dcrd's dependent walk re-reads
    /// the tip of the first dependent at every step of a deeper
    /// chain; with at most one dependent per index in practice the
    /// behavior is identical.
    fn find_lowest_index_tip_height(
        &self,
        queryer: &dyn ChainQueryer,
    ) -> Result<(i64, i64), IdxError> {
        let (best_height, _) = queryer.best();
        let mut lowest_height = best_height;
        for entry in self.subscriptions.values() {
            let (name, idx) = &entry.chain[0];
            let (tip_height, tip_hash) = idx.lock().expect("indexer lock poisoned").tip()?;

            // Ensure the index tip is on the main chain.
            if !queryer.main_chain_has_block(&tip_hash) {
                return Err(IdxError::Other(format!(
                    "{name}: index tip ({tip_hash}) is not on the main chain"
                )));
            }

            if tip_height < lowest_height {
                lowest_height = tip_height;
            }

            // Update the lowest tip height if a dependent has a
            // lower tip height (dcrd reads `sub.dependent.idx.Tip()`
            // at every step of the walk).
            if entry.chain.len() > 1 {
                let first_dependent = &entry.chain[1].1;
                for _ in 1..entry.chain.len() {
                    let (tip_height, _) = first_dependent
                        .lock()
                        .expect("indexer lock poisoned")
                        .tip()?;
                    if tip_height < lowest_height {
                        lowest_height = tip_height;
                    }
                }
            }
        }

        Ok((lowest_height, best_height))
    }

    /// Sync all subscribed indexes to the main chain by connecting
    /// blocks from after the lowest index tip to the current main
    /// chain tip (dcrd `CatchUp`).
    pub fn catch_up(&mut self, queryer: &dyn ChainQueryer) -> Result<(), IdxError> {
        let (lowest_height, best_height) = self.find_lowest_index_tip_height(queryer)?;

        // Nothing to do if all indexes are synced.
        if best_height == lowest_height {
            return Ok(());
        }

        // Create a progress logger for the indexing process below.
        let mut progress_logger = BlockProgressLogger::new("Indexed", self.log.as_ref());

        // At least one index needs to be caught up, so log the details
        // and loop through each block that needs to be indexed.
        log_line(
            self.log.as_ref(),
            LogLevel::Info,
            &format!("Catching up from height {lowest_height} to {best_height}"),
        );

        let mut cached_parent: Option<Arc<MsgBlock>> = None;
        let mut height = lowest_height.saturating_add(1);
        while height <= best_height {
            if interrupt_requested(&self.interrupt) {
                return Err(indexer_error(ErrorKind::InterruptRequested, INTERRUPT_MSG));
            }

            let hash = queryer
                .block_hash_by_height(height)
                .map_err(IdxError::Other)?;

            // Ensure the next tip hash is on the main chain.
            if !queryer.main_chain_has_block(&hash) {
                return Err(indexer_error(
                    ErrorKind::BlockNotOnMainChain,
                    format!(
                        "the next block being synced to ({hash}) at height {height} is \
                         not on the main chain"
                    ),
                ));
            }

            let parent = match &cached_parent {
                None => {
                    let parent_hash = queryer
                        .block_hash_by_height(height.saturating_sub(1))
                        .map_err(IdxError::Other)?;
                    queryer
                        .block_by_hash(&parent_hash)
                        .map_err(IdxError::Other)?
                }
                Some(parent) => parent.clone(),
            };

            let child = queryer.block_by_hash(&hash).map_err(IdxError::Other)?;

            let is_treasury_enabled = queryer
                .is_treasury_agenda_active(&parent.header.block_hash())
                .map_err(IdxError::Other)?;

            let ntfn = IndexNtfn {
                ntfn_type: CONNECT_NTFN,
                block: child.clone(),
                parent,
                is_treasury_enabled,
            };

            // Relay the index update to subscribed indexes.
            let ids: Vec<String> = self.subscriptions.keys().cloned().collect();
            for id in ids {
                if let Err(err) = self.update_index(&id, &ntfn) {
                    self.cancelled = true;
                    return Err(err);
                }
            }

            progress_logger.log_block_height(&child);
            cached_parent = Some(child);
            height = height.saturating_add(1);
        }

        log_line(
            self.log.as_ref(),
            LogLevel::Info,
            &format!("Caught up to height {best_height}"),
        );

        Ok(())
    }

    /// Revert the provided index to a block on the main chain by
    /// repeatedly disconnecting the index tip while it is not on the
    /// main chain (dcrd `recoverIndex`); relayed disconnections reach
    /// the index's dependents exactly as connect updates do.
    pub fn recover_index(&mut self, id: &str) -> Result<(), IdxError> {
        let chain = self.chain_from(id).ok_or_else(|| {
            indexer_error(
                ErrorKind::FetchSubscription,
                format!("{id}: no index update subscription found"),
            )
        })?;
        let idx = chain[0].1.clone();
        let name = idx.lock().expect("indexer lock poisoned").name();

        // Fetch the current tip for the index.
        let (mut height, mut hash) = idx.lock().expect("indexer lock poisoned").tip()?;

        if height < 0 {
            return Err(make_db_err(
                dcroxide_database::ErrorKind::Corruption,
                format!("{name}: corrupt negative tip height {height}"),
            ));
        }

        // Nothing to do if the index does not have any entries yet.
        if height == 0 {
            return Ok(());
        }

        let queryer = idx.lock().expect("indexer lock poisoned").queryer();

        // Nothing to do if the index tip is on the main chain.
        if queryer.main_chain_has_block(&hash) {
            return Ok(());
        }

        log_line(
            self.log.as_ref(),
            LogLevel::Info,
            &format!("{name}: recovering from tip {height} ({hash})"),
        );

        // Create a progress logger for the recovery process below.
        let mut progress_logger = BlockProgressLogger::new("Recovered", self.log.as_ref());

        let mut cached_block: Option<Arc<MsgBlock>> = None;
        while !queryer.main_chain_has_block(&hash) {
            if interrupt_requested(&self.interrupt) {
                return Err(indexer_error(ErrorKind::InterruptRequested, INTERRUPT_MSG));
            }

            // Get the block, unless it's already cached.
            let block = match &cached_block {
                Some(b) => Arc::clone(b),
                None => queryer.block_by_hash(&hash).map_err(IdxError::Other)?,
            };

            let parent_hash = block.header.prev_block;
            let parent = queryer
                .block_by_hash(&parent_hash)
                .map_err(IdxError::Other)?;
            cached_block = Some(parent.clone());

            let is_treasury_enabled = queryer
                .is_treasury_agenda_active(&parent_hash)
                .map_err(IdxError::Other)?;

            let ntfn = IndexNtfn {
                ntfn_type: DISCONNECT_NTFN,
                block: block.clone(),
                parent,
                is_treasury_enabled,
            };

            self.update_chain(&chain, &ntfn)?;

            // Update the tip to the previous block.
            hash = block.header.prev_block;
            height = height.saturating_sub(1);

            progress_logger.log_block_height(&block);
        }

        log_line(
            self.log.as_ref(),
            LogLevel::Info,
            &format!("{name}: index recovered to tip {height} ({hash})"),
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{OnceLock, Weak};

    use dcroxide_chaincfg::Params;
    use dcroxide_chainhash::Hash;
    use dcroxide_database::{Database, Options, Transaction};
    use dcroxide_wire::{BlockHeader, MsgBlock};

    use crate::common::{SyncWaiter, notify_sync_subscribers};

    /// A queryer that records whether the index mutex was held each time
    /// the chain tip was asked for.  The daemon's queryer locks the chain
    /// there, so a held index mutex is one held across a chain wait.
    struct ProbeQueryer {
        params: Params,
        best: (i64, Hash),
        index: OnceLock<Weak<Mutex<dyn Indexer>>>,
        best_calls: AtomicUsize,
        under_index_lock: AtomicUsize,
    }

    impl ChainQueryer for ProbeQueryer {
        fn main_chain_has_block(&self, hash: &Hash) -> bool {
            *hash == self.best.1 || *hash == Hash::ZERO
        }
        fn chain_params(&self) -> &Params {
            &self.params
        }
        fn best(&self) -> (i64, Hash) {
            self.best_calls.fetch_add(1, Ordering::SeqCst);
            let index = self.index.get().and_then(Weak::upgrade).expect("index");
            if index.try_lock().is_err() {
                self.under_index_lock.fetch_add(1, Ordering::SeqCst);
            }
            self.best
        }
        fn block_header_by_hash(&self, _: &Hash) -> Result<dcroxide_wire::BlockHeader, String> {
            unreachable!("not asked by an update")
        }
        fn block_hash_by_height(&self, _: i64) -> Result<Hash, String> {
            unreachable!("not asked by an update")
        }
        fn block_height_by_hash(&self, _: &Hash) -> Result<i64, String> {
            unreachable!("not asked by an update")
        }
        fn block_by_hash(&self, _: &Hash) -> Result<Arc<MsgBlock>, String> {
            unreachable!("not asked by an update")
        }
        fn is_treasury_agenda_active(&self, _: &Hash) -> Result<bool, String> {
            unreachable!("not asked by an update")
        }
    }

    /// An index that only tracks its tip, counting the reads of it.
    struct TipIndex {
        db: Arc<Database>,
        chain: Arc<dyn ChainQueryer>,
        tip: (i64, Hash),
        tip_calls: AtomicUsize,
        subscribers: Vec<SyncWaiter>,
    }

    impl Indexer for TipIndex {
        fn key(&self) -> &'static [u8] {
            b"tipidx"
        }
        fn name(&self) -> &'static str {
            "tip index"
        }
        fn version(&self) -> u32 {
            1
        }
        fn db(&self) -> Arc<Database> {
            Arc::clone(&self.db)
        }
        fn queryer(&self) -> Arc<dyn ChainQueryer> {
            Arc::clone(&self.chain)
        }
        fn tip(&self) -> Result<(i64, Hash), IdxError> {
            self.tip_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.tip)
        }
        fn create(&self, _: &Transaction) -> Result<(), IdxError> {
            Ok(())
        }
        fn process_notification(
            &mut self,
            _: &Transaction,
            ntfn: &IndexNtfn,
        ) -> Result<(), IdxError> {
            self.tip = (block_height(&ntfn.block), ntfn.block.header.block_hash());
            Ok(())
        }
        fn wait_for_sync(&mut self) -> SyncWaiter {
            let waiter: SyncWaiter = Arc::new(core::sync::atomic::AtomicBool::new(false));
            self.subscribers.push(Arc::clone(&waiter));
            waiter
        }
        fn notify_sync_subscribers(&mut self) {
            notify_sync_subscribers(&mut self.subscribers);
        }
        fn has_sync_subscribers(&self) -> bool {
            !self.subscribers.is_empty()
        }
        fn drop_index(
            &self,
            _: &Interrupt,
            _: &Database,
            _: Option<&crate::LogSink>,
        ) -> Result<(), IdxError> {
            Ok(())
        }
    }

    /// A tip index at height 0 subscribed to a fresh subscriber, a
    /// probing queryer whose chain tip is height 1, and the connect
    /// notification for that block.
    struct Fixture {
        _dir: tempfile::TempDir,
        queryer: Arc<ProbeQueryer>,
        index: Arc<Mutex<TipIndex>>,
        subscriber: IndexSubscriber,
        ntfn: IndexNtfn,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let params = dcroxide_chaincfg::simnet_params();
        let opts = Options::new(dir.path().join("db"), params.net.0);
        let db = Arc::new(Database::create(&opts).expect("create"));

        let (mut header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("header");
        header.height = 1;
        let block = Arc::new(MsgBlock {
            header,
            transactions: Vec::new(),
            stransactions: Vec::new(),
        });

        let queryer = Arc::new(ProbeQueryer {
            params,
            best: (1, block.header.block_hash()),
            index: OnceLock::new(),
            best_calls: AtomicUsize::new(0),
            under_index_lock: AtomicUsize::new(0),
        });
        let index = Arc::new(Mutex::new(TipIndex {
            db,
            chain: Arc::clone(&queryer) as Arc<dyn ChainQueryer>,
            tip: (0, Hash::ZERO),
            tip_calls: AtomicUsize::new(0),
            subscribers: Vec::new(),
        }));
        let handle: IndexerHandle = index.clone();
        queryer
            .index
            .set(Arc::downgrade(&handle))
            .unwrap_or_else(|_| unreachable!("set once"));

        let mut subscriber = IndexSubscriber::new(Interrupt::default(), None);
        subscriber
            .subscribe("tip index", handle, NO_PREREQS)
            .expect("subscribe");
        Fixture {
            _dir: dir,
            queryer,
            index,
            subscriber,
            ntfn: IndexNtfn {
                ntfn_type: CONNECT_NTFN,
                block: Arc::clone(&block),
                parent: block,
                is_treasury_enabled: false,
            },
        }
    }

    /// The sync check after an update reads the chain tip with the index
    /// mutex released.  dcrd's readers take no index-wide lock, so the
    /// index lock must not be held while the queryer waits on the chain:
    /// every reader of the index would wait behind a block validation.
    #[test]
    fn the_sync_check_reads_the_chain_tip_without_the_index_lock() {
        let mut f = fixture();
        let synced = f.index.lock().expect("index").wait_for_sync();

        f.subscriber.notify(&f.ntfn).expect("update");

        assert!(
            synced.load(Ordering::SeqCst),
            "the index reached the chain tip, so its sync subscribers are told"
        );
        assert!(f.queryer.best_calls.load(Ordering::SeqCst) > 0);
        assert_eq!(
            f.queryer.under_index_lock.load(Ordering::SeqCst),
            0,
            "the chain tip was read while the index mutex was held"
        );
    }

    /// With no sync waiter registered, as in the daemon, an update reads
    /// its index tip once, for the expected height, and never the chain
    /// tip: dcrd's `maybeNotifySubscribers` reads both only to signal
    /// waiters (review finding C4-p#2).
    #[test]
    fn an_update_without_sync_waiters_skips_the_sync_check_reads() {
        let mut f = fixture();

        f.subscriber.notify(&f.ntfn).expect("update");

        let index = f.index.lock().expect("index");
        assert_eq!(index.tip, (1, f.ntfn.block.header.block_hash()));
        assert_eq!(index.tip_calls.load(Ordering::SeqCst), 1);
        assert_eq!(f.queryer.best_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn recover_index_rejects_corrupt_negative_tip_height() {
        let mut f = fixture();
        f.index.lock().expect("index").tip = (-1, Hash([0xaa; 32]));

        let err = f
            .subscriber
            .recover_index("tip index")
            .expect_err("negative tip height must fail with corruption error");
        assert!(
            matches!(
                err,
                IdxError::Db(ref e) if e.kind == dcroxide_database::ErrorKind::Corruption
            ),
            "expected database Corruption error, got {err:?}"
        );

        let db = f.index.lock().expect("index").db.clone();
        db.update(|tx| {
            let meta = tx.metadata();
            let bucket = meta.create_bucket_if_not_exists(crate::common::INDEX_TIPS_BUCKET_NAME)?;
            let mut raw = [0u8; 36];
            raw[..32].fill(0xbb);
            raw[32..36].copy_from_slice(&(-5i32).to_le_bytes());
            bucket.put(b"corruptidx", &raw)?;
            Ok(())
        })
        .expect("seed corrupt tip row");
        let mut fetched = Ok((Hash::ZERO, 0));
        db.view(|tx| {
            fetched = crate::common::db_fetch_indexer_tip(tx, b"corruptidx");
            Ok(())
        })
        .expect("view db");
        let db_err = fetched.expect_err("db_fetch_indexer_tip must reject negative height");
        assert!(
            matches!(
                db_err,
                IdxError::Db(ref e) if e.kind == dcroxide_database::ErrorKind::Corruption
            ),
            "expected database Corruption error from db_fetch_indexer_tip, got {db_err:?}"
        );
    }
}
