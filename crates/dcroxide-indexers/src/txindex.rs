// SPDX-License-Identifier: ISC
//! The transaction-by-hash index (dcrd indexers `txindex.go`): every
//! transaction in the main chain keyed by hash, with an internal
//! block ID compaction layer mapping each indexed block to a
//! sequential 4-byte ID.

use std::sync::Arc;

use dcroxide_chainhash::{HASH_SIZE, Hash};
use dcroxide_database::{BlockRegion, Bucket, Database, Transaction};
use dcroxide_wire::{MsgBlock, var_int_serialize_size};

use crate::common::{
    ChainQueryer, INTERRUPT_MSG, Indexer, Interrupt, MAX_DELETIONS_PER_BATCH, SyncWaiter,
    create_index, db_put_indexer_tip, drop_index_metadata, exists_index, finish_drop,
    incremental_flat_drop, interrupt_requested, make_db_err, mark_index_deletion,
    notify_sync_subscribers, tip, upgrade_index,
};
use crate::error::{ErrorKind, IdxError, indexer_error};
use crate::log::{LogLevel, LogSink, log_line};
use crate::subscriber::{
    CONNECT_NTFN, DISCONNECT_NTFN, IndexNtfn, IndexSubscriber, IndexerHandle, NO_PREREQS,
    block_height,
};

/// The human-readable name for the index (dcrd `txIndexName`).
pub const TX_INDEX_NAME: &str = "transaction index";

/// The current version of the transaction index (dcrd
/// `txIndexVersion`).
const TX_INDEX_VERSION: u32 = 2;

/// The size of a transaction entry: 4 bytes block id + 4 bytes offset
/// + 4 bytes length + 4 bytes block index (dcrd `txEntrySize`).
const TX_ENTRY_SIZE: usize = 4 + 4 + 4 + 4;

/// The key of the transaction index and the db bucket used to house
/// it (dcrd `txIndexKey`).
pub const TX_INDEX_KEY: &[u8] = b"txbyhashidx";

/// The name of the db bucket used to house the block id -> block
/// hash index (dcrd `idByHashIndexBucketName`).
pub const ID_BY_HASH_INDEX_BUCKET_NAME: &[u8] = b"idbyhashidx";

/// The name of the db bucket used to house the block hash -> block
/// id index (dcrd `hashByIDIndexBucketName`).
pub const HASH_BY_ID_INDEX_BUCKET_NAME: &[u8] = b"hashbyididx";

/// Information about an entry in the transaction index (dcrd
/// `TxIndexEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIndexEntry {
    /// The location of the raw bytes of the transaction.
    pub block_region: BlockRegion,
    /// The index of the transaction within the array of transactions
    /// that comprise a tree of the block.
    pub block_index: u32,
}

/// The start offset and serialized length of a transaction within
/// its block (dcrd `wire.TxLoc`).
pub(crate) type TxLoc = (u32, u32);

/// The offset and length of each transaction within the serialized
/// block, for the regular and stake trees (dcrd
/// `dcrutil.Block.TxLoc`, which derives them from
/// `wire.MsgBlock.DeserializeTxLoc`).
pub(crate) fn tx_loc(block: &MsgBlock) -> (Vec<TxLoc>, Vec<TxLoc>) {
    let mut pos = 180usize.saturating_add(var_int_serialize_size(block.transactions.len() as u64));
    let mut tx_locs = Vec::with_capacity(block.transactions.len());
    for tx in &block.transactions {
        let len = tx.serialize_size();
        tx_locs.push((pos as u32, len as u32));
        pos = pos.saturating_add(len);
    }
    pos = pos.saturating_add(var_int_serialize_size(block.stransactions.len() as u64));
    let mut stx_locs = Vec::with_capacity(block.stransactions.len());
    for tx in &block.stransactions {
        let len = tx.serialize_size();
        stx_locs.push((pos as u32, len as u32));
        pos = pos.saturating_add(len);
    }
    (tx_locs, stx_locs)
}

/// Update or add the hash-to-id and id-to-hash mappings for the
/// provided values (dcrd `dbPutBlockIDIndexEntry`).
fn db_put_block_id_index_entry(db_tx: &Transaction, hash: &Hash, id: u32) -> Result<(), IdxError> {
    let serialized_id = id.to_le_bytes();

    // Add the block hash to ID mapping to the index.
    let meta = db_tx.metadata();
    let hash_index = meta
        .bucket(ID_BY_HASH_INDEX_BUCKET_NAME)
        .ok_or_else(|| bucket_missing(ID_BY_HASH_INDEX_BUCKET_NAME))?;
    hash_index.put(&hash.0, &serialized_id)?;

    // Add the block ID to hash mapping to the index.
    let id_index = meta
        .bucket(HASH_BY_ID_INDEX_BUCKET_NAME)
        .ok_or_else(|| bucket_missing(HASH_BY_ID_INDEX_BUCKET_NAME))?;
    id_index.put(&serialized_id, &hash.0)?;
    Ok(())
}

/// Remove the hash-to-id and id-to-hash mappings for the provided
/// hash (dcrd `dbRemoveBlockIDIndexEntry`).
fn db_remove_block_id_index_entry(db_tx: &Transaction, hash: &Hash) -> Result<(), IdxError> {
    // Remove the block hash to ID mapping.
    let meta = db_tx.metadata();
    let hash_index = meta
        .bucket(ID_BY_HASH_INDEX_BUCKET_NAME)
        .ok_or_else(|| bucket_missing(ID_BY_HASH_INDEX_BUCKET_NAME))?;
    let Some(serialized_id) = hash_index.try_get(&hash.0)? else {
        return Ok(());
    };
    hash_index.delete(&hash.0)?;

    // Remove the block ID to hash mapping.
    let id_index = meta
        .bucket(HASH_BY_ID_INDEX_BUCKET_NAME)
        .ok_or_else(|| bucket_missing(HASH_BY_ID_INDEX_BUCKET_NAME))?;
    id_index.delete(&serialized_id)?;
    Ok(())
}

/// Retrieve the hash for the provided serialized block id (dcrd
/// `dbFetchBlockHashBySerializedID`); a missing entry surfaces dcrd's
/// `errNoBlockIDEntry` message.
fn db_fetch_block_hash_by_serialized_id(
    db_tx: &Transaction,
    serialized_id: &[u8],
) -> Result<Hash, IdxError> {
    let meta = db_tx.metadata();
    let id_index = meta
        .bucket(HASH_BY_ID_INDEX_BUCKET_NAME)
        .ok_or_else(|| bucket_missing(HASH_BY_ID_INDEX_BUCKET_NAME))?;
    let hash_bytes = id_index
        .try_get(serialized_id)?
        .ok_or_else(|| IdxError::Other("no entry in the block ID index".into()))?;

    // dcrd's `copy(hash[:], hashBytes)` (`txindex.go:157-167`) truncates
    // a short row into a zero-padded hash and reports no error, so the
    // corruption surfaces later as a recoverable block-not-found.
    // Slicing panics instead, so fail the way the siblings do
    // (`db_fetch_tx_index_entry` below, `db_fetch_indexer_tip` in
    // `common.rs`): return a typed corruption error for lookup callers
    // (`db_fetch_tx_index_entry`).  `TxIndex::new`'s highest-used-id
    // scan uses `block_id_used` below rather than this helper.
    if hash_bytes.len() < HASH_SIZE {
        return Err(make_db_err(
            dcroxide_database::ErrorKind::Corruption,
            format!("corrupt block ID index entry for block ID {serialized_id:02x?}"),
        ));
    }

    let mut hash = Hash::ZERO;
    hash.0.copy_from_slice(&hash_bytes[..HASH_SIZE]);
    Ok(hash)
}

/// Whether the block id has an entry in the block ID index, for the
/// highest-used-id scan in [`TxIndex::new`] (dcrd `dbFetchBlockHashByID`,
/// `txindex.go:171`, which exists only to be asked this at
/// `txindex.go:376` and `:397`).
///
/// dcrd reads any error from that fetch as "not used yet", which is exact
/// there because the fetch fails only when the row is absent: a short row
/// is zero-padded by `copy` and reported as present.  Here the fetch also
/// fails on a corrupt row, and reading that as absence would restart the
/// id counter over live entries and overwrite them.  So absence is
/// `Ok(false)`, and corruption propagates -- refusing the startup with a
/// message naming the row instead of silently compounding the damage.
fn block_id_used(db_tx: &Transaction, id: u32) -> Result<bool, IdxError> {
    let meta = db_tx.metadata();
    let id_index = meta
        .bucket(HASH_BY_ID_INDEX_BUCKET_NAME)
        .ok_or_else(|| bucket_missing(HASH_BY_ID_INDEX_BUCKET_NAME))?;
    let Some(hash_bytes) = id_index.try_get(&id.to_le_bytes())? else {
        return Ok(false);
    };
    if hash_bytes.len() < HASH_SIZE {
        return Err(make_db_err(
            dcroxide_database::ErrorKind::Corruption,
            format!("corrupt block ID index entry for block ID {id}"),
        ));
    }
    Ok(true)
}

/// Serialize a transaction index entry (dcrd `putTxIndexEntry`).
fn put_tx_index_entry(target: &mut [u8], block_id: u32, tx_loc: TxLoc, block_index: u32) {
    target[0..4].copy_from_slice(&block_id.to_le_bytes());
    target[4..8].copy_from_slice(&tx_loc.0.to_le_bytes());
    target[8..12].copy_from_slice(&tx_loc.1.to_le_bytes());
    target[12..16].copy_from_slice(&block_index.to_le_bytes());
}

/// Store a serialized transaction index entry (dcrd
/// `dbPutTxIndexEntry`) in the index bucket, `None` when it is missing.
/// dcrd resolves the bucket inside the helper, once per transaction;
/// the callers here resolve it once per block and pass it in, which is
/// the same bucket, since nothing the index writes touches the bucket
/// index.  A missing bucket still fails at the first use.
fn db_put_tx_index_entry(
    tx_index: Option<&Bucket<'_>>,
    tx_hash: &Hash,
    serialized_data: &[u8],
) -> Result<(), IdxError> {
    let tx_index = tx_index.ok_or_else(|| bucket_missing(TX_INDEX_KEY))?;
    tx_index.put(&tx_hash.0, serialized_data)?;
    Ok(())
}

/// Fetch the block region for the provided transaction hash (dcrd
/// `dbFetchTxIndexEntry`).  When there is no entry for the provided
/// hash, `None` is returned.
fn db_fetch_tx_index_entry(
    db_tx: &Transaction,
    tx_hash: &Hash,
) -> Result<Option<TxIndexEntry>, IdxError> {
    // Load the record from the database and return now if it doesn't
    // exist.
    let meta = db_tx.metadata();
    let tx_index = meta
        .bucket(TX_INDEX_KEY)
        .ok_or_else(|| bucket_missing(TX_INDEX_KEY))?;
    let Some(serialized_data) = tx_index.try_get(&tx_hash.0)? else {
        return Ok(None);
    };
    if serialized_data.is_empty() {
        return Ok(None);
    }

    // Ensure the serialized data has enough bytes to properly
    // deserialize.
    if serialized_data.len() < TX_ENTRY_SIZE {
        return Err(make_db_err(
            dcroxide_database::ErrorKind::Corruption,
            format!("corrupt transaction index entry for {tx_hash}"),
        ));
    }

    // Load the block hash associated with the block ID.
    let hash =
        db_fetch_block_hash_by_serialized_id(db_tx, &serialized_data[0..4]).map_err(|err| {
            make_db_err(
                dcroxide_database::ErrorKind::Corruption,
                format!("corrupt transaction index entry for {tx_hash}: {err}"),
            )
        })?;

    // Deserialize the final entry.
    let mut offset_bytes = [0u8; 4];
    offset_bytes.copy_from_slice(&serialized_data[4..8]);
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&serialized_data[8..12]);
    let mut index_bytes = [0u8; 4];
    index_bytes.copy_from_slice(&serialized_data[12..16]);
    Ok(Some(TxIndexEntry {
        block_region: BlockRegion {
            hash,
            offset: u32::from_le_bytes(offset_bytes),
            len: u32::from_le_bytes(len_bytes),
        },
        block_index: u32::from_le_bytes(index_bytes),
    }))
}

/// Add a transaction index entry for every transaction in both trees
/// of the passed block (dcrd `dbAddTxIndexEntries`).
fn db_add_tx_index_entries(
    db_tx: &Transaction,
    block: &MsgBlock,
    block_id: u32,
) -> Result<(), IdxError> {
    // The offset and length of the transactions within the
    // serialized block.
    let (tx_locs, stake_tx_locs) = tx_loc(block);

    let tx_index = db_tx.metadata().bucket(TX_INDEX_KEY);
    let add_entries =
        |txns: &[dcroxide_wire::MsgTx], tx_locs: &[(u32, u32)]| -> Result<(), IdxError> {
            let mut serialized = [0u8; TX_ENTRY_SIZE];
            for (i, tx) in txns.iter().enumerate() {
                put_tx_index_entry(&mut serialized, block_id, tx_locs[i], i as u32);
                db_put_tx_index_entry(tx_index.as_ref(), &tx.tx_hash(), &serialized)?;
            }
            Ok(())
        };

    // Add the regular tree transactions.
    add_entries(&block.transactions, &tx_locs)?;

    // Add the stake tree transactions.
    add_entries(&block.stransactions, &stake_tx_locs)
}

/// Remove the most recent transaction index entry for the given hash
/// (dcrd `dbRemoveTxIndexEntry`) from the index bucket, `None` when it
/// is missing; the caller resolves it once per block, as for
/// [`db_put_tx_index_entry`].
fn db_remove_tx_index_entry(tx_index: Option<&Bucket<'_>>, tx_hash: &Hash) -> Result<(), IdxError> {
    let tx_index = tx_index.ok_or_else(|| bucket_missing(TX_INDEX_KEY))?;
    if tx_index.try_get(&tx_hash.0)?.is_none() {
        return Err(IdxError::Other(format!(
            "can't remove non-existent transaction {tx_hash} from the transaction index"
        )));
    }
    tx_index.delete(&tx_hash.0)?;
    Ok(())
}

/// Remove the latest transaction entry for every transaction in both
/// trees of the passed block (dcrd `dbRemoveTxIndexEntries`).
fn db_remove_tx_index_entries(db_tx: &Transaction, block: &MsgBlock) -> Result<(), IdxError> {
    let tx_index = db_tx.metadata().bucket(TX_INDEX_KEY);
    for tx in &block.transactions {
        db_remove_tx_index_entry(tx_index.as_ref(), &tx.tx_hash())?;
    }
    for tx in &block.stransactions {
        db_remove_tx_index_entry(tx_index.as_ref(), &tx.tx_hash())?;
    }
    Ok(())
}

/// A missing-bucket error with dcrd's bucket-not-found shape.
fn bucket_missing(name: &[u8]) -> IdxError {
    make_db_err(
        dcroxide_database::ErrorKind::BucketNotFound,
        format!("{} bucket not found", String::from_utf8_lossy(name)),
    )
}

/// The transaction index's lookups, detached from the index mutex
/// (dcrd's `TxIndex.Entry` and `Tip`, which read the database with no
/// index-wide lock held).
///
/// The daemon shares `TxIndex` behind a mutex that the index writer
/// holds through its wait for the database writer and a whole block's
/// index work.  `getrawtransaction` needs none of that, so it reads
/// through this handle, taken once, and never waits on the writer.
#[derive(Clone)]
pub struct TxIndexQuery {
    db: Arc<Database>,
}

impl TxIndexQuery {
    /// The current index tip (dcrd `TxIndex.Tip`).
    pub fn tip(&self) -> Result<(i64, Hash), IdxError> {
        tip(&self.db, TX_INDEX_KEY)
    }

    /// Details for the provided transaction hash from the transaction
    /// index (dcrd `TxIndex.Entry`).  When there is no entry for the
    /// provided hash, `None` is returned.
    pub fn entry(&self, hash: &Hash) -> Result<Option<TxIndexEntry>, IdxError> {
        let db_tx = self.db.begin(false)?;
        let res = db_fetch_tx_index_entry(&db_tx, hash);
        db_tx.rollback()?;
        res
    }
}

/// The transaction by hash index (dcrd `TxIndex`).
pub struct TxIndex {
    cur_block_id: u32,
    /// Saved `cur_block_id` prior to the current uncommitted transaction
    /// so `rollback_uncommitted` restores it if `db_tx.commit()` fails.
    prev_block_id: Option<u32>,
    db: Arc<Database>,
    chain: Arc<dyn ChainQueryer>,
    subscribers: Vec<SyncWaiter>,
}

impl TxIndex {
    /// Create the transaction index, subscribe it for updates, and
    /// initialize it, finding the highest used block ID (dcrd
    /// `NewTxIndex` + `TxIndex.Init`).
    pub fn new(
        subscriber: &mut IndexSubscriber,
        db: Arc<Database>,
        chain: Arc<dyn ChainQueryer>,
    ) -> Result<Arc<std::sync::Mutex<TxIndex>>, IdxError> {
        let idx = Arc::new(std::sync::Mutex::new(TxIndex {
            cur_block_id: 0,
            prev_block_id: None,
            db,
            chain,
            subscribers: Vec::new(),
        }));

        // The transaction index is an optional index.  It has no
        // prerequisite and is updated asynchronously.
        subscriber
            .subscribe(TX_INDEX_NAME, idx.clone() as IndexerHandle, NO_PREREQS)
            .map_err(IdxError::Other)?;

        // Init.
        let interrupt = subscriber.interrupt();
        let log = subscriber.log().cloned();
        let log = log.as_ref();
        if interrupt_requested(&interrupt) {
            return Err(indexer_error(ErrorKind::InterruptRequested, INTERRUPT_MSG));
        }
        {
            let genesis_hash = {
                let borrowed = idx.lock().expect("indexer lock poisoned");
                let params = borrowed.chain.chain_params();
                params.genesis_hash
            };
            let borrowed = idx.lock().expect("indexer lock poisoned");
            // Finish any drops that were previously interrupted.
            finish_drop(&interrupt, &*borrowed, log)?;
            // Create the initial state for the index as needed.
            create_index(&*borrowed, &genesis_hash)?;
            // Upgrade the index as needed.
            upgrade_index(&interrupt, &*borrowed, &genesis_hash, log)?;
        }

        // Recover the tx index and its dependents to the main chain
        // if needed.
        subscriber.recover_index(TX_INDEX_NAME)?;

        // Find the latest known block id for the internal block id
        // index and initialize it.
        let cur_block_id = {
            let borrowed = idx.lock().expect("indexer lock poisoned");
            let db_tx = borrowed.db.begin(false)?;
            // Scan forward in large gaps to find a block id that
            // doesn't exist yet to serve as an upper bound for the
            // binary search below.
            let mut highest_known = 0u32;
            let mut next_unknown;
            let mut test_block_id = 1u32;
            const INCREMENT: u32 = 100_000;
            loop {
                if !block_id_used(&db_tx, test_block_id)? {
                    next_unknown = test_block_id;
                    break;
                }
                highest_known = test_block_id;
                test_block_id = test_block_id.saturating_add(INCREMENT);
            }
            log_line(
                log,
                LogLevel::Trace,
                &format!(
                    "Forward scan (highest known {highest_known}, next unknown {next_unknown})"
                ),
            );

            let found = if next_unknown == 1 {
                // No used block IDs due to new database.
                0
            } else {
                // Use a binary search to find the final highest used
                // block id.
                loop {
                    test_block_id = highest_known.midpoint(next_unknown);
                    if block_id_used(&db_tx, test_block_id)? {
                        highest_known = test_block_id;
                    } else {
                        next_unknown = test_block_id;
                    }
                    log_line(
                        log,
                        LogLevel::Trace,
                        &format!(
                            "Binary scan (highest known {highest_known}, next unknown \
                             {next_unknown})"
                        ),
                    );
                    if highest_known.saturating_add(1) == next_unknown {
                        break;
                    }
                }
                highest_known
            };
            db_tx.rollback()?;
            found
        };
        idx.lock().expect("indexer lock poisoned").cur_block_id = cur_block_id;

        log_line(
            log,
            LogLevel::Debug,
            &format!("Current internal block ID: {cur_block_id}"),
        );
        Ok(idx)
    }

    /// Add a hash-to-transaction mapping for every transaction in the
    /// passed block (dcrd `TxIndex.connectBlock`).
    fn connect_block(&mut self, db_tx: &Transaction, block: &MsgBlock) -> Result<(), IdxError> {
        // NOTE: The fact that the block can disapprove the regular
        // tree of the previous block is ignored for this index
        // because even though the disapproved transactions no longer
        // apply spend semantics, they still exist within the block
        // and thus have to be processed before the next block
        // disapproves them.

        // Increment the internal block ID to use for the block being
        // connected and add all of the transactions in the block to
        // the index.
        let new_block_id = self.cur_block_id.saturating_add(1);
        db_add_tx_index_entries(db_tx, block, new_block_id)?;

        // Add the new block ID index entry and update the index tip
        // BEFORE mutating `self.cur_block_id` so an error leaves it intact.
        let block_hash = block.header.block_hash();
        db_put_block_id_index_entry(db_tx, &block_hash, new_block_id)?;
        db_put_indexer_tip(db_tx, TX_INDEX_KEY, &block_hash, block_height(block) as i32)?;
        self.prev_block_id = Some(self.cur_block_id);
        self.cur_block_id = new_block_id;
        Ok(())
    }

    /// Remove the hash-to-transaction mapping for every transaction
    /// in the passed block (dcrd `TxIndex.disconnectBlock`).
    fn disconnect_block(&mut self, db_tx: &Transaction, block: &MsgBlock) -> Result<(), IdxError> {
        // Remove all of the transactions in the block from the index.
        db_remove_tx_index_entries(db_tx, block)?;

        // Remove the block ID index entry and update the index tip
        // BEFORE mutating `self.cur_block_id` so an error leaves it intact.
        db_remove_block_id_index_entry(db_tx, &block.header.block_hash())?;
        db_put_indexer_tip(
            db_tx,
            TX_INDEX_KEY,
            &block.header.prev_block,
            (block_height(block).saturating_sub(1)) as i32,
        )?;
        self.prev_block_id = Some(self.cur_block_id);
        self.cur_block_id = self.cur_block_id.saturating_sub(1);
        Ok(())
    }

    /// Details for the provided transaction hash from the transaction
    /// index (dcrd `TxIndex.Entry`).  When there is no entry for the
    /// provided hash, `None` is returned.
    pub fn entry(&self, hash: &Hash) -> Result<Option<TxIndexEntry>, IdxError> {
        self.query().entry(hash)
    }

    /// A lookup handle that does not borrow the index; see
    /// [`TxIndexQuery`].
    pub fn query(&self) -> TxIndexQuery {
        TxIndexQuery {
            db: Arc::clone(&self.db),
        }
    }
}

impl Indexer for TxIndex {
    fn key(&self) -> &'static [u8] {
        TX_INDEX_KEY
    }

    fn name(&self) -> &'static str {
        TX_INDEX_NAME
    }

    fn version(&self) -> u32 {
        TX_INDEX_VERSION
    }

    fn db(&self) -> Arc<Database> {
        self.db.clone()
    }

    fn queryer(&self) -> Arc<dyn ChainQueryer> {
        self.chain.clone()
    }

    fn tip(&self) -> Result<(i64, Hash), IdxError> {
        tip(&self.db, TX_INDEX_KEY)
    }

    fn create(&self, db_tx: &Transaction) -> Result<(), IdxError> {
        let meta = db_tx.metadata();
        meta.create_bucket(ID_BY_HASH_INDEX_BUCKET_NAME)?;
        meta.create_bucket(HASH_BY_ID_INDEX_BUCKET_NAME)?;
        meta.create_bucket(TX_INDEX_KEY)?;
        Ok(())
    }

    fn process_notification(
        &mut self,
        db_tx: &Transaction,
        ntfn: &IndexNtfn,
    ) -> Result<(), IdxError> {
        match ntfn.ntfn_type {
            CONNECT_NTFN => self.connect_block(db_tx, &ntfn.block).map_err(|err| {
                indexer_error(
                    ErrorKind::ConnectBlock,
                    format!("{}: unable to connect block: {err}", self.name()),
                )
            }),
            DISCONNECT_NTFN => self.disconnect_block(db_tx, &ntfn.block).map_err(|err| {
                indexer_error(
                    ErrorKind::DisconnectBlock,
                    format!("{}: unable to disconnect block: {err}", self.name()),
                )
            }),
            other => Err(indexer_error(
                ErrorKind::InvalidNotificationType,
                format!(
                    "{}: unknown notification type received: {}",
                    self.name(),
                    other.0
                ),
            )),
        }
    }

    fn rollback_uncommitted(&mut self) {
        if let Some(prev) = self.prev_block_id.take() {
            self.cur_block_id = prev;
        }
    }

    fn wait_for_sync(&mut self) -> SyncWaiter {
        let waiter: SyncWaiter = Arc::new(core::sync::atomic::AtomicBool::new(false));
        self.subscribers.push(waiter.clone());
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
        interrupt: &Interrupt,
        db: &Database,
        log: Option<&LogSink>,
    ) -> Result<(), IdxError> {
        drop_tx_index(interrupt, db, log)
    }
}

/// Drop the internal block id index (dcrd `dropBlockIDIndex`).
///
/// A bucket that is already gone is an error, as it is in dcrd (ffldb's
/// `ErrBucketNotFound`), and this is a reproduced dcrd bug.
/// [`drop_tx_index`] commits the block-ID deletion and the metadata
/// removal separately, so a crash between the two leaves the drop
/// marker behind with these buckets already gone; every later resumed
/// drop, on a `--txindex` start or a `--droptxindex`, then fails here
/// and the index can neither be dropped nor rebuilt without editing the
/// database by hand.  Recorded in QUIRKS.md; pinned by
/// `a_drop_resumed_after_the_block_id_buckets_went_fails_as_in_dcrd`.
fn drop_block_id_index(db: &Database) -> Result<(), IdxError> {
    let db_tx = db.begin(true)?;
    let res: Result<(), dcroxide_database::Error> = (|| {
        let meta = db_tx.metadata();
        meta.delete_bucket(ID_BY_HASH_INDEX_BUCKET_NAME)?;
        meta.delete_bucket(HASH_BY_ID_INDEX_BUCKET_NAME)?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            db_tx.commit()?;
            Ok(())
        }
        Err(err) => {
            let _ = db_tx.rollback();
            Err(IdxError::Db(err))
        }
    }
}

/// Drop the transaction index from the provided database if it
/// exists (dcrd `DropTxIndex`), logging its progress to `log` as dcrd
/// logs it to the package logger (see [`LogSink`]).
///
/// Unlike the exists address index's drop, dcrd marks the drop in
/// progress before announcing it, and the order is kept.
pub fn drop_tx_index(
    interrupt: &Interrupt,
    db: &Database,
    log: Option<&LogSink>,
) -> Result<(), IdxError> {
    // Nothing to do if the index doesn't already exist.
    if !exists_index(db, TX_INDEX_KEY)? {
        log_line(
            log,
            LogLevel::Info,
            &format!("Not dropping {TX_INDEX_NAME} because it does not exist"),
        );
        return Ok(());
    }

    // Mark that the index is in the process of being dropped so that
    // it can be resumed on the next start if interrupted before the
    // process is complete.
    mark_index_deletion(db, TX_INDEX_KEY)?;

    log_line(
        log,
        LogLevel::Info,
        &format!("Dropping all {TX_INDEX_NAME} entries.  This might take a while..."),
    );

    incremental_flat_drop(
        interrupt,
        db,
        TX_INDEX_KEY,
        TX_INDEX_NAME,
        MAX_DELETIONS_PER_BATCH,
        log,
    )?;

    // Call extra index specific deinitialization for the transaction
    // index.
    drop_block_id_index(db)?;

    // Remove the index tip, version, bucket, and in-progress drop
    // flag now that all index entries have been removed.
    drop_index_metadata(db, TX_INDEX_KEY)?;

    log_line(log, LogLevel::Info, &format!("Dropped {TX_INDEX_NAME}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{
        INDEX_TIPS_BUCKET_NAME, db_put_indexer_version, index_drop_key, mark_index_deletion,
    };
    use dcroxide_database::Options;

    /// A crash after `drop_block_id_index` commits and before
    /// `drop_index_metadata` does leaves the tip, version and drop marker
    /// with the block-ID buckets gone.  dcrd's `DropTxIndex` then fails at
    /// `dropBlockIDIndex` on every resume, and so does the port: the
    /// reproduced bug is kept, not repaired (QUIRKS.md).
    #[test]
    fn a_drop_resumed_after_the_block_id_buckets_went_fails_as_in_dcrd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = Options::new(dir.path().join("db"), 0x12141c16);
        let db = Database::create(&opts).expect("create");

        // The state the crash leaves: the index tip, version and drop
        // marker, and the (already emptied) index bucket, with the
        // block-ID buckets deleted.
        let db_tx = db.begin(true).expect("begin");
        db_tx
            .metadata()
            .create_bucket(INDEX_TIPS_BUCKET_NAME)
            .expect("tips bucket");
        db_put_indexer_tip(&db_tx, TX_INDEX_KEY, &Hash::ZERO, 0).expect("tip");
        db_put_indexer_version(&db_tx, TX_INDEX_KEY, TX_INDEX_VERSION).expect("version");
        db_tx
            .metadata()
            .create_bucket(TX_INDEX_KEY)
            .expect("index bucket");
        db_tx.commit().expect("commit");
        mark_index_deletion(&db, TX_INDEX_KEY).expect("mark");

        let interrupt: Interrupt = Arc::new(core::sync::atomic::AtomicBool::new(false));
        for attempt in 0..2 {
            match drop_tx_index(&interrupt, &db, None) {
                Err(IdxError::Db(err)) => assert_eq!(
                    err.kind,
                    dcroxide_database::ErrorKind::BucketNotFound,
                    "attempt {attempt}: {err}"
                ),
                other => panic!("attempt {attempt}: dcrd fails the resumed drop, got {other:?}"),
            }

            // The marker survives, so the next start resumes the same
            // failing drop.
            let db_tx = db.begin(false).expect("begin");
            let marked = db_tx
                .metadata()
                .bucket(INDEX_TIPS_BUCKET_NAME)
                .is_some_and(|b| b.get(&index_drop_key(TX_INDEX_KEY)).is_some());
            db_tx.rollback().expect("rollback");
            assert!(marked, "attempt {attempt}: the drop marker survives");
        }
    }
}
