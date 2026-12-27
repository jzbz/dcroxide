// SPDX-License-Identifier: ISC
//! The metadata write cache (dcrd ffldb `dbcache.go`): committed
//! metadata accumulates in memory and reaches the durable key/value
//! store only when the cache flushes — after enough time or size, on
//! an explicit flush, and on close.  The flush syncs the flat block
//! files *before* committing the metadata so the metadata can never
//! describe blocks whose bytes did not survive a crash; between
//! flushes a crash simply loses the cached window (the chain re-syncs
//! it), exactly dcrd's behavior.
//!
//! dcrd snapshots an immutable treap, so a reader's snapshot is O(1)
//! and shares structure with the writer.  This port reaches the same
//! property with layered snapshots instead: the overlay is an ordered
//! stack of immutable [`CacheLayer`] maps, newest first, and a
//! snapshot is a clone of the (short) list of layer handles.  A
//! commit writes into the newest layer in place while this cache is
//! that layer's only owner; the moment a reader holds a snapshot
//! naming it, the layer is frozen and the commit starts a fresh layer
//! on top.  The newest layer folds into the next older one at the
//! first commit that finds no snapshot naming that one any more, so a
//! layer a short reader split off costs about the rows committed while
//! the reader held it, and the stack is back to one layer, above any
//! layers a flush in flight captured, as soon as no reader overlaps a
//! commit.  While readers keep a layer frozen, layers are merged back
//! together geometrically — the newest layer merges into the next older
//! one once it has grown to half that layer's entry count — which keeps
//! the stack shallow (typically one to three layers, never more than
//! [`MAX_LAYERS`]) at an amortized cost proportional to the data
//! committed, never to the size of the whole overlay.
//!
//! Because a sealed layer is immutable, a key rewritten while a reader
//! held a snapshot is stored once per layer it was written into, until
//! a merge collapses the copies.  The size accounting counts those
//! copies — see [`DbCache::total_size`] — so the size the flush gates on
//! includes every copy, each at dcrd's node size, which counts an entry's
//! key and value and is not a measure of the memory the entry takes (see
//! [`NODE_FIELDS_SIZE`]).
//!
//! Lookups walk the layers newest to oldest and stop at the first
//! layer holding the key, whether it holds a value or a pending
//! deletion (`None`) — a deletion is an answer, not a miss.  Ordered
//! iteration merges the layers with [`LayerMerge`], where a newer
//! layer's entry shadows every older one for the same key.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::METADATA_TABLE;
use crate::blockfile::{BlockStore, SyncPlan};
use crate::bucketindex::BucketIndex;
use crate::error::{Error, ErrorKind, db_error};
use crate::participant::{FlushWriter, Registration};
use crate::transaction::BUCKET_INDEX_PREFIX;

/// The default size for the database cache: 512 MiB.  A UTXO cache flush
/// that only its size limit tripped does not force a flush of this cache,
/// so its rows wait here, and this ceiling is the most they wait for.
/// The flush interval, or a flush participant that asks for one, can come
/// first.
pub(crate) const DEFAULT_CACHE_SIZE: u64 = 512 * 1024 * 1024;

/// The default number of seconds between flushes (dcrd
/// `defaultFlushSecs`, five minutes).
pub(crate) const DEFAULT_FLUSH_SECS: u64 = 300;

/// Maximum value length stored inline inside [`LiveVal`] without touching a
/// heap slab.  At 22 bytes, `Option<LiveVal>` occupies 24 bytes on 64-bit
/// targets — identical to `Option<Vec<u8>>` — keeping each [`CacheLayer`]
/// slot at 72 bytes.
pub(crate) const INLINE_VAL_MAX: usize = 22;

/// Shared byte backing for [`LiveVal::Slab`] entries committed by one
/// transaction.  Once registered via [`DbCache::track_slab`], its allocated
/// capacity is added to the active era's atomic counter and subtracted
/// automatically in [`Drop`] when the last referencing overlay entry drops,
/// keeping `retained_slab_bytes` exact in O(1) per commit without scanning
/// every slab in the overlay.
pub(crate) struct SlabBuf {
    data: Vec<u8>,
    tracked: OnceLock<Arc<AtomicU64>>,
}

impl SlabBuf {
    #[inline]
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            tracked: OnceLock::new(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        self.data.capacity()
    }

    #[inline]
    fn track(&self, counter: &Arc<AtomicU64>) {
        let cap = self.data.capacity() as u64;
        if cap > 0 && self.tracked.get().is_none() {
            counter.fetch_add(cap, Ordering::Relaxed);
            if self.tracked.set(Arc::clone(counter)).is_err() {
                counter.fetch_sub(cap, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for SlabBuf {
    fn drop(&mut self) {
        if let Some(counter) = self.tracked.get() {
            counter.fetch_sub(self.data.capacity() as u64, Ordering::Release);
        }
    }
}

/// A live value in a [`CacheLayer`]: held inline up to [`INLINE_VAL_MAX`]
/// bytes, or referencing a shared immutable byte slab produced by a
/// committed transaction so millions of UTXO and metadata rows avoid
/// per-row cross-thread heap allocations and frees.
#[derive(Clone)]
pub(crate) enum LiveVal {
    Inline {
        len: u8,
        bytes: [u8; INLINE_VAL_MAX],
    },
    Slab {
        buf: Arc<SlabBuf>,
        offset: u32,
        len: u32,
    },
    Owned(Arc<Vec<u8>>),
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Option<LiveVal>>() == 24);

impl LiveVal {
    #[inline]
    pub(crate) fn inline_from(slice: &[u8]) -> Option<LiveVal> {
        if slice.len() > INLINE_VAL_MAX {
            return None;
        }
        let mut bytes = [0u8; INLINE_VAL_MAX];
        bytes[..slice.len()].copy_from_slice(slice);
        Some(LiveVal::Inline {
            len: slice.len() as u8,
            bytes,
        })
    }

    #[inline]
    pub(crate) fn from_vec(v: Vec<u8>) -> LiveVal {
        if let Some(inline) = Self::inline_from(&v) {
            return inline;
        }
        LiveVal::Owned(Arc::new(v))
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            LiveVal::Inline { len, bytes } => &bytes[..usize::from(*len)],
            LiveVal::Slab { buf, offset, len } => {
                let start = *offset as usize;
                let end = start.saturating_add(*len as usize);
                &buf.data[start..end]
            }
            LiveVal::Owned(v) => v.as_slice(),
        }
    }

    #[inline]
    pub(crate) fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }
}

impl std::ops::Deref for LiveVal {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for LiveVal {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::fmt::Debug for LiveVal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for LiveVal {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for LiveVal {}

impl PartialEq<Vec<u8>> for LiveVal {
    #[inline]
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<LiveVal> for Vec<u8> {
    #[inline]
    fn eq(&self, other: &LiveVal) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl From<Vec<u8>> for LiveVal {
    #[inline]
    fn from(v: Vec<u8>) -> LiveVal {
        LiveVal::from_vec(v)
    }
}

/// One immutable layer of the cache overlay: key to live value, or
/// `None` for a pending deletion of a stored key.
pub(crate) type CacheLayer = BTreeMap<LayerKey, Option<LiveVal>>;

/// The longest key a [`LayerKey`] holds in place, in bytes.  A key that
/// keeps its bytes on the heap takes 48 bytes on a 64-bit target: the
/// two words of its first sixteen bytes, the three of its buffer and a
/// tag.  A tag, a length and this many bytes held in place fill the
/// same 48; one byte more would make every key 56, and every slot of a
/// layer larger with it.  A UTXO row's key, the one a sync stages most,
/// has 44 bytes at most: a bucket id, the two bytes `[3, 3]`, a hash, a
/// byte of tree and up to five of output index.
const INLINE_KEY_MAX: usize = 46;

// A key held in place has its first sixteen bytes to read the words from
// and keeps its length in a byte.
const _: () = assert!(INLINE_KEY_MAX >= 16 && INLINE_KEY_MAX <= u8::MAX as usize);

/// The key of a database row, in the pending sets of the transaction
/// that stages it and in the overlay entry it becomes: its bytes, held
/// in the key itself when there are no more than [`INLINE_KEY_MAX`] of
/// them, and on the heap, with the first sixteen also beside the
/// pointer, when there are more.  Either way a search compares the
/// first sixteen bytes of two keys without following a pointer.
///
/// A layer's searches run through the comparisons of [`KeyProbe`],
/// which order keys exactly as their bytes order (`[u8]`'s `Ord`), so a
/// layer's order, and every walk of it, is the order of the bytes.
/// Comparing the bytes themselves cost a call into the C library's
/// `memcmp`, on two pointers into the heap, for every key a descent
/// visited.  Overlay keys start with a four-byte bucket id, and a UTXO
/// row's with the two bytes `[3, 3]` after it, so sixteen bytes still
/// hold ten bytes of its hash: two keys a search compares go on to
/// the rest of their bytes only when they share those eighty bits as
/// well.
///
/// A key held in place is built where its row is staged
/// ([`LayerKey::concat`]) and moved from there into the transaction's
/// pending set and on into the layer, so no allocation is made for it
/// and none is freed when the layer is dropped.  With the bytes on the
/// heap every staged row cost an allocation for its key, and a free
/// when the layer that held it was dropped.
///
/// The key takes 48 bytes of a layer's slot whatever its length (see
/// [`NODE_FIELDS_SIZE`]).  The size the flush gates on is taken from the
/// key's length, as dcrd's is, and is the same whichever way the key
/// holds its bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LayerKey(KeyProbe<'static>);

impl LayerKey {
    /// The key whose bytes are `bytes`.  A key too long to hold in
    /// place keeps the buffer as it is.
    pub(crate) fn new(bytes: Vec<u8>) -> LayerKey {
        #[cfg(test)]
        count_key_built(false);
        match KeyRepr::in_place(&[&bytes]) {
            Some(key) => LayerKey(KeyProbe(key)),
            None => LayerKey::on_the_heap(bytes),
        }
    }

    /// The key whose bytes are those of `parts`, one part after another,
    /// built without a buffer for them when it is held in place.
    #[inline]
    pub(crate) fn concat(parts: &[&[u8]]) -> LayerKey {
        let in_place = KeyRepr::in_place(parts);
        #[cfg(test)]
        count_key_built(in_place.is_some());
        match in_place {
            Some(key) => LayerKey(KeyProbe(key)),
            None => LayerKey::on_the_heap(parts.concat()),
        }
    }

    /// The key that keeps `bytes` on the heap.
    fn on_the_heap(bytes: Vec<u8>) -> LayerKey {
        LayerKey(KeyProbe(KeyRepr::Heap {
            head: head_words(&bytes),
            bytes,
        }))
    }

    /// The key's bytes.
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.0.bytes()
    }

    /// Whether the key's bytes lie inside the key itself, read from
    /// where they are rather than from how the key says it holds them.
    #[cfg(test)]
    pub(crate) fn lies_in_place(&self) -> bool {
        let key = std::ptr::from_ref(self).addr();
        let bytes = self.as_bytes().as_ptr_range();
        key <= bytes.start.addr() && bytes.end.addr() <= key.saturating_add(size_of::<LayerKey>())
    }
}

impl From<Vec<u8>> for LayerKey {
    fn from(bytes: Vec<u8>) -> LayerKey {
        LayerKey::new(bytes)
    }
}

/// How many keys a thread has built, each way a key is built
/// ([`KEYS_BUILT`]).
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeysBuilt {
    /// The keys [`LayerKey::concat`] built in place.
    pub(crate) in_place: usize,
    /// The keys built with a buffer: every one [`LayerKey::new`] was
    /// handed, whether the key kept it or not, and every one
    /// [`LayerKey::concat`] made for parts too long to hold in place.
    pub(crate) with_a_buffer: usize,
}

#[cfg(test)]
thread_local! {
    /// The keys the calling thread has built, so a test can see that a
    /// row staged or looked up builds one key, in place, and none with a
    /// buffer.  It counts keys and not what the allocator is asked for:
    /// a buffer made beside a key and never handed to one is not seen.
    pub(crate) static KEYS_BUILT: std::cell::Cell<KeysBuilt> = const {
        std::cell::Cell::new(KeysBuilt {
            in_place: 0,
            with_a_buffer: 0,
        })
    };
}

/// Count a key built in [`KEYS_BUILT`], in place or with a buffer.
#[cfg(test)]
fn count_key_built(in_place: bool) {
    let mut built = KEYS_BUILT.get();
    if in_place {
        built.in_place = built.in_place.saturating_add(1);
    } else {
        built.with_a_buffer = built.with_a_buffer.saturating_add(1);
    }
    KEYS_BUILT.set(built);
}

impl<'a> std::borrow::Borrow<KeyProbe<'a>> for LayerKey {
    fn borrow(&self) -> &KeyProbe<'a> {
        &self.0
    }
}

/// A set of keys is also searched by a key's bytes alone, which is sound
/// because the keys order as their bytes do.  A transaction reads its
/// pending sets this way: such a search compares whole byte strings,
/// where one by a [`KeyProbe`] or by another key compares the words
/// first.
impl std::borrow::Borrow<[u8]> for LayerKey {
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// A key as the searches of a layer compare it: the first sixteen bytes
/// as two big-endian words, zero after the end of a shorter key, then
/// the bytes.  A layer's [`LayerKey`]s hold their bytes; a lookup borrows
/// the caller's slice ([`KeyProbe::of`]), so it allocates nothing.
///
/// The words decide every comparison they can, and they order keys as
/// the bytes do: where the padded words first differ at a byte both
/// keys have, the bytes differ there too, and where one key has run
/// out, its zero is below the other's byte there, which is then not
/// zero, and the shorter key is a prefix of the longer one.  Equal words
/// fall through to the bytes.
///
/// Two keys are equal, and ordered, by their words and bytes alone,
/// whichever way each holds them: a key held in place equals a probe
/// borrowing the same bytes, and sorts among keys on the heap where its
/// bytes put it.
#[derive(Clone, Debug)]
pub(crate) struct KeyProbe<'a>(KeyRepr<'a>);

/// How a key holds its bytes.  Nothing compares two of these but through
/// [`KeyRepr::head`] and [`KeyRepr::bytes`]: an order or an equality of
/// the variants themselves would set keys held one way apart from keys
/// held another.
#[derive(Clone, Debug)]
enum KeyRepr<'a> {
    /// The first `len` bytes of `bytes` are the key and the rest are
    /// zero, so the first sixteen read as the words whatever `len` is.
    Inline {
        /// How many bytes the key has.
        len: u8,
        /// The key, then zeros.
        bytes: [u8; INLINE_KEY_MAX],
    },
    /// A key longer than [`INLINE_KEY_MAX`] bytes, with its words.
    Heap {
        /// The words of `bytes`.
        head: [u64; 2],
        /// The key.
        bytes: Vec<u8>,
    },
    /// The slice a lookup was handed, with its words.
    Borrowed {
        /// The words of `bytes`.
        head: [u64; 2],
        /// The key.
        bytes: &'a [u8],
    },
}

impl KeyRepr<'static> {
    /// `parts`, one after another, as a key held in place, or `None`
    /// when they come to more than [`INLINE_KEY_MAX`] bytes.
    #[inline]
    fn in_place(parts: &[&[u8]]) -> Option<KeyRepr<'static>> {
        let mut bytes = [0u8; INLINE_KEY_MAX];
        let mut len = 0usize;
        for part in parts {
            let end = len.checked_add(part.len())?;
            bytes.get_mut(len..end)?.copy_from_slice(part);
            len = end;
        }
        Some(KeyRepr::Inline {
            len: u8::try_from(len).ok()?,
            bytes,
        })
    }
}

impl KeyRepr<'_> {
    /// The key's bytes.
    #[inline]
    fn bytes(&self) -> &[u8] {
        match self {
            KeyRepr::Inline { len, bytes } => bytes.get(..usize::from(*len)).unwrap_or(bytes),
            KeyRepr::Heap { bytes, .. } => bytes,
            KeyRepr::Borrowed { bytes, .. } => bytes,
        }
    }

    /// The key's first sixteen bytes as two big-endian words, zero past
    /// its end: [`head_words`] of [`Self::bytes`].
    #[inline]
    fn head(&self) -> [u64; 2] {
        match self {
            KeyRepr::Inline { bytes, .. } => {
                let Some(first) = bytes.first_chunk::<16>() else {
                    unreachable!("a key held in place has room for its words")
                };
                words(first)
            }
            KeyRepr::Heap { head, .. } | KeyRepr::Borrowed { head, .. } => *head,
        }
    }
}

impl<'a> KeyProbe<'a> {
    /// The probe for a lookup of `key`.
    pub(crate) fn of(key: &'a [u8]) -> KeyProbe<'a> {
        KeyProbe(KeyRepr::Borrowed {
            head: head_words(key),
            bytes: key,
        })
    }
}

impl PartialEq for KeyProbe<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.head() == other.0.head() && *self.0.bytes() == *other.0.bytes()
    }
}

impl Eq for KeyProbe<'_> {}

impl PartialOrd for KeyProbe<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for KeyProbe<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .head()
            .cmp(&other.0.head())
            .then_with(|| (*self.0.bytes()).cmp(other.0.bytes()))
    }
}

/// The first sixteen bytes of `key` as two big-endian words, zero past
/// its end.
#[inline]
fn head_words(key: &[u8]) -> [u64; 2] {
    let mut head = [0u8; 16];
    let len = key.len().min(16);
    head[..len].copy_from_slice(&key[..len]);
    words(&head)
}

/// Sixteen bytes as two big-endian words.
#[inline]
fn words(head: &[u8; 16]) -> [u64; 2] {
    let ([high, low], _) = head.as_chunks::<8>() else {
        unreachable!("sixteen bytes are two words")
    };
    [u64::from_be_bytes(*high), u64::from_be_bytes(*low)]
}

/// The bytes each overlay entry is counted at beyond its key and value
/// (dcrd treap `nodeFieldsSize`,
/// `database/internal/treap/common.go:22`), for live values and pending
/// deletions alike: dcrd's `nodeSize` is this plus the key and value
/// lengths, and `needsFlush` gates on the sum.
///
/// dcrd sizes it from a treap node's fields.  This port's entry is a
/// slot of a [`CacheLayer`], 72 bytes as well on a 64-bit target: the
/// 48 of a [`LayerKey`] and the 24 of the handle on its value, for live
/// values and deletions alike.  A key of up to [`INLINE_KEY_MAX`] bytes
/// lies in the slot, so beyond the entry's key and value the slot holds
/// 72 bytes less the key's length; a longer key is on the heap, and the
/// slot's 72 are all beyond it.  The slots a layer's nodes hold empty
/// come on top of either.  Counting key and value bytes alone put the
/// figure 2-4x under the memory held for the small rows that dominated
/// this store then: before ADR-0011, an `existsaddridx` row went
/// through the overlay as a 25-byte key and an empty value.
const NODE_FIELDS_SIZE: u64 = 72;

/// The size one entry is counted at (dcrd treap `nodeSize`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "72 plus the lengths of a key and value held in memory at once, so the sum is far \
              below u64::MAX"
)]
fn node_size(key_len: usize, value: Option<&[u8]>) -> u64 {
    NODE_FIELDS_SIZE + key_len as u64 + value.map_or(0, |v| v.len() as u64)
}

/// The layers a flush retired, as [`FlushBatch::into_retired`] hands them
/// back: no longer published, and freed when the last handle on each is
/// dropped.
pub(crate) type RetiredLayers = Vec<Arc<CacheLayer>>;

/// An overlay capture handed to [`DbCache::sync_blocks`],
/// [`DbCache::open`], [`DbCache::fill`] and [`DbCache::commit`], which
/// persist it with no lock held.
///
/// It owns `Arc`s on the captured layers, which does two things: the
/// contents cannot change under the commit (every `Arc::try_unwrap` in
/// the write path fails while it is held, so writers seal a new layer
/// instead of mutating one of these), and the layers stay alive even
/// though they are still published for readers.
pub(crate) struct FlushBatch {
    layers: Vec<Arc<CacheLayer>>,
    bytes: u64,
    /// How many commits had been published when the batch was captured
    /// ([`DbCache::commits`]): the batch holds every one of them that is
    /// not already in the store, so once its commit has landed all of
    /// them are durable.
    pub(crate) through: u64,
    write_log: Option<crate::WriteLogSink>,
    take_stats: bool,
    /// Whether an observer will see this flush, which is what the I/O
    /// and processor time counters of [`crate::FlushPhase`] are read for.
    observed: bool,
    started: Instant,
    /// The waits for the writer semaphore as of this flush, for the
    /// observer; set by the flush's caller, which holds the semaphore.
    pub(crate) writer_waits: crate::WriterWaits,
    /// Whether `Database::flush` or `Database::close` asked for this
    /// flush, rather than a commit's own flush check; set by the flush's
    /// caller.
    pub(crate) explicit: bool,
    /// What the caller spent waiting for the previous flush's commit to
    /// end before it captured this one; set by the flush's caller.
    pub(crate) waited: Duration,
    /// Whether the commit was handed to another thread
    /// ([`Self::hand_off`]).
    background: bool,
    /// The time from the capture to that hand-off; unused for a flush
    /// whose commit ran on the capturing thread.
    foreground: Duration,
    /// What the flush pinned and what the process held around it, for
    /// the observer ([`crate::FlushMemory`]).  The capture fills in the
    /// layers, the flush's caller the readings it takes on the way, and
    /// [`DbCache::retire`] the rest.
    pub(crate) memory: crate::FlushMemory,
    /// Whether the commit is made with a read snapshot of the store held
    /// across it ([`crate::FlushObservation::snapshot`]); set by the
    /// flush's caller.
    pub(crate) snapshot: bool,
    /// A test's probe, run as the batch is dropped.  Fields are dropped
    /// in the order they are declared, so a batch dropped whole has let
    /// go of [`Self::layers`] by then; one taken apart by
    /// [`Self::into_retired`] runs it with those handles still held.
    #[cfg(test)]
    pub(crate) on_drop: DropProbe,
}

/// A closure a test plants for [`FlushBatch::on_drop`].
#[cfg(test)]
pub(crate) type BatchProbe = Arc<dyn Fn() + Send + Sync>;

/// Runs its closure, if it has one, when it is dropped.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct DropProbe(pub(crate) Option<BatchProbe>);

#[cfg(test)]
impl Drop for DropProbe {
    fn drop(&mut self) {
        if let Some(probe) = self.0.take() {
            probe();
        }
    }
}

impl FlushBatch {
    /// Whether an observer will see this flush: the readings of
    /// [`crate::FlushMemory`] are taken only for one.
    pub(crate) fn observed(&self) -> bool {
        self.observed
    }

    /// Record that the rest of this flush, its rows and its commit, is
    /// leaving the capturing thread: everything from the capture to here
    /// ran on it, with the writer semaphore held.
    pub(crate) fn hand_off(&mut self) {
        self.background = true;
        self.foreground = self.started.elapsed();
    }

    /// Undo [`Self::hand_off`] for a commit that could not leave after
    /// all, and so runs on the capturing thread like any other.
    pub(crate) fn take_back(&mut self) {
        self.background = false;
        self.foreground = Duration::ZERO;
    }

    /// The batch's handles on the layers it captured, and nothing else of
    /// it: what a flush that [`DbCache::retire`] took out of the overlay
    /// still holds of them, for its caller to drop once that caller holds
    /// no lock another thread waits on.
    pub(crate) fn into_retired(self) -> RetiredLayers {
        self.layers
    }
}

/// A flush's write transaction, open and empty: what [`DbCache::open`]
/// hands to [`DbCache::fill`], on the capturing thread or on the thread
/// the flush is handed to.
pub(crate) struct FillJob {
    tx: redb::WriteTransaction,
    /// What [`DbCache::sync_blocks`] measured, carried into the outcome;
    /// for a flush whose block sync is left to [`DbCache::fill`], what
    /// that sync measures.
    block_sync: crate::FlushPhase,
    /// The block sync the capture left to the thread that commits
    /// ([`Self::defer_block_sync`]), which [`DbCache::fill`] runs before
    /// it writes anything.
    pending_sync: Option<SyncPlan>,
    /// Whether the participant was sealed: [`DbCache::fill`] calls its
    /// `contribute` after the overlay's rows, and its `finished` is owed
    /// from here on, whatever happens to the flush.
    sealed: bool,
}

impl FillJob {
    /// Whether the participant was sealed for this flush, and so is owed
    /// its `finished`.
    pub(crate) fn sealed(&self) -> bool {
        self.sealed
    }

    /// Leave the flush's block sync, taken as `plan` on the capturing
    /// thread at the capture, to [`DbCache::fill`], which runs it on the
    /// thread that commits before any row goes into the transaction.
    pub(crate) fn defer_block_sync(&mut self, plan: SyncPlan) {
        debug_assert!(
            self.pending_sync.is_none(),
            "a flush's block sync was deferred twice"
        );
        self.pending_sync = Some(plan);
    }
}

/// A flush's write transaction, filled and not yet committed: what
/// [`DbCache::fill`] hands to [`DbCache::commit`].
pub(crate) struct CommitJob {
    tx: redb::WriteTransaction,
    /// What the flush has measured so far; the commit adds its own phase.
    outcome: FlushOutcome,
    /// [`FlushBatch::observed`], for the commit's timer.
    observed: bool,
}

/// What [`DbCache::open`] made of a captured batch.
#[allow(
    clippy::large_enum_variant,
    reason = "one is made per flush and handed straight to its caller; boxing the write \
              transaction would add an allocation and save nothing"
)]
pub(crate) enum Opened {
    /// Nothing to commit: an empty overlay and no participant work.  The
    /// block files were still synced.
    Empty(FlushOutcome),
    /// An open write transaction, the participant sealed if it had work,
    /// ready for [`DbCache::fill`].
    Tx(FillJob),
}

/// What a completed commit reports back for the observer.
pub(crate) struct FlushOutcome {
    dirty_entries: usize,
    stats_elapsed: Duration,
    sampled: Option<crate::RawStats>,
    block_sync: crate::FlushPhase,
    insert: crate::FlushPhase,
    commit: crate::FlushPhase,
    /// Set when the flush participant contributed to this flush.
    participant: Option<crate::ParticipantStats>,
}

impl FlushOutcome {
    /// This outcome with the block sync phase measured after it was made:
    /// that of an empty flush whose block sync was left to run after the
    /// write transaction would have been opened.
    pub(crate) fn with_block_sync(mut self, block_sync: crate::FlushPhase) -> FlushOutcome {
        self.block_sync = block_sync;
        self
    }

    /// A successful outcome with nothing to report, for tests that drive
    /// retirement without running a real commit.
    #[cfg(test)]
    pub(crate) fn for_test() -> FlushOutcome {
        FlushOutcome {
            dirty_entries: 0,
            stats_elapsed: Duration::ZERO,
            sampled: None,
            block_sync: crate::FlushPhase::default(),
            insert: crate::FlushPhase::default(),
            commit: crate::FlushPhase::default(),
            participant: None,
        }
    }
}

/// The calling thread's storage I/O so far, `(read_bytes, write_bytes)`
/// from Linux's `/proc/thread-self/io`; `None` elsewhere, or where the
/// kernel keeps no task I/O accounting.
///
/// Per thread rather than `/proc/self/io`, because block serving and RPC
/// run beside a flush and their reads would land in its figures.  redb
/// does its I/O on the thread that calls it, which is the flushing one.
fn thread_io() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let io = String::from_utf8(read_proc("/proc/thread-self/io")?).ok()?;
        let (mut read, mut write) = (None, None);
        for line in io.lines() {
            if let Some(v) = line.strip_prefix("read_bytes:") {
                read = v.trim().parse().ok();
            } else if let Some(v) = line.strip_prefix("write_bytes:") {
                write = v.trim().parse().ok();
            }
        }
        Some((read?, write?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The calling thread's processor time so far, `(utime, stime)` from
/// Linux's `/proc/thread-self/stat`, in clock ticks: the time it has run
/// in user mode and in the kernel.  `None` elsewhere.
///
/// Per thread for [`thread_io`]'s reason.
fn thread_times() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        parse_stat_times(&read_proc("/proc/thread-self/stat")?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The calling thread's time on a processor and its time runnable but
/// waiting for one so far, both in nanoseconds, from Linux's
/// `/proc/thread-self/schedstat`; `None` elsewhere, and where the kernel
/// has no such file.  A kernel that has the file but keeps no scheduler
/// accounting writes zeros in it.
///
/// The two do not add up to the wall time between two readings: the
/// rest of it the thread spent asleep, which in a flush is waiting for
/// storage or for a lock.  The kernel brings a running thread's time on
/// a processor up to date at a scheduler tick or a context switch, not
/// when the file is read, so a reading can trail the thread by up to a
/// tick; so can those of [`thread_times`] where, as on x86 and ARM, the
/// kernel reports them as a division of the same figure.
fn thread_sched() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        parse_schedstat(&read_proc("/proc/thread-self/schedstat")?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The contents of the `/proc` file at `path`; `None` when it cannot be
/// read.  The counters above all read through here, and so do the
/// readings of the process's memory ([`crate::ProcessMemory`]).
#[cfg(target_os = "linux")]
pub(crate) fn read_proc(path: &str) -> Option<Vec<u8>> {
    #[cfg(test)]
    PROC_READS.with(|reads| reads.set(reads.get().saturating_add(1)));
    std::fs::read(path).ok()
}

#[cfg(test)]
thread_local! {
    /// How many `/proc` files the calling thread has asked for through
    /// `read_proc`, for the tests that an unobserved flush reads none.
    static PROC_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// `utime` and `stime`, in clock ticks, from the contents of a
/// `/proc/<pid>/stat` file (`proc_pid_stat(5)`).
///
/// The second field is the thread's name in parentheses, and a name may
/// itself hold spaces, parentheses and bytes that are not UTF-8 (the
/// kernel cuts a name at 15 bytes, wherever that falls), so the fields
/// are counted from the last `)` of the file: everything after the name
/// is a state letter and numbers.  From there `utime` and `stime` are the
/// twelfth and thirteenth fields, the file's fourteenth and fifteenth.
#[cfg(any(target_os = "linux", test))]
fn parse_stat_times(stat: &[u8]) -> Option<(u64, u64)> {
    let name_end = stat.iter().rposition(|&byte| byte == b')')?;
    let rest = std::str::from_utf8(stat.get(name_end.checked_add(1)?..)?).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    let utime = fields.nth(11)?.parse().ok()?;
    let stime = fields.next()?.parse().ok()?;
    Some((utime, stime))
}

/// The first two fields of a `/proc/<pid>/schedstat` file: nanoseconds
/// on a processor, and nanoseconds runnable but waiting for one.
#[cfg(any(target_os = "linux", test))]
fn parse_schedstat(schedstat: &[u8]) -> Option<(u64, u64)> {
    let mut fields = std::str::from_utf8(schedstat)
        .ok()?
        .split_ascii_whitespace();
    let on_cpu = fields.next()?.parse().ok()?;
    let waiting = fields.next()?.parse().ok()?;
    Some((on_cpu, waiting))
}

/// Milliseconds in one clock tick of `/proc/<pid>/stat`.  The kernel
/// writes process times there in units of its `USER_HZ`, which its
/// generic definition, the one x86, ARM and RISC-V take, sets to 100 a
/// second (alpha's is 1024).
const MS_PER_CLOCK_TICK: u64 = 10;

/// What each of a pair of counters grew by since `before`, read again by
/// `read`; `None`, with nothing read, when `before` is.
fn grown(
    before: Option<(u64, u64)>,
    read: impl FnOnce() -> Option<(u64, u64)>,
) -> Option<(u64, u64)> {
    let (first, second) = before?;
    let (first_now, second_now) = read()?;
    Some((
        first_now.saturating_sub(first),
        second_now.saturating_sub(second),
    ))
}

/// Times one phase of a flush, reading the thread's I/O and processor
/// time counters at either end when an observer will see the result.
///
/// The processor time counters are read nearest the phase at both ends,
/// so the reads of the I/O counters are outside what they measure; the
/// wall time is taken inside all of them.
struct PhaseTimer {
    started: Instant,
    io: Option<(u64, u64)>,
    times: Option<(u64, u64)>,
    sched: Option<(u64, u64)>,
}

impl PhaseTimer {
    fn start(observed: bool) -> PhaseTimer {
        PhaseTimer {
            io: if observed { thread_io() } else { None },
            times: if observed { thread_times() } else { None },
            sched: if observed { thread_sched() } else { None },
            started: Instant::now(),
        }
    }

    fn finish(self) -> crate::FlushPhase {
        let elapsed = self.started.elapsed();
        let sched = grown(self.sched, thread_sched);
        let times = grown(self.times, thread_times);
        let io = grown(self.io, thread_io);
        let ms = |ticks: u64| ticks.saturating_mul(MS_PER_CLOCK_TICK);
        crate::FlushPhase {
            elapsed,
            read_bytes: io.map(|(read, _)| read),
            write_bytes: io.map(|(_, write)| write),
            utime_ms: times.map(|(utime, _)| ms(utime)),
            stime_ms: times.map(|(_, stime)| ms(stime)),
            on_cpu_ns: sched.map(|(on_cpu, _)| on_cpu),
            runq_wait_ns: sched.map(|(_, waiting)| waiting),
        }
    }
}

/// The ceiling on how many layers a snapshot may hold.  Every layer a
/// lookup must probe before it can answer "not cached" costs one
/// `BTreeMap` search, so the depth is a direct multiplier on the miss
/// path; eight keeps that within a small constant while still leaving
/// the geometric merge rule room for a 2^8 spread between the newest
/// and oldest layer sizes.  Reaching the ceiling forces a merge of the
/// two newest (and, after the geometric pass, smallest) layers.
const MAX_LAYERS: usize = 8;

/// A point-in-time view of the cache overlay: the layers that were
/// sealed or live when the snapshot was taken, newest first.  Cloning
/// one clones only the layer handles, never the maps.
#[derive(Default)]
pub(crate) struct CacheSnapshot {
    /// The overlay layers, newest first.  Every layer named here is
    /// immutable for as long as this snapshot exists.
    layers: Vec<Arc<CacheLayer>>,
}

/// The name the rest of the crate uses for a snapshot of the overlay.
pub(crate) type CacheMap = CacheSnapshot;

impl CacheSnapshot {
    /// The overlay's entry for the key: `Some(Some(value))` for a
    /// cached value, `Some(None)` for a cached deletion, and `None`
    /// when no layer holds the key at all (the caller must then read
    /// the durable store).  The walk stops at the first layer holding
    /// the key — a deletion in a newer layer hides a value in an older
    /// one.
    pub(crate) fn get(&self, key: &[u8]) -> Option<&Option<LiveVal>> {
        let probe = KeyProbe::of(key);
        for layer in &self.layers {
            if let Some(entry) = layer.get(&probe) {
                return Some(entry);
            }
        }
        None
    }

    /// How many layers this snapshot names.
    #[cfg(test)]
    pub(crate) fn layer_count(&self) -> usize {
        self.layers.len()
    }

    /// Whether the overlay holds nothing at all.
    fn is_empty(&self) -> bool {
        self.layers.iter().all(|layer| layer.is_empty())
    }

    /// Whether any layer holds an entry, a pending deletion included,
    /// whose key starts with `prefix`: the check that registering a flush
    /// participant over `prefix` would leave no overlay row to shadow its
    /// rows.
    pub(crate) fn holds_prefix(&self, prefix: &[u8]) -> bool {
        self.merged_from(prefix)
            .next()
            .is_some_and(|(key, _)| key.starts_with(prefix))
    }

    /// The merged view of every layer, ascending by key: each key once,
    /// with the entry from the newest layer holding it.
    fn merged(&self) -> LayerMerge<'_> {
        LayerMerge::new(&self.layers, None)
    }

    /// The merged view from `from` onward, ascending by key: each key
    /// once, with the entry from the newest layer holding it, a pending
    /// deletion included as `None` (dcrd's cache snapshot iterator over
    /// its treaps).  A prefix scan merges this with the durable store's
    /// range, the overlay shadowing the store.
    pub(crate) fn merged_from(&self, from: &[u8]) -> LayerMerge<'_> {
        LayerMerge::new(&self.layers, Some(from))
    }
}

/// A merging iterator over a snapshot's layers: ascending by key, each
/// key yielded exactly once with the entry from the newest layer that
/// holds it (a pending deletion included, as `None`).
pub(crate) struct LayerMerge<'a> {
    /// One peekable range per layer, newest first.
    iters: Vec<LayerRange<'a>>,
}

/// An ascending range over one layer, one entry of lookahead deep.
type LayerRange<'a> =
    std::iter::Peekable<std::collections::btree_map::Range<'a, LayerKey, Option<LiveVal>>>;

impl<'a> LayerMerge<'a> {
    fn new(layers: &'a [Arc<CacheLayer>], from: Option<&[u8]>) -> LayerMerge<'a> {
        let probe = from.map(KeyProbe::of);
        // One bound pair for a walk from a key and for a walk from the
        // start.
        let start = match &probe {
            Some(probe) => std::ops::Bound::Included(probe),
            None => std::ops::Bound::Unbounded,
        };
        let iters = layers
            .iter()
            .map(|layer| {
                layer
                    .range::<KeyProbe<'_>, _>((start, std::ops::Bound::Unbounded))
                    .peekable()
            })
            .collect();
        LayerMerge { iters }
    }
}

impl<'a> Iterator for LayerMerge<'a> {
    type Item = (&'a [u8], &'a Option<LiveVal>);

    fn next(&mut self) -> Option<Self::Item> {
        // The smallest key across the layer heads.
        let mut min: Option<&'a LayerKey> = None;
        for iter in self.iters.iter_mut() {
            if let Some(&(key, _)) = iter.peek() {
                match min {
                    Some(cur) if cur <= key => {}
                    _ => min = Some(key),
                }
            }
        }
        let min = min?;

        // Consume that key from every layer holding it, keeping the
        // newest layer's entry: newer shadows older.
        let mut newest: Option<Self::Item> = None;
        for iter in self.iters.iter_mut() {
            match iter.peek() {
                Some(&(key, _)) if key == min => {}
                _ => continue,
            }
            let Some((key, entry)) = iter.next() else {
                continue;
            };
            if newest.is_none() {
                newest = Some((key.as_bytes(), entry));
            }
        }
        newest
    }
}

/// Merge the newest layer into the next older one, newer entries
/// shadowing older ones (pending deletions included), leaving the
/// result as the newest layer and returning the retained bytes the
/// merge reclaimed.
///
/// A key present in both layers occupied space twice while they were
/// separate — the older copy is frozen, so it could not be freed when the
/// newer write shadowed it — and after the merge it occupies space once.
/// The caller subtracts the difference from the running total, which is
/// what keeps that total a measure of memory actually held rather than of
/// the overlay's logical contents.
///
/// The smaller layer is the one walked: its entries go into the larger
/// map, so a merge costs one map insert per entry of the smaller layer
/// whichever of the two is newer.  When that is the older layer, an
/// older entry the newer layer already holds is dropped rather than
/// inserted, which leaves the same map and reclaims the same bytes as
/// walking the newer layer would.
fn merge_newest_pair(layers: &mut Vec<Arc<CacheLayer>>) -> u64 {
    if layers.len() < 2 {
        return 0;
    }
    let newer = layers.remove(0);
    let older = layers.remove(0);
    let mut reclaimed = 0u64;
    let merged = if newer.len() > older.len() {
        // Start from the newer layer, and add each older entry it does
        // not shadow.
        let mut merged = Arc::unwrap_or_clone(newer);
        let mut keep = |key: LayerKey, entry: Option<LiveVal>| {
            #[cfg(test)]
            count_merge_insert();
            match merged.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(entry);
                }
                // The newer copy stays, and this older one is no longer
                // retained.
                std::collections::btree_map::Entry::Occupied(slot) => {
                    reclaimed = reclaimed
                        .saturating_add(node_size(slot.key().as_bytes().len(), entry.as_deref()));
                }
            }
        };
        match Arc::try_unwrap(older) {
            Ok(map) => map.into_iter().for_each(|(key, entry)| keep(key, entry)),
            Err(shared) => shared
                .iter()
                .for_each(|(key, entry)| keep(key.clone(), entry.clone())),
        }
        merged
    } else {
        // Start from the older layer — taking it outright when no
        // snapshot still names it — and let the newer layer overwrite.
        let mut merged = Arc::unwrap_or_clone(older);
        let mut absorb = |key: LayerKey, entry: Option<LiveVal>| {
            #[cfg(test)]
            count_merge_insert();
            let key_len = key.as_bytes().len();
            if let Some(shadowed) = merged.insert(key, entry) {
                // The older copy of this key is gone: its entry, its key
                // bytes and, when it held one, its value bytes are no
                // longer retained.
                reclaimed = reclaimed.saturating_add(node_size(key_len, shadowed.as_deref()));
            }
        };
        // The newer layer is moved rather than copied when nothing else
        // names it, which inside `compact` is always: it was just built
        // by `commit_pending` or by the previous merge.
        match Arc::try_unwrap(newer) {
            Ok(map) => map.into_iter().for_each(|(key, entry)| absorb(key, entry)),
            Err(shared) => shared
                .iter()
                .for_each(|(key, entry)| absorb(key.clone(), entry.clone())),
        }
        merged
    };
    layers.insert(0, Arc::new(merged));
    reclaimed
}

#[cfg(test)]
thread_local! {
    /// How many entries the calling thread's merges have walked into
    /// another layer, for the tests of what a merge costs.
    static MERGE_INSERTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Count one entry walked into another layer by a merge.
#[cfg(test)]
fn count_merge_insert() {
    MERGE_INSERTS.with(|n| n.set(n.get().saturating_add(1)));
}

/// Keep the layer stack shallow, returning the retained bytes the
/// merges reclaimed.
///
/// The newest layer folds into the one below it at once whenever no
/// snapshot names that layer any more: the cache then holds the only
/// handle on it, so the merge takes it without a copy, and costs one map
/// insert per entry of the smaller of the two.  The folds go on down the
/// stack for as long as the next layer is unshared too.  A layer that a
/// reader's snapshot forced the commit to seal holds only what was
/// committed while some reader held the layer below, typically one
/// commit's rows, so the stack above any layers a flush in flight
/// captured returns to a single layer at the first commit no reader
/// overlaps, as it never leaves one while no reader overlaps any.  The
/// readers that split the stack in practice are short — a transaction
/// that reads a few rows while another thread commits — and without the
/// fold the layer they split off grew in place until the rule below
/// merged it, re-inserting about half the older layer's entry count at
/// once and leaving every lookup in between to probe one more layer.
///
/// While a snapshot still names the layer below, the newest layer
/// merges down only once it has grown to half that layer's entry count,
/// which copies the entries of the layer below (the snapshot keeps the
/// original), and keeps two properties:
///
/// - a merge costs at most about three times the data that caused it,
///   and cannot recur until that much new data arrives again, so the
///   cost per committed entry stays constant rather than growing with
///   the overlay;
/// - the stack keeps collapsing back toward a single layer instead of
///   settling at the [`MAX_LAYERS`] ceiling, so the lookup path — which
///   probes every layer before it can answer "not cached" — stays one
///   to three searches deep rather than always eight.  Deleting this
///   pass leaves only the ceiling below, and the stack then pins at
///   eight layers permanently; `the_merge_rule_keeps_the_stack_shallow`
///   is the guard.
///
/// [`MAX_LAYERS`] then forces merges of the newest (and, under the rule
/// above, smallest) pair if the stack is ever deeper than the lookup
/// path should walk.
/// `pinned` is the number of layers at the TAIL that an in-flight flush
/// is persisting, which must not be merged.
///
/// A flush captures the stack, releases the cache lock, and retires
/// exactly those layers when its commit lands. `merge_newest_pair` would
/// break that: it removes `layers[0]` and `layers[1]` and inserts one new
/// `Arc` in their place, so a captured layer folded together with a newer
/// one loses its identity. Retiring "the tail" would then either drop the
/// newer layer's uncommitted writes — a whole `Chain::flush` unit, block
/// index rows and UTXO entries and both state markers — or, if retirement
/// went by pointer identity, match nothing and leave the overlay unable
/// to drain.
///
/// The barrier is why `commit_pending`'s Arc back-off is not enough on
/// its own: pinning makes `Arc::try_unwrap` fail, and the merge path
/// *clones* on failure rather than backing off the way the top-layer path
/// does.
fn compact(layers: &mut Vec<Arc<CacheLayer>>, pinned: usize) -> u64 {
    let mut reclaimed = 0u64;
    // `layers.len() - pinned >= 2` keeps both arguments of every merge
    // above the barrier: layers are only ever prepended, so the pinned
    // region stays the tail for as long as it is pinned.  (A pinned
    // layer is never unshared either, since the flush that pinned it
    // holds a handle on it until it retires it.)
    //
    // A strong count of one means `layers` holds the only handle, and a
    // handle is made only from another, so the merge's `try_unwrap`
    // takes the layer without a copy.  Nothing rests on that but the
    // copy: a layer some snapshot still named would be copied, and the
    // snapshot would keep the original.
    while layers.len().saturating_sub(pinned) >= 2
        && (Arc::strong_count(&layers[1]) == 1
            || layers[0].len().saturating_mul(2) >= layers[1].len())
    {
        reclaimed = reclaimed.saturating_add(merge_newest_pair(layers));
    }
    while layers.len().saturating_sub(pinned) > MAX_LAYERS {
        reclaimed = reclaimed.saturating_add(merge_newest_pair(layers));
    }
    reclaimed
}

/// The metadata write cache (dcrd `dbCache`).
pub(crate) struct DbCache {
    /// The published snapshot of the committed-but-unflushed overlay;
    /// transactions snapshot it by cloning the `Arc`, which is O(1) and
    /// never copies a layer.
    pub(crate) cached: Arc<CacheSnapshot>,
    /// The bucket index of the committed state `cached` publishes: the
    /// store's bucket index rows with those of every transaction
    /// committed since applied (see [`BucketIndex`]).  It changes only in
    /// [`Self::commit_pending`], with `cached`, so the two are always of
    /// one commit, and a transaction clones both handles under one hold
    /// of the cache lock.  A flush leaves it alone.  The rows it moves
    /// from the overlay to the store it does not change, and the rows a
    /// flush participant writes with it lie under the participant's
    /// prefix, which `Database::set_flush_participant` refuses inside the
    /// bucket index: the map is the rows only for as long as it does.
    pub(crate) buckets: Arc<BucketIndex>,
    /// The approximate byte size of the entries the overlay RETAINS,
    /// each counted as dcrd's treap counts a node: [`NODE_FIELDS_SIZE`]
    /// plus its key and value bytes, for a pending deletion as for a
    /// live value.  For a single layer this is the figure dcrd's
    /// `needsFlush` sums over its two treaps (`pendingKeys.Size() +
    /// pendingRemove.Size()`, a key being in at most one of them).
    ///
    /// Not the logical size of the overlay's contents: sealed layers are
    /// immutable, so a key rewritten across several of them is held once
    /// per layer and counted once per layer, and the count falls again
    /// when a merge collapses the copies.  `needs_flush` gates the cache
    /// ceiling on this, so it has to measure memory rather than
    /// contents — counting a rewritten key once put the figure ~5x under
    /// the bytes actually held, which let the overlay grow to several
    /// times `max_size` before a flush was triggered.
    ///
    /// One boundary: a reader's snapshot can name a layer this stack has
    /// already merged away, and those bytes stay allocated until the
    /// reader drops.  They are not counted, because they belong to a
    /// transaction's lifetime rather than to the overlay's — the same
    /// place dcrd's accounting draws the line for a treap snapshot an
    /// open transaction still holds.
    total_size: u64,
    /// Atomic byte counter for post-capture `LiveVal::Slab` allocations
    /// still referenced by at least one overlay entry.  Overwriting or
    /// deleting individual `LiveVal::Slab` entries subtracts their logical
    /// lengths from `total_size` even though the underlying [`SlabBuf`]
    /// stays allocated until its last entry drops; [`SlabBuf::drop`]
    /// decrements this counter in O(1), keeping `needs_flush` and
    /// `over_ceiling` honest under >22-byte overwrite churn without an
    /// O(N) per-commit scan over every live slab.
    active_slab_bytes: Arc<AtomicU64>,
    /// Counters returned to the active set after a failed flush in
    /// `retire`; empty in normal operation.
    extra_slab_counters: Vec<Arc<AtomicU64>>,
    /// Atomic byte counter(s) moved out of the active set at `begin_flush`
    /// while a flush is in flight, mirroring `in_flight_size` so
    /// `needs_flush` disarms at handoff while `over_ceiling` still counts
    /// them until retirement.
    in_flight_slab_counters: Vec<Arc<AtomicU64>>,
    /// The last time the cache was flushed.
    last_flush: Instant,
    /// The maximum size threshold before a flush (dcrd `maxSize`).
    max_size: u64,
    /// The time threshold before a flush (dcrd `flushInterval`).
    flush_interval: Duration,
    /// Observer for the storage-measurement work in ADR-0004; `None`
    /// in every ordinary build, in which case flush is unchanged.
    observer: Option<crate::FlushObserver>,
    /// Take full stats every Nth flush; 0 disables.
    stats_every: u64,
    /// Flushes since open, so an observation can be ordered.
    flush_seq: u64,
    /// Records every key/value the engine is handed, in the order it is
    /// handed them; `None` in every ordinary build.
    ///
    /// This exists for ADR-0009's candidate engine benchmark, where the
    /// insertion *order* decides the answer: a sorted bulk load is an
    /// LSM's best case and a copy-on-write B-tree's worst (a sorted
    /// rebuild of this store measured 58.29% fill against 64.86%), and a
    /// random one is the reverse. Neither is what the engine actually
    /// sees. It sees this: one transaction per flush, each a sorted sweep
    /// over a scattered subset, carrying overwrites and deletes. Capturing
    /// it once and replaying it into every candidate eliminates the
    /// confound rather than balancing it.
    write_log: Option<crate::WriteLogSink>,
    /// Layers at the TAIL that an in-flight flush is persisting.
    ///
    /// They stay published for the whole commit, because the durable
    /// store does not hold them yet and a reader must still find them.
    /// Non-zero only between `begin_flush` and `retire`, and the
    /// barrier [`compact`] honours so their identity survives.
    in_flight_layers: usize,
    /// Retained bytes those layers account for, moved out of
    /// `total_size` at capture.
    ///
    /// Kept separate so `needs_flush` disarms the moment a flush is
    /// handed off rather than staying armed for its whole duration —
    /// otherwise every commit inside the window re-triggers a flush of
    /// data already being written. Restored to `total_size` if the
    /// commit fails, since the overlay still holds it.
    in_flight_size: u64,
    /// Whether a flush has been captured and not yet retired.
    ///
    /// The two figures above cannot say so: a flush in which only the
    /// participant has work captures no layer and no byte.  Set by
    /// `begin_flush` and cleared by `retire`, and what `flush_locked`
    /// refuses a second capture on.
    in_flight: bool,
    /// How many transactions have been published since the open, each
    /// counted by [`Self::commit_pending`] under the cache lock: the
    /// figure a [`crate::CommitMark`] holds, and the one
    /// [`Self::begin_flush`] copies into the batch it captures
    /// ([`FlushBatch::through`]).
    commits: u64,
}

impl DbCache {
    pub(crate) fn new() -> DbCache {
        DbCache {
            cached: Arc::new(CacheSnapshot::default()),
            buckets: Arc::new(BucketIndex::default()),
            total_size: 0,
            active_slab_bytes: Arc::new(AtomicU64::new(0)),
            extra_slab_counters: Vec::new(),
            in_flight_slab_counters: Vec::new(),
            last_flush: Instant::now(),
            max_size: DEFAULT_CACHE_SIZE,
            flush_interval: Duration::from_secs(DEFAULT_FLUSH_SECS),
            observer: None,
            stats_every: 0,
            flush_seq: 0,
            in_flight_layers: 0,
            in_flight_size: 0,
            in_flight: false,
            commits: 0,
            write_log: None,
        }
    }

    /// How many transactions have been published since the open: every
    /// one of them is in the overlay or in the store.
    pub(crate) fn commits(&self) -> u64 {
        self.commits
    }

    /// Set the overlay's size ceiling and time-based flush interval.
    pub(crate) fn set_limits(&mut self, max_size: u64, flush_interval_secs: u64) {
        self.max_size = max_size;
        self.flush_interval = Duration::from_secs(flush_interval_secs);
    }

    /// Attach a flush observer and its sampling interval.
    pub(crate) fn set_observer(
        &mut self,
        observer: Option<crate::FlushObserver>,
        stats_every: u64,
    ) {
        self.observer = observer;
        self.stats_every = stats_every;
    }

    /// Attach a write-log sink. See [`Self::write_log`].
    pub(crate) fn set_write_log(&mut self, sink: Option<crate::WriteLogSink>) {
        self.write_log = sink;
    }

    /// Start from the bucket index the store holds.  For the open, while
    /// the overlay is still empty: from then on only
    /// [`Self::commit_pending`] changes it.
    pub(crate) fn set_bucket_index(&mut self, index: BucketIndex) {
        self.buckets = Arc::new(index);
    }

    /// Apply a committed transaction's pending sets to the overlay
    /// with dcrd's size accounting (dcrd `commitTx` onto the cached
    /// treaps).
    ///
    /// The write lands in the newest layer in place whenever this cache
    /// is that layer's only owner — the steady state, where the cost is
    /// one `BTreeMap` insert per key and nothing else.  While a reader
    /// holds a snapshot naming the layer, the layer stays frozen and
    /// this commit seals a fresh layer above it instead, so no
    /// transaction ever copies the overlay to make progress.  The first
    /// commit that finds no snapshot naming the frozen layer folds the
    /// fresh one back into it ([`compact`]), unless a flush in flight
    /// captured that layer.
    ///
    /// The transaction's bucket index rows are applied to
    /// [`Self::buckets`] as well, here and nowhere else, so the map and
    /// the overlay change under one hold of the cache lock.  The map is
    /// copied first when a transaction still holds it, which leaves that
    /// transaction the bucket index it began with.
    ///
    /// A key the transaction staged is the overlay's key already and
    /// moves into the layer as it is; `K` is there for the tests, which
    /// hold their keys as byte buffers.
    #[cfg(test)]
    pub(crate) fn commit_pending<K: Into<LayerKey>>(
        &mut self,
        puts: BTreeMap<K, Vec<u8>>,
        removes: impl Iterator<Item = K>,
    ) {
        let total_slab: usize = puts
            .values()
            .filter(|v| v.len() > INLINE_VAL_MAX)
            .map(Vec::len)
            .sum();
        type StagedPut = (LayerKey, Option<(u32, u32)>, Option<LiveVal>);
        let mut slab = Vec::with_capacity(total_slab);
        let mut staged: Vec<StagedPut> = Vec::with_capacity(puts.len());
        for (k, v) in puts {
            let key: LayerKey = k.into();
            if let Some(inline) = LiveVal::inline_from(&v) {
                staged.push((key, None, Some(inline)));
            } else if let (Ok(off), Ok(len)) = (u32::try_from(slab.len()), u32::try_from(v.len()))
                && off.checked_add(len).is_some()
            {
                slab.extend_from_slice(&v);
                staged.push((key, Some((off, len)), None));
            } else {
                staged.push((key, None, Some(LiveVal::from_vec(v))));
            }
        }
        let shared = Arc::new(SlabBuf::new(slab));
        let live_puts = staged.into_iter().map(|(k, range, direct)| {
            let val = match (range, direct) {
                (Some((offset, len)), _) => LiveVal::Slab {
                    buf: Arc::clone(&shared),
                    offset,
                    len,
                },
                (None, Some(v)) => v,
                (None, None) => unreachable!(),
            };
            (k, val)
        });
        self.commit_pending_live(live_puts, removes.map(Into::into));
    }

    pub(crate) fn commit_pending_live(
        &mut self,
        puts: impl ExactSizeIterator<Item = (LayerKey, LiveVal)>,
        removes: impl Iterator<Item = LayerKey>,
    ) {
        // Take the layer list out of the published snapshot when no
        // reader holds it; otherwise clone the (at most `MAX_LAYERS`)
        // handles, which leaves the reader's snapshot untouched.
        let mut layers = match Arc::get_mut(&mut self.cached) {
            Some(snapshot) => std::mem::take(&mut snapshot.layers),
            None => self.cached.layers.clone(),
        };

        // Reclaim the newest layer for in-place mutation if it is
        // unshared; a failed unwrap means a snapshot still names it, so
        // it must stay frozen and this commit starts a new layer.
        let mut top: CacheLayer = if layers.is_empty() {
            CacheLayer::new()
        } else {
            match Arc::try_unwrap(layers.remove(0)) {
                Ok(map) => map,
                Err(shared) => {
                    layers.insert(0, shared);
                    CacheLayer::new()
                }
            }
        };

        // The accounting measures bytes RETAINED, not the overlay's
        // logical size, because that is what the flush threshold has to
        // gate on.  Layers below the top are frozen: shadowing one of
        // their entries does not free it, so overwriting a key that lives
        // in an older layer ADDS a second copy rather than replacing the
        // first.  Only a write landing on an entry already in `top`
        // genuinely frees the bytes it displaces.  Subtracting in the
        // shadowing case is what made this figure under-count real
        // overlay memory by up to ~5x, letting the cache hold several
        // times `max_size`.  The double-counting is settled later, by
        // `compact`, which reports what its merges reclaim.
        //
        // A fresh entry is counted as dcrd's treap counts a new node,
        // [`NODE_FIELDS_SIZE`] plus its key and value; a write onto an
        // entry already in `top` swaps only the value bytes, as dcrd's
        // `Put` onto an existing node does
        // (`database/internal/treap/immutable.go:164`).
        if puts.len() >= 4096 && puts.len().saturating_mul(8) >= top.len() {
            // Large batch (such as a UTXO cache flush) that is a meaningful
            // fraction of `top`: 3-way sorted linear merge of `top`,
            // `removes`, and `puts` followed by O(N) bottom-up
            // `BTreeMap::from_iter`, avoiding hundreds of thousands of
            // individual B-tree descents and splits without rebuilding a
            // huge `top` layer for small per-block commits.
            let mut rem_vec: Vec<LayerKey> = removes.collect();
            if !rem_vec.is_sorted_by(|a, b| a < b) {
                rem_vec.sort_unstable();
                rem_vec.dedup();
            }
            let mut put_vec: Vec<(LayerKey, LiveVal)> = puts.collect();
            if !put_vec.is_sorted_by(|a, b| a.0 < b.0) {
                put_vec.sort_by(|a, b| a.0.cmp(&b.0));
                // If two distinct K values ever mapped to the same LayerKey,
                // keep the last one as sequential `insert` would.
                let mut deduped: Vec<(LayerKey, LiveVal)> = Vec::with_capacity(put_vec.len());
                for (k, v) in put_vec {
                    if let Some(last) = deduped.last_mut()
                        && last.0 == k
                    {
                        last.1 = v;
                    } else {
                        deduped.push((k, v));
                    }
                }
                put_vec = deduped;
            }

            let mut merged: Vec<(LayerKey, Option<LiveVal>)> = Vec::with_capacity(
                top.len()
                    .max(put_vec.len())
                    .saturating_add(rem_vec.len() / 2),
            );
            let mut top_it = top.into_iter().peekable();
            let mut rem_it = rem_vec.into_iter().peekable();
            let mut put_it = put_vec.into_iter().peekable();

            loop {
                let min_source = {
                    let mut best: Option<(u8, &LayerKey)> = None;
                    if let Some((k, _)) = top_it.peek() {
                        best = Some((0, k));
                    }
                    if let Some(k) = rem_it.peek()
                        && best.is_none_or(|(_, bk)| k < bk)
                    {
                        best = Some((1, k));
                    }
                    if let Some((k, _)) = put_it.peek()
                        && best.is_none_or(|(_, bk)| k < bk)
                    {
                        best = Some((2, k));
                    }
                    match best {
                        Some((src, _)) => src,
                        None => break,
                    }
                };
                // Take the minimum key from whichever stream holds it, then
                // pop matching keys from the other streams.
                let (t_entry, r_key, p_entry) = match min_source {
                    0 => {
                        let (tk, tv) = top_it.next().expect("peeked");
                        let r = rem_it.next_if(|rk| rk == &tk);
                        let p = put_it.next_if(|(pk, _)| pk == &tk);
                        (Some((tk, tv)), r, p)
                    }
                    1 => {
                        let rk = rem_it.next().expect("peeked");
                        let p = put_it.next_if(|(pk, _)| pk == &rk);
                        (None, Some(rk), p)
                    }
                    _ => {
                        let p = put_it.next().expect("peeked");
                        (None, None, Some(p))
                    }
                };

                if let Some(ref rk) = r_key
                    && rk.as_bytes().starts_with(BUCKET_INDEX_PREFIX)
                {
                    Arc::make_mut(&mut self.buckets).remove_row(rk.as_bytes());
                }
                if let Some((ref pk, ref pv)) = p_entry
                    && pk.as_bytes().starts_with(BUCKET_INDEX_PREFIX)
                {
                    Arc::make_mut(&mut self.buckets).put_row(pk.as_bytes(), pv);
                }

                match (t_entry, r_key, p_entry) {
                    (Some((tk, tv)), None, None) => {
                        merged.push((tk, tv));
                    }
                    (Some((_, old_v)), _, Some((pk, pv))) => {
                        let added = pv.len() as u64;
                        self.total_size = self
                            .total_size
                            .saturating_sub(old_v.map_or(0, |v| v.len() as u64))
                            .saturating_add(added);
                        merged.push((pk, Some(pv)));
                    }
                    (Some((_, old_v)), Some(rk), None) => {
                        self.total_size = self
                            .total_size
                            .saturating_sub(old_v.map_or(0, |v| v.len() as u64));
                        merged.push((rk, None));
                    }
                    (None, _, Some((pk, pv))) => {
                        self.total_size = self
                            .total_size
                            .saturating_add(node_size(pk.as_bytes().len(), Some(pv.as_slice())));
                        merged.push((pk, Some(pv)));
                    }
                    (None, Some(rk), None) => {
                        self.total_size = self
                            .total_size
                            .saturating_add(node_size(rk.as_bytes().len(), None));
                        merged.push((rk, None));
                    }
                    (None, None, None) => unreachable!(),
                }
            }

            top = merged.into_iter().collect();
        } else {
            for key in removes {
                if key.as_bytes().starts_with(BUCKET_INDEX_PREFIX) {
                    Arc::make_mut(&mut self.buckets).remove_row(key.as_bytes());
                }
                let key_len = key.as_bytes().len();
                match top.insert(key, None) {
                    // Replaced an entry in the mutable layer: the key stays,
                    // any value it held is freed.
                    Some(displaced) => {
                        self.total_size = self
                            .total_size
                            .saturating_sub(displaced.map_or(0, |v| v.len() as u64));
                    }
                    // A fresh tombstone, whether or not an older layer has
                    // this key: it occupies its own entry and key bytes.
                    None => {
                        self.total_size = self.total_size.saturating_add(node_size(key_len, None));
                    }
                }
            }
            for (key, value) in puts {
                if key.as_bytes().starts_with(BUCKET_INDEX_PREFIX) {
                    Arc::make_mut(&mut self.buckets).put_row(key.as_bytes(), &value);
                }
                let key_len = key.as_bytes().len();
                let added = value.len() as u64;
                match top.insert(key, Some(value)) {
                    Some(displaced) => {
                        self.total_size = self
                            .total_size
                            .saturating_sub(displaced.map_or(0, |v| v.len() as u64))
                            .saturating_add(added);
                    }
                    #[allow(
                        clippy::arithmetic_side_effects,
                        reason = "72 plus a key's length, at most isize::MAX"
                    )]
                    None => {
                        self.total_size = self
                            .total_size
                            .saturating_add(NODE_FIELDS_SIZE + key_len as u64)
                            .saturating_add(added);
                    }
                }
            }
        }

        layers.insert(0, Arc::new(top));
        let reclaimed = compact(&mut layers, self.in_flight_layers);
        self.total_size = self.total_size.saturating_sub(reclaimed);
        self.publish(layers);
        // Counted with the publication, under the same hold of the cache
        // lock, so a capture that sees this transaction's rows sees the
        // count that includes it.
        self.commits = self.commits.saturating_add(1);
    }

    /// Publish a new layer stack, reusing the snapshot allocation when
    /// no reader holds the current one.
    fn publish(&mut self, layers: Vec<Arc<CacheLayer>>) {
        match Arc::get_mut(&mut self.cached) {
            Some(snapshot) => snapshot.layers = layers,
            None => self.cached = Arc::new(CacheSnapshot { layers }),
        }
    }

    /// Register a newly committed slab allocation (if any) against the
    /// active era's atomic counter in O(1), keeping `retained_slab_bytes`
    /// exact for `needs_flush` / `over_ceiling` without scanning prior slabs.
    pub(crate) fn track_slab(&mut self, slab: Option<&Arc<SlabBuf>>) {
        if let Some(slab) = slab
            && slab.capacity() > 0
            && Arc::strong_count(slab) > 1
        {
            slab.track(&self.active_slab_bytes);
        }
    }

    #[inline]
    fn retained_slab_bytes(&self) -> u64 {
        let mut total = self.active_slab_bytes.load(Ordering::Acquire);
        for c in &self.extra_slab_counters {
            total = total.saturating_add(c.load(Ordering::Acquire));
        }
        total
    }

    #[inline]
    fn in_flight_slab_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        for c in &self.in_flight_slab_counters {
            total = total.saturating_add(c.load(Ordering::Acquire));
        }
        total
    }

    /// Whether the cache must flush before accepting more (dcrd
    /// `needsFlush`): the flush interval elapsed, or one and a half
    /// times the overlay size (accounting for pinned slab allocations)
    /// exceeds the maximum.
    pub(crate) fn needs_flush(&self) -> bool {
        if self.last_flush.elapsed() > self.flush_interval {
            return true;
        }
        let effective = self.total_size.max(self.retained_slab_bytes());
        let total = (effective as f64 * 1.5) as u64;
        total > self.max_size
    }

    /// Whether a flush has been captured and not yet retired.
    pub(crate) fn in_flight(&self) -> bool {
        self.in_flight
    }

    /// Whether the overlay holds more than its maximum while a flush is
    /// in flight: the layers that flush captured, which stay published
    /// until it retires, plus everything committed since.
    ///
    /// `needs_flush` cannot bound this.  It gates on the bytes committed
    /// since the capture alone, so that a flush under way is not asked
    /// for again, and those can reach its trigger with the captured
    /// layers still held beside them.  A commit that finds this true
    /// waits for the flush in flight to retire before it adds more
    /// (`flush_locked`); it does not flush for this reason alone.
    pub(crate) fn over_ceiling(&self) -> bool {
        self.in_flight
            && self.total_size.saturating_add(self.in_flight_size).max(
                self.retained_slab_bytes()
                    .saturating_add(self.in_flight_slab_bytes()),
            ) > self.max_size
    }

    /// The counted bytes of everything the overlay has published: what a
    /// flush in flight captured and what was committed since.
    pub(crate) fn overlay_bytes(&self) -> u64 {
        self.total_size.saturating_add(self.in_flight_size)
    }

    /// Capture the overlay for a flush, under the cache lock.
    ///
    /// Always returns a batch, an empty one when there is nothing to
    /// write: `sync_blocks` still syncs the block files for it. The captured
    /// layers STAY PUBLISHED: the durable store does not hold them yet,
    /// so a reader must still be able to find them, and they are retired
    /// only once the commit that persisted them succeeds. That is what
    /// lets the caller drop the cache lock across the commit — the
    /// expensive part — instead of holding it through an fsync that
    /// blocks every reader in the process.
    ///
    /// Capture happens BEFORE the block files are synced, which is the
    /// opposite of the order this code used when the whole flush ran
    /// under one lock hold. It has to: syncing first and capturing
    /// second would let a block written in between be described by
    /// metadata this commit persists, while its bytes are not yet on
    /// disk. Capturing first means the sync covers at least everything
    /// the metadata names.
    pub(crate) fn begin_flush(&mut self) -> FlushBatch {
        self.last_flush = Instant::now();
        let layers = self.cached.layers.clone();
        let bytes = self.total_size;
        let memory = crate::FlushMemory {
            pinned_layers: layers.len(),
            pinned_entries: layers
                .iter()
                .fold(0usize, |n, layer| n.saturating_add(layer.len())),
            ..crate::FlushMemory::default()
        };
        // Move the bytes and slabs out of the figure `needs_flush` gates
        // on, so the trigger disarms at handoff rather than staying armed
        // for the whole commit and re-firing on every commit inside it.
        self.total_size = 0;
        self.in_flight_size = bytes;
        let prev_active =
            std::mem::replace(&mut self.active_slab_bytes, Arc::new(AtomicU64::new(0)));
        self.in_flight_slab_counters.clear();
        if prev_active.load(Ordering::Acquire) > 0 {
            self.in_flight_slab_counters.push(prev_active);
        }
        self.in_flight_slab_counters.extend(
            self.extra_slab_counters
                .drain(..)
                .filter(|c| c.load(Ordering::Acquire) > 0),
        );
        self.in_flight_layers = layers.len();
        self.in_flight = true;
        // The sequence is assigned in `retire`, so an empty flush --
        // which syncs block files and commits nothing -- does not consume
        // a number the observer would then appear to skip.
        let take_stats = self.stats_every > 0
            && self
                .flush_seq
                .saturating_add(1)
                .is_multiple_of(self.stats_every);
        FlushBatch {
            layers,
            bytes,
            through: self.commits,
            write_log: self.write_log.clone(),
            take_stats: take_stats && self.observer.is_some(),
            observed: self.observer.is_some(),
            started: Instant::now(),
            writer_waits: crate::WriterWaits::default(),
            explicit: false,
            waited: Duration::ZERO,
            background: false,
            foreground: Duration::ZERO,
            memory,
            snapshot: false,
            #[cfg(test)]
            on_drop: DropProbe::default(),
        }
    }

    /// Persist a captured batch: [`Self::sync_blocks`], [`Self::open`],
    /// [`Self::fill`] and [`Self::commit`] in a row, as `flush_locked`
    /// runs them for a flush that stays on the capturing thread.  For the
    /// tests of this module, which drive a flush without a database around
    /// it.  `sealed` is set once the participant has been sealed, so the
    /// caller knows to call `finished` whether or not the flush then fails.
    #[cfg(test)]
    pub(crate) fn run_flush(
        batch: &FlushBatch,
        kv: &redb::Database,
        block_store: &std::sync::Mutex<BlockStore>,
        participant: Option<&Registration>,
        sealed: &mut bool,
    ) -> Result<FlushOutcome, Error> {
        let block_sync = Self::sync_blocks(batch, block_store)?;
        match Self::open(batch, Some(kv), participant, block_sync)? {
            Opened::Empty(outcome) => Ok(outcome),
            Opened::Tx(job) => {
                *sealed = job.sealed();
                Self::commit(Self::fill(batch, job, participant, block_store)?)
            }
        }
    }

    /// The first step of persisting a captured batch: sync the block
    /// files written since the last flush, [`Self::plan_block_sync`] and
    /// [`Self::run_block_sync`] in a row.  Runs WITHOUT the cache lock
    /// held, as [`Self::open`], [`Self::fill`] and [`Self::commit`] do, so
    /// readers and the overlay's writers proceed while a flush works.
    ///
    /// A flush that may be handed to the commit thread takes its plan at
    /// the capture instead and leaves running it to [`Self::fill`], on
    /// the thread that commits ([`FillJob::defer_block_sync`]).
    pub(crate) fn sync_blocks(
        batch: &FlushBatch,
        block_store: &std::sync::Mutex<BlockStore>,
    ) -> Result<crate::FlushPhase, Error> {
        let plan = Self::plan_block_sync(block_store)?;
        Self::run_block_sync(batch.observed, plan, block_store)
    }

    /// What the flush's block sync owes: every block file written to and
    /// not yet discharged, which covers every block the captured metadata
    /// names.  Taken on the capturing thread, under the writer semaphore,
    /// after the capture, so no block the captured commits wrote is left
    /// out of it.
    pub(crate) fn plan_block_sync(
        block_store: &std::sync::Mutex<BlockStore>,
    ) -> Result<SyncPlan, Error> {
        block_store
            .lock()
            .expect("block store lock poisoned")
            .sync_plan()
    }

    /// Run a flush's block sync and discharge what it synced
    /// ([`BlockStore::finish_sync`]), on the thread that captured the
    /// flush or on the thread that commits it, before the redb commit
    /// either way: block files before metadata, so the metadata never
    /// describes bytes that could vanish in a crash.
    ///
    /// The store lock is held to discharge what was synced, not across
    /// the fsyncs: block reads go on while they run, as dcrd's do beside
    /// `syncBlocks`, which takes read locks alone (`blockio.go:603-625`),
    /// and so do the block writes of commits made while a handed-over
    /// flush syncs.  A file such a commit writes keeps its place on the
    /// dirty list for the next flush's sync.
    pub(crate) fn run_block_sync(
        observed: bool,
        plan: SyncPlan,
        block_store: &std::sync::Mutex<BlockStore>,
    ) -> Result<crate::FlushPhase, Error> {
        let timer = PhaseTimer::start(observed);
        let (synced, sync_result) = plan.run();
        #[cfg(test)]
        plan.ran();
        block_store
            .lock()
            .expect("block store lock poisoned")
            .finish_sync(&synced);
        sync_result?;
        Ok(timer.finish())
    }

    /// The second step: open the flush's write transaction, on the thread
    /// that captured the batch and with the writer semaphore held, and
    /// leave it empty.  `block_sync` is what [`Self::sync_blocks`]
    /// returned, carried into the outcome, or nothing for a flush whose
    /// block sync is left to [`Self::fill`].
    ///
    /// With a registered flush participant (ADR-0011), the participant is
    /// asked `has_work` once, after the capture.  When it has work, it
    /// is sealed once the transaction is open ([`FlushParticipant::seal`]):
    /// the semaphore is still held and no commit hook has run since the
    /// capture, so what it sets apart is what the captured commits handed
    /// it.  [`Self::fill`] then has it contribute exactly that, after the
    /// overlay's rows, and the flush commits even an empty overlay.  A
    /// [`FillJob`] that says it was sealed owes the participant its
    /// `finished`, whether or not the flush then fails.
    ///
    /// The backstop against an overlay row under the participant's prefix
    /// is here too, before anything is written or sealed: a captured view
    /// holding such a row fails the flush on the capturing thread, as it
    /// did when the rows were written there.
    ///
    /// `kv` is the store's redb handle, or `None` once a clean close has
    /// let go of it.  Only a flush with nothing to write can come after
    /// that, and it ends empty as any other does; one with rows finds the
    /// store closed.
    ///
    /// [`FlushParticipant::seal`]: crate::FlushParticipant::seal
    pub(crate) fn open(
        batch: &FlushBatch,
        kv: Option<&redb::Database>,
        participant: Option<&Registration>,
        block_sync: crate::FlushPhase,
    ) -> Result<Opened, Error> {
        let view = CacheSnapshot {
            layers: batch.layers.clone(),
        };
        let contributing = participant.filter(|r| r.participant.has_work());
        if view.is_empty() && contributing.is_none() {
            // Nothing to commit, but the block files still needed their
            // sync -- that is the half of a flush that runs even on an
            // empty overlay.
            return Ok(Opened::Empty(FlushOutcome {
                dirty_entries: 0,
                stats_elapsed: Duration::ZERO,
                sampled: None,
                block_sync,
                insert: crate::FlushPhase::default(),
                commit: crate::FlushPhase::default(),
                participant: None,
            }));
        }
        // An overlay row under the participant's prefix would shadow the
        // participant's newer rows for every reader.  Registration and
        // commit refuse to create one, so this is a backstop: it fails the
        // flush, and with it latches the store, rather than persist a row
        // that should not exist.  The captured layers cannot change, so a
        // view that passes here holds no such row when its rows are
        // written.
        if let Some(registered) = participant
            && let Some((key, _)) = view
                .merged_from(&registered.prefix)
                .next()
                .filter(|(key, _)| key.starts_with(&registered.prefix))
        {
            debug_assert!(
                false,
                "an overlay row lies under the flush participant's prefix: {key:02x?}"
            );
            return Err(db_error(
                ErrorKind::IncompatibleValue,
                format!(
                    "the metadata overlay holds a row under the flush participant's prefix \
                     ({key:02x?}); refusing to flush it"
                ),
            ));
        }
        let kv = kv.ok_or_else(|| db_error(ErrorKind::DbNotOpen, "database is not open"))?;
        let tx = crate::begin_durable_write(kv)?;
        if let Some(registered) = contributing {
            registered.participant.seal();
        }
        Ok(Opened::Tx(FillJob {
            tx,
            block_sync,
            pending_sync: None,
            sealed: contributing.is_some(),
        }))
    }

    /// The third step: run the block sync the capture left to the thread
    /// that commits, if it left one ([`FillJob::defer_block_sync`]), then
    /// hand the open transaction every row of the batch, then the
    /// participant's, leaving it uncommitted.  Runs on whichever thread
    /// makes the commit: the capturing thread, with the writer semaphore
    /// held, or the thread a flush that a commit tripped is handed to,
    /// without it.
    ///
    /// The block sync comes first, so a failed one writes no row and the
    /// transaction is never committed.  The overlay's rows go in next, in
    /// the merged view's key order.  A participant sealed by
    /// [`Self::open`] then contributes inside the same transaction, so
    /// its rows and the overlay's land in the one durable commit.
    pub(crate) fn fill(
        batch: &FlushBatch,
        job: FillJob,
        participant: Option<&Registration>,
        block_store: &std::sync::Mutex<BlockStore>,
    ) -> Result<CommitJob, Error> {
        let FillJob {
            tx,
            mut block_sync,
            pending_sync,
            sealed,
        } = job;
        if let Some(plan) = pending_sync {
            block_sync = Self::run_block_sync(batch.observed, plan, block_store)?;
        }
        debug_assert!(
            !sealed || participant.is_some(),
            "a flush sealed a participant it does not have"
        );
        let contributing = participant.filter(|_| sealed);
        let view = CacheSnapshot {
            layers: batch.layers.clone(),
        };
        // The participant's prefix, which no overlay row may lie under.
        let guarded = participant.map(|r| &*r.prefix);

        let mut dirty_entries = 0usize;
        let mut participant_stats = None;
        let mut sampled = None;
        let mut stats_elapsed = Duration::ZERO;
        let timer = PhaseTimer::start(batch.observed);
        let insert;
        {
            let mut table = tx
                .open_table(METADATA_TABLE)
                .map_err(crate::storage_error)?;
            for (key, entry) in view.merged() {
                // `open` has already refused a view holding a row under
                // the participant's prefix; this second look costs a
                // comparison a row and stays in case that ever changes.
                if let Some(prefix) = guarded {
                    debug_assert!(
                        !key.starts_with(prefix),
                        "an overlay row lies under the flush participant's prefix: {key:02x?}"
                    );
                    if key.starts_with(prefix) {
                        return Err(db_error(
                            ErrorKind::IncompatibleValue,
                            format!(
                                "the metadata overlay holds a row under the flush participant's \
                                 prefix ({key:02x?}); refusing to flush it"
                            ),
                        ));
                    }
                }
                dirty_entries = dirty_entries.saturating_add(1);
                if let Some(sink) = &batch.write_log {
                    sink(key, entry.as_ref().map(|v| v.as_slice()));
                }
                match entry {
                    Some(v) => {
                        table
                            .insert(key, v.as_slice())
                            .map_err(crate::storage_error)?;
                    }
                    None => {
                        table.remove(key).map_err(crate::storage_error)?;
                    }
                }
            }
            insert = timer.finish();
            if let Some(registered) = contributing {
                let timer = PhaseTimer::start(batch.observed);
                let mut writer =
                    FlushWriter::new(&mut table, &registered.prefix, batch.write_log.as_ref());
                let mut stats = registered.participant.contribute(&mut writer)?;
                writer.fill(&mut stats);
                stats.contribute = timer.finish();
                participant_stats = Some(stats);
            }
            if batch.take_stats {
                let stats_started = Instant::now();
                let db_stats = tx.stats().map_err(crate::storage_error)?;
                let table_stats =
                    redb::ReadableTableMetadata::stats(&table).map_err(crate::storage_error)?;
                sampled = Some(crate::RawStats {
                    page_size: db_stats.page_size() as u64,
                    allocated_pages: db_stats.allocated_pages(),
                    tree_height: db_stats.tree_height(),
                    database_fragmented_bytes: db_stats.fragmented_bytes(),
                    leaf_pages: table_stats.leaf_pages(),
                    branch_pages: table_stats.branch_pages(),
                    stored_leaf_bytes: table_stats.stored_bytes(),
                    metadata_bytes: table_stats.metadata_bytes(),
                    table_fragmented_bytes: table_stats.fragmented_bytes(),
                });
                stats_elapsed = stats_started.elapsed();
            }
        }
        Ok(CommitJob {
            tx,
            outcome: FlushOutcome {
                dirty_entries,
                stats_elapsed,
                sampled,
                block_sync,
                insert,
                commit: crate::FlushPhase::default(),
                participant: participant_stats,
            },
            observed: batch.observed,
        })
    }

    /// The last step: redb's durable commit of the transaction
    /// [`Self::fill`] left, timed on the thread that makes it, which is
    /// the one that filled it.
    pub(crate) fn commit(job: CommitJob) -> Result<FlushOutcome, Error> {
        let CommitJob {
            tx,
            mut outcome,
            observed,
        } = job;
        let timer = PhaseTimer::start(observed);
        tx.commit().map_err(crate::storage_error)?;
        outcome.commit = timer.finish();
        Ok(outcome)
    }

    /// Retire a batch under the cache lock once its commit has landed
    /// (`Some`), or put its bytes back when the flush failed (`None`).
    ///
    /// The batch is borrowed, so the captured layers are freed after this
    /// lock is released, and not under it: by whoever drops the batch, or
    /// the handles taken out of it ([`FlushBatch::into_retired`]).  Once
    /// the snapshots taken before the flush are gone those are the last
    /// handles, and dropping them frees every row the flush wrote.
    ///
    /// A retirement checks that the pinned tail is still the layers the
    /// batch captured, which [`compact`]'s barrier guarantees.  Were it
    /// not, truncating the tail would drop rows no commit holds, so
    /// nothing is truncated: the accounting goes back as for a failed
    /// flush and the error is returned for the caller to latch the store
    /// with.  Putting the bytes back cannot fail.
    pub(crate) fn retire(
        &mut self,
        batch: &FlushBatch,
        outcome: Option<FlushOutcome>,
    ) -> Result<(), Error> {
        let pinned = self.in_flight_layers;
        self.in_flight_layers = 0;
        let bytes = self.in_flight_size;
        self.in_flight_size = 0;
        let captured_slabs = std::mem::take(&mut self.in_flight_slab_counters);
        self.in_flight = false;
        // What the overlay held with the captured layers still in it.
        let overlay_at_retirement = self.total_size.saturating_add(bytes);
        let layers_at_retirement = self.cached.layers.len();

        let Some(outcome) = outcome else {
            // The commit failed: the overlay still holds every captured
            // byte, so the accounting has to go back or the cache grows
            // without ever tripping its own ceiling again.
            self.total_size = self.total_size.saturating_add(bytes);
            self.extra_slab_counters.extend(
                captured_slabs
                    .into_iter()
                    .filter(|c| c.load(Ordering::Acquire) > 0),
            );
            return Ok(());
        };

        let mut layers = self.cached.layers.clone();
        let kept = layers.len().checked_sub(pinned);
        let intact = pinned == batch.layers.len()
            && kept.is_some_and(|kept| {
                layers[kept..]
                    .iter()
                    .zip(batch.layers.iter())
                    .all(|(a, b)| Arc::ptr_eq(a, b))
            });
        let Some(kept) = kept.filter(|_| intact) else {
            self.total_size = self.total_size.saturating_add(bytes);
            self.extra_slab_counters.extend(
                captured_slabs
                    .into_iter()
                    .filter(|c| c.load(Ordering::Acquire) > 0),
            );
            return Err(db_error(
                ErrorKind::DriverSpecific,
                "the metadata overlay's pinned layers are no longer the ones the flush captured; \
                 refusing to retire them",
            ));
        };
        drop(captured_slabs);
        layers.truncate(kept);
        self.publish(layers);
        self.extra_slab_counters
            .retain(|c| c.load(Ordering::Acquire) > 0);

        // A flush that committed takes a sequence number, including one in
        // which only the participant wrote: without that, the flushes a
        // participant drives on its own (an index catch-up, `wants_flush`)
        // would be invisible to the observer.
        if outcome.dirty_entries == 0 && outcome.participant.is_none() {
            return Ok(());
        }
        self.flush_seq = self.flush_seq.saturating_add(1);
        if let Some(observer) = &self.observer {
            let elapsed = batch.started.elapsed();
            // The stack published above no longer names the captured
            // layers, so a count above one is a snapshot some transaction
            // still holds: that transaction's thread frees the layer, and
            // the flush's own reference goes first.  A flush whose commit
            // ran on the capturing thread hands that reference to its
            // caller, which may then be the one to free the layer: a
            // commit and `Database::flush` let it go once they have
            // released the writer semaphore, and `Database::close` where
            // it flushed, under the semaphore.
            let shared = || {
                batch
                    .layers
                    .iter()
                    .filter(|layer| Arc::strong_count(layer) > 1)
            };
            observer(&crate::FlushObservation {
                sequence: self.flush_seq,
                dirty_entries: outcome.dirty_entries,
                dirty_bytes: batch.bytes,
                elapsed,
                stats_elapsed: outcome.stats_elapsed,
                block_sync: outcome.block_sync,
                insert: outcome.insert,
                commit: outcome.commit,
                stats: outcome.sampled,
                participant: outcome.participant,
                writer_waits: batch.writer_waits,
                explicit: batch.explicit,
                background: batch.background,
                foreground: if batch.background {
                    batch.foreground
                } else {
                    elapsed
                },
                waited: batch.waited,
                snapshot: batch.snapshot,
                memory: crate::FlushMemory {
                    overlay_at_retirement,
                    layers_at_retirement,
                    shared_layers: shared().count(),
                    shared_entries: shared().fold(0usize, |n, layer| n.saturating_add(layer.len())),
                    ..batch.memory
                },
            });
        }
        Ok(())
    }

    /// Weak handles on the layers published now, newest first, for the
    /// tests outside this module that follow a layer to its free.
    #[cfg(test)]
    pub(crate) fn published_layers_for_test(&self) -> Vec<std::sync::Weak<CacheLayer>> {
        self.cached.layers.iter().map(Arc::downgrade).collect()
    }

    /// Replace every published layer by a copy of itself: the same rows
    /// in layers of another identity, which is what a merge across the
    /// pin would leave.  For the tests of a retirement that finds its
    /// layers changed.
    #[cfg(test)]
    pub(crate) fn reidentify_layers_for_test(&mut self) {
        let layers = self
            .cached
            .layers
            .iter()
            .map(|layer| Arc::new((**layer).clone()))
            .collect();
        self.publish(layers);
    }

    /// [`Self::retire`] with the batch taken by value, for the tests of
    /// this module, none of which changes the pinned tail under a flush.
    /// It hands back the batch's handles on the layers it retired, and
    /// none when the commit failed, as `finish` in the crate root does
    /// for a flush whose commit ran on the capturing thread; it is a copy
    /// of that rule and not `finish`, which the tests that drive
    /// `flush_locked` pin.
    #[cfg(test)]
    pub(crate) fn finish_flush(
        &mut self,
        batch: FlushBatch,
        outcome: Option<FlushOutcome>,
    ) -> RetiredLayers {
        let committed = outcome.is_some();
        self.retire(&batch, outcome)
            .expect("the pinned tail is the layers this flush captured");
        if committed {
            batch.into_retired()
        } else {
            RetiredLayers::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tempfile::TempDir;

    use super::{DEFAULT_FLUSH_SECS, DbCache, LiveVal, MAX_LAYERS, NODE_FIELDS_SIZE, node_size};
    use crate::{Database, Options};

    /// simnet magic, matching the interface battery.
    const NET: u32 = 0x1214_1c16;

    /// An overlay flattened to key/entry pairs in key order, for
    /// comparing a layered view against a single map.
    type FlatView = Vec<(Vec<u8>, Option<Vec<u8>>)>;

    fn new_db() -> (TempDir, Database) {
        let dir = TempDir::new().expect("tempdir");
        let opts = Options::new(dir.path().join("db"), NET);
        let db = Database::create(&opts).expect("create");
        (dir, db)
    }

    /// Commit one small metadata write in its own transaction.
    fn commit_one(db: &Database, key: &[u8], value: &[u8]) {
        let tx = db.begin(true).expect("begin write");
        tx.metadata()
            .bucket(b"cache")
            .expect("bucket")
            .put(key, value)
            .expect("put");
        tx.commit().expect("commit");
    }

    /// The steady state — commits with no reader anywhere — must stay a
    /// single flat layer written in place, so the work per commit is the
    /// same map insert the unlayered overlay did.  A layer count above
    /// one here would mean sealing (and later merging) work that the
    /// sync path never used to pay.
    #[test]
    fn no_reader_commits_keep_a_single_layer() {
        let mut cache = DbCache::new();
        for round in 0..1000u32 {
            let mut puts = BTreeMap::new();
            puts.insert(format!("k{round:06}").into_bytes(), vec![1u8; 32]);
            puts.insert(b"ffldb-writeloc".to_vec(), round.to_be_bytes().to_vec());
            cache.commit_pending(puts, std::iter::empty());
            assert_eq!(cache.cached.layers.len(), 1, "sealed a layer at {round}");
        }
        assert_eq!(cache.cached.layers[0].len(), 1001);
    }

    /// Snapshot-per-commit over the cache directly: the stack must stay
    /// within [`MAX_LAYERS`], every frozen snapshot must keep the view
    /// it was taken with, the merged view must match a flat overlay,
    /// and the size accounting must stay exactly what a single map
    /// would have produced (each overlay key's bytes once, plus the
    /// bytes of every live value).
    #[test]
    fn layer_stack_stays_bounded_and_accounted() {
        const KEYS: usize = 64;
        const ROUNDS: usize = 500;

        let mut cache = DbCache::new();
        // The flat overlay the layered one must agree with.
        let mut expected: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut pins = Vec::new();
        let mut first_pin_view: Option<FlatView> = None;

        for round in 0..ROUNDS {
            // A reader snapshots the overlay before every commit.
            let pin = Arc::clone(&cache.cached);
            if first_pin_view.is_none() && round == 3 {
                first_pin_view = Some(
                    pin.merged()
                        .map(|(k, v)| (k.to_vec(), v.as_ref().map(LiveVal::to_vec)))
                        .collect(),
                );
            }
            pins.push(pin);

            // Rewrite one key and delete another, so layers overlap and
            // deletions have to shadow older values.
            let put_key = format!("k{:04}", round % KEYS).into_bytes();
            let value = vec![u8::try_from(round % 251).expect("fits"); round % 13 + 1];
            let del_key = format!("k{:04}", (round + 7) % KEYS).into_bytes();
            let mut puts = BTreeMap::new();
            puts.insert(put_key.clone(), value.clone());
            cache.commit_pending(puts, std::iter::once(del_key.clone()));
            expected.insert(del_key, None);
            expected.insert(put_key, Some(value));

            assert!(
                cache.cached.layers.len() <= MAX_LAYERS,
                "layer stack grew to {} at round {round}",
                cache.cached.layers.len()
            );
        }

        // The merged view of the layered overlay equals the flat one.
        let merged: Vec<(Vec<u8>, Option<Vec<u8>>)> = cache
            .cached
            .merged()
            .map(|(k, v)| (k.to_vec(), v.as_ref().map(LiveVal::to_vec)))
            .collect();
        let flat: Vec<(Vec<u8>, Option<Vec<u8>>)> = expected.clone().into_iter().collect();
        assert_eq!(merged, flat);

        // Point lookups agree too, deletions included.
        for (key, entry) in &expected {
            assert_eq!(
                cache
                    .cached
                    .get(key)
                    .map(|e| e.as_ref().map(LiveVal::to_vec)),
                Some(entry.clone()),
                "lookup of {key:?}"
            );
        }

        // The accounting measures bytes retained across the layers, so
        // it must equal what the layers actually hold...
        assert_eq!(
            cache.total_size,
            retained_bytes(&cache),
            "the running total drifted from the bytes the {} layers hold",
            cache.cached.layers.len()
        );
        // ...and it may never fall below the overlay's logical size (every
        // key once plus its live value), which is what a single flat map
        // would have held.  Anything above that is a rewritten key held in
        // more than one sealed layer, which is real memory.
        let logical: u64 = expected
            .iter()
            .map(|(k, v)| node_size(k.len(), v.as_deref()))
            .sum();
        assert!(
            cache.total_size >= logical,
            "the total ({}) fell below the overlay's logical size ({logical}), \
             so it is under-counting held memory",
            cache.total_size
        );

        // The early snapshot never changed under the commits that
        // followed it.
        let pinned_now: Vec<(Vec<u8>, Option<Vec<u8>>)> = pins[3]
            .merged()
            .map(|(k, v)| (k.to_vec(), v.as_ref().map(LiveVal::to_vec)))
            .collect();
        assert_eq!(Some(pinned_now), first_pin_view);
    }

    /// Concurrent readers must not make commits cost more.  A copy-on-
    /// write overlay unshares itself once per snapshot, so a *held*
    /// reader costs one full copy and a reader that snapshots again
    /// before each commit — an RPC poll during a sync — costs one full
    /// copy per commit.  Layering makes both O(1): a snapshot freezes
    /// the newest layer and the commit seals a fresh one above it.
    #[test]
    fn commits_stay_flat_under_concurrent_readers() {
        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            tx.metadata().create_bucket(b"cache").expect("create");
            tx.commit().expect("commit");
        }

        // Fill the overlay with roughly 30 MiB of committed metadata,
        // well under the default flush threshold so nothing flushes
        // mid-measurement.
        const FILL_KEYS: usize = 30_000;
        const ROUNDS: usize = 300;
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            let value = vec![0x5au8; 1024];
            for i in 0..FILL_KEYS {
                bucket
                    .put(format!("fill-{i:08}").as_bytes(), &value)
                    .expect("put");
            }
            tx.commit().expect("commit");
        }

        // Baseline: small commits with no reader open at all.
        let baseline_start = Instant::now();
        for i in 0..ROUNDS {
            commit_one(&db, format!("solo-{i:08}").as_bytes(), b"v");
        }
        let baseline = baseline_start.elapsed();

        // The same commits with one read transaction held open across
        // all of them.
        let reader = db.begin(false).expect("begin read");
        let held_start = Instant::now();
        for i in 0..ROUNDS {
            commit_one(&db, format!("held-{i:08}").as_bytes(), b"v");
        }
        let held = held_start.elapsed();

        // The held reader still sees its own snapshot: the values
        // committed before it began, and none committed after.
        {
            let bucket = reader.metadata().bucket(b"cache").expect("bucket");
            assert_eq!(bucket.get(b"fill-00000000"), Some(vec![0x5au8; 1024]));
            assert_eq!(bucket.get(b"solo-00000000"), Some(b"v".to_vec()));
            assert_eq!(bucket.get(b"held-00000000"), None);
        }
        drop(reader);

        // And with a fresh reader overlapping every single commit,
        // which is what a client polling the database during a sync
        // does.  Every commit here finds the overlay shared.
        let overlapped_start = Instant::now();
        for i in 0..ROUNDS {
            let reader = db.begin(false).expect("begin read");
            commit_one(&db, format!("lapped-{i:08}").as_bytes(), b"v");
            drop(reader);
        }
        let overlapped = overlapped_start.elapsed();

        // A generous multiple of the no-reader baseline: copying the
        // overlay per commit runs orders of magnitude over it, while
        // layering stays within a small factor.
        let budget = baseline.max(Duration::from_millis(20)) * 20;
        assert!(
            held <= budget,
            "commits under a held reader cost {held:?} against a {baseline:?} \
             baseline (budget {budget:?}): the overlay is being copied instead \
             of layered"
        );
        assert!(
            overlapped <= budget,
            "commits overlapped by a reader cost {overlapped:?} against a \
             {baseline:?} baseline (budget {budget:?}): the overlay is being \
             copied per commit instead of layered"
        );
    }

    /// Layered lookups, ranges, and the flush must all agree with a
    /// single flat overlay: newer layers shadow older ones, and a
    /// pending deletion in a newer layer hides an older value instead
    /// of falling through to it.
    #[test]
    fn layers_shadow_older_entries_including_deletions() {
        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().create_bucket(b"cache").expect("create");
            bucket.put(b"a", b"1").expect("put");
            bucket.put(b"b", b"2").expect("put");
            bucket.put(b"c", b"3").expect("put");
            tx.commit().expect("commit");
        }

        // Pin the overlay with a reader so each commit below has to
        // seal its own layer instead of writing in place.
        let pinned = db.begin(false).expect("begin read");
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            bucket.put(b"b", b"22").expect("put");
            bucket.delete(b"a").expect("delete");
            bucket.put(b"d", b"4").expect("put");
            tx.commit().expect("commit");
        }
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            bucket.delete(b"c").expect("delete");
            bucket.put(b"a", b"11").expect("put");
            tx.commit().expect("commit");
        }

        // The pinned reader still sees only what was committed before
        // it began.
        {
            let bucket = pinned.metadata().bucket(b"cache").expect("bucket");
            assert_eq!(bucket.get(b"a"), Some(b"1".to_vec()));
            assert_eq!(bucket.get(b"b"), Some(b"2".to_vec()));
            assert_eq!(bucket.get(b"c"), Some(b"3".to_vec()));
            assert_eq!(bucket.get(b"d"), None);
        }

        // A fresh reader sees the merged view: newest layer wins, and
        // the deletion of `c` is not a fall-through to the older value.
        let expected: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"a".to_vec(), b"11".to_vec()),
            (b"b".to_vec(), b"22".to_vec()),
            (b"d".to_vec(), b"4".to_vec()),
        ];
        let read_view = |db: &Database| -> Vec<(Vec<u8>, Vec<u8>)> {
            let tx = db.begin(false).expect("begin read");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            assert_eq!(bucket.get(b"a"), Some(b"11".to_vec()));
            assert_eq!(bucket.get(b"b"), Some(b"22".to_vec()));
            assert_eq!(bucket.get(b"c"), None);
            assert_eq!(bucket.get(b"d"), Some(b"4".to_vec()));
            let mut seen = Vec::new();
            bucket
                .for_each(|k, v| {
                    seen.push((k.to_vec(), v.to_vec()));
                    Ok(())
                })
                .expect("for_each");
            let mut cursor_keys = Vec::new();
            let mut cursor = bucket.cursor();
            let mut ok = cursor.first();
            while ok {
                cursor_keys.push(cursor.key().expect("cursor key"));
                ok = cursor.next();
            }
            assert_eq!(
                cursor_keys,
                vec![b"a".to_vec(), b"b".to_vec(), b"d".to_vec()]
            );
            seen
        };
        assert_eq!(read_view(&db), expected);

        // Flushing the layered overlay to the durable store must
        // produce the same view (the merge is what gets written).
        drop(pinned);
        db.flush().expect("flush");
        assert_eq!(read_view(&db), expected);
    }

    /// The bytes actually held across every layer, computed the slow,
    /// obvious way so a test can check the running total against it:
    /// every entry of every layer at dcrd's node size.
    fn retained_bytes(cache: &DbCache) -> u64 {
        cache
            .cached
            .layers
            .iter()
            .flat_map(|layer| layer.iter())
            .map(|(k, v)| node_size(k.as_bytes().len(), v.as_deref()))
            .sum()
    }

    /// The overlay's logical size: every key once, at dcrd's node size
    /// with its live value.  This is what a single flat map would have
    /// held, and the floor the retained figure may never fall below.
    fn logical_bytes(cache: &DbCache) -> u64 {
        cache
            .cached
            .merged()
            .map(|(k, v)| node_size(k.len(), v.as_deref()))
            .sum()
    }

    /// A key rewritten across sealed layers, with the layers sized so the
    /// geometric merge rule leaves the stack three deep.
    ///
    /// The rule merges whenever the newest layer has half the entries of
    /// the one below, so a stack only survives when each layer is more
    /// than twice the one above it: 40, then 8, then 2.  Every layer
    /// rewrites `key`, and `gone` is written in the oldest and deleted in
    /// the newest.  Returns the reader snapshots that keep the lower
    /// layers frozen; dropping them lets the next commit write in place.
    fn three_layer_rewrite(
        cache: &mut DbCache,
        key: &[u8],
        gone: &[u8],
        value_len: usize,
    ) -> Vec<Arc<super::CacheSnapshot>> {
        let mut pins = Vec::new();
        // Oldest layer: 40 entries, including both keys.
        let mut puts = BTreeMap::new();
        puts.insert(key.to_vec(), vec![0u8; value_len]);
        puts.insert(gone.to_vec(), b"present".to_vec());
        for i in 0..38u32 {
            puts.insert(format!("bottom-{i:04}").into_bytes(), vec![0xaa; 4]);
        }
        cache.commit_pending(puts, std::iter::empty());

        // Middle layer: 8 entries, rewriting `key`.
        pins.push(Arc::clone(&cache.cached));
        let mut puts = BTreeMap::new();
        puts.insert(key.to_vec(), vec![1u8; value_len]);
        for i in 0..7u32 {
            puts.insert(format!("middle-{i:04}").into_bytes(), vec![0xbb; 4]);
        }
        cache.commit_pending(puts, std::iter::empty());

        // Newest layer: 2 entries — `key` again, and `gone` deleted.
        pins.push(Arc::clone(&cache.cached));
        let mut puts = BTreeMap::new();
        puts.insert(key.to_vec(), vec![2u8; value_len]);
        cache.commit_pending(puts, std::iter::once(gone.to_vec()));

        assert_eq!(
            cache.cached.layers.len(),
            3,
            "the layer sizes no longer defeat the merge rule, so this test \
             is not exercising a real stack"
        );
        pins
    }

    /// `total_size` must count the bytes the overlay RETAINS, not the size
    /// of its logical contents, because that figure is what `needs_flush`
    /// gates the cache ceiling on.
    ///
    /// Sealed layers are immutable, so shadowing an entry in one does not
    /// free it: rewriting a key while a reader holds a snapshot stores a
    /// copy per layer.  An accounting that subtracts the shadowed value on
    /// every overwrite reports the logical size instead, which measured
    /// ~5x under the bytes actually held on a live sync — and a cache that
    /// believes it holds 100 MiB while holding 500 is not bounded at all.
    #[test]
    fn the_size_total_counts_every_retained_copy() {
        const VALUE_LEN: usize = 4096;
        let key = b"the-rewritten-key".to_vec();
        let gone = b"deleted-in-the-newest-layer".to_vec();

        let mut cache = DbCache::new();
        let pins = three_layer_rewrite(&mut cache, &key, &gone, VALUE_LEN);

        assert_eq!(
            cache.total_size,
            retained_bytes(&cache),
            "the running total must equal what the three layers hold"
        );

        // And exactly which copies those are: `key` is stored in all three
        // layers where the merged view shows it once, so two extra entries
        // with its key and value are held; `gone` is stored in the oldest
        // layer and tombstoned in the newest, so one extra entry with its
        // key and value is held beyond the tombstone the merged view
        // shows.  Both terms vanish under an accounting that subtracts on
        // every overwrite, which is what makes this the regression guard.
        let expected_excess = 2 * node_size(key.len(), Some(&[0u8; VALUE_LEN]))
            + node_size(gone.len(), Some(b"present"));
        assert_eq!(
            cache.total_size - logical_bytes(&cache),
            expected_excess,
            "the shadowed-but-retained copies are not being counted"
        );

        // A merge collapses those copies, and the total must follow it
        // down.  Dropping the readers unfreezes the stack; filling the
        // newest layer to half the middle one's size trips the merge.
        drop(pins);
        let before = cache.total_size;
        let mut puts = BTreeMap::new();
        for i in 0..8u32 {
            puts.insert(format!("trip-{i:04}").into_bytes(), vec![0xcc; 1]);
        }
        cache.commit_pending(puts, std::iter::empty());
        assert!(
            cache.cached.layers.len() < 3,
            "no merge happened, so this half of the test proves nothing"
        );
        assert_eq!(
            cache.total_size,
            retained_bytes(&cache),
            "the total drifted from the layers after a merge"
        );
        assert!(
            cache.total_size < before,
            "the merge collapsed a duplicate 4 KiB value, so the total must \
             have fallen from {before}, got {}",
            cache.total_size
        );
    }

    /// Every entry is counted as dcrd's treap counts a node:
    /// `nodeFieldsSize` plus its key and value, for a pending deletion as
    /// for a live value (dcrd `database/internal/treap/common.go:43-45`),
    /// so the size trigger fires at the entry count dcrd's `needsFlush`
    /// does.
    ///
    /// Counting the key and value alone put an `existsaddridx`-shaped
    /// overlay (a 25-byte key, an empty value) at about a quarter of
    /// dcrd's figure and a UTXO-shaped one at about half, and the overlay
    /// flushed only after 2-4x as many entries as dcrd's would.
    #[test]
    fn entries_are_sized_as_dcrds_treap_nodes() {
        const ROWS: u64 = 100;
        let addr_key = |i: u64| {
            let mut key = vec![0u8; 25];
            key[..8].copy_from_slice(&i.to_be_bytes());
            key
        };

        // dcrd flushes once 1.5 times the treap size exceeds the ceiling.
        // Put the ceiling exactly where ROWS existsaddridx rows land, so
        // they do not trip it and one more row does.
        let mut cache = DbCache::new();
        cache.set_limits(ROWS * (NODE_FIELDS_SIZE + 25) * 3 / 2, DEFAULT_FLUSH_SECS);
        let puts: BTreeMap<Vec<u8>, Vec<u8>> =
            (0..ROWS).map(|i| (addr_key(i), Vec::new())).collect();
        cache.commit_pending(puts, std::iter::empty());
        assert_eq!(
            cache.total_size,
            ROWS * 97,
            "97 bytes a row, as dcrd counts it"
        );
        assert!(
            !cache.needs_flush(),
            "exactly at the ceiling is not over it"
        );
        let mut puts = BTreeMap::new();
        puts.insert(addr_key(ROWS), Vec::new());
        cache.commit_pending(puts, std::iter::empty());
        assert!(
            cache.needs_flush(),
            "one row past the ceiling dcrd would flush at"
        );

        // A UTXO-shaped put and its deletion, each a fresh entry: 145 and
        // 110 bytes, dcrd's figures for the same rows.
        let mut cache = DbCache::new();
        let utxo_key = vec![7u8; 38];
        let mut puts = BTreeMap::new();
        puts.insert(utxo_key.clone(), vec![1u8; 35]);
        cache.commit_pending(puts, std::iter::empty());
        assert_eq!(cache.total_size, 145);
        cache.commit_pending(BTreeMap::new(), std::iter::once(vec![8u8; 38]));
        assert_eq!(cache.total_size, 145 + 110);
        // Deleting the key the mutable layer holds frees only its value,
        // as moving a node between dcrd's two treaps does.
        cache.commit_pending(BTreeMap::new(), std::iter::once(utxo_key));
        assert_eq!(cache.total_size, 110 + 110);
        assert_eq!(cache.total_size, retained_bytes(&cache));

        // A key too long to be held in place is counted by its length
        // as the shorter ones are, 50 bytes here, and not by the 48 a
        // key takes of its slot: 132 with a ten-byte value, and 122 for
        // its deletion as a fresh entry.
        let long_key = vec![9u8; 50];
        let mut cache = DbCache::new();
        let mut puts = BTreeMap::new();
        puts.insert(long_key.clone(), vec![1u8; 10]);
        cache.commit_pending(puts, std::iter::empty());
        assert_eq!(cache.total_size, 132);
        assert_eq!(cache.total_size, retained_bytes(&cache));
        let mut cache = DbCache::new();
        cache.commit_pending(BTreeMap::new(), std::iter::once(long_key));
        assert_eq!(cache.total_size, 122);
        assert_eq!(cache.total_size, retained_bytes(&cache));
    }

    /// A flush's block-file fsync and every block read run with the block
    /// store's lock released, as dcrd's `syncBlocks` and `readBlock` take
    /// only read locks (`blockio.go:514-625`).  Holding it across the
    /// fsync made every block read -- P2P getdata, RPC getblock -- wait
    /// out the flush's fsync, and holding it across a read queued the
    /// reads behind one another.
    ///
    /// Checked from inside the I/O, through the block store's test hook:
    /// a lock held across it shows as a failed `try_lock`.
    #[test]
    fn block_reads_and_the_block_file_fsync_run_without_the_store_lock() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let (_dir, db) = new_db();
        let raw = vec![0x5au8; 300];
        // The hash is that of the 180-byte header the bytes start with,
        // and the height the one it records.
        let hash = dcroxide_chainhash::hash_h(&raw[..180]);
        let height = crate::transaction::serialized_block_height(&raw).expect("a header");
        {
            let tx = db.begin(true).expect("begin write");
            tx.store_block_raw(&hash, raw.clone()).expect("store block");
            tx.commit().expect("commit");
        }

        let seen: Rc<RefCell<Vec<(&'static str, bool)>>> = Rc::default();
        let log = Rc::clone(&seen);
        let inner = Arc::clone(&db.inner);
        crate::blockfile::IO_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |what| {
                let unlocked = inner.block_store.try_lock().is_ok();
                log.borrow_mut().push((what, unlocked));
            }));
        });

        // The commit wrote the block to its file; the flush syncs it.
        db.flush().expect("flush");
        {
            let tx = db.begin(false).expect("begin read");
            assert_eq!(tx.fetch_block(&hash, height).expect("fetch block"), raw);
            let region = crate::BlockRegion {
                hash,
                offset: 4,
                len: 8,
            };
            assert_eq!(
                tx.fetch_block_region(&region, height)
                    .expect("fetch region"),
                raw[4..12].to_vec()
            );
        }
        crate::blockfile::IO_HOOK.with(|hook| *hook.borrow_mut() = None);

        let seen = seen.borrow();
        let count = |what: &str| seen.iter().filter(|(w, _)| *w == what).count();
        assert_eq!(
            count("fsync"),
            1,
            "the flush synced the block file: {seen:?}"
        );
        assert_eq!(count("read"), 2, "both fetches read the file: {seen:?}");
        assert!(
            seen.iter().all(|&(_, unlocked)| unlocked),
            "block I/O ran with the block store locked: {seen:?}"
        );
    }

    /// The observer is told how a flush's time divides between its three
    /// phases -- the block-file fsync, the insert loop and the commit --
    /// and, on Linux, the storage I/O the flushing thread did in each and
    /// the processor time it used.  A single `elapsed` over all three
    /// cannot say which phase a stall inside a flush window was in.
    ///
    /// It is told as well who asked for the flush, which thread made its
    /// commit, and what the flushing thread spent in it and waiting
    /// before it.
    #[test]
    fn a_flush_observation_splits_the_flush_into_its_phases() {
        let dir = TempDir::new().expect("tempdir");
        let mut opts = Options::new(dir.path().join("db"), NET);
        // Any row is over this ceiling, for the commit-path flush at the
        // end.
        opts.cache_max_size = 1;
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        opts.flush_observer = Some(Arc::new(move |obs: &crate::FlushObservation| {
            sink.lock().expect("observations").push(*obs);
        }));
        let db = Database::create(&opts).expect("create");
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().create_bucket(b"cache").expect("create");
            for i in 0..100u32 {
                bucket.put(&i.to_be_bytes(), b"value").expect("put");
            }
            tx.commit().expect("commit");
        }
        db.flush().expect("flush");

        let observations = Arc::clone(&seen);
        let seen = seen.lock().expect("observations");
        let obs = seen.last().expect("the flush was observed");
        let phases =
            obs.block_sync.elapsed + obs.insert.elapsed + obs.commit.elapsed + obs.stats_elapsed;
        assert!(
            phases <= obs.elapsed,
            "the phases ({phases:?}) are parts of the flush ({:?})",
            obs.elapsed
        );
        #[cfg(target_os = "linux")]
        if std::path::Path::new("/proc/thread-self/io").exists() {
            for phase in [obs.block_sync, obs.insert, obs.commit] {
                assert!(
                    phase.read_bytes.is_some() && phase.write_bytes.is_some(),
                    "an observed flush reads the thread's I/O counters: {phase:?}"
                );
            }
        }
        // The processor time of each phase, where the kernel has the
        // file it is read from; nothing anywhere else.
        for phase in [obs.block_sync, obs.insert, obs.commit] {
            let has = thread_self_has;
            assert_eq!(
                (phase.utime_ms.is_some(), phase.stime_ms.is_some()),
                (has("stat"), has("stat")),
                "{phase:?}"
            );
            assert_eq!(
                (phase.on_cpu_ns.is_some(), phase.runq_wait_ns.is_some()),
                (has("schedstat"), has("schedstat")),
                "{phase:?}"
            );
            // A phase is inside the flush, so the thread was on a
            // processor in it for no longer than the flush took, give or
            // take the tick the kernel's figure can trail by at each end.
            let flush = obs.elapsed + Duration::from_millis(20);
            assert!(
                phase.on_cpu_ns.unwrap_or(0) <= flush.as_nanos() as u64,
                "{phase:?} in a flush of {:?}",
                obs.elapsed
            );
            assert_eq!(phase.utime_ms.unwrap_or(0) % 10, 0, "whole ticks");
            assert_eq!(phase.stime_ms.unwrap_or(0) % 10, 0, "whole ticks");
        }
        assert!(obs.commit.to_json().starts_with("{\"ms\":"));
        // `Database::flush` asked for it and its commit ran on the
        // flushing thread, which spent the whole flush in it and waited
        // for no earlier commit first.
        assert!(obs.explicit, "an asked-for flush says so");
        assert!(!obs.background);
        assert_eq!(obs.foreground, obs.elapsed);
        assert_eq!(obs.waited, Duration::ZERO);
        // What it pinned: the one layer the commit above wrote, whose
        // every entry it wrote out.  Nothing was committed while it ran,
        // and no transaction was open to hold the layer past it.
        let memory = obs.memory;
        assert!(!obs.snapshot, "a commit made here is given no snapshot");
        assert_eq!(memory.pinned_layers, 1);
        assert_eq!(memory.pinned_entries, obs.dirty_entries);
        assert_eq!(memory.overlay_at_hand_off, obs.dirty_bytes);
        assert_eq!(memory.overlay_at_retirement, obs.dirty_bytes);
        assert_eq!(memory.layers_at_retirement, 1);
        assert_eq!((memory.shared_layers, memory.shared_entries), (0, 0));
        assert_eq!(
            (
                memory.process_after_previous_finished,
                memory.process_after_previous
            ),
            (None, None),
            "no flush ended before the first"
        );
        #[cfg(target_os = "linux")]
        {
            let at_capture = memory.process_at_capture.expect("read at the capture");
            let at_hand_off = memory.process_at_hand_off.expect("read before the commit");
            let at_commit = memory.process_at_commit.expect("read after the commit");
            assert!(at_capture.resident > 0 && at_capture.threads > 0);
            assert!(
                at_capture.arenas.is_some() && at_commit.arenas.is_some(),
                "the heap's mappings are listed at the capture and after the commit"
            );
            assert_eq!(at_hand_off.arenas, None, "and not in between");
            // No reading's peak is compared with another's: `VmHWM` can
            // fall between two readings.  The kernel prints it as the
            // larger of a mark it keeps and the `VmRSS` it prints beside
            // it (`task_mem` in `fs/proc/task_mmu.c`), and raises the
            // mark only on its way to unmapping memory, and then to a
            // count that can trail the pages mapped by what each
            // processor has yet to add in (`update_hiwater_rss`).  So a
            // reading taken while resident memory stood above the mark
            // shows that memory as the peak, and a later one, once any of
            // the process's memory has been unmapped, can show less.
        }
        let flushes = seen.len();
        drop(seen);

        // A flush a commit's own check trips is not explicit.  The check
        // comes before the commit's rows are published, so the second of
        // two commits is the one that finds the overlay over its ceiling.
        for key in [b"one", b"two"] {
            let tx = db.begin(true).expect("begin write");
            tx.metadata()
                .bucket(b"cache")
                .expect("bucket")
                .put(key, b"value")
                .expect("put");
            tx.commit().expect("commit");
        }
        let seen = observations.lock().expect("observations");
        assert_eq!(seen.len(), flushes + 1, "the second commit flushed");
        let obs = seen.last().expect("the flush was observed");
        assert!(!obs.explicit, "a commit's own flush is not asked for");
        assert!(!obs.background);
        assert_eq!(obs.foreground, obs.elapsed);
        assert_eq!(obs.waited, Duration::ZERO);
        // The commit that tripped it is still open, with the snapshot it
        // began with: that transaction, not the flush, frees the layer.
        let memory = obs.memory;
        assert_eq!(memory.pinned_layers, 1);
        assert_eq!(
            (memory.shared_layers, memory.shared_entries),
            (1, memory.pinned_entries),
            "the open transaction still names the captured layer"
        );
        assert_eq!(memory.overlay_at_retirement, obs.dirty_bytes);
        #[cfg(target_os = "linux")]
        assert!(
            memory.process_after_previous_finished.is_some()
                && memory.process_after_previous.is_some(),
            "the flush before this one left its readings"
        );
        assert!(
            memory.previous_finished <= memory.previous_release,
            "the participant is told before the layers are freed: {memory:?}"
        );
    }

    /// With no observer nothing of the process is read: the readings are
    /// taken for an observation and for nothing else.
    #[test]
    fn an_unobserved_flush_reads_nothing_of_the_process() {
        let mut cache = DbCache::new();
        let mut puts = BTreeMap::new();
        puts.insert(b"key".to_vec(), b"value".to_vec());
        cache.commit_pending(puts, std::iter::empty());
        let batch = cache.begin_flush();
        assert!(!batch.observed());
        assert_eq!(batch.memory.pinned_layers, 1);
        assert_eq!(batch.memory.pinned_entries, 1);
        assert_eq!(batch.memory.process_at_capture, None);
        assert_eq!(cache.overlay_bytes(), batch.bytes);
        cache.finish_flush(batch, Some(super::FlushOutcome::for_test()));
        assert_eq!(cache.overlay_bytes(), 0);
    }

    /// A phase renders as one JSON object: the three fields it always
    /// had, as they were, then the four processor time fields, `null`
    /// for each counter that was not read.
    #[test]
    fn a_flush_phase_renders_its_counters_after_the_fields_it_had() {
        let phase = crate::FlushPhase {
            elapsed: Duration::from_micros(1_500),
            read_bytes: Some(8192),
            write_bytes: Some(4096),
            utime_ms: Some(30),
            stime_ms: Some(10),
            on_cpu_ns: Some(41_234_567),
            runq_wait_ns: Some(89),
        };
        assert_eq!(
            phase.to_json(),
            concat!(
                r#"{"ms":1.500,"read_bytes":8192,"write_bytes":4096,"#,
                r#""utime_ms":30,"stime_ms":10,"on_cpu_ns":41234567,"runq_wait_ns":89}"#,
            )
        );
        assert_eq!(
            crate::FlushPhase::default().to_json(),
            concat!(
                r#"{"ms":0.000,"read_bytes":null,"write_bytes":null,"#,
                r#""utime_ms":null,"stime_ms":null,"on_cpu_ns":null,"runq_wait_ns":null}"#,
            )
        );
        // Each field is rendered from its own counter.
        let only = |set: fn(&mut crate::FlushPhase)| {
            let mut phase = crate::FlushPhase::default();
            set(&mut phase);
            phase.to_json()
        };
        assert!(only(|p| p.utime_ms = Some(7)).contains(r#""utime_ms":7,"stime_ms":null,"#));
        assert!(only(|p| p.stime_ms = Some(7)).contains(r#""stime_ms":7,"on_cpu_ns":null,"#));
        assert!(only(|p| p.on_cpu_ns = Some(7)).contains(r#""on_cpu_ns":7,"runq_wait_ns":null}"#));
        assert!(
            only(|p| p.runq_wait_ns = Some(7)).ends_with(r#""on_cpu_ns":null,"runq_wait_ns":7}"#)
        );
    }

    /// `utime` and `stime` are found by counting fields from the last
    /// `)` of a stat file, because the thread's name, between the first
    /// `(` and that `)`, can hold anything: spaces, parentheses, text
    /// shaped like the fields that follow it, and bytes that are not
    /// UTF-8.
    #[test]
    fn the_stat_parser_counts_fields_from_the_end_of_the_thread_name() {
        use super::parse_stat_times;

        // The fields after the name, `utime` 111 and `stime` 222 among
        // them, then `cutime` and the rest.
        let rest = " S 1 2 3 4 5 6 7 8 9 10 111 222 13 14 20 0 1 0 99 1000 1 1844\n";
        let stat = |name: &[u8]| [b"4242 (", name, b")", rest.as_bytes()].concat();
        for name in [
            &b"index"[..],
            b"peer outbound",
            b"a (b) c",
            b"))) (((",
            b") R 9 9 9 9 9 9 9 9 9 9 77 88 9",
            b"",
            // Cut at its fifteenth byte, inside a two-byte character.
            b"peer-outbound-\xc3",
            b"\xff\xfe",
        ] {
            assert_eq!(
                parse_stat_times(&stat(name)),
                Some((111, 222)),
                "{:?}",
                String::from_utf8_lossy(name)
            );
        }
        // A real one, of a thread whose name is plain.
        assert_eq!(
            parse_stat_times(
                b"1395644 (cat) R 1395643 1395644 1395643 0 -1 4194304 99 0 0 0 3 5 0 0 12 -8 1 \
                  0 3148778 6635520 575 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 15 0 0 0 \
                  0 0 0 0 0 0 0 0 0 0\n"
            ),
            Some((3, 5))
        );

        // Not a stat file: no name, too few fields after it, or a field
        // that is not a count.
        for bad in [
            &b""[..],
            b"4242 index S 1 2 3 4 5 6 7 8 9 10 111 222 13",
            b"4242 (index) S 1 2 3 4 5 6 7 8 9 10 111",
            b"4242 (index) S 1 2 3 4 5 6 7 8 9 10",
            b"4242 (index) S 1 2 3 4 5 6 7 8 9 10 -1 222",
            b"4242 (index) S 1 2 3 4 5 6 7 8 9 10 111 x",
            b"4242 (index)",
            b"4242 (index) S 1 2 3 4 5 6 7 8 9 10 111 222 \xff",
        ] {
            assert_eq!(
                parse_stat_times(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// The schedstat file's first two fields are the time on a processor
    /// and the time waiting for one; the third, a count of time slices,
    /// is not read.
    #[test]
    fn the_schedstat_parser_takes_the_two_times() {
        use super::parse_schedstat;

        assert_eq!(parse_schedstat(b"381472 2380 2\n"), Some((381_472, 2_380)));
        assert_eq!(parse_schedstat(b"0 0 0\n"), Some((0, 0)));
        assert_eq!(
            parse_schedstat(b"18446744073709551615 7"),
            Some((u64::MAX, 7))
        );
        for bad in [
            &b""[..],
            b"\n",
            b"381472\n",
            b"381472 x 2\n",
            b"-1 2 3\n",
            b"1 \xff 3\n",
        ] {
            assert_eq!(
                parse_schedstat(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// How many `/proc` files this thread has asked for so far.
    fn proc_reads() -> u64 {
        super::PROC_READS.with(|reads| reads.get())
    }

    /// Whether this thread's `/proc` entry has `file`: false off Linux.
    fn thread_self_has(file: &str) -> bool {
        cfg!(target_os = "linux")
            && std::path::Path::new("/proc/thread-self")
                .join(file)
                .exists()
    }

    /// The `/proc` reads one observed phase makes: each counter file
    /// that exists once at either end, and one that does not once, at the
    /// start, since a counter that could not be read is not read again.
    /// None off Linux.
    fn reads_of_an_observed_phase() -> u64 {
        if !cfg!(target_os = "linux") {
            return 0;
        }
        ["io", "stat", "schedstat"]
            .into_iter()
            .map(|file| if thread_self_has(file) { 2 } else { 1 })
            .sum()
    }

    /// The `/proc` reads an observed flush makes of the process's memory
    /// ([`crate::FlushMemory`]) when its commit runs on the thread that
    /// captured it: `/proc/self/status` at the capture, at the hand-off,
    /// after the commit, once the participant has been told and at the
    /// end, and `/proc/self/maps` beside the first and the third.  None
    /// off Linux.
    fn reads_of_the_process_in_an_observed_flush() -> u64 {
        if cfg!(target_os = "linux") { 5 + 2 } else { 0 }
    }

    /// Commit two rows over an overlay ceiling that any row is over, so
    /// that the second commit's own flush check trips a flush: the first
    /// commit's row is published after its check.  The flush has
    /// committed when this returns, as every flush of a store without
    /// background commits has by the time its commit returns.
    fn trip_a_commits_flush(db: &Database) {
        let flushed = || db.inner.cache.lock().expect("cache").flush_seq;
        let before = flushed();
        db.inner
            .cache
            .lock()
            .expect("cache")
            .set_limits(1, DEFAULT_FLUSH_SECS);
        commit_one(db, b"tripping-1", b"value");
        commit_one(db, b"tripping-2", b"value");
        assert_eq!(
            flushed(),
            before.saturating_add(1),
            "the second commit flushed"
        );
    }

    /// With no observer nothing is read from `/proc`, by a phase's timer
    /// or by a whole flush, whether `Database::flush` asked for it or a
    /// commit's own check tripped it, and a phase has its wall time and
    /// no counter.  With one, each counter file is read once at either
    /// end of a phase, and the process's memory is read around the flush
    /// ([`reads_of_the_process_in_an_observed_flush`]).  A flush runs on
    /// the thread that calls it, which is this one: the stores are opened
    /// without background commits.
    #[test]
    fn the_counters_are_read_only_for_an_observer() {
        use super::PhaseTimer;

        let before = proc_reads();
        let phase = PhaseTimer::start(false).finish();
        assert_eq!(proc_reads(), before, "an unobserved phase read /proc");
        assert_eq!(
            phase,
            crate::FlushPhase {
                elapsed: phase.elapsed,
                ..crate::FlushPhase::default()
            }
        );

        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            tx.metadata().create_bucket(b"cache").expect("create");
            tx.commit().expect("commit");
        }
        commit_one(&db, b"key", b"value");
        db.flush().expect("flush");
        assert_eq!(proc_reads(), before, "an unobserved flush read /proc");
        trip_a_commits_flush(&db);
        assert_eq!(
            proc_reads(),
            before,
            "an unobserved flush a commit tripped read /proc"
        );
        drop(db);

        // Observed: one phase, then a flush of three.
        let phase = PhaseTimer::start(true).finish();
        let per_phase = reads_of_an_observed_phase();
        assert_eq!(proc_reads() - before, per_phase);
        assert_eq!(
            (phase.read_bytes.is_some(), phase.write_bytes.is_some()),
            (thread_self_has("io"), thread_self_has("io"))
        );
        assert_eq!(
            (phase.utime_ms.is_some(), phase.stime_ms.is_some()),
            (thread_self_has("stat"), thread_self_has("stat"))
        );
        assert_eq!(
            (phase.on_cpu_ns.is_some(), phase.runq_wait_ns.is_some()),
            (thread_self_has("schedstat"), thread_self_has("schedstat"))
        );

        let dir = TempDir::new().expect("tempdir");
        let mut opts = Options::new(dir.path().join("db"), NET);
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&flushes);
        opts.flush_observer = Some(Arc::new(move |_: &crate::FlushObservation| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        let db = Database::create(&opts).expect("create");
        {
            let tx = db.begin(true).expect("begin write");
            tx.metadata().create_bucket(b"cache").expect("create");
            tx.commit().expect("commit");
        }
        let per_flush = 3 * per_phase + reads_of_the_process_in_an_observed_flush();
        let before = proc_reads();
        let flushed = flushes.load(std::sync::atomic::Ordering::SeqCst);
        db.flush().expect("flush");
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::SeqCst),
            flushed + 1,
            "the flush was observed"
        );
        assert_eq!(
            proc_reads() - before,
            per_flush,
            "the block sync, the insert loop, the commit and the process"
        );

        // A flush a commit's own check tripped reads as much.
        let before = proc_reads();
        trip_a_commits_flush(&db);
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::SeqCst),
            flushed + 2,
            "the commit's flush was observed"
        );
        assert_eq!(proc_reads() - before, per_flush);
    }

    /// A flush participant that writes one row under its prefix in every
    /// flush and counts the flushes it wrote in.
    struct OneRow {
        prefix: Vec<u8>,
        contributed: std::sync::atomic::AtomicUsize,
    }

    impl crate::FlushParticipant for OneRow {
        fn wants_flush(&self) -> bool {
            false
        }

        fn has_work(&self) -> bool {
            true
        }

        fn contribute(
            &self,
            w: &mut crate::FlushWriter<'_, '_>,
        ) -> Result<crate::ParticipantStats, crate::Error> {
            let mut key = self.prefix.clone();
            key.push(b'r');
            w.insert(&key, b"row")?;
            self.contributed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(crate::ParticipantStats::default())
        }

        fn finished(&self, _: bool) {}
    }

    /// Register a [`OneRow`] in `db`, under a bucket made for it and
    /// flushed first.
    fn register_one_row(db: &Database) -> Arc<OneRow> {
        let tx = db.begin(true).expect("begin write");
        let prefix = tx
            .metadata()
            .create_bucket(b"journal")
            .expect("create")
            .raw_id()
            .to_vec();
        tx.commit().expect("commit");
        db.flush().expect("flush the bucket");
        let journal = Arc::new(OneRow {
            prefix: prefix.clone(),
            contributed: std::sync::atomic::AtomicUsize::new(0),
        });
        db.set_flush_participant(
            &prefix,
            Arc::clone(&journal) as Arc<dyn crate::FlushParticipant>,
        )
        .expect("register");
        journal
    }

    /// The participant's part of a flush is a fourth phase, counted as
    /// the other three are.  With no observer a flush the participant
    /// writes in reads nothing from `/proc`; with one, that phase has the
    /// counters of a phase and the flush makes four phases' reads, beside
    /// its readings of the process's memory.
    #[test]
    fn the_participants_phase_is_counted_only_for_an_observer() {
        let contributed = |journal: &OneRow| {
            journal
                .contributed
                .load(std::sync::atomic::Ordering::SeqCst)
        };

        let (_dir, db) = new_db();
        let journal = register_one_row(&db);
        let before = proc_reads();
        db.flush().expect("flush");
        assert_eq!(contributed(&journal), 1, "the participant wrote");
        assert_eq!(
            proc_reads(),
            before,
            "an unobserved flush with a participant read /proc"
        );
        drop(db);

        let dir = TempDir::new().expect("tempdir");
        let mut opts = Options::new(dir.path().join("db"), NET);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        opts.flush_observer = Some(Arc::new(move |obs: &crate::FlushObservation| {
            sink.lock().expect("observations").push(*obs);
        }));
        let db = Database::create(&opts).expect("create");
        let journal = register_one_row(&db);
        let before = proc_reads();
        let observed = seen.lock().expect("observations").len();
        db.flush().expect("flush");
        assert_eq!(contributed(&journal), 1, "the participant wrote");
        assert_eq!(
            proc_reads() - before,
            4 * reads_of_an_observed_phase() + reads_of_the_process_in_an_observed_flush(),
            "the block sync, the insert loop, the participant, the commit and the process"
        );
        let obs = {
            let seen = seen.lock().expect("observations");
            assert_eq!(seen.len(), observed + 1, "the flush was observed");
            *seen.last().expect("the flush was observed")
        };
        let phase = obs.participant.expect("the participant's part").contribute;
        let has = thread_self_has;
        assert_eq!(
            (phase.read_bytes.is_some(), phase.write_bytes.is_some()),
            (has("io"), has("io")),
            "{phase:?}"
        );
        assert_eq!(
            (phase.utime_ms.is_some(), phase.stime_ms.is_some()),
            (has("stat"), has("stat")),
            "{phase:?}"
        );
        assert_eq!(
            (phase.on_cpu_ns.is_some(), phase.runq_wait_ns.is_some()),
            (has("schedstat"), has("schedstat")),
            "{phase:?}"
        );
        assert!(
            phase.elapsed <= obs.elapsed,
            "{phase:?} in {:?}",
            obs.elapsed
        );
    }

    /// A phase's processor time is the flushing thread's own over that
    /// phase and no more.  A phase spent computing shows about as much
    /// time on a processor as it took, nearly all of it in user mode, and
    /// the two files the figures come from agree.  A phase spent asleep
    /// straight after it shows next to none, though the thread's totals
    /// by then hold all of the first and another thread of the process
    /// computes throughout.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_phase_reports_the_processor_time_of_that_phase() {
        use super::PhaseTimer;

        /// Compute for `wall`, never sleeping: the calling thread is on
        /// a processor or waiting for one throughout.
        fn compute_for(wall: Duration) -> u64 {
            let began = Instant::now();
            let mut x = 1u64;
            while began.elapsed() < wall {
                for i in 0..10_000u64 {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(i);
                    x = std::hint::black_box(x);
                }
            }
            x
        }

        if !thread_self_has("stat") || !thread_self_has("schedstat") {
            return;
        }
        let ms = |nanos: u64| nanos / 1_000_000;

        let timer = PhaseTimer::start(true);
        compute_for(Duration::from_millis(400));
        let busy = timer.finish();
        let elapsed = busy.elapsed.as_millis() as u64;
        let (utime, stime) = (busy.utime_ms.expect("utime"), busy.stime_ms.expect("stime"));
        let on_cpu = ms(busy.on_cpu_ns.expect("on_cpu"));
        let waited = ms(busy.runq_wait_ns.expect("runq_wait"));
        if super::thread_sched() == Some((0, 0)) {
            // A kernel that keeps no scheduler accounting.
            return;
        }
        assert!(on_cpu <= elapsed + 20, "{busy:?}");
        assert!(on_cpu + waited + 20 >= elapsed / 2, "{busy:?}");
        assert!((utime + stime).abs_diff(on_cpu) <= 50, "{busy:?}");
        assert!(utime >= stime, "a loop in user mode: {busy:?}");

        // Asleep, beside a thread that computes from before the phase
        // until after it.  The short sleep ahead of the phase has the
        // kernel bring this thread's times up to date as it is switched
        // out, so the tick they can trail by after the computing above
        // is not counted into the phase, however long the kernel's tick.
        let other = std::thread::spawn(|| compute_for(Duration::from_millis(250)));
        std::thread::sleep(Duration::from_millis(1));
        let timer = PhaseTimer::start(true);
        std::thread::sleep(Duration::from_millis(100));
        let idle = timer.finish();
        other.join().expect("the computing thread");
        assert!(idle.elapsed >= Duration::from_millis(100), "{idle:?}");
        assert!(ms(idle.on_cpu_ns.expect("on_cpu")) <= 25, "{idle:?}");
        assert!(
            idle.utime_ms.expect("utime") + idle.stime_ms.expect("stime") <= 30,
            "{idle:?}"
        );
    }

    /// The flush writes from the merged view, so it has to be exercised
    /// against a real layer stack: with one layer the merge is a no-op and
    /// a flush that resolved duplicates in the wrong direction would still
    /// pass.  This drives a three-deep stack through the public API and
    /// checks that the flush persists the newest value for a key rewritten
    /// in every layer, and honours a deletion that shadows an older value.
    #[test]
    fn a_flush_resolves_duplicates_to_the_newest_layer() {
        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            tx.metadata().create_bucket(b"cache").expect("create");
            tx.commit().expect("commit");
        }

        // Oldest layer: wide, so the merge rule cannot fold the next one
        // into it.  `shadowed` and `gone` both start here.
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            bucket.put(b"shadowed", b"oldest").expect("put");
            bucket.put(b"gone", b"present").expect("put");
            for i in 0..38u32 {
                bucket
                    .put(format!("bottom-{i:04}").as_bytes(), b"x")
                    .expect("put");
            }
            tx.commit().expect("commit");
        }

        // A held reader freezes that layer, so the next commit seals its
        // own on top of it — and a second reader freezes that one in turn.
        let pin_bottom = db.begin(false).expect("begin read");
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            bucket.put(b"shadowed", b"middle").expect("put");
            for i in 0..7u32 {
                bucket
                    .put(format!("middle-{i:04}").as_bytes(), b"x")
                    .expect("put");
            }
            tx.commit().expect("commit");
        }
        let pin_middle = db.begin(false).expect("begin read");
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            bucket.put(b"shadowed", b"newest").expect("put");
            bucket.delete(b"gone").expect("delete");
            tx.commit().expect("commit");
        }

        let depth = db.overlay_layer_count();
        assert!(
            depth > 1,
            "the flush must be exercised against a real layer stack, got \
             {depth} layer(s)"
        );

        // The two pinned readers each still see the overlay they began
        // with, which is what makes the layers below genuinely frozen.
        {
            let bucket = pin_bottom.metadata().bucket(b"cache").expect("bucket");
            assert_eq!(bucket.get(b"shadowed"), Some(b"oldest".to_vec()));
            assert_eq!(bucket.get(b"gone"), Some(b"present".to_vec()));
        }
        {
            let bucket = pin_middle.metadata().bucket(b"cache").expect("bucket");
            assert_eq!(bucket.get(b"shadowed"), Some(b"middle".to_vec()));
            assert_eq!(bucket.get(b"gone"), Some(b"present".to_vec()));
        }
        drop(pin_bottom);
        drop(pin_middle);

        // Flush the stack and read back from the durable store: the
        // newest layer's value must be what landed, and the deletion must
        // have removed the older value rather than falling through to it.
        db.flush().expect("flush");
        assert_eq!(
            db.overlay_layer_count(),
            0,
            "the flush must clear the overlay"
        );
        let tx = db.begin(false).expect("begin read");
        let bucket = tx.metadata().bucket(b"cache").expect("bucket");
        assert_eq!(
            bucket.get(b"shadowed"),
            Some(b"newest".to_vec()),
            "the flush wrote a shadowed older value over the newest one"
        );
        assert_eq!(
            bucket.get(b"gone"),
            None,
            "the flush did not carry the deletion through"
        );
        assert_eq!(bucket.get(b"bottom-0000"), Some(b"x".to_vec()));
        assert_eq!(bucket.get(b"middle-0000"), Some(b"x".to_vec()));
    }

    /// The geometric merge rule must keep the stack collapsing back toward
    /// a single layer.  Every cache miss probes each layer in turn before
    /// it can answer "not cached", so depth is a direct multiplier on that
    /// path — and with only the [`MAX_LAYERS`] ceiling to hold it, a
    /// workload that snapshots before every commit pins the stack at the
    /// ceiling permanently (measured: 493 of 500 commits at eight layers,
    /// against a distribution centred on three with the rule in place).
    /// Deleting the rule leaves every other test in this module green, so
    /// this is the guard that notices.
    #[test]
    fn the_merge_rule_keeps_the_stack_shallow() {
        const KEYS: usize = 64;
        const ROUNDS: usize = 500;

        let mut cache = DbCache::new();
        // A reader snapshots before every commit, so no commit may write
        // in place and every one of them seals a layer.
        let mut pins = Vec::new();
        let mut depths = Vec::with_capacity(ROUNDS);
        for round in 0..ROUNDS {
            pins.push(Arc::clone(&cache.cached));
            let mut puts = BTreeMap::new();
            puts.insert(format!("k{:04}", round % KEYS).into_bytes(), vec![7u8; 8]);
            cache.commit_pending(puts, std::iter::empty());
            depths.push(cache.cached.layers.len());
        }

        let shallow = depths.iter().filter(|&&d| d <= 2).count();
        let total: usize = depths.iter().sum();
        // With the rule: 137 of 500 commits leave two layers or fewer, and
        // the mean depth is 3.0.  Without it: 2 of 500, and 7.97.
        assert!(
            shallow * 10 >= ROUNDS,
            "only {shallow} of {ROUNDS} commits left the stack two layers or \
             fewer, so it is settling at the ceiling instead of collapsing"
        );
        assert!(
            total * 2 < ROUNDS * MAX_LAYERS,
            "the mean layer depth is {:.2} against a ceiling of {MAX_LAYERS}, \
             so the stack is pinned near it",
            total as f64 / ROUNDS as f64
        );
    }

    /// How many entries this thread's merges have walked so far.
    fn merge_inserts() -> u64 {
        super::MERGE_INSERTS.with(|n| n.get())
    }

    /// Commit `rows` puts of an eight-byte value, keyed `<tag>-<i>`.
    fn commit_rows(cache: &mut DbCache, tag: &str, rows: usize) {
        let puts = (0..rows)
            .map(|i| (format!("{tag}-{i:06}").into_bytes(), vec![0x5a; 8]))
            .collect();
        cache.commit_pending(puts, std::iter::empty());
    }

    /// The overlay as one flat map, from the merged view.
    fn flat(cache: &DbCache) -> FlatView {
        cache
            .cached
            .merged()
            .map(|(k, v)| (k.to_vec(), v.as_ref().map(LiveVal::to_vec)))
            .collect()
    }

    /// A layer that a reader's snapshot made a commit seal folds back
    /// into the layer below at the first commit that finds no snapshot
    /// naming that layer, whatever the two layers' sizes, and the fold
    /// walks only the rows the sealed layer took, never the wide layer
    /// below.  While the reader holds its snapshot, its layer stays in
    /// the stack as it is, with no copy taken.
    ///
    /// The geometric rule alone leaves the split for as long as the new
    /// layer is under half the old one, here 498 more rows: this is the
    /// stack the exists-address index's tip read, a snapshot open while
    /// the block thread commits, kept three to four layers deep in the
    /// flushes of a sync, where the index-off syncs kept one.
    #[test]
    fn a_layer_a_reader_split_off_folds_back_once_the_reader_lets_go() {
        let mut cache = DbCache::new();
        commit_rows(&mut cache, "bottom", 1000);
        assert_eq!(cache.cached.layers.len(), 1);

        let reader = Arc::clone(&cache.cached);
        let frozen = flat(&cache);
        commit_rows(&mut cache, "split", 2);
        assert_eq!(cache.cached.layers.len(), 2, "the reader froze the layer");
        assert!(
            Arc::ptr_eq(&cache.cached.layers[1], &reader.layers[0]),
            "the reader's layer is still the one below, not a copy of it"
        );

        // Still held: the commit writes into the new layer in place and
        // merges nothing.
        let before = merge_inserts();
        commit_rows(&mut cache, "held", 1);
        assert_eq!(cache.cached.layers.len(), 2);
        assert!(Arc::ptr_eq(&cache.cached.layers[1], &reader.layers[0]));
        assert_eq!(merge_inserts(), before, "nothing merged under the reader");

        // Let go: the next commit folds the three rows above into the
        // wide layer, and walks only those three and its own one.
        let reader_view: FlatView = reader
            .merged()
            .map(|(k, v)| (k.to_vec(), v.as_ref().map(LiveVal::to_vec)))
            .collect();
        assert_eq!(reader_view, frozen, "the reader saw no commit after it");
        drop(reader);
        commit_rows(&mut cache, "after", 1);
        assert_eq!(
            cache.cached.layers.len(),
            1,
            "the split layer did not fold back once no reader held the layer below"
        );
        assert_eq!(
            merge_inserts() - before,
            4,
            "the fold walked the wide layer"
        );
        assert_eq!(cache.cached.layers[0].len(), 1004);
        assert_eq!(cache.total_size, retained_bytes(&cache));
        assert_eq!(cache.total_size, logical_bytes(&cache));
    }

    /// The fold goes on down the stack: a stack two readers split three
    /// deep, with layers the geometric rule leaves alone (10 rows over
    /// 100 over 1000), is back to one layer at the first commit after
    /// both let go.  Each fold walks the smaller layer, so the cascade
    /// walks the rows above the wide layer and never the wide layer.
    #[test]
    fn a_stack_three_deep_folds_to_one_at_the_first_commit_no_reader_overlaps() {
        let mut cache = DbCache::new();
        commit_rows(&mut cache, "base", 1000);
        let first = Arc::clone(&cache.cached);
        commit_rows(&mut cache, "mid", 100);
        let second = Arc::clone(&cache.cached);
        commit_rows(&mut cache, "top", 10);
        assert_eq!(cache.cached.layers.len(), 3, "each reader froze a layer");
        let mut expected: BTreeMap<Vec<u8>, Option<Vec<u8>>> = flat(&cache).into_iter().collect();

        drop((first, second));
        let before = merge_inserts();
        commit_rows(&mut cache, "after", 1);
        expected.insert(b"after-000000".to_vec(), Some(vec![0x5a; 8]));
        assert_eq!(
            cache.cached.layers.len(),
            1,
            "the folds stopped short of the bottom layer"
        );
        // The top layer, with this commit's row, folds into the middle
        // one (11 entries walked), and that into the base (111 walked).
        assert_eq!(
            merge_inserts() - before,
            11 + 111,
            "a fold walked the wide layer"
        );
        assert_eq!(cache.cached.layers[0].len(), 1111);
        assert_eq!(flat(&cache), expected.into_iter().collect::<FlatView>());
        assert_eq!(cache.total_size, retained_bytes(&cache));
        assert_eq!(cache.total_size, logical_bytes(&cache));
    }

    /// The pattern of a sync with the exists-address index on: once a
    /// block, a reader holds a snapshot across one commit, and the
    /// block's other commits run with no reader.  Every commit with no
    /// reader leaves one layer, and a flush captures one, where the
    /// geometric rule alone left the stack two deep until the split-off
    /// layer reached half the one below.
    ///
    /// A key rewritten in every block, and a key deleted under the
    /// reader and written again after it, keep the folded view equal to
    /// a flat map's, with the size accounting equal to what the one
    /// layer holds.
    #[test]
    fn a_reader_over_one_commit_a_block_leaves_one_layer_to_capture() {
        let mut cache = DbCache::new();
        commit_rows(&mut cache, "bottom", 1000);
        let mut expected: BTreeMap<Vec<u8>, Option<Vec<u8>>> = flat(&cache).into_iter().collect();
        for block in 0..200u32 {
            let reader = Arc::clone(&cache.cached);
            let mut puts = BTreeMap::new();
            puts.insert(b"hot".to_vec(), block.to_be_bytes().to_vec());
            puts.insert(format!("blk-{block:06}").into_bytes(), vec![1; 4]);
            let gone = format!("bottom-{:06}", block % 1000).into_bytes();
            cache.commit_pending(puts.clone(), std::iter::once(gone.clone()));
            assert_eq!(
                cache.cached.layers.len(),
                2,
                "block {block}: the reader froze the layer"
            );
            for (key, value) in puts {
                expected.insert(key, Some(value));
            }
            expected.insert(gone.clone(), None);
            drop(reader);
            for commit in 0..3u32 {
                let mut puts = BTreeMap::new();
                puts.insert(format!("row-{block:06}-{commit}").into_bytes(), vec![2; 6]);
                if commit == 2 {
                    puts.insert(gone.clone(), b"back".to_vec());
                }
                cache.commit_pending(puts.clone(), std::iter::empty());
                assert_eq!(
                    cache.cached.layers.len(),
                    1,
                    "block {block}, commit {commit}: no reader, yet the stack is split"
                );
                for (key, value) in puts {
                    expected.insert(key, Some(value));
                }
            }
        }
        assert_eq!(flat(&cache), expected.into_iter().collect::<FlatView>());
        assert_eq!(cache.total_size, retained_bytes(&cache));
        let batch = cache.begin_flush();
        assert_eq!(batch.memory.pinned_layers, 1);
        cache.finish_flush(batch, Some(super::FlushOutcome::for_test()));
        assert!(cache.cached.layers.is_empty());
    }

    /// A merge walks the smaller of its two layers into the larger, and
    /// leaves the same map and reclaims the same bytes whichever it
    /// walks: the newer entry wins for a key both hold, a pending
    /// deletion included, and the older copy's bytes are reclaimed.
    /// Checked against a merge done the obvious way, for layers of
    /// either size order, either of them still named by a snapshot or
    /// not, and the snapshot's layer left as it was.
    #[test]
    fn a_merge_walks_the_smaller_layer_and_the_newer_entry_wins() {
        /// A layer of `len` entries over keys drawn from a small space,
        /// so the two layers share keys; about one in four a deletion.
        fn layer(len: usize, seed: &mut u64) -> super::CacheLayer {
            let mut map = super::CacheLayer::new();
            while map.len() < len {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                let key = format!("k{:05}", *seed % 400).into_bytes();
                let entry = (!seed.is_multiple_of(4))
                    .then(|| super::LiveVal::from_vec(vec![0xab; (*seed % 37) as usize]));
                map.insert(super::LayerKey::new(key), entry);
            }
            map
        }

        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for (newer_len, older_len) in [
            (0, 5),
            (5, 0),
            (3, 100),
            (100, 3),
            (50, 50),
            (51, 50),
            (50, 51),
            (1, 300),
            (300, 1),
            (150, 200),
            (200, 150),
        ] {
            for (newer_shared, older_shared) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let newer = layer(newer_len, &mut seed);
                let older = layer(older_len, &mut seed);

                // The obvious merge: the older map, overwritten by the
                // newer, counting each older copy overwritten.
                let mut want = older.clone();
                let mut want_reclaimed = 0u64;
                for (key, entry) in &newer {
                    if let Some(shadowed) = want.insert(key.clone(), entry.clone()) {
                        want_reclaimed += node_size(key.as_bytes().len(), shadowed.as_deref());
                    }
                }

                let (newer_copy, older_copy) = (newer.clone(), older.clone());
                let mut layers = vec![Arc::new(newer), Arc::new(older)];
                let snapshot_newer = newer_shared.then(|| Arc::clone(&layers[0]));
                let snapshot_older = older_shared.then(|| Arc::clone(&layers[1]));
                let before = merge_inserts();
                let reclaimed = super::merge_newest_pair(&mut layers);
                let case = format!(
                    "newer {newer_len} (shared {newer_shared}), older {older_len} (shared \
                     {older_shared})"
                );
                assert_eq!(layers.len(), 1, "{case}");
                assert_eq!(*layers[0], want, "{case}");
                assert_eq!(reclaimed, want_reclaimed, "{case}");
                assert_eq!(
                    merge_inserts() - before,
                    newer_len.min(older_len) as u64,
                    "{case}: the merge did not walk the smaller layer"
                );
                if let Some(snapshot) = snapshot_newer {
                    assert_eq!(*snapshot, newer_copy, "{case}");
                }
                if let Some(snapshot) = snapshot_older {
                    assert_eq!(*snapshot, older_copy, "{case}");
                }
            }
        }
    }

    /// Layers committed beside a flush in flight fold among themselves
    /// and leave the captured layer in place: with a reader over one
    /// commit, the stack above the captured layer is back to one layer
    /// at the next commit with no reader, the captured layer is still
    /// the tail and the same `Arc`, and the retirement leaves exactly the
    /// rows committed beside the flush.
    ///
    /// That no fold reaches into the captured layers this test cannot
    /// show on its own, since the flush's handle keeps them shared
    /// whatever [`compact`]'s barrier says; the barrier is pinned by
    /// `a_commit_during_a_flush_neither_merges_into_it_nor_is_lost_by_it`.
    #[test]
    fn layers_committed_beside_a_flush_fold_among_themselves() {
        let mut cache = DbCache::new();
        commit_rows(&mut cache, "captured", 1000);
        let captured = Arc::clone(&cache.cached.layers[0]);
        let batch = cache.begin_flush();

        commit_rows(&mut cache, "beside", 10);
        assert_eq!(cache.cached.layers.len(), 2, "the flush froze its layer");
        let reader = Arc::clone(&cache.cached);
        commit_rows(&mut cache, "read", 2);
        assert_eq!(
            cache.cached.layers.len(),
            3,
            "the reader froze the layer above"
        );
        drop(reader);
        commit_rows(&mut cache, "after", 1);
        assert_eq!(
            cache.cached.layers.len(),
            2,
            "the layers above the flush did not fold together"
        );
        assert!(
            Arc::ptr_eq(&cache.cached.layers[1], &captured),
            "the captured layer is no longer the tail"
        );
        drop(captured);

        cache.finish_flush(batch, Some(super::FlushOutcome::for_test()));
        assert_eq!(cache.cached.layers.len(), 1);
        let keys: Vec<Vec<u8>> = flat(&cache).into_iter().map(|(k, _)| k).collect();
        let mut want: Vec<Vec<u8>> = (0..10)
            .map(|i| format!("beside-{i:06}"))
            .chain([
                "after-000000".into(),
                "read-000000".into(),
                "read-000001".into(),
            ])
            .map(String::into_bytes)
            .collect();
        want.sort();
        assert_eq!(
            keys, want,
            "the retirement kept other rows than those committed beside it"
        );
        assert_eq!(cache.total_size, retained_bytes(&cache));
    }

    /// Through transactions: readers that began before a commit keep the
    /// view they began with while later commits seal, merge and fold the
    /// layers around them, and once none is left the next commit returns
    /// the overlay to one layer holding the newest value of every key.
    #[test]
    fn readers_keep_their_view_while_the_layers_around_them_fold() {
        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().create_bucket(b"cache").expect("create");
            for i in 0..100u32 {
                bucket
                    .put(format!("row-{i:04}").as_bytes(), b"0")
                    .expect("put");
            }
            tx.commit().expect("commit");
        }
        let write = |puts: &[(&str, &[u8])], deletes: &[&str]| {
            let tx = db.begin(true).expect("begin write");
            let bucket = tx.metadata().bucket(b"cache").expect("bucket");
            for (key, value) in puts {
                bucket.put(key.as_bytes(), value).expect("put");
            }
            for key in deletes {
                bucket.delete(key.as_bytes()).expect("delete");
            }
            tx.commit().expect("commit");
        };
        let read = |tx: &crate::Transaction, key: &str| {
            tx.metadata()
                .bucket(b"cache")
                .expect("bucket")
                .get(key.as_bytes())
        };

        let first = db.begin(false).expect("begin read");
        write(&[("row-0000", b"1"), ("new-a", b"1")], &["row-0001"]);
        let second = db.begin(false).expect("begin read");
        write(&[("row-0000", b"2")], &["new-a"]);
        assert!(db.overlay_layer_count() > 1, "the readers split the stack");
        drop(first);
        write(&[("row-0002", b"3")], &[]);
        let third = db.begin(false).expect("begin read");
        write(&[("row-0000", b"4"), ("new-b", b"4")], &[]);
        drop(second);
        write(&[("row-0003", b"5")], &[]);
        assert!(
            db.overlay_layer_count() > 1,
            "the third reader holds the layer below"
        );

        assert_eq!(read(&third, "row-0000"), Some(b"2".to_vec()));
        assert_eq!(read(&third, "row-0001"), None);
        assert_eq!(read(&third, "row-0002"), Some(b"3".to_vec()));
        assert_eq!(read(&third, "row-0003"), Some(b"0".to_vec()));
        assert_eq!(read(&third, "new-a"), None);
        assert_eq!(read(&third, "new-b"), None);
        drop(third);

        write(&[("row-0004", b"6")], &[]);
        assert_eq!(
            db.overlay_layer_count(),
            1,
            "no reader is left, yet the commit left the stack split"
        );
        let tx = db.begin(false).expect("begin read");
        for (key, want) in [
            ("row-0000", Some(&b"4"[..])),
            ("row-0001", None),
            ("row-0002", Some(b"3")),
            ("row-0003", Some(b"5")),
            ("row-0004", Some(b"6")),
            ("row-0005", Some(b"0")),
            ("new-a", None),
            ("new-b", Some(b"4")),
        ] {
            assert_eq!(read(&tx, key).as_deref(), want, "{key}");
        }
        tx.rollback().expect("rollback");
    }

    /// The layers a flush retired are freed by the thread that flushed,
    /// once it has released the writer semaphore, and so after the cache
    /// lock too, which it let go before that.  `flush_locked` hands them
    /// back alive.  A commit that flushed still holds them when its hooks
    /// run and when it releases the semaphore, as `Database::flush` does
    /// when it releases its own, and they are gone once either has
    /// returned.  So the next writer does not wait for the frees.
    ///
    /// That is every flush of a store opened without background commits,
    /// as this one is, and every flush `Database::flush` asks for, but
    /// the flush of `Database::close`, which drops the layers where it
    /// flushed, under the semaphore: no transaction begins behind a
    /// close.  A flush whose commit is handed to a thread of its own is
    /// retired by that thread, which holds no semaphore and lets go of
    /// the layers itself; `flush_locked` hands back none of them.
    ///
    /// The count at each release is read by the probe the release runs
    /// on this thread, [`crate::RELEASE_HOOK`].
    #[test]
    fn the_layers_a_flush_retired_are_freed_once_the_writer_is_released() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            tx.metadata().create_bucket(b"cache").expect("create");
            tx.commit().expect("commit");
        }
        // A weak handle on the overlay's one layer.
        let layer = || {
            let cache = db.inner.cache.lock().expect("cache");
            assert_eq!(cache.cached.layers.len(), 1);
            Arc::downgrade(&cache.cached.layers[0])
        };
        let published = || db.inner.cache.lock().expect("cache").cached.layers.len();
        // The handles on `layer` at each release of the writer semaphore
        // that `act` makes.
        let at_each_release = |layer: &std::sync::Weak<super::CacheLayer>, act: &dyn Fn()| {
            let counts = Rc::new(RefCell::new(Vec::new()));
            let (seen, layer) = (Rc::clone(&counts), layer.clone());
            crate::RELEASE_HOOK.with(|hook| {
                let count = move || seen.borrow_mut().push(layer.strong_count());
                *hook.borrow_mut() = Some(Box::new(count));
            });
            act();
            crate::RELEASE_HOOK.with(|hook| *hook.borrow_mut() = None);
            counts.take()
        };

        // The flush itself, under the writer: unpublished, handed back,
        // and freed when the caller drops what it was handed.
        let retiring = layer();
        let writer = db.exclusive_writer();
        let retired = crate::flush_locked(&db.inner, crate::FlushKind::Durable).expect("flush");
        assert_eq!(published(), 0);
        assert_eq!(retired.len(), 1);
        assert_eq!(retiring.strong_count(), 1, "the flush freed it");
        drop(writer);
        drop(retired);
        assert_eq!(retiring.strong_count(), 0);

        // `Database::flush`: its handle is the only one left when it
        // releases the writer, and is gone when it returns.
        commit_one(&db, b"k1", b"v1");
        let retiring = layer();
        let held = at_each_release(&retiring, &|| db.flush().expect("flush"));
        assert_eq!(held, [1], "freed before the writer was released");
        assert_eq!((published(), retiring.strong_count()), (0, 0));

        // A commit whose own flush retires the layer its snapshot names.
        // In its hook the snapshot and the commit's handle both hold it;
        // at the release the snapshot has gone and the handle has not.
        commit_one(&db, b"k2", b"v2");
        let retiring = layer();
        db.inner
            .cache
            .lock()
            .expect("cache")
            .set_limits(1, DEFAULT_FLUSH_SECS);
        let tx = db.begin(true).expect("begin write");
        let bucket = tx.metadata().bucket(b"cache").expect("bucket");
        bucket.put(b"k3", b"v3").expect("put");
        let in_hook = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
        let (seen, handles) = (Arc::clone(&in_hook), retiring.clone());
        tx.on_commit(move || {
            seen.store(handles.strong_count(), std::sync::atomic::Ordering::SeqCst);
        })
        .expect("hook");
        let held = at_each_release(&retiring, &|| tx.commit().expect("commit"));
        assert_eq!(in_hook.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(held, [1], "freed before the writer was released");
        assert_eq!(retiring.strong_count(), 0, "it outlived the commit");
        // What is published now is the commit's own row, in a new layer.
        assert_eq!(published(), 1);
        let tx = db.begin(false).expect("begin read");
        let bucket = tx.metadata().bucket(b"cache").expect("bucket");
        for key in [&b"k1"[..], b"k2", b"k3"] {
            assert!(bucket.get(key).is_some(), "{key:?} is missing");
        }
        tx.rollback().expect("rollback");
    }

    /// A commit lets go of its transaction's snapshot before the cache
    /// takes its rows.  With no reader open the cache then holds the
    /// only handle on the snapshot it has published and on that
    /// snapshot's one layer, so the rows go into that layer in place and
    /// the stack is published in the snapshot that was there: the same
    /// snapshot after the commit as before it, still of one layer, and
    /// no entry walked from one layer into another.  A commit still
    /// holding its snapshot at that point would find both shared, seal a
    /// second layer for its rows and publish a snapshot of its own.
    #[test]
    fn a_commit_with_no_reader_publishes_into_the_snapshot_it_found() {
        let (_dir, db) = new_db();
        {
            let tx = db.begin(true).expect("begin write");
            tx.metadata().create_bucket(b"cache").expect("create");
            tx.commit().expect("commit");
        }
        commit_one(&db, b"k1", b"v1");
        // The published snapshot's address and how many layers it names.
        let published = || {
            let cache = db.inner.cache.lock().expect("cache");
            (Arc::as_ptr(&cache.cached), cache.cached.layers.len())
        };
        let (found, layers) = published();
        assert_eq!(layers, 1);
        let merged = merge_inserts();

        for (key, value) in [(b"k2", b"v2"), (b"k3", b"v3")] {
            commit_one(&db, key, value);
            let after = (published(), merge_inserts());
            assert_eq!(after, ((found, 1), merged), "after {key:?}");
        }
    }
}

#[cfg(test)]
mod participant_guard_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::DbCache;
    use crate::participant::Registration;
    use crate::{Database, Error, FlushParticipant, FlushWriter, Options, ParticipantStats};

    /// A participant that always has work and must never be reached.
    struct Unreachable;

    impl FlushParticipant for Unreachable {
        fn wants_flush(&self) -> bool {
            false
        }

        fn has_work(&self) -> bool {
            true
        }

        fn seal(&self) {
            panic!("seal ran after the overlay guard should have failed the flush");
        }

        fn contribute(&self, _: &mut FlushWriter<'_, '_>) -> Result<ParticipantStats, Error> {
            panic!("contribute ran after the overlay guard should have failed the flush");
        }

        fn finished(&self, _: bool) {}
    }

    /// The flush's backstop against an overlay row under the participant's
    /// prefix, which would shadow the participant's rows for every reader.
    ///
    /// Registration and commit both refuse to create such a row, so no
    /// public path reaches this; the row is put into the cache directly.
    /// A debug build stops at the assertion, a release build fails the
    /// flush when its write transaction would open, before the participant
    /// is sealed or called -- the error `flush_locked` latches.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "an overlay row lies under the flush participant's prefix")
    )]
    fn a_flush_refuses_an_overlay_row_under_the_participant_prefix() {
        let dir = TempDir::new().expect("tempdir");
        let db =
            Database::create(&Options::new(dir.path().join("db"), 0x1214_1c16)).expect("create");
        let prefix: Arc<[u8]> = Arc::from(&[0u8, 0, 0, 9][..]);
        let mut puts = BTreeMap::new();
        puts.insert(vec![0u8, 0, 0, 9, b'x'], b"shadow".to_vec());
        let mut cache = db.inner.cache.lock().expect("cache");
        cache.commit_pending(puts, std::iter::empty());
        let batch = cache.begin_flush();
        let registration = Registration {
            prefix,
            participant: Arc::new(Unreachable),
        };
        let mut sealed = false;
        let result = DbCache::run_flush(
            &batch,
            &db.inner.kv_handle().expect("open"),
            &db.inner.block_store,
            Some(&registration),
            &mut sealed,
        );
        let err = result.err().expect("the flush must fail");
        assert_eq!(err.kind, crate::ErrorKind::IncompatibleValue, "{err}");
        assert!(
            !sealed,
            "the participant was not sealed, so it is owed nothing"
        );
        cache.finish_flush(batch, None);
    }
}

#[cfg(test)]
mod flush_barrier_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::{DbCache, FlushOutcome, LiveVal};

    fn put(cache: &mut DbCache, keys: &[&str]) {
        let mut puts = BTreeMap::new();
        for k in keys {
            puts.insert(k.as_bytes().to_vec(), vec![0xcc; 8]);
        }
        cache.commit_pending(puts, std::iter::empty());
    }

    /// A commit landing WHILE a flush is in flight must not lose either
    /// side, and the captured layers must still be identifiable when the
    /// commit returns.
    ///
    /// This interleaving cannot occur through the public API today —
    /// every flush call site holds the writer semaphore for its whole
    /// duration, so no second writer can reach `commit_pending`. It is
    /// forced here because the barrier that makes it safe would
    /// otherwise be untested code that first runs for real when the
    /// commit moves to a background thread.
    ///
    /// Without the `pinned` argument to `compact`, this fails: the new
    /// layer and the captured one satisfy the geometric merge rule, get
    /// folded into one fresh `Arc`, and retirement then either drops the
    /// new layer's writes or matches nothing at all.
    #[test]
    fn a_commit_during_a_flush_neither_merges_into_it_nor_is_lost_by_it() {
        let mut cache = DbCache::new();
        put(&mut cache, &["captured-a", "captured-b", "captured-c"]);
        let captured = cache.cached.layers.clone();
        assert_eq!(captured.len(), 1, "setup: one layer to capture");

        let batch = cache.begin_flush();
        assert_eq!(
            cache.total_size, 0,
            "captured bytes leave the flush trigger"
        );

        // The concurrent writer. Sized so `compact`'s geometric rule
        // WOULD fire — `layers[0].len() * 2 >= layers[1].len()`, i.e.
        // 2*2 >= 3 — because a smaller layer leaves the merge dormant
        // and the test vacuous. Checked by removing the barrier and
        // watching this fail.
        put(&mut cache, &["fresh-1", "fresh-2"]);
        assert_eq!(
            cache.cached.layers.len(),
            2,
            "the barrier must keep the captured layer out of the merge"
        );
        assert!(
            Arc::ptr_eq(&cache.cached.layers[1], &captured[0]),
            "the captured layer must still be the tail, and the same Arc"
        );

        cache.finish_flush(batch, Some(FlushOutcome::for_test()));

        assert_eq!(cache.cached.layers.len(), 1, "the captured layer retired");
        assert!(
            !Arc::ptr_eq(&cache.cached.layers[0], &captured[0]),
            "what remains is the writer's layer, not the retired one"
        );
        let view = &cache.cached;
        assert!(
            view.get(b"fresh-1").is_some() && view.get(b"fresh-2").is_some(),
            "the concurrent commit's write survived the retirement"
        );
        assert!(
            view.get(b"captured-a").is_none(),
            "the flushed keys left the overlay -- they are in the store now"
        );
    }

    /// A store over storage whose power a test can cut, with a bucket
    /// `rows` holding two rows in the overlay, in one layer; and a weak
    /// handle on that layer.
    fn store_with_a_layer() -> (
        tempfile::TempDir,
        Arc<dcroxide_testutil::powerloss::PowerLossBackend>,
        crate::Database,
        std::sync::Weak<super::CacheLayer>,
    ) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let db_dir = dir.path().join("db");
        std::fs::create_dir_all(&db_dir).expect("mkdir");
        let power = dcroxide_testutil::powerloss::PowerLossBackend::create(
            &db_dir.join(crate::METADATA_FILE),
            true,
        );
        let mut opts = crate::Options::new(&db_dir, 0x1214_1c16);
        opts.backend = Some(Arc::clone(&power) as crate::SharedBackend);
        let db = crate::Database::create(&opts).expect("create");
        db.update(|tx| {
            let rows = tx.metadata().create_bucket(b"rows")?;
            rows.put(b"a", b"1")?;
            rows.put(b"b", b"2")
        })
        .expect("the rows");
        let layers = db
            .inner
            .cache
            .lock()
            .expect("cache")
            .published_layers_for_test();
        assert_eq!(layers.len(), 1, "one layer");
        let layer = layers[0].clone();
        (dir, power, db, layer)
    }

    /// A flush that committed on the thread that captured it hands back
    /// its handles on the layers it retired, alive, rather than freeing
    /// them under the cache lock: `flush_locked` returns them to its
    /// caller.  They are the last handles unless a reader that began
    /// before the flush still holds its snapshot, and then that reader
    /// goes on reading the layers after the handles are dropped.  A
    /// flush whose commit failed retired nothing: `flush_locked` returns
    /// the error, and the layer is still published, held by the overlay
    /// alone.
    #[test]
    fn a_flush_hands_back_the_layers_it_retired_alive() {
        let published = |db: &crate::Database| {
            db.inner
                .cache
                .lock()
                .expect("cache")
                .published_layers_for_test()
        };
        for held_by_a_reader in [false, true] {
            let (_dir, _power, db, layer) = store_with_a_layer();
            let reader = held_by_a_reader.then(|| db.begin(false).expect("begin a reader"));
            let writer = db.exclusive_writer();
            let retired = crate::flush_locked(&db.inner, crate::FlushKind::Durable).expect("flush");
            drop(writer);
            assert!(published(&db).is_empty(), "still published");
            assert_eq!(retired.len(), 1);
            assert!(std::ptr::eq(retired[0].as_ref(), layer.as_ptr()));
            let readers = usize::from(held_by_a_reader);
            assert_eq!(
                layer.strong_count(),
                1 + readers,
                "the layer was freed, or is held, where it should not be"
            );
            drop(retired);
            assert_eq!(layer.strong_count(), readers);
            if let Some(reader) = reader {
                let rows = reader.metadata().bucket(b"rows").expect("bucket");
                assert!(rows.get(b"a").is_some() && rows.get(b"b").is_some());
                reader.rollback().expect("end the reader");
            }
        }

        let (_dir, power, db, layer) = store_with_a_layer();
        power.power_fails_after(0);
        let writer = db.exclusive_writer();
        let failed = crate::flush_locked(&db.inner, crate::FlushKind::Durable);
        drop(writer);
        assert!(failed.is_err() && power.power_failed(), "the commit failed");
        let still = published(&db);
        assert_eq!(still.len(), 1);
        assert!(std::ptr::eq(still[0].as_ptr(), layer.as_ptr()));
        assert_eq!(layer.strong_count(), 1, "held by the overlay alone");
    }

    /// A retirement checks that the pinned tail is still the layers the
    /// batch captured.  Over a tail of another identity, or of another
    /// length, it truncates nothing, puts the captured bytes back as a
    /// failed flush does, and returns the error its caller latches the
    /// store with: the tail may hold rows no commit has.
    #[test]
    fn a_retirement_refuses_a_pinned_tail_it_did_not_capture() {
        let filled = || {
            let mut cache = DbCache::new();
            let mut puts = BTreeMap::new();
            puts.insert(b"key".to_vec(), b"value".to_vec());
            cache.commit_pending(puts, std::iter::empty());
            cache
        };

        // The same rows in a layer that is not the captured one.
        let mut cache = filled();
        let held = cache.total_size;
        let batch = cache.begin_flush();
        cache.reidentify_layers_for_test();
        let err = cache
            .retire(&batch, Some(super::FlushOutcome::for_test()))
            .expect_err("the tail is not the captured layer");
        assert!(
            err.description
                .contains("no longer the ones the flush captured"),
            "{err}"
        );
        assert_eq!(cache.cached.layers.len(), 1, "nothing was truncated");
        assert_eq!(
            cache
                .cached
                .get(b"key")
                .map(|e| e.as_ref().map(LiveVal::as_slice)),
            Some(Some(b"value".as_slice()))
        );
        assert_eq!(cache.total_size, held, "the bytes went back");
        assert!(!cache.in_flight() && cache.in_flight_layers == 0);

        // A pin that no longer counts the captured layers.
        let mut cache = filled();
        let batch = cache.begin_flush();
        cache.in_flight_layers = 0;
        cache
            .retire(&batch, Some(super::FlushOutcome::for_test()))
            .expect_err("the pin does not cover what was captured");
        assert_eq!(cache.cached.layers.len(), 1, "nothing was truncated");
        assert_eq!(cache.total_size, held);

        // More pinned than the overlay holds.
        let mut cache = filled();
        let batch = cache.begin_flush();
        cache.publish(Vec::new());
        cache
            .retire(&batch, Some(super::FlushOutcome::for_test()))
            .expect_err("the pinned layers are gone");
        assert_eq!(cache.total_size, held);
    }

    /// A failed commit puts the bytes back, or the overlay grows without
    /// ever tripping its own ceiling again.
    #[test]
    fn a_failed_flush_restores_the_accounting_and_keeps_the_layers() {
        let mut cache = DbCache::new();
        put(&mut cache, &["a", "b"]);
        let before = cache.total_size;
        let layers = cache.cached.layers.clone();

        let batch = cache.begin_flush();
        assert_eq!(cache.total_size, 0);
        cache.finish_flush(batch, None);

        assert_eq!(cache.total_size, before, "the bytes came back");
        assert_eq!(cache.cached.layers.len(), layers.len(), "layers kept");
        assert!(Arc::ptr_eq(&cache.cached.layers[0], &layers[0]));
        assert!(
            cache.cached.get(b"a").is_some(),
            "the data is still readable"
        );
    }
}

#[cfg(test)]
mod layer_key_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::{CacheLayer, CacheSnapshot, KeyProbe, LayerKey};

    /// On a 64-bit target a key is 48 bytes, whichever way it holds its
    /// bytes, and a layer's slot, a key and the handle on a value, which
    /// a node keeps in two arrays, is 72.  The figures in the comments on
    /// [`super::INLINE_KEY_MAX`] and [`super::NODE_FIELDS_SIZE`] are
    /// these.  A key that kept its words beside bytes held in place, or
    /// one more field, would be 56 or more and grow every node of every
    /// layer with it.  The layout is the compiler's to choose, so the
    /// figures are those of the toolchain the workspace pins and are to
    /// be read again when it moves.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_key_is_48_bytes_and_a_layers_slot_72() {
        assert_eq!(size_of::<LayerKey>(), 48);
        assert_eq!(align_of::<LayerKey>(), 8);
        assert_eq!(
            size_of::<LayerKey>() + size_of::<Option<super::LiveVal>>(),
            72
        );
    }

    /// Keys that meet the edges of the words: empty and short keys,
    /// keys that are prefixes of others, zero bytes where a shorter key's
    /// words are padded with zeros, keys that differ only past the
    /// sixteenth byte, and keys shaped as the overlay's rows are, a bucket
    /// id then a UTXO row's `[3, 3]` and a hash.  And keys that meet the
    /// edge of what a key holds in place: of 46 bytes and fewer, which
    /// are, of 47 and more, which are not, a key of 46 with a zero after
    /// it, which is where the bytes held in place are padded, and two
    /// long keys alike in every byte a key could hold in place.
    fn edge_keys() -> Vec<Vec<u8>> {
        let mut keys: Vec<Vec<u8>> = vec![
            vec![],
            vec![0],
            vec![0, 0],
            vec![1],
            vec![0xff],
            b"ab".to_vec(),
            b"ab\0".to_vec(),
            b"ab\0\0".to_vec(),
            b"ab\x01".to_vec(),
            b"abc".to_vec(),
        ];
        let sixteen: Vec<u8> = (1..=16).collect();
        for len in [7usize, 8, 9, 15, 16, 17, 24, 40, 45, 46, 47, 48, 64] {
            let mut key: Vec<u8> = (1..=len as u8).collect();
            keys.push(key.clone());
            // The same with its last byte one higher, and with a zero
            // appended.
            if let Some(last) = key.last_mut() {
                *last = last.wrapping_add(1);
            }
            keys.push(key.clone());
            key.push(0);
            keys.push(key);
        }
        for tail in [&[][..], &[0], &[0, 0], &[1], &[0xff], &[0, 1], &[7; 20]] {
            let mut key = sixteen.clone();
            key.extend_from_slice(tail);
            keys.push(key);
        }
        for last in [1u8, 2] {
            let mut key = vec![0x5a; 60];
            key[59] = last;
            keys.push(key);
        }
        // Rows sharing the bucket id and `[3, 3]`, hashes alike in their
        // first ten bytes and apart only past the words.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for shared in [0usize, 4, 10, 12, 31] {
            for _ in 0..6 {
                let mut key = vec![0, 0, 0, 7, 3, 3];
                key.extend((0..32).map(|i| if i < shared { 0x5a } else { next() as u8 }));
                key.push(u8::from(next() % 2 == 0));
                key.push((next() % 4) as u8);
                keys.push(key);
            }
        }
        keys.sort();
        keys.dedup();
        keys
    }

    /// A layer key and a probe order and compare as their bytes do, in
    /// every pair of the edge keys and either way round, an owned key
    /// against a borrowing probe included, and a key held in place
    /// against one that is not: a layer's order, and so the order every
    /// walk of the overlay and every flush writes in, is the order of
    /// the bytes.  So is the order of a transaction's pending sets, which
    /// are searched by a key's bytes as well: what a key lends such a
    /// search is its bytes and nothing after them.
    #[test]
    fn layer_keys_order_as_their_bytes_do() {
        let keys = edge_keys();
        assert!(keys.len() >= 64, "{} keys", keys.len());
        let held = |key: &&Vec<u8>| LayerKey::new((*key).clone()).lies_in_place();
        let in_place = keys.iter().filter(held).count();
        assert!(in_place >= 60 && keys.len() - in_place >= 10, "{in_place}");
        for a in &keys {
            for b in &keys {
                let want = a.cmp(b);
                let (owned_a, owned_b) = (LayerKey::new(a.clone()), LayerKey::new(b.clone()));
                assert_eq!(owned_a.cmp(&owned_b), want, "{a:02x?} against {b:02x?}");
                assert_eq!(owned_a == owned_b, a == b, "{a:02x?} against {b:02x?}");
                let (probe_a, probe_b) = (KeyProbe::of(a), KeyProbe::of(b));
                assert_eq!(probe_a.cmp(&probe_b), want, "{a:02x?} against {b:02x?}");
                let borrowed: &KeyProbe<'_> = std::borrow::Borrow::borrow(&owned_a);
                assert_eq!(borrowed.cmp(&probe_b), want, "{a:02x?} against {b:02x?}");
                assert_eq!(*borrowed == probe_b, a == b, "{a:02x?} against {b:02x?}");
            }
            let owned = LayerKey::new(a.clone());
            assert_eq!(owned.as_bytes(), a.as_slice());
            let lent: &[u8] = std::borrow::Borrow::borrow(&owned);
            assert_eq!(lent, a.as_slice());
        }
    }

    /// A key of up to 46 bytes holds them in itself and a longer one
    /// does not, however the key is built: from a buffer, from one
    /// part, or from two, the first of four bytes as a bucket id is.
    /// Either way its bytes are the buffer's, or the parts' in their
    /// order.  Where the bytes lie is read from their address, which is
    /// inside the key or is not.  A key built from a buffer too long to
    /// hold in place keeps that buffer, and a copy of a key holds its
    /// bytes the way the key does.
    #[test]
    fn a_key_of_up_to_46_bytes_is_held_in_place() {
        assert_eq!(super::INLINE_KEY_MAX, 46);
        for len in 0..=64usize {
            let bytes: Vec<u8> = (0..len).map(|i| 0xa0 ^ i as u8).collect();
            let (id, rest) = bytes.split_at(len.min(4));
            let buffer = bytes.clone();
            let allocation = buffer.as_ptr();
            let from_buffer = LayerKey::new(buffer);
            let keys = [
                ("a copy of a key", from_buffer.clone()),
                ("a buffer", from_buffer),
                ("one part", LayerKey::concat(&[&bytes])),
                ("two parts", LayerKey::concat(&[id, rest])),
            ];
            for (built, key) in &keys {
                assert_eq!(key.as_bytes(), bytes, "{len} bytes from {built}");
                assert_eq!(key.lies_in_place(), len <= 46, "{len} bytes from {built}");
            }
            if len > 46 {
                assert_eq!(keys[1].1.as_bytes().as_ptr(), allocation, "{len} bytes");
            }
        }
    }

    /// Lookups and walks of a layer agree with a map of byte keys: every
    /// key the layer holds is found with its entry, a key it does not
    /// hold is not, whatever its words share with one it holds,
    /// and a walk from any key, held or not, a prefix of held keys or
    /// past all of them, yields the same entries in the same order.  The
    /// same holds of a lookup and of a walk by a key's bytes alone, with
    /// no words to compare first.
    #[test]
    fn a_layer_looks_up_and_walks_as_a_map_of_byte_keys() {
        let keys = edge_keys();
        // Every other key in the layer, so that each held key has absent
        // neighbours; a deletion for every third held key.
        let mut want: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut layer = CacheLayer::new();
        for (i, key) in keys.iter().enumerate().filter(|(i, _)| i % 2 == 0) {
            let entry = (i % 3 != 0).then(|| vec![u8::try_from(i % 251).expect("fits"); i % 5]);
            want.insert(key.clone(), entry.clone());
            layer.insert(
                LayerKey::new(key.clone()),
                entry.map(super::LiveVal::from_vec),
            );
        }
        let snapshot = CacheSnapshot {
            layers: vec![Arc::new(layer)],
        };
        let layer = &snapshot.layers[0];
        for key in &keys {
            assert_eq!(
                snapshot
                    .get(key)
                    .map(|e| e.as_ref().map(super::LiveVal::to_vec)),
                want.get(key).cloned(),
                "lookup of {key:02x?}"
            );
            // By the key's bytes alone, as a transaction searches its
            // pending sets.
            assert_eq!(
                layer
                    .get(&key[..])
                    .map(|e| e.as_ref().map(super::LiveVal::to_vec)),
                want.get(key).cloned(),
                "{key:02x?} by its bytes"
            );
        }
        let mut starts = keys.clone();
        starts.extend(
            keys.iter()
                .filter(|k| !k.is_empty())
                .map(|k| k[..k.len() - 1].to_vec()),
        );
        starts.push(vec![0xff; 50]);
        for from in &starts {
            let walked: Vec<(Vec<u8>, Option<Vec<u8>>)> = snapshot
                .merged_from(from)
                .map(|(k, v)| (k.to_vec(), v.as_ref().map(super::LiveVal::to_vec)))
                .collect();
            let expected: Vec<(Vec<u8>, Option<Vec<u8>>)> = want
                .range::<[u8], _>((
                    std::ops::Bound::Included(&from[..]),
                    std::ops::Bound::Unbounded,
                ))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(walked, expected, "a walk from {from:02x?}");
            let by_bytes: Vec<(Vec<u8>, Option<Vec<u8>>)> = layer
                .range::<[u8], _>((
                    std::ops::Bound::Included(&from[..]),
                    std::ops::Bound::Unbounded,
                ))
                .map(|(k, v)| {
                    (
                        k.as_bytes().to_vec(),
                        v.as_ref().map(super::LiveVal::to_vec),
                    )
                })
                .collect();
            assert_eq!(by_bytes, expected, "a walk by bytes from {from:02x?}");
            assert_eq!(
                snapshot.holds_prefix(from),
                want.keys().any(|k| k.starts_with(from)),
                "a prefix {from:02x?}"
            );
        }
        let all: Vec<Vec<u8>> = snapshot.merged().map(|(k, _)| k.to_vec()).collect();
        assert_eq!(all, want.keys().cloned().collect::<Vec<_>>());
    }

    /// A large commit (`puts.len() >= 4096` and at least `top.len() / 8`)
    /// takes the 3-way sorted merge fast path and must produce the exact
    /// same layer entries and `total_size` accounting as applying the same
    /// puts and removes via small sequential commits.
    #[test]
    fn large_sorted_merge_commit_matches_sequential_accounting() {
        use super::DbCache;
        let mut fast = DbCache::new();
        let mut slow = DbCache::new();

        // Seed both caches with an overlapping initial top layer (some live
        // values and some tombstones).
        let mut seed_puts = BTreeMap::new();
        for i in 0u32..1500 {
            let k = format!("k{i:05}").into_bytes();
            seed_puts.insert(k, vec![0xaa; (i as usize % 37) + 1]);
        }
        let seed_removes: Vec<Vec<u8>> = (1500u32..2000)
            .map(|i| format!("k{i:05}").into_bytes())
            .collect();
        fast.commit_pending(seed_puts.clone(), seed_removes.clone().into_iter());
        slow.commit_pending(seed_puts, seed_removes.into_iter());
        assert_eq!(fast.total_size, slow.total_size);

        // Build a large batch (>= 4096 puts) that overlaps live entries,
        // existing tombstones, fresh keys, and keys present in both
        // `removes` and `puts`, with `removes` deliberately unsorted.
        let mut big_puts = BTreeMap::new();
        for i in (0u32..9000).step_by(2) {
            let k = format!("k{i:05}").into_bytes();
            big_puts.insert(k, vec![0xbb; (i as usize % 53) + 3]);
        }
        assert!(big_puts.len() >= 4096);
        let mut big_removes: Vec<Vec<u8>> = Vec::new();
        for i in (1u32..4000).rev() {
            if i % 3 == 0 {
                big_removes.push(format!("k{i:05}").into_bytes());
            }
        }

        fast.commit_pending(big_puts.clone(), big_removes.clone().into_iter());

        // Apply the exact same removes then puts to `slow` in chunks below
        // the 4096-entry fast-path threshold.
        slow.commit_pending(BTreeMap::new(), big_removes.into_iter());
        let mut chunk = BTreeMap::new();
        for (k, v) in big_puts {
            chunk.insert(k, v);
            if chunk.len() == 500 {
                slow.commit_pending(std::mem::take(&mut chunk), std::iter::empty::<Vec<u8>>());
            }
        }
        if !chunk.is_empty() {
            slow.commit_pending(chunk, std::iter::empty::<Vec<u8>>());
        }

        assert_eq!(fast.total_size, slow.total_size, "total_size mismatch");
        let fast_rows: Vec<_> = fast
            .cached
            .merged()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect();
        let slow_rows: Vec<_> = slow
            .cached
            .merged()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect();
        assert_eq!(fast_rows, slow_rows, "merged layer entries mismatch");
    }

    #[test]
    fn slab_buf_accounting_tracks_drops_and_flushes_in_o1() {
        use std::time::Duration;

        use super::{DbCache, FlushOutcome, LiveVal, SlabBuf};

        let mut cache = DbCache::new();
        cache.max_size = 10_000;

        let commit_slab = |cache: &mut DbCache, key: &[u8], payload_len: usize| {
            let mut arena = vec![0xab; payload_len];
            arena.shrink_to_fit();
            let cap = arena.capacity() as u64;
            let shared = Arc::new(SlabBuf::new(arena));
            let val = LiveVal::Slab {
                buf: Arc::clone(&shared),
                offset: 0,
                len: payload_len as u32,
            };
            cache.commit_pending_live(
                std::iter::once((LayerKey::from(key.to_vec()), val)),
                std::iter::empty(),
            );
            cache.track_slab(Some(&shared));
            drop(shared);
            cap
        };

        // Commit a 4000-byte slab -> retained_slab_bytes matches capacity.
        let cap1 = commit_slab(&mut cache, b"\0\0\0\x02k1", 4000);
        assert_eq!(cache.retained_slab_bytes(), cap1);
        assert!(!cache.needs_flush());

        // Overwriting the only key referencing slab 1 drops it immediately.
        let cap2 = commit_slab(&mut cache, b"\0\0\0\x02k1", 5000);
        assert_eq!(cache.retained_slab_bytes(), cap2);

        // begin_flush disarms needs_flush while keeping bytes counted for over_ceiling.
        let batch = cache.begin_flush();
        assert_eq!(cache.retained_slab_bytes(), 0);
        assert_eq!(cache.in_flight_slab_bytes(), cap2);
        assert!(!cache.needs_flush());
        assert!(!cache.over_ceiling());

        // A second 6000-byte slab while in flight trips over_ceiling (5000 + 6000 > 10000).
        let cap3 = commit_slab(&mut cache, b"\0\0\0\x02k2", 6000);
        assert_eq!(cache.retained_slab_bytes(), cap3);
        assert!(cache.over_ceiling());

        // Failed retire restores the captured slab counter to the active set.
        cache.retire(&batch, None).expect("failed retire");
        assert_eq!(cache.in_flight_slab_bytes(), 0);
        assert_eq!(cache.retained_slab_bytes(), cap2.saturating_add(cap3));
        assert!(cache.needs_flush());

        // Re-capturing and retiring cleanly clears in-flight accounting.
        let batch2 = cache.begin_flush();
        let outcome = FlushOutcome {
            dirty_entries: 2,
            stats_elapsed: Duration::ZERO,
            sampled: None,
            block_sync: crate::FlushPhase::default(),
            insert: crate::FlushPhase::default(),
            commit: crate::FlushPhase::default(),
            participant: None,
        };
        cache
            .retire(&batch2, Some(outcome))
            .expect("successful retire");
        drop(batch2);
        assert_eq!(cache.retained_slab_bytes(), 0);
        assert_eq!(cache.in_flight_slab_bytes(), 0);
    }
}
