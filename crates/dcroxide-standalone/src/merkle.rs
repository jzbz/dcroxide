// SPDX-License-Identifier: ISC
//! Merkle root calculations (dcrd blockchain/standalone `merkle.go`).

use alloc::vec::Vec;

use dcroxide_chainhash::{HASH_SIZE, Hash, hash_64, hash_pairs64_x4, hash_pairs64_x8};
use dcroxide_wire::MsgTx;

/// Combine a regular-tree merkle root and a stake-tree merkle root in `O(1)`
/// without heap allocation (`BLAKE-256(regular_root || stake_root)`).
#[inline]
pub fn combine_merkle_roots(regular_root: Hash, stake_root: Hash) -> Hash {
    let mut both = [0u8; HASH_SIZE * 2];
    both[..HASH_SIZE].copy_from_slice(&regular_root.0);
    both[HASH_SIZE..].copy_from_slice(&stake_root.0);
    hash_64(&both)
}

/// In-place merkle root over a mutable slice without resizing: an odd level's
/// trailing leaf is paired with itself directly in the stack pair buffer.
pub fn calc_merkle_root_in_place_slice(leaves: &mut [Hash]) -> Hash {
    if leaves.is_empty() {
        return Hash::ZERO;
    }

    let mut len = leaves.len();
    let mut buf = [0u8; 2 * HASH_SIZE];
    while len > 1 {
        let odd = (len & 1) != 0;
        let full_pairs = len / 2;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "full_pairs = len / 2, all indices (i + lane) * 2 + 1 < len <= leaves.len()"
        )]
        {
            let mut i = 0usize;
            let mut bufs8 = [[0u8; 2 * HASH_SIZE]; 8];
            while i + 8 <= full_pairs {
                for (lane, slot) in bufs8.iter_mut().enumerate() {
                    let src = (i + lane) * 2;
                    slot[..HASH_SIZE].copy_from_slice(&leaves[src].0);
                    slot[HASH_SIZE..].copy_from_slice(&leaves[src + 1].0);
                }
                let digests = hash_pairs64_x8(&bufs8);
                leaves[i..i + 8].copy_from_slice(&digests);
                i += 8;
            }
            if i + 4 <= full_pairs {
                let mut bufs4 = [[0u8; 2 * HASH_SIZE]; 4];
                for (lane, slot) in bufs4.iter_mut().enumerate() {
                    let src = (i + lane) * 2;
                    slot[..HASH_SIZE].copy_from_slice(&leaves[src].0);
                    slot[HASH_SIZE..].copy_from_slice(&leaves[src + 1].0);
                }
                let digests = hash_pairs64_x4(&bufs4);
                leaves[i..i + 4].copy_from_slice(&digests);
                i += 4;
            }
            while i < full_pairs {
                buf[..HASH_SIZE].copy_from_slice(&leaves[i * 2].0);
                buf[HASH_SIZE..].copy_from_slice(&leaves[i * 2 + 1].0);
                leaves[i] = hash_64(&buf);
                i += 1;
            }
            if odd {
                let last = leaves[len - 1];
                buf[..HASH_SIZE].copy_from_slice(&last.0);
                buf[HASH_SIZE..].copy_from_slice(&last.0);
                leaves[full_pairs] = hash_64(&buf);
                len = full_pairs + 1;
            } else {
                len = full_pairs;
            }
        }
    }
    leaves[0]
}

/// In-place version of [`calc_merkle_root`] that mutates the provided
/// buffer to avoid extra allocations (dcrd `CalcMerkleRootInPlace`).
///
/// The algorithm replaces the leftmost entries with the hashes of each
/// subsequent pair and halves the slice each level; an unbalanced level
/// duplicates its final node so it is concatenated with itself.
pub fn calc_merkle_root_in_place(leaves: &mut Vec<Hash>) -> Hash {
    calc_merkle_root_in_place_slice(leaves.as_mut_slice())
}

/// Treat the provided hashes as merkle tree leaves and return the root
/// (dcrd `CalcMerkleRoot`); an empty slice yields the zero hash.
pub fn calc_merkle_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => Hash::ZERO,
        1 => leaves[0],
        2 => combine_merkle_roots(leaves[0], leaves[1]),
        n if n <= 64 => {
            let mut stack = [Hash::ZERO; 64];
            stack[..n].copy_from_slice(leaves);
            calc_merkle_root_in_place_slice(&mut stack[..n])
        }
        _ => {
            let mut dup: Vec<Hash> = leaves.to_vec();
            calc_merkle_root_in_place_slice(&mut dup)
        }
    }
}

/// The merkle root over the full (witness-including) hashes of the
/// provided transactions (dcrd `CalcTxTreeMerkleRoot`), batched via SIMD
/// BLAKE-256.
pub fn calc_tx_tree_merkle_root(transactions: &[MsgTx]) -> Hash {
    if transactions.is_empty() {
        return Hash::ZERO;
    }
    if transactions.len() == 1 {
        return transactions[0].tx_hash_full();
    }
    let mut leaves = MsgTx::tx_full_hashes_batch(transactions);
    calc_merkle_root_in_place_slice(&mut leaves)
}

/// The DCP0005 combined merkle root of the regular and stake transaction
/// trees: the hash of the concatenation of the two individual roots
/// (dcrd `CalcCombinedTxTreeMerkleRoot`).
pub fn calc_combined_tx_tree_merkle_root(regular_txns: &[MsgTx], stake_txns: &[MsgTx]) -> Hash {
    let regular_root = calc_tx_tree_merkle_root(regular_txns);
    let stake_root = calc_tx_tree_merkle_root(stake_txns);
    combine_merkle_roots(regular_root, stake_root)
}
