// SPDX-License-Identifier: ISC
//! Stake version tallying and related interval math (dcrd
//! internal/blockchain `stakeversion.go`, plus `calcWantHeight` and the
//! past-median-time calculation the threshold state machine consumes).
//!
//! Like the difficulty port, dcrd's parent-pointer walks are abstracted
//! behind a height-indexed view.  dcrd's per-hash memoization caches
//! are exposed through the view's `cache_*` hooks: result-invariant —
//! the vector batteries run without them — but load-bearing for
//! performance on deep chains.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use dcroxide_chaincfg::Params;

/// The number of previous blocks a past median time considers (dcrd
/// `medianTimeBlocks`).
pub const MEDIAN_TIME_BLOCKS: usize = 11;

/// The per-node data the stake version calculations consume (the used
/// subset of dcrd's `blockNode`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionNode {
    /// Block height.
    pub height: i64,
    /// Header timestamp as unix seconds.
    pub timestamp: i64,
    /// Block (header) version.
    pub block_version: i32,
    /// Stake version committed by the header.
    pub stake_version: u32,
    /// The vote versions carried by the votes in the block.
    pub vote_versions: Vec<u32>,
}

/// A height-indexed view of the branch of block nodes ending at the
/// block being extended.
///
/// The `cache_*` methods expose dcrd blockchain.go's hash-keyed
/// memoization caches (`calcPriorStakeVersionCache`,
/// `calcVoterVersionIntervalCache`, `calcStakeVersionCache`,
/// `isStakeMajorityVersionCache`).  The defaults disable caching —
/// results are identical either way, which the differential vector
/// batteries exercise through these very defaults — and the live
/// chain's view overrides them, since without memoization the
/// interval walks make every deep-chain contextual check re-tally
/// hundreds of thousands of ancestors.
///
/// The keys are dcrd's: the voter-version interval cache is keyed by
/// the interval-final node the function is called with, and the other
/// three by the interval-final node the calculation derives from its
/// argument (the prior interval's final node, or for
/// `calc_stake_version` the node `calc_voter_version` settles on), so
/// every block of an interval shares one entry and the interval walks
/// run once per interval.
pub trait VersionChainView {
    /// The node at the given height along this branch, or `None` when
    /// the height is negative or unknown.
    fn node(&self, height: i64) -> Option<VersionNode>;

    /// Visit the node at the given height and then each of its
    /// ancestors in turn, newest first, until the visitor returns
    /// false or the branch runs out: dcrd's `iterNode =
    /// iterNode.parent` walks.  The default serves every step through
    /// [`VersionChainView::node`]; a view over linked nodes overrides
    /// it to resolve the start once and then follow parent links,
    /// since a fresh height lookup per step makes a 1000-block walk
    /// far costlier than dcrd's.
    fn walk_back(&self, height: i64, visit: &mut dyn FnMut(&VersionNode) -> bool) {
        let mut h = height;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "h >= 1 at the decrement: the loop stops at height 0 and a view has no \
                      node at a negative height"
        )]
        while let Some(node) = self.node(h) {
            if !visit(&node) || h == 0 {
                break;
            }
            h -= 1;
        }
    }

    /// Fast path for [`is_majority_version`]: return `Some(answer)`
    /// directly without materializing full [`VersionNode`]s (including
    /// their vote lists) at every ancestor.  Returns `None` by default
    /// so generic views fall back to [`Self::walk_back`].
    fn is_majority_block_version(
        &self,
        _start_height: i64,
        _min_ver: i32,
        _num_to_check: u64,
        _num_required: u64,
    ) -> Option<bool> {
        None
    }

    /// Fast path for [`calc_past_median_time`]: return `Some(median)`
    /// directly without materializing full [`VersionNode`]s (including
    /// their vote lists) at every ancestor.  Returns `None` by default
    /// so generic views fall back to [`Self::walk_back`].
    fn past_median_time(&self, _height: i64) -> Option<i64> {
        None
    }

    /// The hash identifying the node at the height along this branch,
    /// used as the memoization key exactly as dcrd keys its caches by
    /// block hash.  `None` when the branch has no node at the height;
    /// the default returns `None` for every height, which disables
    /// caching.  A `Some` therefore also vouches that the node exists,
    /// which the threshold-state walk relies on.
    fn cache_hash(&self, _height: i64) -> Option<[u8; 32]> {
        None
    }

    /// A cached `calc_voter_version_interval` result for the
    /// interval-final node with the hash.
    fn voter_version_interval_cached(&self, _hash: [u8; 32]) -> Option<Option<u32>> {
        None
    }

    /// Record a `calc_voter_version_interval` result for the
    /// interval-final node with the hash.
    fn cache_voter_version_interval(&self, _hash: [u8; 32], _version: Option<u32>) {}

    /// A cached `is_stake_majority_version` result for the minimum
    /// version at the node with the hash.
    fn stake_majority_cached(&self, _min_ver: u32, _hash: [u8; 32]) -> Option<bool> {
        None
    }

    /// Record an `is_stake_majority_version` result for the minimum
    /// version at the node with the hash.
    fn cache_stake_majority(&self, _min_ver: u32, _hash: [u8; 32], _majority: bool) {}

    /// A cached `calc_prior_stake_version` result for the node with
    /// the hash.
    fn prior_stake_version_cached(&self, _hash: [u8; 32]) -> Option<Option<u32>> {
        None
    }

    /// Record a `calc_prior_stake_version` result for the node with
    /// the hash.
    fn cache_prior_stake_version(&self, _hash: [u8; 32], _version: Option<u32>) {}

    /// A cached `calc_stake_version` result for the node with the
    /// hash.
    fn stake_version_cached(&self, _hash: [u8; 32]) -> Option<u32> {
        None
    }

    /// Record a `calc_stake_version` result for the node with the
    /// hash.
    fn cache_stake_version(&self, _hash: [u8; 32], _version: u32) {}
}

/// The height of the final block in the interval that occurred before
/// the provided height (dcrd `calcWantHeight`); the first interval
/// after the stake validation height is one block shorter.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "interval is a positive network parameter (never 0 or -1), so interval_offset is \
              in [0, interval); height is a block height (a u32 header height, or one past \
              it), so no step comes near i64's range"
)]
pub fn calc_want_height(stake_validation_height: i64, interval: i64, height: i64) -> i64 {
    let interval_offset = stake_validation_height % interval;
    let adjusted_height = height - interval_offset - 1;
    (adjusted_height - ((adjusted_height + 1) % interval)) + interval_offset
}

/// The median time of the previous few blocks at the given height
/// (dcrd `blockNode.CalcPastMedianTime`), preserving dcrd's
/// simple-middle-element behavior for even counts near genesis.
pub fn calc_past_median_time(view: &impl VersionChainView, height: i64) -> i64 {
    if let Some(median) = view.past_median_time(height) {
        return median;
    }
    let mut timestamps = [0i64; MEDIAN_TIME_BLOCKS];
    let mut len = 0usize;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the visitor stops once len == MEDIAN_TIME_BLOCKS = 11"
    )]
    view.walk_back(height, &mut |node| {
        timestamps[len] = node.timestamp;
        len += 1;
        len < MEDIAN_TIME_BLOCKS
    });
    let slice = &mut timestamps[..len];
    slice.sort_unstable();
    slice.get(len / 2).copied().unwrap_or(0)
}

/// The final node of the previous stake version interval, or `None`
/// before one exists (dcrd `findStakeVersionPriorNode`).
fn find_stake_version_prior_height(prev_height: i64, params: &Params) -> Option<i64> {
    let svh = params.stake_validation_height;
    let svi = params.stake_version_interval;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "prev_height is a block height (a u32 header height widened to i64)"
    )]
    let next_height = prev_height + 1;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "svh + svi is a sum of two small network parameters"
    )]
    if next_height < svh + svi {
        return None;
    }
    Some(calc_want_height(svh, svi, next_height))
}

/// Whether the given minimum stake version was met by the majority of
/// headers over the previous interval (dcrd `isStakeMajorityVersion`).
pub fn is_stake_majority_version(
    view: &impl VersionChainView,
    min_ver: u32,
    prev_height: i64,
    params: &Params,
) -> bool {
    let Some(start) = find_stake_version_prior_height(prev_height, params) else {
        return min_ver == 0;
    };

    // dcrd's isStakeMajorityVersionCache, keyed by the minimum
    // version and the prior interval's final node.
    let cache_key = view.cache_hash(start);
    if let Some(hash) = cache_key
        && let Some(majority) = view.stake_majority_cached(min_ver, hash)
    {
        return majority;
    }

    let mut version_count: i32 = 0;
    let mut h = start;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "version_count counts at most stake_version_interval (<= 2016) nodes; h >= 1 \
                  at the decrement: the loop stops at height 0 and a view has no node at a \
                  negative height"
    )]
    for _ in 0..params.stake_version_interval {
        let Some(node) = view.node(h) else {
            break;
        };
        if node.stake_version >= min_ver {
            version_count += 1;
        }
        if h == 0 {
            break;
        }
        h -= 1;
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "network parameters: stake_version_interval (<= 2016) * \
                  stake_majority_multiplier (3) fits in i32, and stake_majority_divisor (4) \
                  is neither 0 nor -1"
    )]
    let num_required = params.stake_version_interval as i32 * params.stake_majority_multiplier
        / params.stake_majority_divisor;
    let majority = version_count >= num_required;
    if let Some(hash) = cache_key {
        view.cache_stake_majority(min_ver, hash, majority);
    }
    majority
}

/// The header stake version a supermajority of the previous interval
/// committed to, or `None` when no version reached a majority (dcrd
/// `calcPriorStakeVersion`; the nil-node case yields `Some(0)`).
pub fn calc_prior_stake_version(
    view: &impl VersionChainView,
    prev_height: i64,
    params: &Params,
) -> Option<u32> {
    let Some(start) = find_stake_version_prior_height(prev_height, params) else {
        return Some(0);
    };

    // dcrd's calcPriorStakeVersionCache, keyed by the prior
    // interval's final node.
    let cache_key = view.cache_hash(start);
    if let Some(hash) = cache_key
        && let Some(version) = view.prior_stake_version_cached(hash)
    {
        return version;
    }

    let mut versions: BTreeMap<u32, i32> = BTreeMap::new();
    let mut h = start;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "each count is at most stake_version_interval (<= 2016) nodes; h >= 1 at the \
                  decrement: the loop stops at height 0 and a view has no node at a negative \
                  height"
    )]
    for _ in 0..params.stake_version_interval {
        let Some(node) = view.node(h) else {
            break;
        };
        *versions.entry(node.stake_version).or_insert(0) += 1;
        if h == 0 {
            break;
        }
        h -= 1;
    }

    // At most one version can reach the supermajority, so dcrd's
    // random map iteration order is immaterial.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "network parameters: stake_version_interval (<= 2016) * \
                  stake_majority_multiplier (3) fits in i32, and stake_majority_divisor (4) \
                  is neither 0 nor -1"
    )]
    let num_required = params.stake_version_interval as i32 * params.stake_majority_multiplier
        / params.stake_majority_divisor;
    let version = versions
        .into_iter()
        .find(|(_, count)| *count >= num_required)
        .map(|(version, _)| version);
    if let Some(hash) = cache_key {
        view.cache_prior_stake_version(hash, version);
    }
    version
}

/// The version of the votes in the stake version interval ending at the
/// given height, or `None` when no version reached a majority (dcrd
/// `calcVoterVersionInterval`).  Must be called with the final node of
/// an interval, like dcrd asserts.
pub fn calc_voter_version_interval(
    view: &impl VersionChainView,
    interval_end_height: i64,
    params: &Params,
) -> Option<u32> {
    let svh = params.stake_validation_height;
    let svi = params.stake_version_interval;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "interval_end_height is a block height (a u32 header height widened to i64)"
    )]
    let expected = calc_want_height(svh, svi, interval_end_height + 1);
    assert!(
        interval_end_height == expected && expected >= svh,
        "calcVoterVersionInterval must be called with the final node in a stake \
         version interval"
    );

    // dcrd's calcVoterVersionIntervalCache, keyed by the
    // interval-final node's hash.
    let cache_key = view.cache_hash(interval_end_height);
    if let Some(hash) = cache_key
        && let Some(version) = view.voter_version_interval_cached(hash)
    {
        return version;
    }

    let mut versions: BTreeMap<u32, i32> = BTreeMap::new();
    let mut total_votes_found: i32 = 0;
    let mut h = interval_end_height;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "h >= 1 at the decrement: the loop stops at height 0 and a view has no node \
                  at a negative height"
    )]
    for _ in 0..svi {
        let Some(node) = view.node(h) else {
            break;
        };
        total_votes_found = total_votes_found.wrapping_add(node.vote_versions.len() as i32);
        for v in &node.vote_versions {
            let count = versions.entry(*v).or_insert(0);
            *count = count.wrapping_add(1);
        }
        if h == 0 {
            break;
        }
        h -= 1;
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "stake_majority_divisor is a positive network parameter (4), never 0 or -1"
    )]
    let num_required = total_votes_found.wrapping_mul(params.stake_majority_multiplier)
        / params.stake_majority_divisor;
    let version = versions
        .into_iter()
        .find(|(_, count)| *count >= num_required)
        .map(|(version, _)| version);
    if let Some(hash) = cache_key {
        view.cache_voter_version_interval(hash, version);
    }
    version
}

/// The last majority vote version walking backwards one interval at a
/// time, plus the height of the interval-final node it was found at
/// (dcrd `calcVoterVersion`); `(0, None)` when none is found.
pub fn calc_voter_version(
    view: &impl VersionChainView,
    prev_height: i64,
    params: &Params,
) -> (u32, Option<i64>) {
    let mut node_height = find_stake_version_prior_height(prev_height, params);
    while let Some(h) = node_height {
        if h < params.stake_validation_height || view.node(h).is_none() {
            break;
        }
        if let Some(version) = calc_voter_version_interval(view, h, params) {
            return (version, Some(h));
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "h >= stake_validation_height >= 0 by the check above, less a positive \
                      network parameter"
        )]
        let next = h - params.stake_version_interval;
        node_height = if next >= 0 { Some(next) } else { None };
    }
    (0, None)
}

/// Whether a majority of the last few block header versions meet the
/// given minimum (dcrd `isMajorityVersion`, `chain.go:558-572`).
///
/// dcrd walks until it has counted the required number, has looked at
/// the number of blocks to check or has run out of ancestors, and
/// answers whether the count reached the required number.  This walk
/// also stops once the count can no longer reach it: every block still
/// to be looked at adds at most one, so when the count and the blocks
/// left to look at together fall short of the required number, the
/// count dcrd ends with falls short of it too, and both answer false.
/// Until then the two walks are the same, so the answer is dcrd's for
/// every input.  A walk that would have run out of ancestors first only
/// has fewer blocks left to count than the bound assumes.
pub fn is_majority_version(
    view: &impl VersionChainView,
    min_ver: i32,
    start_height: Option<i64>,
    num_required: u64,
    params: &Params,
) -> bool {
    let num_to_check = params.block_upgrade_num_to_check;
    let mut num_found: u64 = 0;
    let mut i: u64 = 0;

    // Whether another block is looked at: dcrd's loop condition, and
    // that the required number is still within reach.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "evaluated left to right, so i < num_to_check at the subtraction, and \
                  num_found <= i, so the sum is at most num_to_check"
    )]
    let more = |i: u64, num_found: u64| {
        i < num_to_check
            && num_found < num_required
            && num_found + (num_to_check - i) >= num_required
    };
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "each visit follows a check that i < num_to_check, so i + 1 fits in u64, and \
                  num_found <= i"
    )]
    if let Some(start_height) = start_height
        && more(i, num_found)
    {
        if let Some(ans) =
            view.is_majority_block_version(start_height, min_ver, num_to_check, num_required)
        {
            return ans;
        }
        view.walk_back(start_height, &mut |node| {
            if node.block_version >= min_ver {
                num_found += 1;
            }
            i += 1;
            more(i, num_found)
        });
    }
    num_found >= num_required
}

/// The expected stake version for the block after the given node (dcrd
/// `calcStakeVersion`).
pub fn calc_stake_version(view: &impl VersionChainView, prev_height: i64, params: &Params) -> u32 {
    let (mut version, node_height) = calc_voter_version(view, prev_height, params);
    let Some(node_height) = node_height else {
        return 0;
    };
    if version == 0 {
        return 0;
    }

    // dcrd's calcStakeVersionCache, keyed by the voter version node,
    // which every block of the interval shares.
    let cache_key = view.cache_hash(node_height);
    if let Some(hash) = cache_key
        && let Some(version) = view.stake_version_cached(hash)
    {
        return version;
    }

    // Note that dcrd's nil-ancestor branch here records a zero in its
    // cache without returning; the subsequent majority check over the
    // missing node then yields false anyway, which this preserves by
    // simply passing the missing start along.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "calc_want_height returns a height below node_height, a block height"
    )]
    let start_interval_height = calc_want_height(
        params.stake_validation_height,
        params.stake_version_interval,
        node_height,
    ) + 1;
    let start_height = if start_interval_height >= 0 && start_interval_height <= node_height {
        view.node(start_interval_height).map(|n| n.height)
    } else {
        None
    };

    // The passed stake version expects the block version to be equal or
    // greater than the version in which stake voting was activated.
    if !is_majority_version(
        view,
        3,
        start_height,
        params.block_reject_num_required,
        params,
    ) {
        if let Some(hash) = cache_key {
            view.cache_stake_version(hash, 0);
        }
        return 0;
    }

    if is_stake_majority_version(view, version, node_height, params)
        && let Some(prior_version) = calc_prior_stake_version(view, node_height, params)
        && prior_version > version
    {
        version = prior_version;
    }
    if let Some(hash) = cache_key {
        view.cache_stake_version(hash, version);
    }
    version
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EmptyView;

    impl VersionChainView for EmptyView {
        fn node(&self, _height: i64) -> Option<VersionNode> {
            None
        }
    }

    #[test]
    fn calc_past_median_time_missing_height_returns_zero() {
        assert_eq!(calc_past_median_time(&EmptyView, 5), 0);
        assert_eq!(calc_past_median_time(&EmptyView, -1), 0);
    }
}
