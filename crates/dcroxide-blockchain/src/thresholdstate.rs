// SPDX-License-Identifier: ISC
//! The agenda voting threshold state machine (dcrd
//! internal/blockchain `thresholdstate.go`).
//!
//! The chain walk is abstracted behind [`VoteChainView`]; the stake
//! version and median time prerequisites come from [`crate::stakever`].
//! dcrd memoizes interval-boundary states in a per-deployment cache
//! keyed by block hash, and so does this port through the view's
//! `threshold_state_*` hooks: the walk stops at the first cached
//! boundary, and every boundary it computes (including the defined
//! state where the begin time is not yet reached) is recorded.  A view
//! that leaves the hooks at their defaults recomputes from the
//! deployment start on every call, which is result-identical.
//!
//! The view also carries the per-chain activation anchors dcrd keeps on
//! each agenda (`consensusAgenda.activeAnchor`): the tally records the
//! first LockedIn to Active boundary it computes for an agenda without
//! a hard-coded historical activation, and [`agenda_state`] answers
//! active for every descendant of a recorded anchor without tallying.

use alloc::vec;
use alloc::vec::Vec;

use dcroxide_chaincfg::{ConsensusDeployment, Params};
use dcroxide_wire::CurrencyNet;

use crate::agendas::{ConsensusAgenda, HistoricalActivationState};

use crate::stakever::{
    VersionChainView, VersionNode, calc_past_median_time, calc_stake_version, calc_want_height,
    is_majority_version,
};

/// The threshold states an agenda moves through (dcrd
/// `ThresholdState`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThresholdState {
    /// The first state each deployment starts in.
    Defined,
    /// The voting window has begun.
    Started,
    /// The vote reached its activation threshold.
    LockedIn,
    /// The deployment is active.
    Active,
    /// The deployment expired or was voted down.
    Failed,
}

impl ThresholdState {
    /// dcrd's name for this state.
    pub fn go_name(self) -> &'static str {
        match self {
            ThresholdState::Defined => "ThresholdDefined",
            ThresholdState::Started => "ThresholdStarted",
            ThresholdState::LockedIn => "ThresholdLockedIn",
            ThresholdState::Active => "ThresholdActive",
            ThresholdState::Failed => "ThresholdFailed",
        }
    }
}

/// A threshold state along with the winning choice, when one exists
/// (dcrd `ThresholdStateTuple`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ThresholdStateTuple {
    /// The current state.
    pub state: ThresholdState,
    /// The ID of the choice that received the majority vote for the
    /// locked in and active states (dcrd `ChoiceID`).
    ///
    /// It is the majority no choice for the failed state only when the
    /// vote failed by a majority no vote, and empty when it failed by
    /// expiring, which lets callers tell the two apart.  It is empty
    /// for every other state.  A forced state carries the forced choice
    /// ID, and the default state of a required agenda that the network
    /// defines no deployment for carries none.
    pub choice_id: &'static str,
}

/// A threshold state tuple (dcrd `newThresholdState`).
pub const fn new_threshold_state(
    state: ThresholdState,
    choice_id: &'static str,
) -> ThresholdStateTuple {
    ThresholdStateTuple { state, choice_id }
}

fn tuple(state: ThresholdState, choice_id: &'static str) -> ThresholdStateTuple {
    new_threshold_state(state, choice_id)
}

/// A node carrying the full vote data the state machine tallies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteNode {
    /// The version-independent node data.
    pub node: VersionNode,
    /// The (vote version, vote bits) pairs carried by the block votes;
    /// must be consistent with `node.vote_versions`.
    pub votes: Vec<(u32, u16)>,
}

/// A block's (vote version, vote bits) pairs, as [`VoteNode::votes`]
/// holds them.
pub type BlockVotes = [(u32, u16)];

/// A height-indexed view of the branch providing full vote data.  A
/// vote view is also a [`VersionChainView`] — the version data is a
/// projection of the vote data — which lets the stake version
/// calculations and their memoization hooks run over the same view.
///
/// The `threshold_state_*` methods expose dcrd's per-deployment
/// `thresholdStateCache`, keyed by the interval-boundary block hash;
/// the defaults disable caching exactly like the stake version
/// hooks.
pub trait VoteChainView: VersionChainView {
    /// The node at the given height along this branch.
    fn vote_node(&self, height: i64) -> Option<VoteNode>;

    /// Hand the votes of the node at the given height along this branch
    /// to `visit`; false, without a call, when there is no such node.
    /// The vote tally reads only the votes (dcrd's `countNode.votes`),
    /// so a view that holds them can lend them instead of building a
    /// whole [`VoteNode`] per step.
    fn visit_votes(&self, height: i64, visit: &mut dyn FnMut(&BlockVotes)) -> bool {
        match self.vote_node(height) {
            Some(node) => {
                visit(&node.votes);
                true
            }
            None => false,
        }
    }

    /// A cached threshold state for the deployment at the
    /// interval-boundary node with the hash.
    fn threshold_state_cached(
        &self,
        _deployment_version: u32,
        _vote_id: &str,
        _hash: [u8; 32],
    ) -> Option<ThresholdStateTuple> {
        None
    }

    /// Record the threshold state for the deployment at the
    /// interval-boundary node with the hash.
    fn cache_threshold_state(
        &self,
        _deployment_version: u32,
        _vote_id: &str,
        _hash: [u8; 32],
        _state: ThresholdStateTuple,
    ) {
    }

    /// The hard-coded historical agenda activations for the network
    /// the view's chain belongs to: dcrd `makeHistoricalAgendas`, which
    /// `New` attaches to the chain's agendas (`chain.go:2166`).
    ///
    /// The default is the network's table, which the block index view
    /// keeps.  A view that models a synthetic main or version 3 test
    /// network chain whose votes activate an agenda below its historical
    /// anchor overrides this to return a reduced table, the counterpart
    /// of dcrd's `removeHistoricalConsensusChange` test helper
    /// (`common_test.go`).
    fn historical_agendas(&self, net: CurrencyNet) -> &[(&'static str, HistoricalActivationState)] {
        crate::agendas::historical_agendas(net)
    }

    /// The hash of the node at the given height along this branch,
    /// for matching a hard-coded historical anchor (dcrd's
    /// `prevNode.Ancestor(height).hash`); `None` when the view cannot
    /// resolve it, which the positional agenda query treats like a
    /// hash that does not match.
    fn ancestor_hash(&self, _height: i64) -> Option<[u8; 32]> {
        None
    }

    /// The winning choice ID of the agenda's cached activation anchor
    /// when the anchor is an ancestor of (or is) the node at the given
    /// height along this branch (dcrd's `activeAnchor` load and its
    /// `IsAncestorOf` check).
    fn active_anchor_cached(&self, _agenda_id: &str, _prev_height: i64) -> Option<&'static str> {
        None
    }

    /// Whether an activation anchor is cached for the agenda on any
    /// branch (dcrd `agenda.activeAnchor != nil`).
    fn has_active_anchor(&self, _agenda_id: &str) -> bool {
        false
    }

    /// Cache the node at the given height along this branch as the
    /// agenda's activation anchor, replacing any earlier one (dcrd's
    /// `agenda.activeAnchor` assignment).  The anchor is per chain,
    /// not per view: every later query on any branch consults it.
    fn cache_active_anchor(&self, _agenda_id: &str, _height: i64, _choice_id: &'static str) {}

    /// O(1) cached lookup for one of the statically known consensus agendas
    /// (indexed by `agendas::known_agenda_slot`), avoiding repeated deployment
    /// scans and historical-choice validation on every block query.
    fn resolve_known_agenda<'a>(
        &self,
        _slot: usize,
        _params: &'a Params,
    ) -> Option<crate::agendas::ConsensusAgenda<'a>> {
        None
    }
}

/// The highest deployment version defined by the network (dcrd
/// `currentDeploymentVersion`); zero when there are none.
pub fn current_deployment_version(params: &Params) -> u32 {
    params
        .deployments
        .iter()
        .map(|(version, _)| *version)
        .max()
        .unwrap_or(0)
}

/// The lowest deployment version greater than the given one (dcrd
/// `nextDeploymentVersion`); zero when there is none.
pub fn next_deployment_version(params: &Params, version: u32) -> u32 {
    params
        .deployments
        .iter()
        .map(|(v, _)| *v)
        .filter(|v| *v > version)
        .min()
        .unwrap_or(0)
}

/// The next threshold state for the deployment at the block AFTER the
/// given previous node (dcrd `nextThresholdState`).
///
/// As in dcrd, computing the LockedIn to Active boundary caches it as
/// the agenda's activation anchor (see
/// [`VoteChainView::cache_active_anchor`]) when the view holds no
/// anchor for the agenda yet and the agenda has no hard-coded
/// historical activation on the view's network.
pub fn next_threshold_state(
    view: &impl VoteChainView,
    prev_height: Option<i64>,
    deployment_version: u32,
    deployment: &ConsensusDeployment,
    params: &Params,
) -> ThresholdStateTuple {
    let has_historical_state = has_historical_activation(view, deployment, params);
    next_threshold_state_with(
        view,
        prev_height,
        deployment_version,
        deployment,
        has_historical_state,
        params,
    )
}

/// Whether the deployment's agenda carries a historical activation on
/// the view's network, exactly as [`crate::agendas::make_agendas`]
/// attaches one (dcrd `agenda.historicalState != nil`).
fn has_historical_activation(
    view: &impl VoteChainView,
    deployment: &ConsensusDeployment,
    params: &Params,
) -> bool {
    matches!(
        crate::agendas::resolve_historical_state(view.historical_agendas(params.net), deployment),
        Ok(Some(_))
    )
}

/// [`next_threshold_state`] with the agenda's historical activation
/// status already known (dcrd `nextThresholdState`, which reads it from
/// the agenda).
fn next_threshold_state_with(
    view: &impl VoteChainView,
    prev_height: Option<i64>,
    deployment_version: u32,
    deployment: &ConsensusDeployment,
    has_historical_state: bool,
    params: &Params,
) -> ThresholdStateTuple {
    // The threshold state for the window that contains the genesis
    // block is defined by definition.
    let rule_change_interval = i64::from(params.rule_change_activation_interval);
    let confirmation_window = rule_change_interval;
    let svh = params.stake_validation_height;
    let Some(prev_height) = prev_height else {
        return tuple(ThresholdState::Defined, "");
    };
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "prev_height is a block height (a u32 header height widened to i64), and svh \
                  plus the u32 confirmation_window is a sum of network parameters"
    )]
    if prev_height + 1 < svh + confirmation_window {
        return tuple(ThresholdState::Defined, "");
    }

    // Get the ancestor that is the last block of the previous
    // confirmation window.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "prev_height is a block height (a u32 header height widened to i64)"
    )]
    let want_height = calc_want_height(svh, rule_change_interval, prev_height + 1);

    // Collect the confirmation-window boundary nodes back to the
    // point the deployment's begin time is no longer met OR a cached
    // boundary state is found (dcrd walks until a cache hit and
    // seeds the forward replay from it).
    let begin_time = deployment.start_time;
    let vote_id = deployment.vote.id;
    let mut needed_heights = Vec::new();
    let mut walk_height = Some(want_height);
    let mut seed_state: Option<ThresholdStateTuple> = None;
    while let Some(h) = walk_height {
        // A view only hands out a cache key for a node on its branch,
        // so the node probe is needed only when caching is disabled.
        let hash = view.cache_hash(h);
        if hash.is_none() && view.vote_node(h).is_none() {
            break;
        }
        if let Some(hash) = hash
            && let Some(cached) = view.threshold_state_cached(deployment_version, vote_id, hash)
        {
            seed_state = Some(cached);
            break;
        }
        let median_time = calc_past_median_time(view, h);
        if (median_time as u64) < begin_time {
            // The state is simply defined if the start time hasn't been
            // reached yet, and dcrd caches it as such.
            if let Some(hash) = hash {
                view.cache_threshold_state(
                    deployment_version,
                    vote_id,
                    hash,
                    tuple(ThresholdState::Defined, ""),
                );
            }
            break;
        }
        needed_heights.push((h, hash));
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "h >= 0 since the view has a node there, less the u32 confirmation_window"
        )]
        let next = h - confirmation_window;
        walk_height = if next >= 0 { Some(next) } else { None };
    }

    // The starting state is defined (dcrd seeds its cache with Defined
    // at the node whose median time is before the begin time) unless a
    // cached boundary supplied it.
    let mut state = seed_state.unwrap_or_else(|| tuple(ThresholdState::Defined, ""));

    // Replay the state transitions forward through the collected
    // boundary nodes.
    let end_time = deployment.expire_time;
    for &(h, hash) in needed_heights.iter().rev() {
        match state.state {
            // Ensure we are at the minimal require height (Go's `break`
            // here exits the switch arm, not the loop, so the state is
            // left defined and still cached below).
            ThresholdState::Defined if h < svh => {}
            ThresholdState::Defined => {
                // The deployment expired.
                let median_time = calc_past_median_time(view, h) as u64;
                if median_time >= end_time {
                    state.state = ThresholdState::Failed;
                } else if calc_stake_version(view, h, params) < deployment_version {
                    // Make sure we are on the correct stake version.
                } else if !is_majority_version(
                    view,
                    deployment_version as i32,
                    Some(h),
                    params.block_reject_num_required,
                    params,
                ) {
                    // The dependency not being met means the state stays
                    // defined.
                } else if median_time >= begin_time {
                    // The begin time has been reached: start voting.
                    state.state = ThresholdState::Started;
                }
            }
            ThresholdState::Started => {
                // The deployment expired.
                let median_time = calc_past_median_time(view, h) as u64;
                if median_time >= end_time {
                    state.state = ThresholdState::Failed;
                } else {
                    // Tally the votes over the confirmation window.
                    let vote = &deployment.vote;
                    let choice_idx_shift = vote.mask.trailing_zeros();
                    let mut total_non_abstain_votes: u32 = 0;
                    let mut choice_counts = vec![0u32; vote.choices.len()];
                    let mut count_height = h;
                    #[allow(
                        clippy::arithmetic_side_effects,
                        reason = "every deployment defines at least one vote choice, so \
                                  choices.len() - 1 cannot underflow; count_height >= 1 at the \
                                  decrement: the loop stops at height 0 and a view has no node \
                                  at a negative height"
                    )]
                    for _ in 0..confirmation_window {
                        let found = view.visit_votes(count_height, &mut |votes| {
                            for (version, bits) in votes {
                                if *version != deployment_version {
                                    continue;
                                }
                                let choice_idx =
                                    usize::from((bits & vote.mask) >> choice_idx_shift);
                                if choice_idx > vote.choices.len() - 1 {
                                    continue;
                                }
                                choice_counts[choice_idx] =
                                    choice_counts[choice_idx].wrapping_add(1);
                                if !vote.choices[choice_idx].is_abstain {
                                    total_non_abstain_votes =
                                        total_non_abstain_votes.wrapping_add(1);
                                }
                            }
                        });
                        if !found {
                            break;
                        }
                        if count_height == 0 {
                            break;
                        }
                        count_height -= 1;
                    }

                    if total_non_abstain_votes >= params.rule_change_activation_quorum {
                        #[allow(
                            clippy::arithmetic_side_effects,
                            reason = "rule_change_activation_divisor is a positive network \
                                      parameter (4), never 0"
                        )]
                        let threshold = total_non_abstain_votes
                            .wrapping_mul(params.rule_change_activation_multiplier)
                            / params.rule_change_activation_divisor;
                        for (choice_idx, choice) in vote.choices.iter().enumerate() {
                            if choice.is_abstain || choice_counts[choice_idx] < threshold {
                                continue;
                            }
                            if choice.is_no {
                                state.state = ThresholdState::Failed;
                            } else {
                                state.state = ThresholdState::LockedIn;
                            }
                            state.choice_id = choice.id;
                            break;
                        }
                    }
                }
            }
            ThresholdState::LockedIn => {
                // The new rule becomes active when its previous state
                // was locked in.
                state.state = ThresholdState::Active;

                // Cache the resolved activation point as an anchor when
                // it is the first one discovered and there is no
                // hard-coded historical activation point, which has its
                // own handling (dcrd `thresholdstate.go:377-415`).
                //
                // Only the first discovered activation is kept even
                // though competing side chain blocks can each become the
                // parent of the block where the agenda activates.  An
                // anchor on an abandoned side chain is merely never an
                // ancestor of later queries, which then fall back to
                // the threshold state cache, as dcrd accepts.
                if !has_historical_state && !view.has_active_anchor(vote_id) {
                    view.cache_active_anchor(vote_id, h, state.choice_id);
                }
            }
            // Nothing to do for the terminal states.
            ThresholdState::Active | ThresholdState::Failed => {}
        }

        // Record the boundary's state (dcrd updates the deployment
        // cache as it ascends).
        if let Some(hash) = hash {
            view.cache_threshold_state(deployment_version, vote_id, hash, state);
        }
    }

    state
}

/// The threshold state of the agenda for the block AFTER the given
/// node (dcrd `agendaState`): the forced state when the agenda has one,
/// active with the anchor's choice for any descendant of (or the) cached
/// activation anchor, and otherwise the tallied state.
///
/// An agenda without a forced state always has its deployment (dcrd's
/// `makeAgendas` attaches one to every unforced agenda).
pub fn agenda_state(
    view: &impl VoteChainView,
    prev_height: Option<i64>,
    agenda_id: &str,
    agenda: &ConsensusAgenda<'_>,
    params: &Params,
) -> ThresholdStateTuple {
    // Forced states take precedence.
    if let Some(forced) = agenda.forced_state {
        return forced;
    }

    // Use the previously cached anchor when it exists and is actually
    // an ancestor of the queried block (which includes the anchor block
    // itself).  It may come from a known historical fact or have been
    // discovered while tallying votes.
    if let Some(prev) = prev_height
        && let Some(choice_id) = view.active_anchor_cached(agenda_id, prev)
    {
        return tuple(ThresholdState::Active, choice_id);
    }

    let (version, deployment) = agenda
        .deployment
        .expect("an agenda without a forced state has a deployment");
    next_threshold_state_with(
        view,
        prev_height,
        version,
        deployment,
        agenda.historical_state.is_some(),
        params,
    )
}

/// Compacted vote counts for a deployment over the current rule change
/// activation interval (dcrd `VoteCounts`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteCounts {
    /// The total number of votes with the deployment's version.
    pub total: u32,
    /// The number of votes that abstained, including invalid choices.
    pub total_abstain: u32,
    /// Per-choice vote counts in the deployment's choice order.
    pub vote_choices: Vec<u32>,
}

/// The height at which the deployment last changed state as of the
/// node at the given height, or `None` when the state has never
/// changed (dcrd `stateLastChanged`).
pub fn state_last_changed(
    view: &impl VoteChainView,
    node_height: i64,
    deployment_version: u32,
    deployment: &ConsensusDeployment,
    params: &Params,
) -> Option<i64> {
    // No state changes are possible if the chain is not yet past stake
    // validation height and had a full interval to change.
    let confirmation_interval = i64::from(params.rule_change_activation_interval);
    let svh = params.stake_validation_height;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "svh plus the u32 confirmation_interval is a sum of network parameters"
    )]
    if node_height < svh + confirmation_interval {
        return None;
    }
    let has_historical_state = has_historical_activation(view, deployment, params);

    // Determine the current state.  Notice that nextThresholdState
    // always calculates the state for the block after the provided
    // one, so use the parent to get the state for the requested block.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "node_height >= svh + confirmation_interval >= 1 after the early return"
    )]
    let cur_state = next_threshold_state_with(
        view,
        Some(node_height - 1),
        deployment_version,
        deployment,
        has_historical_state,
        params,
    );

    // Determine the first block of the current confirmation interval
    // in order to determine the block at which the state possibly
    // changed.  Since the state can only change at an interval
    // boundary, loop backwards one interval at a time to determine
    // when (and if) the state changed.
    let final_node_height = calc_want_height(svh, confirmation_interval, node_height);
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "calc_want_height returns a height below node_height, a block height"
    )]
    let mut walk_height = final_node_height + 1;
    let mut prior_state_change_height = walk_height;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "walk_height >= 1 by the loop condition, less 1 or the u32 \
                  confirmation_interval"
    )]
    while walk_height >= 1 {
        // As previously mentioned, nextThresholdState always
        // calculates the state for the block after the provided one,
        // so use the parent to get the state of the block itself.
        let state = next_threshold_state_with(
            view,
            Some(walk_height - 1),
            deployment_version,
            deployment,
            has_historical_state,
            params,
        );
        if state.state != cur_state.state {
            return Some(prior_state_change_height);
        }

        // Get the ancestor that is the first block of the previous
        // confirmation interval.
        prior_state_change_height = walk_height;
        walk_height -= confirmation_interval;
    }

    None
}
