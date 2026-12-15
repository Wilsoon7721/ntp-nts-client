//! Pure source selection state machine for managed multi-source NTS policies.
//!
//! This module owns *only* ordering/priorities, measurement outcomes, monotonic
//! time and the next action. It performs no network I/O, no file I/O, no clock
//! writes and keeps no global state, so every failover/recovery path can be
//! driven deterministically with synthetic events and a fixed PRNG seed.
//!
//! # Units and conventions
//!
//! * Time is a monotonic value in **seconds** supplied by the caller (the sync
//!   loop uses elapsed time since the loop started). Values are never wall-clock
//!   time.
//! * Candidates are ordered by priority: index `0` is the configured favorite.
//!   The favorite is never overwritten by a fallback.
//! * A **measurement cycle** is one full poll burst (the service's default is
//!   4 samples 2 s apart with a 5 s timeout each). Only an authenticated,
//!   protocol-valid UDP reply produces [`MeasurementOutcome::Valid`]. A
//!   successful NTS-KE handshake, TCP connection or cookie is *not* a sample.
//! * Generations are opaque `u64` counters incremented by the caller on every
//!   configuration change and network event. Results carrying an old generation
//!   (or an old/cancelled request id) are discarded without any effect.
//!
//! # Constants
//!
//! The defaults are justified from the service's 64 s poll interval, a burst of
//! 4 samples 2 s apart and a 5 s per-sample timeout:
//!
//! * `TIMEOUT_FAILURES_BEFORE_FAILOVER = 2`: one lost burst may be a transient
//!   packet loss; two consecutive timeout cycles before leaving a healthy
//!   source avoid flapping. Authentication/protocol failures fail over
//!   immediately because retrying the same wrong peer cannot help.
//! * `TIMEOUT_RETRY_BASE_SECS = 4`: after the first timeout the confirmation
//!   cycle starts after about 4 s (between the 2 s sample spacing and the 5 s
//!   timeout) instead of waiting another full 64 s poll. That keeps failover
//!   inside the same search pass without hammering the server.
//! * Holdover and probe backoff start at one poll (64 s), double per failure
//!   and are capped at 1024 s, RFC 5905's maximum poll interval. Public NTP/NTS
//!   providers often apply per-client rate limits; the cap and jitter avoid
//!   synchronized retry storms without increasing the normal poll rate.
//! * A server `RATE`/Kiss-o'-Death reply cools that candidate down for at least
//!   twice the poll interval (128 s by default), doubling and capped at 1024 s.
//! * Jitter is ±20 % with deterministic splitmix64 output seeded by the
//!   caller. The final delay is clamped to the cap so bounds are hard.
//! * Returning from fallback requires two separate valid measurement cycles
//!   from the higher-priority candidate; probe results are evidence only.

use std::fmt;

/// Default poll interval in seconds, used in comments and as a fallback if the
/// caller supplies an invalid value.
pub const DEFAULT_POLL_SECS: f64 = 64.0;
/// Two failed timeout measurement cycles before leaving a candidate.
pub const TIMEOUT_FAILURES_BEFORE_FAILOVER: u32 = 2;
/// Delay before the confirming cycle after the first timeout (seconds).
pub const TIMEOUT_RETRY_BASE_SECS: f64 = 4.0;
/// Upper bound for every retry/probe/rate-limit backoff (RFC 5905 max poll).
pub const BACKOFF_CAP_SECS: f64 = 1024.0;
/// `RATE`/Kiss-o'-Death cooldown base as a multiple of the poll interval.
pub const RATE_LIMIT_BASE_POLLS: f64 = 2.0;
/// Fractional jitter applied symmetrically around computed delays.
pub const JITTER_FRACTION: f64 = 0.2;
/// Consecutive valid probe cycles required before returning to a higher priority.
pub const PROBE_VALID_CYCLES_TO_RECOVER: u8 = 2;

#[derive(Debug, Clone, PartialEq)]
pub struct SelectionConfig {
    /// Normal poll interval in seconds (service default 64 s).
    pub poll_secs: f64,
    /// Seed for the deterministic jitter PRNG.
    pub seed: u64,
}

impl SelectionConfig {
    fn poll(&self) -> f64 {
        if self.poll_secs.is_finite() && self.poll_secs > 0.0 {
            self.poll_secs
        } else {
            DEFAULT_POLL_SECS
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Measurement of the active source; a valid result may be applied.
    Active,
    /// Background measurement of a higher-priority candidate; evidence only.
    Probe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// Timeout/network/unreachable: one failed measurement cycle.
    Timeout,
    /// Authentication or protocol validation failure: discard immediately.
    Authentication,
    /// Server RATE/Kiss-o'-Death or rate limiting: back off and do not hammer.
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeasurementOutcome {
    Valid,
    Failed(FailureKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Trying candidates; no valid sample applied for the current target yet.
    Searching,
    /// The configured favorite produced the active valid measurement.
    Synchronized,
    /// A lower-priority candidate is active after failover.
    Fallback,
    /// No fresh valid measurement; discipline runs on frequency only.
    Holdover,
    /// Invalid configuration (empty/duplicate candidates).
    Error,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Searching => "searching",
            Self::Synchronized => "synchronized",
            Self::Fallback => "fallback",
            Self::Holdover => "holdover",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    Initial,
    FailoverTimeout,
    FailoverAuth,
    FailoverRateLimited,
    Recovery,
    AllUnavailable,
    Reconfigured,
    NetworkChanged,
}

impl SwitchReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::FailoverTimeout => "timeout-failover",
            Self::FailoverAuth => "authentication-failover",
            Self::FailoverRateLimited => "rate-limited-failover",
            Self::Recovery => "higher-priority-recovered",
            Self::AllUnavailable => "all-sources-unavailable",
            Self::Reconfigured => "reconfigured",
            Self::NetworkChanged => "network-changed",
        }
    }
}

impl fmt::Display for SwitchReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardReason {
    Stopped,
    StaleGeneration,
    UnknownRequest,
    CandidateMismatch,
    NoLongerHigherPriority,
}

impl DiscardReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::StaleGeneration => "stale-generation",
            Self::UnknownRequest => "unknown-or-cancelled-request",
            Self::CandidateMismatch => "candidate-mismatch",
            Self::NoLongerHigherPriority => "no-longer-higher-priority",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasureRequest {
    pub request_id: u64,
    pub generation: u64,
    pub candidate: usize,
    pub id: String,
    pub purpose: Purpose,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// The driver should perform (or spawn in the background for `Probe`) one
    /// measurement cycle and report it with the same request id/generation.
    Measure(MeasureRequest),
    /// A valid active-source sample is allowed to reach the discipline.
    Apply {
        request_id: u64,
        candidate: usize,
        id: String,
    },
    /// No fresh measurement; pass monotonic time to `Discipline::holdover`.
    Holdover { at: f64 },
    /// A result/request was rejected without effect.
    Discard { request_id: u64, reason: DiscardReason },
    Stop,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Result {
        now: f64,
        request_id: u64,
        generation: u64,
        candidate: usize,
        candidate_id: String,
        outcome: MeasurementOutcome,
    },
    Tick { now: f64 },
    Reconfigure {
        now: f64,
        generation: u64,
        candidates: Vec<String>,
    },
    NetworkChanged {
        now: f64,
        generation: u64,
    },
    Stop { now: f64 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub state: State,
    pub favorite: Option<usize>,
    pub favorite_id: Option<String>,
    pub active: Option<usize>,
    pub active_id: Option<String>,
    pub last_success: Option<usize>,
    pub last_success_id: Option<String>,
    pub switch_reason: Option<SwitchReason>,
    /// Next scheduled active measurement / retry time (monotonic seconds).
    pub next_check: Option<f64>,
    /// Next scheduled background probe time (monotonic seconds).
    pub next_probe: Option<f64>,
    pub error: Option<String>,
    pub stopped: bool,
    pub probe_pending: bool,
}

/// Deterministic splitmix64 PRNG used only for jitter.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

#[derive(Debug, Clone)]
struct CandidateState {
    id: String,
    timeout_failures: u32,
    pass_failed: bool,
    rate_limit_until: f64,
    rate_limit_exp: u32,
    probe_streak: u8,
    probe_exp: u32,
    next_probe_at: Option<f64>,
}

impl CandidateState {
    fn new(id: String) -> Self {
        Self {
            id,
            timeout_failures: 0,
            pass_failed: false,
            rate_limit_until: 0.0,
            rate_limit_exp: 0,
            probe_streak: 0,
            probe_exp: 0,
            next_probe_at: None,
        }
    }
}

#[derive(Debug, Clone)]
struct Pending {
    request_id: u64,
    generation: u64,
    candidate: usize,
    id: String,
    issued_at: f64,
}

pub struct Selection {
    config: SelectionConfig,
    generation: u64,
    now: f64,
    stopped: bool,
    state: State,
    error: Option<String>,
    candidates: Vec<CandidateState>,
    favorite: Option<usize>,
    current: Option<usize>,
    active: Option<usize>,
    last_success: Option<usize>,
    switch_reason: Option<SwitchReason>,
    active_pending: Option<Pending>,
    probe_pending: Option<Pending>,
    next_active_at: Option<f64>,
    next_holdover_at: Option<f64>,
    holdover_exp: u32,
    next_request_id: u64,
    rng: Rng,
}

fn validate_candidates(candidates: &[String]) -> Result<(), String> {
    if candidates.is_empty() {
        return Err("selection has no candidate sources".into());
    }
    let mut seen = Vec::with_capacity(candidates.len());
    for id in candidates {
        if id.is_empty() {
            return Err("candidate source id must not be empty".into());
        }
        let key = id.to_ascii_lowercase();
        if seen.contains(&key) {
            return Err(format!("duplicate candidate source id {id:?}"));
        }
        seen.push(key);
    }
    Ok(())
}

fn earliest(cur: &mut Option<f64>, t: f64) {
    *cur = Some(match *cur {
        Some(existing) => existing.min(t),
        None => t,
    });
}

impl Selection {
    pub fn new(
        config: SelectionConfig,
        generation: u64,
        now: f64,
        candidates: Vec<String>,
    ) -> (Self, Vec<Action>) {
        let mut selection = Self {
            rng: Rng::new(config.seed),
            config,
            generation,
            now,
            stopped: false,
            state: State::Error,
            error: None,
            candidates: Vec::new(),
            favorite: None,
            current: None,
            active: None,
            last_success: None,
            switch_reason: None,
            active_pending: None,
            probe_pending: None,
            next_active_at: None,
            next_holdover_at: None,
            holdover_exp: 0,
            next_request_id: 0,
        };
        if let Err(e) = validate_candidates(&candidates) {
            selection.error = Some(e);
            return (selection, Vec::new());
        }
        selection.candidates = candidates.into_iter().map(CandidateState::new).collect();
        selection.favorite = Some(0);
        selection.start_new_pass(now, Some(SwitchReason::Initial));
        let actions = selection.refresh(now);
        (selection, actions)
    }

    pub fn handle(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::Stop { now } => {
                self.advance(now);
                if self.stopped {
                    return Vec::new();
                }
                self.stopped = true;
                self.active_pending = None;
                self.probe_pending = None;
                self.next_active_at = None;
                self.next_holdover_at = None;
                self.current = None;
                self.active = None;
                vec![Action::Stop]
            }
            Event::Tick { now } => {
                self.advance(now);
                if self.stopped || self.state == State::Error {
                    return Vec::new();
                }
                self.refresh(self.now)
            }
            Event::Reconfigure {
                now,
                generation,
                candidates,
            } => {
                self.advance(now);
                if self.stopped || generation < self.generation {
                    return Vec::new();
                }
                if let Err(e) = validate_candidates(&candidates) {
                    self.generation = generation;
                    self.error = Some(e);
                    self.state = State::Error;
                    self.active_pending = None;
                    self.probe_pending = None;
                    self.current = None;
                    self.active = None;
                    self.next_active_at = None;
                    self.next_holdover_at = None;
                    return Vec::new();
                }
                let last_id = self
                    .last_success
                    .and_then(|i| self.candidates.get(i))
                    .map(|c| c.id.clone());
                let old = std::mem::take(&mut self.candidates);
                self.candidates = candidates
                    .into_iter()
                    .map(|id| {
                        let mut c = CandidateState::new(id.clone());
                        if let Some(prev) = old.iter().find(|p| p.id == id) {
                            c.rate_limit_until = prev.rate_limit_until;
                            c.rate_limit_exp = prev.rate_limit_exp;
                        }
                        c
                    })
                    .collect();
                self.generation = generation;
                self.error = None;
                self.favorite = Some(0);
                self.active_pending = None;
                self.probe_pending = None;
                self.active = None;
                self.current = None;
                self.last_success =
                    last_id.and_then(|id| self.candidates.iter().position(|c| c.id == id));
                self.holdover_exp = 0;
                self.next_holdover_at = None;
                self.switch_reason = Some(SwitchReason::Reconfigured);
                self.start_new_pass(self.now, Some(SwitchReason::Reconfigured));
                self.refresh(self.now)
            }
            Event::NetworkChanged { now, generation } => {
                self.advance(now);
                if self.stopped || self.state == State::Error || generation < self.generation {
                    return Vec::new();
                }
                self.generation = generation;
                for c in &mut self.candidates {
                    c.timeout_failures = 0;
                    c.pass_failed = false;
                    c.probe_streak = 0;
                }
                self.active_pending = None;
                self.probe_pending = None;
                self.active = None;
                self.current = None;
                self.holdover_exp = 0;
                self.next_holdover_at = None;
                self.switch_reason = Some(SwitchReason::NetworkChanged);
                self.start_new_pass(self.now, Some(SwitchReason::NetworkChanged));
                self.refresh(self.now)
            }
            Event::Result {
                now,
                request_id,
                generation,
                candidate,
                candidate_id,
                outcome,
            } => {
                self.advance(now);
                self.on_result(
                    request_id,
                    generation,
                    candidate,
                    &candidate_id,
                    outcome,
                )
            }
        }
    }

    fn advance(&mut self, now: f64) {
        if now > self.now {
            self.now = now;
        }
    }

    fn on_result(
        &mut self,
        request_id: u64,
        generation: u64,
        candidate: usize,
        candidate_id: &str,
        outcome: MeasurementOutcome,
    ) -> Vec<Action> {
        if self.stopped {
            return vec![Action::Discard {
                request_id,
                reason: DiscardReason::Stopped,
            }];
        }
        if generation != self.generation {
            return vec![Action::Discard {
                request_id,
                reason: DiscardReason::StaleGeneration,
            }];
        }
        let mut is_probe = false;
        let pending = if self
            .active_pending
            .as_ref()
            .is_some_and(|p| p.request_id == request_id)
        {
            self.active_pending.take()
        } else if self
            .probe_pending
            .as_ref()
            .is_some_and(|p| p.request_id == request_id)
        {
            is_probe = true;
            self.probe_pending.take()
        } else {
            None
        };
        let Some(pending) = pending else {
            return vec![Action::Discard {
                request_id,
                reason: DiscardReason::UnknownRequest,
            }];
        };

        let candidate_ok = pending.generation == generation
            && pending.candidate == candidate
            && pending.id == candidate_id
            && self
                .candidates
                .get(candidate)
                .is_some_and(|c| c.id == candidate_id);
        if !candidate_ok {
            if is_probe {
                self.probe_pending = Some(pending);
            } else {
                self.active_pending = Some(pending);
            }
            return vec![Action::Discard {
                request_id,
                reason: DiscardReason::CandidateMismatch,
            }];
        }

        if is_probe {
            return self.on_probe_result(candidate, request_id, pending.issued_at, outcome);
        }
        self.on_active_result(candidate, request_id, pending.issued_at, outcome)
    }

    fn on_active_result(
        &mut self,
        candidate: usize,
        request_id: u64,
        issued_at: f64,
        outcome: MeasurementOutcome,
    ) -> Vec<Action> {
        let now = self.now;
        let mut actions = Vec::new();
        match outcome {
            MeasurementOutcome::Valid => {
                for c in &mut self.candidates {
                    c.pass_failed = false;
                    c.timeout_failures = 0;
                }
                let c = &mut self.candidates[candidate];
                c.rate_limit_until = 0.0;
                c.rate_limit_exp = 0;
                c.probe_streak = 0;
                c.probe_exp = 0;
                c.next_probe_at = None;
                let id = self.candidates[candidate].id.clone();
                self.active = Some(candidate);
                self.current = Some(candidate);
                self.last_success = Some(candidate);
                self.state = if candidate == 0 {
                    State::Synchronized
                } else {
                    State::Fallback
                };
                self.holdover_exp = 0;
                self.next_holdover_at = None;
                if candidate > 0 {
                    for i in 0..candidate {
                        if self.candidates[i].next_probe_at.is_none() {
                            self.candidates[i].next_probe_at = Some(now);
                        }
                    }
                }
                let poll = self.config.poll();
                self.next_active_at = Some((issued_at + poll).max(now));
                actions.push(Action::Apply {
                    request_id,
                    candidate,
                    id,
                });
                actions.extend(self.refresh(now));
            }
            MeasurementOutcome::Failed(kind) => {
                self.active = None;
                // Any in-flight probe belongs to the previous active episode;
                // its late result must not become evidence after this switch.
                self.probe_pending = None;
                actions.push(Action::Holdover { at: now });
                if self.candidates.len() == 1 {
                    // Legacy single-source behaviour: no failover, no special
                    // retry/backoff cadence. Hold frequency and try again at the
                    // normal poll interval.
                    self.current = Some(candidate);
                    self.state = State::Holdover;
                    self.next_holdover_at = None;
                    self.next_active_at = Some(now + self.config.poll());
                    return actions;
                }
                match kind {
                    FailureKind::Timeout => {
                        self.candidates[candidate].timeout_failures += 1;
                        if self.candidates[candidate].timeout_failures
                            < TIMEOUT_FAILURES_BEFORE_FAILOVER
                        {
                            self.current = Some(candidate);
                            self.state = State::Holdover;
                            self.next_holdover_at = None;
                            let delay = self.jitter(TIMEOUT_RETRY_BASE_SECS);
                            self.next_active_at = Some(now + delay);
                        } else {
                            self.failover_from(candidate, now, SwitchReason::FailoverTimeout);
                            actions.extend(self.refresh(now));
                        }
                    }
                    FailureKind::Authentication => {
                        self.candidates[candidate].timeout_failures = 0;
                        self.failover_from(candidate, now, SwitchReason::FailoverAuth);
                        actions.extend(self.refresh(now));
                    }
                    FailureKind::RateLimited => {
                        self.rate_limit(candidate, now);
                        self.failover_from(candidate, now, SwitchReason::FailoverRateLimited);
                        actions.extend(self.refresh(now));
                    }
                }
            }
        }
        actions
    }

    fn on_probe_result(
        &mut self,
        candidate: usize,
        _request_id: u64,
        _issued_at: f64,
        outcome: MeasurementOutcome,
    ) -> Vec<Action> {
        let now = self.now;
        let Some(active_idx) = self.active else {
            return vec![Action::Discard {
                request_id: _request_id,
                reason: DiscardReason::NoLongerHigherPriority,
            }];
        };
        if active_idx == 0 || candidate >= active_idx {
            return vec![Action::Discard {
                request_id: _request_id,
                reason: DiscardReason::NoLongerHigherPriority,
            }];
        }
        let mut actions = Vec::new();
        match outcome {
            MeasurementOutcome::Valid => {
                let streak = {
                    let c = &mut self.candidates[candidate];
                    c.probe_streak = c.probe_streak.saturating_add(1);
                    c.probe_exp = 0;
                    c.next_probe_at = None;
                    c.probe_streak
                };
                if streak >= PROBE_VALID_CYCLES_TO_RECOVER {
                    // Recovery switch: the probe itself is never applied. Clear
                    // active/pending so only a fresh active measurement can
                    // reach the discipline.
                    self.active = None;
                    self.probe_pending = None;
                    self.active_pending = None;
                    for c in &mut self.candidates {
                        c.pass_failed = false;
                        c.timeout_failures = 0;
                    }
                    let c = &mut self.candidates[candidate];
                    c.probe_streak = 0;
                    c.next_probe_at = None;
                    self.current = Some(candidate);
                    self.state = State::Searching;
                    self.switch_reason = Some(SwitchReason::Recovery);
                    self.holdover_exp = 0;
                    self.next_holdover_at = None;
                    self.next_active_at = Some(now);
                    actions.extend(self.refresh(now));
                } else {
                    let delay = self.jitter(self.config.poll());
                    self.candidates[candidate].next_probe_at = Some(now + delay);
                }
            }
            MeasurementOutcome::Failed(kind) => {
                let poll = self.config.poll();
                if kind == FailureKind::RateLimited {
                    self.rate_limit(candidate, now);
                } else {
                    let exp = {
                        let c = &mut self.candidates[candidate];
                        c.probe_streak = 0;
                        c.probe_exp = c.probe_exp.saturating_add(1);
                        c.probe_exp
                    };
                    let delay = self.jittered_backoff(poll, exp.saturating_sub(1));
                    self.candidates[candidate].next_probe_at = Some(now + delay);
                }
                // Another higher-priority candidate may be due immediately.
                actions.extend(self.refresh(now));
            }
        }
        actions
    }

    fn rate_limit(&mut self, candidate: usize, now: f64) {
        let minimum = (RATE_LIMIT_BASE_POLLS * self.config.poll()).min(BACKOFF_CAP_SECS);
        let exp = self.candidates[candidate].rate_limit_exp;
        // Negative jitter must never shorten the server's minimum cooldown.
        let delay = self.jittered_backoff(minimum, exp).max(minimum);
        let c = &mut self.candidates[candidate];
        c.rate_limit_exp = exp.saturating_add(1);
        c.rate_limit_until = now + delay;
        c.probe_streak = 0;
        c.next_probe_at = Some(c.rate_limit_until);
    }

    fn failover_from(&mut self, failed_idx: usize, now: f64, reason: SwitchReason) {
        self.active = None;
        self.probe_pending = None;
        self.current = None;
        self.next_active_at = None;
        self.next_holdover_at = None;
        // Recovery evidence belongs to the previous fallback episode. In
        // particular a failed active cycle must break any earlier probe streak.
        for c in &mut self.candidates {
            c.probe_streak = 0;
        }
        if let Some(c) = self.candidates.get_mut(failed_idx) {
            c.pass_failed = true;
            c.timeout_failures = 0;
        }
        let n = self.candidates.len();
        for offset in 1..=n {
            let idx = (failed_idx + offset) % n;
            let c = &self.candidates[idx];
            if !c.pass_failed && c.rate_limit_until <= now {
                self.current = Some(idx);
                self.state = State::Searching;
                self.switch_reason = Some(reason);
                self.next_active_at = Some(now);
                return;
            }
        }
        // All candidates are unavailable in this pass.
        self.state = State::Holdover;
        self.switch_reason = Some(SwitchReason::AllUnavailable);
        self.holdover_exp = self.holdover_exp.saturating_add(1);
        let poll = self.config.poll();
        let exp = self.holdover_exp.saturating_sub(1);
        let delay = self.jittered_backoff(poll, exp);
        let mut next = now + delay;
        let all_rate_limited = !self.candidates.is_empty()
            && self
                .candidates
                .iter()
                .all(|c| c.rate_limit_until > now);
        if all_rate_limited {
            let earliest_ready = self
                .candidates
                .iter()
                .map(|c| c.rate_limit_until)
                .fold(f64::INFINITY, f64::min);
            if earliest_ready > next {
                next = earliest_ready;
            }
        }
        self.next_active_at = Some(next);
        self.next_holdover_at = Some(now + poll);
    }

    fn start_new_pass(&mut self, now: f64, reason: Option<SwitchReason>) {
        self.probe_pending = None;
        for c in &mut self.candidates {
            c.pass_failed = false;
            c.timeout_failures = 0;
            c.probe_streak = 0;
        }
        self.active = None;
        self.current = None;
        self.next_active_at = None;
        self.next_holdover_at = None;
        if reason.is_some() {
            self.switch_reason = reason;
        }
        if let Some(idx) = (0..self.candidates.len())
            .find(|&i| self.candidates[i].rate_limit_until <= now)
        {
            self.current = Some(idx);
            self.state = State::Searching;
            self.next_active_at = Some(now);
        } else {
            self.state = State::Holdover;
            let earliest_ready = self
                .candidates
                .iter()
                .map(|c| c.rate_limit_until)
                .fold(f64::INFINITY, f64::min);
            self.next_active_at = Some(earliest_ready.max(now));
            self.next_holdover_at = Some(now + self.config.poll());
        }
    }

    fn refresh(&mut self, now: f64) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.stopped || self.state == State::Error {
            return actions;
        }
        if self.current.is_none()
            && self.state == State::Holdover
            && self.next_active_at.is_some_and(|t| t <= now)
        {
            self.start_new_pass(now, None);
        }

        let mut emitted_active = false;
        if self.active_pending.is_none()
            && let Some(idx) = self.current
            && self.next_active_at.is_some_and(|t| t <= now)
        {
            if self.candidates[idx].rate_limit_until <= now {
                let id = self.candidates[idx].id.clone();
                self.next_request_id = self.next_request_id.wrapping_add(1);
                let request_id = self.next_request_id;
                self.active_pending = Some(Pending {
                    request_id,
                    generation: self.generation,
                    candidate: idx,
                    id: id.clone(),
                    issued_at: now,
                });
                self.next_active_at = None;
                actions.push(Action::Measure(MeasureRequest {
                    request_id,
                    generation: self.generation,
                    candidate: idx,
                    id,
                    purpose: Purpose::Active,
                }));
                emitted_active = true;
            } else {
                self.next_active_at = Some(self.candidates[idx].rate_limit_until);
            }
        }

        if self.probe_pending.is_none()
            && let Some(active_idx) = self.active
            && active_idx > 0
        {
            let chosen = (0..active_idx).find(|&i| {
                let c = &self.candidates[i];
                c.rate_limit_until <= now && c.next_probe_at.is_some_and(|t| t <= now)
            });
            if let Some(idx) = chosen {
                let id = self.candidates[idx].id.clone();
                self.candidates[idx].next_probe_at = None;
                self.next_request_id = self.next_request_id.wrapping_add(1);
                let request_id = self.next_request_id;
                self.probe_pending = Some(Pending {
                    request_id,
                    generation: self.generation,
                    candidate: idx,
                    id: id.clone(),
                    issued_at: now,
                });
                actions.push(Action::Measure(MeasureRequest {
                    request_id,
                    generation: self.generation,
                    candidate: idx,
                    id,
                    purpose: Purpose::Probe,
                }));
            }
        }

        if self.state == State::Holdover
            && !emitted_active
            && self.next_holdover_at.is_some_and(|t| t <= now)
        {
            actions.push(Action::Holdover { at: now });
            self.next_holdover_at = Some(now + self.config.poll());
        }
        actions
    }

    fn jitter(&mut self, base: f64) -> f64 {
        let unit = self.rng.unit();
        let factor = (1.0 - JITTER_FRACTION) + 2.0 * JITTER_FRACTION * unit;
        (base * factor).min(BACKOFF_CAP_SECS)
    }

    fn jittered_backoff(&mut self, base: f64, exp: u32) -> f64 {
        let capped = (base * 2f64.powi(exp.min(30) as i32)).min(BACKOFF_CAP_SECS);
        let unit = self.rng.unit();
        let factor = (1.0 - JITTER_FRACTION) + 2.0 * JITTER_FRACTION * unit;
        (capped * factor).min(BACKOFF_CAP_SECS)
    }

    pub fn snapshot(&self) -> Snapshot {
        let id_of = |idx: Option<usize>| {
            idx.and_then(|i| self.candidates.get(i))
                .map(|c| c.id.clone())
        };
        let next_probe = if let Some(active_idx) = self.active.filter(|&i| i > 0) {
            let mut best: Option<f64> = None;
            for i in 0..active_idx {
                if let Some(t) = self.candidates[i].next_probe_at {
                    earliest(
                        &mut best,
                        t.max(self.candidates[i].rate_limit_until),
                    );
                }
            }
            best
        } else {
            None
        };
        Snapshot {
            state: self.state,
            favorite: self.favorite,
            favorite_id: id_of(self.favorite),
            active: self.active,
            active_id: id_of(self.active),
            last_success: self.last_success,
            last_success_id: id_of(self.last_success),
            switch_reason: self.switch_reason,
            next_check: self.next_active_at,
            next_probe,
            error: self.error.clone(),
            stopped: self.stopped,
            probe_pending: self.probe_pending.is_some(),
        }
    }

    /// A legacy custom server can change host or protocol without changing ID.
    pub(crate) fn forget_last_success(&mut self) {
        self.last_success = None;
    }

    /// An earlier result may have cancelled another request in the driver's queue.
    pub(crate) fn is_pending(&self, req: &MeasureRequest) -> bool {
        let pending = match req.purpose {
            Purpose::Active => &self.active_pending,
            Purpose::Probe => &self.probe_pending,
        };
        pending.as_ref().is_some_and(|p| {
            p.request_id == req.request_id && p.generation == req.generation
        })
    }

    pub fn next_deadline(&self) -> Option<f64> {
        if self.stopped || self.state == State::Error {
            return None;
        }
        let mut deadline = None;
        if self.active_pending.is_none()
            && let Some(t) = self.next_active_at
            && (self.current.is_some() || self.state == State::Holdover)
        {
            earliest(&mut deadline, t);
        }
        if self.probe_pending.is_none()
            && let Some(active_idx) = self.active
            && active_idx > 0
        {
            for i in 0..active_idx {
                if let Some(t) = self.candidates[i].next_probe_at {
                    earliest(
                        &mut deadline,
                        t.max(self.candidates[i].rate_limit_until),
                    );
                }
            }
        }
        if self.state == State::Holdover
            && let Some(t) = self.next_holdover_at
        {
            earliest(&mut deadline, t);
        }
        deadline
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(seed: u64) -> SelectionConfig {
        SelectionConfig {
            poll_secs: 64.0,
            seed,
        }
    }

    fn setup(ids: &[&str], seed: u64) -> (Selection, Vec<Action>) {
        Selection::new(
            config(seed),
            1,
            0.0,
            ids.iter().map(|s| (*s).to_string()).collect(),
        )
    }

    fn measures(actions: &[Action]) -> Vec<MeasureRequest> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Measure(m) => Some(m.clone()),
                _ => None,
            })
            .collect()
    }

    fn applies(actions: &[Action]) -> Vec<(u64, usize, String)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Apply {
                    request_id,
                    candidate,
                    id,
                } => Some((*request_id, *candidate, id.clone())),
                _ => None,
            })
            .collect()
    }

    fn has_holdover(actions: &[Action]) -> bool {
        actions.iter().any(|a| matches!(a, Action::Holdover { .. }))
    }

    fn result(
        sel: &mut Selection,
        req: &MeasureRequest,
        now: f64,
        outcome: MeasurementOutcome,
    ) -> Vec<Action> {
        sel.handle(Event::Result {
            now,
            request_id: req.request_id,
            generation: req.generation,
            candidate: req.candidate,
            candidate_id: req.id.clone(),
            outcome,
        })
    }

    fn tick(sel: &mut Selection, now: f64) -> Vec<Action> {
        sel.handle(Event::Tick { now })
    }

    fn valid(sel: &mut Selection, req: &MeasureRequest, now: f64) -> Vec<Action> {
        result(sel, req, now, MeasurementOutcome::Valid)
    }

    fn failed(
        sel: &mut Selection,
        req: &MeasureRequest,
        now: f64,
        kind: FailureKind,
    ) -> Vec<Action> {
        result(sel, req, now, MeasurementOutcome::Failed(kind))
    }

    /// Timed helper returning the single issued active request.
    fn only_active(actions: &[Action]) -> MeasureRequest {
        let all = measures(actions);
        assert_eq!(all.len(), 1, "expected one measure, got {all:?}");
        assert_eq!(all[0].purpose, Purpose::Active);
        all[0].clone()
    }

    #[test]
    fn starts_at_favorite_and_applies_only_its_valid_measurement() {
        let (mut sel, first) = setup(&["home", "travel-a", "travel-b"], 42);
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Searching);
        assert_eq!(snap.favorite_id.as_deref(), Some("home"));
        assert_eq!(snap.active, None);
        let req = only_active(&first);
        assert_eq!(req.candidate, 0);
        assert_eq!(req.id, "home");
        assert_eq!(req.purpose, Purpose::Active);

        let actions = valid(&mut sel, &req, 0.0);
        let applied = applies(&actions);
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].1, 0);
        assert_eq!(applied[0].2, "home");
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Synchronized);
        assert_eq!(snap.active_id.as_deref(), Some("home"));
        assert_eq!(snap.last_success_id.as_deref(), Some("home"));
        assert_eq!(snap.favorite_id.as_deref(), Some("home"));
        assert_eq!(snap.next_check, Some(64.0));
        assert_eq!(snap.next_probe, None);
        assert!(!actions.iter().any(|a| matches!(a, Action::Measure(_))));
    }

    #[test]
    fn favorite_timeout_twice_fails_over_in_same_search_pass() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);

        // First timeout: hold frequency, retry the same candidate quickly, no
        // extra full poll, no switch.
        let fail1 = failed(&mut sel, &req0, 10.0, FailureKind::Timeout);
        assert!(has_holdover(&fail1));
        assert!(measures(&fail1).is_empty());
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Holdover);
        assert_eq!(snap.active, None);
        let retry_at = snap.next_check.unwrap();
        assert!((retry_at - 10.0 - TIMEOUT_RETRY_BASE_SECS).abs() <= 0.2 * TIMEOUT_RETRY_BASE_SECS + 1e-9);
        assert!(retry_at < 10.0 + 64.0, "no extra full poll before retry");

        assert!(tick(&mut sel, retry_at - 0.01).is_empty());
        let retry_actions = tick(&mut sel, retry_at);
        let req1 = only_active(&retry_actions);
        assert_eq!(req1.candidate, 0);

        // Second timeout: switch to the next allowed candidate immediately in
        // the same search pass.
        let fail2 = failed(&mut sel, &req1, retry_at, FailureKind::Timeout);
        assert!(has_holdover(&fail2));
        let next = measures(&fail2);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].candidate, 1);
        assert_eq!(next[0].id, "travel-a");
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Searching);
        assert_eq!(snap.favorite_id.as_deref(), Some("home"));
        assert_eq!(snap.switch_reason, Some(SwitchReason::FailoverTimeout));

        // Valid fallback result is applied and the favorite is probed.
        let actions = valid(&mut sel, &next[0], retry_at);
        assert_eq!(applies(&actions).len(), 1);
        assert_eq!(applies(&actions)[0].1, 1);
        let probes = measures(&actions);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].candidate, 0);
        assert_eq!(probes[0].purpose, Purpose::Probe);
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Fallback);
        assert_eq!(snap.active_id.as_deref(), Some("travel-a"));
        assert_eq!(snap.favorite_id.as_deref(), Some("home"));
        assert_eq!(snap.last_success_id.as_deref(), Some("travel-a"));
    }

    #[test]
    fn ke_success_without_valid_udp_is_not_evidence() {
        // A successful NTS-KE/TCP exchange is never modelled as a valid
        // outcome; only a cycle without a valid UDP Sample reports Timeout.
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let f1 = failed(&mut sel, &req0, 10.0, FailureKind::Timeout);
        assert!(applies(&f1).is_empty());
        assert!(sel.snapshot().active_id.is_none());
        let t1 = sel.snapshot().next_check.unwrap();
        let req1 = only_active(&tick(&mut sel, t1));
        let f2 = failed(&mut sel, &req1, t1, FailureKind::Timeout);
        assert!(applies(&f2).is_empty());
        assert!(sel.snapshot().active_id.is_none());
        let next = measures(&f2);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].candidate, 1);
    }

    #[test]
    fn auth_failure_switches_immediately_without_second_cycle() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let actions = failed(&mut sel, &req0, 5.0, FailureKind::Authentication);
        assert!(has_holdover(&actions));
        assert!(applies(&actions).is_empty());
        let next = measures(&actions);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].candidate, 1);
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Searching);
        assert_eq!(snap.active, None);
        assert_eq!(snap.switch_reason, Some(SwitchReason::FailoverAuth));
        assert_eq!(snap.next_check, None);
    }

    #[test]
    fn blocked_udp_with_successful_ke_falls_through_after_two_cycles() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let _ = failed(&mut sel, &req0, 0.0, FailureKind::Timeout);
        let t = sel.snapshot().next_check.unwrap();
        let req1 = only_active(&tick(&mut sel, t));
        let actions = failed(&mut sel, &req1, t, FailureKind::Timeout);
        let next = measures(&actions);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].candidate, 1);
        assert!(applies(&actions).is_empty());
    }

    #[test]
    fn all_offline_enters_holdover_and_keeps_history_truthful() {
        let (mut sel, first) = setup(&["home", "a", "b"], 7);
        let mut req = only_active(&first);
        // Never synchronized: no last-success or age may be invented.
        let f1 = failed(&mut sel, &req, 0.0, FailureKind::Authentication);
        req = only_active(&f1);
        let f2 = failed(&mut sel, &req, 0.0, FailureKind::Authentication);
        req = only_active(&f2);
        let last = failed(&mut sel, &req, 0.0, FailureKind::Authentication);
        assert!(has_holdover(&last));
        assert!(applies(&last).is_empty());
        assert!(measures(&last).is_empty());
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Holdover);
        assert_eq!(snap.active, None);
        assert_eq!(snap.last_success, None);
        assert_eq!(snap.last_success_id, None);
        assert_eq!(snap.switch_reason, Some(SwitchReason::AllUnavailable));
        let retry = snap.next_check.unwrap();
        assert!(retry > 0.0);
        assert!(retry <= 0.0 + BACKOFF_CAP_SECS);

        // A new search pass starts at the favorite after the holdover delay.
        let before = tick(&mut sel, retry - 0.01);
        assert!(measures(&before).is_empty());
        let actions = tick(&mut sel, retry);
        let req = only_active(&actions);
        assert_eq!(req.candidate, 0);
        assert_eq!(sel.snapshot().state, State::Searching);
        assert_eq!(sel.snapshot().favorite_id.as_deref(), Some("home"));
    }

    #[test]
    fn intermittent_lan_stays_on_favorite_across_single_timeout() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let applied = valid(&mut sel, &req0, 0.0);
        assert_eq!(applies(&applied).len(), 1);
        let req1 = only_active(&tick(&mut sel, 64.0));
        let fail = failed(&mut sel, &req1, 64.0, FailureKind::Timeout);
        assert!(has_holdover(&fail));
        // Candidate 1 is never tried for a single timeout on the favorite.
        assert!(measures(&fail).is_empty());
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Holdover);
        assert_eq!(snap.active, None);
        assert_eq!(snap.last_success_id.as_deref(), Some("home"));
        let retry_at = snap.next_check.unwrap();
        assert!(retry_at > 64.0 && retry_at < 64.0 + 5.0);
        let req2 = only_active(&tick(&mut sel, retry_at));
        assert_eq!(req2.candidate, 0);
        let recovered = valid(&mut sel, &req2, retry_at);
        assert_eq!(applies(&recovered).len(), 1);
        assert_eq!(applies(&recovered)[0].1, 0);
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Synchronized);
        assert_eq!(snap.active_id.as_deref(), Some("home"));
        assert_eq!(snap.favorite_id.as_deref(), Some("home"));
    }

    #[test]
    fn returns_to_higher_priority_only_after_two_valid_probe_cycles() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let switched = failed(&mut sel, &req0, 0.0, FailureKind::Authentication);
        let req1 = only_active(&switched);
        let fallback = valid(&mut sel, &req1, 0.0);
        assert_eq!(applies(&fallback).len(), 1);
        assert_eq!(applies(&fallback)[0].1, 1);
        let probes = measures(&fallback);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].purpose, Purpose::Probe);
        assert_eq!(probes[0].candidate, 0);
        let probe = probes[0].clone();
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Fallback);
        assert_eq!(snap.active_id.as_deref(), Some("travel-a"));

        // First valid probe cycle: no Apply, no switch yet.
        let p1 = valid(&mut sel, &probe, 1.0);
        assert!(applies(&p1).is_empty());
        assert!(measures(&p1).is_empty());
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Fallback);
        assert_eq!(snap.active_id.as_deref(), Some("travel-a"));
        assert_eq!(snap.last_success_id.as_deref(), Some("travel-a"));
        let next_probe = snap.next_probe.unwrap();
        assert!(next_probe > 1.0);
        assert!(next_probe <= 1.0 + 64.0 * 1.2 + 1e-9);

        let probe2 = only_probe(&tick(&mut sel, next_probe));
        assert_eq!(probe2.candidate, 0);
        // Second valid probe: recovery switch, but the probe itself is NEVER
        // emitted as Apply. A fresh active measurement is requested first.
        let recovery = valid(&mut sel, &probe2, next_probe);
        assert!(applies(&recovery).is_empty(), "probe must never apply");
        let active = measures(&recovery);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].purpose, Purpose::Active);
        assert_eq!(active[0].candidate, 0);
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Searching);
        assert_eq!(snap.active, None);
        assert_eq!(snap.last_success_id.as_deref(), Some("travel-a"));
        assert_eq!(snap.switch_reason, Some(SwitchReason::Recovery));

        // Only the fresh active cycle is allowed to apply.
        let applied = valid(&mut sel, &active[0], next_probe + 1.0);
        assert_eq!(applies(&applied).len(), 1);
        assert_eq!(applies(&applied)[0].1, 0);
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Synchronized);
        assert_eq!(snap.active_id.as_deref(), Some("home"));
        assert_eq!(snap.last_success_id.as_deref(), Some("home"));
    }

    fn only_probe(actions: &[Action]) -> MeasureRequest {
        let all: Vec<_> = measures(actions)
            .into_iter()
            .filter(|m| m.purpose == Purpose::Probe)
            .collect();
        assert_eq!(all.len(), 1, "expected one probe, got {all:?}");
        all[0].clone()
    }

    #[test]
    fn probe_failure_resets_recovery_streak_and_backs_off() {
        let (mut sel, first) = setup(&["home", "travel-a"], 9);
        let req0 = only_active(&first);
        let switched = failed(&mut sel, &req0, 0.0, FailureKind::Authentication);
        let req1 = only_active(&switched);
        let fallback = valid(&mut sel, &req1, 0.0);
        let probe0 = only_probe(&fallback);
        // One valid probe cycle.
        let p1 = valid(&mut sel, &probe0, 1.0);
        assert!(applies(&p1).is_empty());
        let t1 = sel.snapshot().next_probe.unwrap();
        let probe1 = only_probe(&tick(&mut sel, t1));
        // Failure resets the streak; no Apply, still fallback.
        let failure = failed(&mut sel, &probe1, t1, FailureKind::Timeout);
        assert!(applies(&failure).is_empty());
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Fallback);
        assert_eq!(snap.active_id.as_deref(), Some("travel-a"));
        let next = snap.next_probe.unwrap();
        assert!(next > t1);
        let probe2 = only_probe(&tick(&mut sel, next));
        let p2 = valid(&mut sel, &probe2, next);
        assert!(applies(&p2).is_empty());
        assert!(measures(&p2).is_empty());
        assert_eq!(sel.snapshot().state, State::Fallback);
        let next2 = sel.snapshot().next_probe.unwrap();
        let probe3 = only_probe(&tick(&mut sel, next2));
        let recovery = valid(&mut sel, &probe3, next2);
        assert!(applies(&recovery).is_empty());
        assert_eq!(measures(&recovery)[0].purpose, Purpose::Active);
    }

    #[test]
    fn late_and_out_of_order_results_are_discarded_after_switch() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let switched = failed(&mut sel, &req0, 0.0, FailureKind::Authentication);
        let req1 = only_active(&switched);
        // Late reply for the old favorite arrives after the switch.
        let late = result(
            &mut sel,
            &req0,
            0.1,
            MeasurementOutcome::Valid,
        );
        assert!(late.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::UnknownRequest,
                ..
            }
        )));
        assert!(applies(&late).is_empty());
        assert_eq!(sel.snapshot().state, State::Searching);

        // Same request id but wrong candidate identity is rejected and does
        // not consume the pending request.
        let mismatch = sel.handle(Event::Result {
            now: 0.2,
            request_id: req1.request_id,
            generation: req1.generation,
            candidate: 0,
            candidate_id: "home".into(),
            outcome: MeasurementOutcome::Valid,
        });
        assert!(mismatch.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::CandidateMismatch,
                ..
            }
        )));
        assert!(applies(&mismatch).is_empty());

        let ok = valid(&mut sel, &req1, 0.3);
        assert_eq!(applies(&ok).len(), 1);
        assert_eq!(applies(&ok)[0].1, 1);

        // Duplicate/out-of-order result for the completed request has no effect.
        let duplicate = valid(&mut sel, &req1, 0.4);
        assert!(duplicate.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::UnknownRequest,
                ..
            }
        )));
        assert!(applies(&duplicate).is_empty());
        assert_eq!(sel.snapshot().active_id.as_deref(), Some("travel-a"));
    }

    #[test]
    fn late_probe_result_after_active_switch_is_discarded() {
        let (mut sel, first) = setup(&["home", "travel-a", "travel-b"], 42);
        let req0 = only_active(&first);
        let switched = failed(&mut sel, &req0, 0.0, FailureKind::Authentication);
        let req1 = only_active(&switched);
        // Candidate 1 becomes active fallback; favorite probe starts.
        let fallback = valid(&mut sel, &req1, 0.0);
        let probe = only_probe(&fallback);
        // Active candidate 1 then times out twice; we fail over to candidate 2
        // while the old favorite probe is still in flight.
        let req2 = only_active(&tick(&mut sel, 64.0));
        assert_eq!(req2.candidate, 1);
        let active_fail = failed(&mut sel, &req2, 64.0, FailureKind::Timeout);
        assert!(has_holdover(&active_fail));
        let retry_at = sel.snapshot().next_check.unwrap();
        let req3 = only_active(&tick(&mut sel, retry_at));
        assert_eq!(req3.candidate, 1);
        let active_fail2 = failed(&mut sel, &req3, retry_at, FailureKind::Timeout);
        let req4 = only_active(&active_fail2);
        assert_eq!(req4.candidate, 2);
        let fallback2 = valid(&mut sel, &req4, retry_at);
        assert_eq!(applies(&fallback2).len(), 1);
        assert_eq!(applies(&fallback2)[0].1, 2);

        // The old probe result carries an old request id and has no effect.
        let stale_probe = result(&mut sel, &probe, retry_at + 1.0, MeasurementOutcome::Valid);
        assert!(stale_probe.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::UnknownRequest,
                ..
            }
        )));
        assert!(applies(&stale_probe).is_empty());
        assert_eq!(sel.snapshot().active_id.as_deref(), Some("travel-b"));
    }

    #[test]
    fn changing_fallback_cancels_queued_probe_and_resets_recovery_evidence() {
        let (mut sel, first) = setup(&["home", "a", "b"], 42);
        let next = failed(&mut sel, &only_active(&first), 0.0, FailureKind::Authentication);
        let fallback = valid(&mut sel, &only_active(&next), 0.0);
        valid(&mut sel, &only_probe(&fallback), 1.0);

        // Both requests are issued together, but the active request fails
        // before the driver can launch the second probe.
        let both = measures(&tick(&mut sel, 80.0));
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].purpose, Purpose::Active);
        assert_eq!(both[1].purpose, Purpose::Probe);
        assert!(sel.is_pending(&both[1]));
        let switch = failed(&mut sel, &both[0], 81.0, FailureKind::Authentication);
        assert!(!sel.is_pending(&both[1]));
        let fallback = valid(&mut sel, &only_active(&switch), 82.0);
        let probe = only_probe(&fallback);
        assert_eq!(probe.id, "home");
        valid(&mut sel, &probe, 83.0);
        assert_eq!(sel.snapshot().active_id.as_deref(), Some("b"));
    }

    #[test]
    fn stale_generation_results_are_discarded_and_reconfigure_preserves_priority() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let reconf = sel.handle(Event::Reconfigure {
            now: 5.0,
            generation: 2,
            candidates: vec!["travel-b".into(), "home".into(), "travel-a".into()],
        });
        let req1 = only_active(&reconf);
        assert_eq!(req1.generation, 2);
        assert_eq!(req1.id, "travel-b");
        assert_eq!(sel.snapshot().favorite_id.as_deref(), Some("travel-b"));
        assert_eq!(sel.snapshot().switch_reason, Some(SwitchReason::Reconfigured));

        let stale = result(&mut sel, &req0, 6.0, MeasurementOutcome::Valid);
        assert!(stale.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::StaleGeneration,
                ..
            }
        )));
        assert!(applies(&stale).is_empty());
        assert!(sel.snapshot().active_id.is_none());

        let applied = valid(&mut sel, &req1, 6.0);
        assert_eq!(applies(&applied).len(), 1);
        assert_eq!(applies(&applied)[0].2, "travel-b");
        assert_eq!(sel.snapshot().state, State::Synchronized);

        // Network change increments generation, invalidates in-flight results
        // and starts again at the favorite without changing favorite identity.
        let req2 = only_active(&tick(&mut sel, 70.0));
        let net = sel.handle(Event::NetworkChanged {
            now: 71.0,
            generation: 3,
        });
        let req3 = only_active(&net);
        assert_eq!(req3.generation, 3);
        assert_eq!(sel.snapshot().switch_reason, Some(SwitchReason::NetworkChanged));
        assert_eq!(sel.snapshot().favorite_id.as_deref(), Some("travel-b"));
        let stale_net = result(&mut sel, &req2, 72.0, MeasurementOutcome::Valid);
        assert!(stale_net.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::StaleGeneration,
                ..
            }
        )));
        assert!(applies(&stale_net).is_empty());
        let ok = valid(&mut sel, &req3, 72.0);
        assert_eq!(applies(&ok).len(), 1);
    }

    #[test]
    fn stop_during_backoff_is_responsive_and_final() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let f = failed(&mut sel, &req0, 10.0, FailureKind::Timeout);
        assert!(has_holdover(&f));
        let retry_at = sel.snapshot().next_check.unwrap();
        let stop = sel.handle(Event::Stop { now: 11.0 });
        assert_eq!(stop, vec![Action::Stop]);
        let snap = sel.snapshot();
        assert!(snap.stopped);
        assert_eq!(sel.next_deadline(), None);
        assert!(tick(&mut sel, retry_at + 100.0).is_empty());
        let late = result(&mut sel, &req0, 12.0, MeasurementOutcome::Valid);
        assert!(late.iter().any(|a| matches!(
            a,
            Action::Discard {
                reason: DiscardReason::Stopped,
                ..
            }
        )));
        assert!(applies(&late).is_empty());
    }

    #[test]
    fn rate_limit_respects_cooldown_and_switches_immediately() {
        let (mut sel, first) = setup(&["home", "travel-a"], 42);
        let req0 = only_active(&first);
        let limited = failed(&mut sel, &req0, 0.0, FailureKind::RateLimited);
        assert!(has_holdover(&limited));
        assert!(applies(&limited).is_empty());
        let next = only_active(&limited);
        assert_eq!(next.candidate, 1);
        assert_eq!(sel.snapshot().switch_reason, Some(SwitchReason::FailoverRateLimited));
        let cooldown = sel.candidates[0].rate_limit_until;
        assert!(cooldown >= 128.0 && cooldown <= 1.2 * 128.0 + 1e-9);

        // Fallback active; favorite is rate-limited, so no probe is due.
        let fallback = valid(&mut sel, &next, 1.0);
        assert_eq!(applies(&fallback).len(), 1);
        assert!(measures(&fallback).is_empty());
        assert_eq!(sel.snapshot().next_probe, Some(cooldown));
        let before = tick(&mut sel, cooldown - 0.1);
        assert!(!measures(&before)
            .iter()
            .any(|m| m.purpose == Purpose::Probe));
        let probe = only_probe(&tick(&mut sel, cooldown));
        assert_eq!(probe.candidate, 0);
        assert_eq!(probe.purpose, Purpose::Probe);

        // Another RATE reply doubles the cooldown, bounded by the cap.
        let p_fail = failed(&mut sel, &probe, cooldown, FailureKind::RateLimited);
        assert!(applies(&p_fail).is_empty());
        let next_probe = sel.snapshot().next_probe.unwrap();
        let second_cooldown = sel.candidates[0].rate_limit_until;
        assert!(second_cooldown > cooldown);
        assert!(second_cooldown - cooldown <= BACKOFF_CAP_SECS);
        assert!(next_probe >= second_cooldown);
    }

    #[test]
    fn rate_cooldown_never_jitters_below_two_polls_for_active_or_probe() {
        for seed in 0..16 {
            let (mut sel, first) = setup(&["home", "fallback"], seed);
            let next = failed(&mut sel, &only_active(&first), 0.0, FailureKind::RateLimited);
            valid(&mut sel, &only_active(&next), 1.0);
            assert!(sel.snapshot().next_probe.unwrap() >= 128.0);

            let (mut sel, first) = setup(&["home", "fallback"], seed);
            let next = failed(&mut sel, &only_active(&first), 0.0, FailureKind::Authentication);
            let fallback = valid(&mut sel, &only_active(&next), 1.0);
            failed(&mut sel, &only_probe(&fallback), 2.0, FailureKind::RateLimited);
            assert!(sel.snapshot().next_probe.unwrap() >= 130.0);
        }
    }

    #[test]
    fn backoff_and_jitter_are_bounded_and_deterministic() {
        // Direct helper bounds for every exponent, including the hard cap.
        for exp in 0..20u32 {
            let base = 64.0;
            let expected = (base * 2f64.powi(exp.min(30) as i32)).min(BACKOFF_CAP_SECS);
            let mut a = setup(&["home"], 123).0;
            let mut b = setup(&["home"], 123).0;
            let da = a.jittered_backoff(base, exp);
            let db = b.jittered_backoff(base, exp);
            assert_eq!(da, db, "same seed must give identical jitter");
            assert!(da <= BACKOFF_CAP_SECS + 1e-9, "cap exceeded: {da}");
            assert!(
                da >= 0.8 * expected - 1e-9,
                "exp {exp}: {da} below lower bound for {expected}"
            );
            if expected < BACKOFF_CAP_SECS {
                assert!(
                    da <= 1.2 * expected + 1e-9,
                    "exp {exp}: {da} above upper bound for {expected}"
                );
            }
        }

        // Different seeds produce different jitter values (no fixed constant).
        let mut values = Vec::new();
        for seed in 0..8u64 {
            let mut s = setup(&["home"], seed).0;
            values.push(s.jittered_backoff(64.0, 0));
        }
        assert!(values.windows(2).any(|w| (w[0] - w[1]).abs() > 1e-9));
        for v in values {
            assert!(v >= 0.8 * 64.0 - 1e-9 && v <= 1.2 * 64.0 + 1e-9);
        }

        // Event-level determinism: same seed and sequence, same deadlines and
        // actions; holdover backoff grows and stays capped.
        fn holdover_delays(seed: u64) -> (Vec<f64>, Vec<Vec<Action>>) {
            let (mut sel, first) = setup(&["home", "travel-a"], seed);
            let mut now = 0.0;
            let mut req = only_active(&first);
            let mut delays = Vec::new();
            let mut actions_log = Vec::new();
            for _ in 0..12 {
                let a = failed(&mut sel, &req, now, FailureKind::Authentication);
                let req1 = only_active(&a);
                let b = failed(&mut sel, &req1, now, FailureKind::Authentication);
                actions_log.push(b.clone());
                let next = sel.snapshot().next_check.unwrap();
                delays.push(next - now);
                now = next;
                req = only_active(&tick(&mut sel, now));
            }
            (delays, actions_log)
        }
        let (da, la) = holdover_delays(77);
        let (db, lb) = holdover_delays(77);
        assert_eq!(da, db);
        assert_eq!(la, lb);
        for (i, d) in da.iter().enumerate() {
            assert!(*d <= BACKOFF_CAP_SECS + 1e-9, "delay {d} > cap");
            let expected = (64.0 * 2f64.powi(i as i32)).min(BACKOFF_CAP_SECS);
            if i < 4 {
                assert!(
                    *d >= 0.8 * expected - 1e-9 && *d <= 1.2 * expected + 1e-9,
                    "round {i}: {d} vs {expected}"
                );
            }
        }
        assert!(da[1] > da[0]);
        let (dc, _) = holdover_delays(78);
        assert!(da.iter().zip(&dc).any(|(a, c)| (a - c).abs() > 1e-9));
    }

    #[test]
    fn legacy_single_source_has_no_failover_or_special_retry() {
        let (mut sel, first) = setup(&["only"], 42);
        let req0 = only_active(&first);
        assert_eq!(req0.candidate, 0);
        let fail = failed(&mut sel, &req0, 10.0, FailureKind::Timeout);
        assert!(has_holdover(&fail));
        assert!(measures(&fail).is_empty());
        let snap = sel.snapshot();
        assert_eq!(snap.state, State::Holdover);
        assert_eq!(snap.next_check, Some(10.0 + 64.0), "normal poll interval");
        assert_eq!(snap.active, None);
        assert_eq!(snap.last_success, None);
        assert_eq!(snap.favorite_id.as_deref(), Some("only"));
        assert!(tick(&mut sel, 10.0 + 63.0).is_empty());
        let retry = only_active(&tick(&mut sel, 10.0 + 64.0));
        assert_eq!(retry.candidate, 0);

        // Auth/rate errors in legacy mode also just retry at the poll rate.
        let auth_at = 74.0;
        let auth = failed(&mut sel, &retry, auth_at, FailureKind::Authentication);
        assert!(has_holdover(&auth));
        assert!(measures(&auth).is_empty());
        assert_eq!(sel.snapshot().next_check, Some(auth_at + 64.0));
        let req = only_active(&tick(&mut sel, auth_at + 64.0));
        let rate_at = auth_at + 64.0;
        let rate = failed(&mut sel, &req, rate_at, FailureKind::RateLimited);
        assert!(measures(&rate).is_empty());
        assert_eq!(sel.snapshot().next_check, Some(rate_at + 64.0));

        let req2 = only_active(&tick(&mut sel, rate_at + 64.0));
        let ok = valid(&mut sel, &req2, rate_at + 64.0);
        assert_eq!(applies(&ok).len(), 1);
        assert_eq!(sel.snapshot().state, State::Synchronized);
        assert_eq!(sel.snapshot().active_id.as_deref(), Some("only"));
    }

    #[test]
    fn invalid_candidates_enter_error_state() {
        let (sel, actions) = setup(&[], 1);
        assert!(actions.is_empty());
        assert_eq!(sel.snapshot().state, State::Error);
        assert!(sel.snapshot().error.is_some());
        assert_eq!(sel.next_deadline(), None);

        let (mut sel, _) = setup(&["a"], 1);
        let out = sel.handle(Event::Reconfigure {
            now: 1.0,
            generation: 2,
            candidates: vec!["a".into(), "A".into()],
        });
        assert!(out.is_empty());
        assert_eq!(sel.snapshot().state, State::Error);
        assert!(sel.snapshot().error.as_deref().unwrap().contains("duplicate"));
    }
}
