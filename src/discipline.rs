use std::collections::VecDeque;

pub const STEP_THRESHOLD: f64 = 0.128;
/// Consecutive consistent measurements of the same source required before a
/// correction larger than [`STEP_THRESHOLD`] is applied as a step.
pub const STEP_CONFIRM_COUNT: usize = 3;
/// Largest spread allowed between pending large-offset measurements, in
/// seconds. Larger differences restart the confirmation streak.
pub const STEP_CONSISTENCY: f64 = 0.064;
/// Largest offset (seconds) the discipline will step automatically. Beyond
/// this the clock is considered grossly wrong and needs manual correction;
/// jumping by more than an hour risks breaking running applications and
/// timers, and no automatic step is attempted.
pub const MAX_AUTO_STEP: f64 = 3600.0;
/// Largest rate correction ever applied - 500 ppm
pub const MAX_RATE: f64 = 500e-6;
/// Points kept for measuring frequency (~17 min at 64 s polls)
pub const WINDOW: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    /// Jump the clock by this many seconds, then apply [`Discipline::rate`]
    Step(f64),
    /// Apply [`Discipline::rate`]
    Slew,
    /// A large correction is waiting for consistent confirmation; it was not
    /// applied as a phase correction. `confirmations` counts consecutive
    /// consistent measurements so far.
    Pending { offset: f64, confirmations: usize },
    /// The offset exceeds [`MAX_AUTO_STEP`]; automatic stepping is refused and
    /// the clock needs manual correction. No phase correction was applied.
    ManualNeeded { offset: f64 },
}

pub struct Discipline {
    /// Loop time constant in seconds
    tau: f64,
    /// Estimated rate correction that cancels the clock's own error
    freq: Option<f64>,
    /// Recent points, oldest first
    history: VecDeque<Point>,
    /// Rate currently applied to the clock
    rate: f64,
    /// First offset of a pending large-correction confirmation streak
    pending: Option<Pending>,
}

struct Pending {
    first_offset: f64,
    count: usize,
}

/// From `t` on, `rate` was applied. `offset` is `None` for holdovers.
struct Point {
    t: f64,
    offset: Option<f64>,
    rate: f64,
}

impl Discipline {
    pub fn new(poll_secs: f64) -> Self {
        Self {
            tau: 4.0 * poll_secs,
            freq: None,
            history: VecDeque::new(),
            rate: 0.0,
            pending: None,
        }
    }

    /// Frequency correction once calibrated (54e-6 = 54 ppm faster)
    pub fn freq(&self) -> Option<f64> {
        self.freq
    }

    /// Keep oscillator calibration, but never infer drift from two different
    /// servers' offsets. Stop correcting the old phase while reconnecting.
    pub(crate) fn change_source(&mut self) -> f64 {
        self.clear_history()
    }

    /// Drop path/phase history across a suspend/resume or network-change
    /// interruption while keeping the calibrated oscillator frequency. A
    /// measurement interval spanning the interruption must not be read as
    /// drift, so the rate becomes frequency-only until new samples arrive.
    pub(crate) fn clear_history(&mut self) -> f64 {
        self.history.clear();
        self.pending = None;
        self.rate = self.freq.unwrap_or(0.0);
        self.rate
    }

    /// Rate correction to apply until the next update
    pub fn rate(&self) -> f64 {
        self.rate
    }

    pub fn update(&mut self, t: f64, offset: f64) -> Action {
        if offset.abs() > MAX_AUTO_STEP {
            // A manual clock adjustment can change the next offset abruptly.
            // Keep calibration, but never measure drift across that jump.
            self.clear_history();
            return Action::ManualNeeded { offset };
        }

        if offset.abs() > STEP_THRESHOLD {
            let (first_offset, confirmations) = match self.pending.as_ref() {
                Some(p) if (offset - p.first_offset).abs() <= STEP_CONSISTENCY => {
                    (p.first_offset, p.count + 1)
                }
                _ => (offset, 1),
            };
            self.pending = Some(Pending {
                first_offset,
                count: confirmations,
            });
            if confirmations >= STEP_CONFIRM_COUNT {
                self.pending = None;
                self.freq = None;
                self.history.clear();
                self.rate = 0.0;
                // Right after the step the offset is ~0
                self.push(t, Some(0.0));
                return Action::Step(offset);
            }
            // Do not apply a pending large correction as phase: keep the
            // calibrated frequency only and record the rate change without
            // adding the bogus offset to the frequency history.
            self.rate = self.freq.unwrap_or(0.0);
            self.push(t, None);
            return Action::Pending {
                offset,
                confirmations,
            };
        }

        // Any small measurement breaks a pending large-correction streak.
        self.pending = None;
        if let Some(freq) = self.measure_freq(t, offset) {
            self.freq = Some(freq.clamp(-MAX_RATE, MAX_RATE));
        }
        let freq = self.freq.unwrap_or(0.0);
        self.rate = (freq + offset / self.tau).clamp(-MAX_RATE, MAX_RATE);
        self.push(t, Some(offset));
        Action::Slew
    }

    /// No measurement this poll: stop slewing and only correct the frequency
    pub fn holdover(&mut self, t: f64) -> f64 {
        self.pending = None;
        self.rate = self.freq.unwrap_or(0.0);
        self.push(t, None);
        self.rate
    }

    /// Offset θ changes at `-(e + rate)`, so between the oldest point and now
    /// `θ_now - θ_0 = -e·Δt - Σ rate·dt`, and the needed correction is `-e`.
    fn measure_freq(&self, t: f64, offset: f64) -> Option<f64> {
        let first = self.history.front()?;
        let first_offset = first.offset?;
        if t <= first.t {
            return None;
        }
        let ends = self.history.iter().skip(1).map(|p| p.t).chain([t]);
        let corrected: f64 = self
            .history
            .iter()
            .zip(ends)
            .map(|(p, end)| p.rate * (end - p.t))
            .sum();
        Some((offset - first_offset + corrected) / (t - first.t))
    }

    fn push(&mut self, t: f64, offset: Option<f64>) {
        self.history.push_back(Point {
            t,
            offset,
            rate: self.rate,
        });
        while self.history.len() > WINDOW
            || self.history.front().is_some_and(|p| p.offset.is_none())
        {
            self.history.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLL: f64 = 64.0;

    /// Simulates a clock with frequency error `e` starting `x0` s behind the server - returns the discipline and the true offset after each poll
    fn simulate(
        e: f64,
        x0: f64,
        polls: usize,
        noise: impl Fn(usize) -> f64,
    ) -> (Discipline, Vec<f64>) {
        let mut d = Discipline::new(POLL);
        let mut x = x0;
        let mut history = Vec::new();
        for k in 0..polls {
            if let Action::Step(o) = d.update(k as f64 * POLL, x + noise(k)) {
                x -= o;
            }
            x -= (e + d.rate()) * POLL;
            history.push(x);
        }
        (d, history)
    }

    #[test]
    fn steps_then_learns_drift() {
        // This machine: ~54 ppm fast, 0.85 s ahead
        let (d, history) = simulate(54e-6, -0.85, 80, |_| 0.0);
        let freq = d.freq().unwrap();
        assert!((freq + 54e-6).abs() < 0.2e-6, "freq {freq}");
        assert!(history.last().unwrap().abs() < 5e-6, "{history:?}");
    }

    #[test]
    fn small_offset_is_slewed_not_stepped() {
        let mut d = Discipline::new(POLL);
        assert_eq!(d.update(0.0, 0.010), Action::Slew);
        assert_eq!(d.rate(), 0.010 / (4.0 * POLL));
    }

    #[test]
    fn source_change_keeps_frequency_without_learning_path_bias() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let calibrated = d.freq().unwrap();
        assert_eq!(d.change_source(), calibrated);

        // The new path adds 20 ms, not a change in oscillator frequency.
        let bias = 0.020;
        assert_eq!(d.update(2.0 * POLL, bias), Action::Slew);
        assert_eq!(d.freq(), Some(calibrated));
        assert_eq!(d.rate(), calibrated + bias / (4.0 * POLL));

        // Two samples from the new source can measure drift again.
        let next = bias + (calibrated - d.rate() + 1e-6) * POLL;
        d.update(3.0 * POLL, next);
        assert!((d.freq().unwrap() - calibrated - 1e-6).abs() < 1e-12);
    }

    #[test]
    fn interruption_keeps_frequency_clears_history_and_relearns_only_after() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let calibrated = d.freq().unwrap();
        assert_ne!(d.rate(), calibrated, "phase correction is active");

        // Suspend/resume or path change: frequency kept, phase/history dropped.
        assert_eq!(d.clear_history(), calibrated);
        assert_eq!(d.freq(), Some(calibrated));
        assert_eq!(d.rate(), calibrated);
        assert!(d.history.is_empty());

        // The first post-interruption sample (even after a long gap and with a
        // new path bias) is slewed without treating the gap as drift.
        let bias = 0.040;
        assert_eq!(d.update(10_000.0, bias), Action::Slew);
        assert_eq!(d.freq(), Some(calibrated));
        assert_eq!(d.rate(), calibrated + bias / (4.0 * POLL));

        // Only the interval between post-interruption samples measures drift.
        let next = bias + (calibrated - d.rate() + 2e-6) * POLL;
        d.update(10_000.0 + POLL, next);
        assert!((d.freq().unwrap() - calibrated - 2e-6).abs() < 1e-12);
    }

    #[test]
    fn converges_with_noisy_measurements() {
        // ±0.5 ms of measurement noise, pseudo-random
        let noise = |k: usize| ((k * 7919 % 1000) as f64 / 1000.0 - 0.5) * 1e-3;
        let (d, history) = simulate(54e-6, 0.05, 200, noise);
        let freq = d.freq().unwrap();
        assert!((freq + 54e-6).abs() < 2e-6, "freq {freq}");
        let worst = history[150..].iter().fold(0f64, |m, x| m.max(x.abs()));
        assert!(worst < 0.5e-3, "worst {worst}");
    }

    #[test]
    fn step_after_calibration_recalibrates() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let freq = d.freq().unwrap();
        assert_eq!(
            d.update(2.0 * POLL, -0.2),
            Action::Pending { offset: -0.2, confirmations: 1 }
        );
        assert_eq!(d.freq(), Some(freq), "pending preserves frequency");
        assert_eq!(d.rate(), freq, "pending applies frequency only");
        assert_eq!(
            d.update(3.0 * POLL, -0.2),
            Action::Pending { offset: -0.2, confirmations: 2 }
        );
        assert_eq!(d.update(4.0 * POLL, -0.2), Action::Step(-0.2));
        assert_eq!((d.freq(), d.rate()), (None, 0.0));
    }

    #[test]
    fn single_outlier_does_not_step_or_damage_rate() {
        let e = 54e-6;
        let mut d = Discipline::new(POLL);
        let mut x = 0.003;
        for k in 0..30 {
            let t = k as f64 * POLL;
            assert_eq!(d.update(t, x), Action::Slew);
            x -= (e + d.rate()) * POLL;
        }
        let freq = d.freq().unwrap();
        assert!((freq + e).abs() < 1e-6, "freq {freq}");
        let rate_before = d.rate();
        assert!(rate_before != freq, "phase correction is active");

        let t = 30.0 * POLL;
        assert_eq!(
            d.update(t, x + 0.500),
            Action::Pending { offset: x + 0.500, confirmations: 1 }
        );
        assert_eq!(d.freq(), Some(freq), "frequency not damaged");
        assert_eq!(d.rate(), freq, "outlier is not applied as phase");
        x -= (e + d.rate()) * POLL;

        // Normal measurements clear the pending state and preserve frequency.
        for k in 31..50 {
            let t = k as f64 * POLL;
            assert_eq!(d.update(t, x), Action::Slew);
            x -= (e + d.rate()) * POLL;
        }
        let freq_after = d.freq().unwrap();
        assert!(
            (freq_after + e).abs() < 2e-6,
            "outlier damaged frequency: {freq_after}"
        );
    }

    #[test]
    fn inconsistent_large_offsets_never_step_and_small_clears_pending() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let freq = d.freq().unwrap();
        assert_eq!(
            d.update(2.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
        assert_eq!(
            d.update(3.0 * POLL, -0.300),
            Action::Pending { offset: -0.300, confirmations: 1 }
        );
        assert_eq!(
            d.update(4.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
        assert_eq!(d.freq(), Some(freq));
        assert_eq!(d.update(5.0 * POLL, -0.003), Action::Slew);
        // Pending was cleared: a fresh large offset starts a new streak.
        assert_eq!(
            d.update(6.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
    }

    #[test]
    fn large_negative_offset_stepped_backward_after_confirmation() {
        let mut d = Discipline::new(POLL);
        assert_eq!(
            d.update(0.0, -0.300),
            Action::Pending { offset: -0.300, confirmations: 1 }
        );
        assert_eq!(
            d.update(POLL, -0.300),
            Action::Pending { offset: -0.300, confirmations: 2 }
        );
        assert_eq!(d.update(2.0 * POLL, -0.300), Action::Step(-0.300));
    }

    #[test]
    fn grossly_wrong_clock_requires_manual_correction() {
        let mut d = Discipline::new(POLL);
        for k in 0..5 {
            assert_eq!(
                d.update(k as f64 * POLL, 7200.0),
                Action::ManualNeeded { offset: 7200.0 }
            );
        }
        assert_eq!((d.freq(), d.rate()), (None, 0.0));
    }

    #[test]
    fn manual_adjustment_does_not_turn_the_clock_jump_into_drift() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let freq = d.freq().unwrap();

        assert_eq!(
            d.update(2.0 * POLL, -7200.0),
            Action::ManualNeeded { offset: -7200.0 }
        );
        assert_eq!(d.rate(), freq);

        // The user set the clock within 80 ms of the server.
        assert_eq!(d.update(3.0 * POLL, 0.080), Action::Slew);
        assert_eq!(d.freq(), Some(freq));
        assert_eq!(d.rate(), freq + 0.080 / (4.0 * POLL));
    }

    #[test]
    fn post_source_change_large_preserves_frequency_until_confirmed() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let freq = d.freq().unwrap();
        assert_eq!(d.change_source(), freq);

        assert_eq!(
            d.update(2.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
        assert_eq!(
            d.update(3.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 2 }
        );
        assert_eq!(d.freq(), Some(freq), "no drift inferred across source");
        assert_eq!(d.rate(), freq);

        assert_eq!(d.update(4.0 * POLL, 0.300), Action::Step(0.300));
        assert_eq!((d.freq(), d.rate()), (None, 0.0));
    }

    #[test]
    fn holdover_and_interruption_break_pending_streak() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        let freq = d.freq().unwrap();
        assert_eq!(
            d.update(2.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
        assert_eq!(d.holdover(3.0 * POLL), freq);
        assert_eq!(
            d.update(4.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
        d.clear_history();
        assert_eq!(
            d.update(5.0 * POLL, 0.300),
            Action::Pending { offset: 0.300, confirmations: 1 }
        );
    }

    #[test]
    fn rate_is_clamped() {
        // -100 ms in one poll is -1560 ppm
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.1);
        assert_eq!(d.freq(), Some(-MAX_RATE));
        assert_eq!(d.rate(), -MAX_RATE);
    }

    #[test]
    fn holdover_drops_phase_correction() {
        let mut d = Discipline::new(POLL);
        d.update(0.0, 0.0);
        d.update(POLL, -0.003);
        assert_ne!(d.rate(), d.freq().unwrap());
        assert_eq!(d.holdover(2.0 * POLL), d.freq().unwrap());
    }

    #[test]
    fn large_offset_does_not_overshoot() {
        // The service's first real run: 127.9 ms ahead, just under the step threshold
        let (d, history) = simulate(55e-6, -0.127937, 30, |_| 0.0);
        let overshoot = history.iter().fold(f64::MIN, |m, &x| m.max(x));
        assert!(overshoot < 0.0, "overshoot {overshoot}");
        assert!((d.freq().unwrap() + 55e-6).abs() < 1e-9);
        assert!(history.last().unwrap().abs() < 1e-3, "{history:?}");
    }

    #[test]
    fn holdover_is_accounted_for() {
        // A missed poll at a different rate mustn't bias the next frequency measurement
        let e = 40e-6;
        let mut d = Discipline::new(POLL);
        let mut x = 0.01;
        for k in 0..6 {
            let t = k as f64 * POLL;
            if k == 3 {
                d.holdover(t);
            } else {
                d.update(t, x);
            }
            x -= (e + d.rate()) * POLL;
        }
        assert!((d.freq().unwrap() + e).abs() < 1e-9, "{:?}", d.freq());
    }

    // ---- Deterministic synthetic traces ----

    #[derive(Clone, Copy)]
    enum Kind {
        Poll { outlier: f64 },
        Holdover,
        ClearHistory { clock_jump: f64 },
        ChangeSource { path_bias: f64 },
    }

    #[derive(Clone, Copy)]
    struct Event {
        t: f64,
        kind: Kind,
    }

    struct Trace {
        name: &'static str,
        poll: f64,
        err: f64,
        x0: f64,
        events: Vec<Event>,
        eval_from: f64,
        settle_from: f64,
        settle_eps: f64,
    }

    #[derive(Debug)]
    struct Metrics {
        polls: usize,
        median_abs_ms: f64,
        p95_abs_ms: f64,
        max_abs_ms: f64,
        steps: Vec<f64>,
        settling_s: Option<f64>,
        queries_per_hour: f64,
        holdover_drift_ppm: f64,
        final_freq: Option<f64>,
    }

    fn noise(k: usize) -> f64 {
        ((k * 7919 % 1000) as f64 / 1000.0 - 0.5) * 1e-3
    }

    fn polls(range: std::ops::Range<usize>, poll: f64, outlier_at: &[(usize, f64)]) -> Vec<Event> {
        range
            .map(|k| Event {
                t: k as f64 * poll,
                kind: Kind::Poll {
                    outlier: outlier_at
                        .iter()
                        .find(|(at, _)| *at == k)
                        .map(|(_, d)| *d)
                        .unwrap_or(0.0),
                },
            })
            .collect()
    }

    fn run_trace(trace: &Trace) -> Metrics {
        let mut d = Discipline::new(trace.poll);
        let mut x = trace.x0;
        let mut last_t = 0.0;
        let mut bias = 0.0;
        let mut poll_index = 0usize;
        let mut samples: Vec<(f64, f64)> = Vec::new();
        let mut steps = Vec::new();
        let mut holdover_points: Vec<(f64, f64)> = Vec::new();
        for ev in &trace.events {
            // Evolve the true clock with the rate applied from the last event.
            x -= (trace.err + d.rate()) * (ev.t - last_t);
            last_t = ev.t;
            match ev.kind {
                Kind::Poll { outlier } => {
                    let measured = x + bias + noise(poll_index) + outlier;
                    poll_index += 1;
                    if let Action::Step(o) = d.update(ev.t, measured) {
                        x -= o;
                        steps.push(o);
                    }
                    samples.push((ev.t, x));
                }
                Kind::Holdover => {
                    holdover_points.push((ev.t, x));
                    d.holdover(ev.t);
                }
                Kind::ClearHistory { clock_jump } => {
                    x += clock_jump;
                    d.clear_history();
                }
                Kind::ChangeSource { path_bias } => {
                    bias = path_bias;
                    d.change_source();
                }
            }
        }
        let eval: Vec<f64> = samples
            .iter()
            .filter(|(t, _)| *t >= trace.eval_from)
            .map(|(_, x)| x.abs() * 1000.0)
            .collect();
        let mut sorted = eval.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median_abs_ms = if sorted.is_empty() {
            0.0
        } else {
            sorted[sorted.len() / 2]
        };
        let p95_abs_ms = if sorted.is_empty() {
            0.0
        } else {
            sorted[(sorted.len() * 95 / 100).min(sorted.len() - 1)]
        };
        let max_abs_ms = sorted.last().copied().unwrap_or(0.0);
        let window: Vec<(f64, f64)> = samples
            .iter()
            .copied()
            .filter(|(t, _)| *t >= trace.settle_from)
            .collect();
        let settling_s = {
            let last_bad = window
                .iter()
                .rposition(|(_, x)| x.abs() > trace.settle_eps);
            match last_bad {
                None => Some(0.0),
                Some(i) if i + 1 < window.len() => {
                    Some((window[i + 1].0 - trace.settle_from).max(0.0))
                }
                Some(_) => None,
            }
        };
        let duration = trace
            .events
            .last()
            .map(|e| e.t)
            .unwrap_or(0.0)
            .max(trace.poll);
        let holdover_drift_ppm = if holdover_points.len() >= 2 {
            let (t0, x0) = holdover_points[0];
            let (t1, x1) = *holdover_points.last().unwrap();
            if t1 > t0 {
                (x1 - x0) / (t1 - t0) * 1e6
            } else {
                0.0
            }
        } else {
            0.0
        };
        Metrics {
            polls: poll_index,
            median_abs_ms,
            p95_abs_ms,
            max_abs_ms,
            steps,
            settling_s,
            queries_per_hour: poll_index as f64 / duration * 3600.0,
            holdover_drift_ppm,
            final_freq: d.freq(),
        }
    }

    fn base_events(poll: f64, count: usize) -> Vec<Event> {
        polls(0..count, poll, &[])
    }

    fn traces() -> Vec<Trace> {
        let mut list = Vec::new();
        // Stable LAN: small phase offset plus ±0.5 ms measurement noise.
        list.push(Trace {
            name: "stable_lan",
            poll: POLL,
            err: 54e-6,
            x0: 0.020,
            events: base_events(POLL, 100),
            eval_from: 10.0 * POLL,
            settle_from: 0.0,
            settle_eps: 0.002,
        });
        // One large outlier in an otherwise stable series.
        list.push(Trace {
            name: "single_outlier",
            poll: POLL,
            err: 54e-6,
            x0: 0.003,
            events: polls(0..70, POLL, &[(30, 0.500)]),
            eval_from: 50.0 * POLL,
            settle_from: 30.0 * POLL,
            settle_eps: 0.003,
        });
        // First start with a real 400 ms offset that must eventually be stepped.
        list.push(Trace {
            name: "first_start_large",
            poll: POLL,
            err: 40e-6,
            x0: 0.400,
            events: base_events(POLL, 60),
            eval_from: 15.0 * POLL,
            settle_from: 0.0,
            settle_eps: 0.005,
        });
        // Alternating large offsets: inconsistent, must never be stepped.
        list.push(Trace {
            name: "alternating_large",
            poll: POLL,
            err: 54e-6,
            x0: 0.002,
            events: polls(
                0..60,
                POLL,
                &(10..21)
                    .map(|k| (k, if k % 2 == 0 { 0.500 } else { -0.500 }))
                    .collect::<Vec<_>>(),
            ),
            eval_from: 30.0 * POLL,
            settle_from: 21.0 * POLL,
            settle_eps: 0.005,
        });
        // Long outage followed by suspend/resume with a shifted local clock.
        let poll = POLL;
        let mut events = base_events(poll, 20);
        for k in 20..60 {
            events.push(Event {
                t: k as f64 * poll,
                kind: Kind::Holdover,
            });
        }
        events.push(Event {
            t: 60.0 * poll,
            kind: Kind::ClearHistory { clock_jump: 0.300 },
        });
        for k in 61..80 {
            events.push(Event {
                t: k as f64 * poll,
                kind: Kind::Poll { outlier: 0.0 },
            });
        }
        list.push(Trace {
            name: "post_outage_large",
            poll,
            err: 40e-6,
            x0: 0.003,
            events,
            eval_from: 75.0 * poll,
            settle_from: 60.0 * poll,
            settle_eps: 0.005,
        });
        // Source change after calibration: the old source had a 300 ms path
        // bias, the new source does not. Calibrated frequency must not turn
        // the path difference into drift, and the large correction is deferred.
        let mut events = vec![Event {
            t: 0.0,
            kind: Kind::ChangeSource { path_bias: 0.300 },
        }];
        events.extend(base_events(POLL, 20));
        events.push(Event {
            t: 20.0 * POLL,
            kind: Kind::ChangeSource { path_bias: 0.0 },
        });
        for k in 21..80 {
            events.push(Event {
                t: k as f64 * POLL,
                kind: Kind::Poll { outlier: 0.0 },
            });
        }
        list.push(Trace {
            name: "source_change_large",
            poll: POLL,
            err: 40e-6,
            x0: -0.300,
            events,
            eval_from: 70.0 * POLL,
            settle_from: 20.0 * POLL,
            settle_eps: 0.005,
        });
        // Grossly wrong clock: must never be auto-stepped.
        list.push(Trace {
            name: "gross_wrong",
            poll: POLL,
            err: 20e-6,
            x0: 7200.0,
            events: base_events(POLL, 10),
            eval_from: 0.0,
            settle_from: 0.0,
            settle_eps: 1.0,
        });
        // Holdover after calibration: frequency only, no phase continuation.
        let mut events = base_events(POLL, 20);
        for k in 20..70 {
            events.push(Event {
                t: k as f64 * POLL,
                kind: Kind::Holdover,
            });
        }
        list.push(Trace {
            name: "holdover",
            poll: POLL,
            err: 54e-6,
            x0: 0.005,
            events,
            eval_from: 20.0 * POLL,
            settle_from: 20.0 * POLL,
            settle_eps: 0.002,
        });
        list
    }

    fn trace_metrics(name: &str) -> Metrics {
        let list = traces();
        let trace = list.iter().find(|t| t.name == name).expect("trace exists");
        run_trace(trace)
    }

    #[test]
    fn trace_stable_lan_does_not_regress() {
        let m = trace_metrics("stable_lan");
        assert!(m.steps.is_empty(), "stable LAN must not step: {:?}", m.steps);
        assert!(m.median_abs_ms < 0.5, "{m:?}");
        assert!(m.p95_abs_ms < 1.0, "{m:?}");
        assert!(m.max_abs_ms < 1.5, "{m:?}");
        assert!((m.queries_per_hour - 56.8).abs() < 0.5, "{m:?}");
        assert!((m.final_freq.unwrap() + 54e-6).abs() < 2e-6, "{m:?}");
    }

    #[test]
    fn trace_single_outlier_never_steps_or_damages_frequency() {
        let m = trace_metrics("single_outlier");
        assert!(m.steps.is_empty(), "outlier must not step: {:?}", m.steps);
        assert!(m.max_abs_ms < 2.0, "{m:?}");
        assert!(
            (m.final_freq.unwrap() + 54e-6).abs() < 2e-6,
            "rate damaged: {m:?}"
        );
        assert!((m.queries_per_hour - 57.1).abs() < 0.5, "{m:?}");
    }

    #[test]
    fn trace_three_consistent_large_offsets_step_once() {
        let m = trace_metrics("first_start_large");
        assert_eq!(m.steps.len(), 1, "{m:?}");
        assert!((m.steps[0] - 0.4).abs() < 0.02, "{m:?}");
        assert!(m.max_abs_ms < 1.5, "{m:?}");
        assert!(m.settling_s.unwrap() <= 3.0 * POLL, "{m:?}");
        assert!((m.queries_per_hour - 57.2).abs() < 0.5, "{m:?}");
    }

    #[test]
    fn trace_alternating_large_offsets_never_step() {
        let m = trace_metrics("alternating_large");
        assert!(m.steps.is_empty(), "inconsistent offsets must not step: {:?}", m.steps);
        assert!(m.max_abs_ms < 1.5, "{m:?}");
        assert!(m.settling_s.is_some(), "{m:?}");
        assert!((m.queries_per_hour - 57.2).abs() < 0.5, "{m:?}");
    }

    #[test]
    fn trace_post_outage_and_source_change_defer_then_step_once() {
        let outage = trace_metrics("post_outage_large");
        assert_eq!(outage.steps.len(), 1, "{outage:?}");
        assert!((outage.steps[0] - 0.3).abs() < 0.02, "{outage:?}");
        assert!(outage.max_abs_ms < 1.5, "{outage:?}");
        assert!(outage.settling_s.unwrap() <= 3.0 * POLL, "{outage:?}");
        assert!(outage.holdover_drift_ppm.abs() < 2.0, "{outage:?}");
        assert!(outage.queries_per_hour < 28.5, "{outage:?}");

        let change = trace_metrics("source_change_large");
        assert_eq!(change.steps.len(), 1, "{change:?}");
        assert!((change.steps[0] + 0.3).abs() < 0.02, "{change:?}");
        assert!(change.max_abs_ms < 1.5, "{change:?}");
        assert!(change.settling_s.unwrap() <= 3.0 * POLL, "{change:?}");
        assert!((change.queries_per_hour - 56.2).abs() < 0.5, "{change:?}");
    }

    #[test]
    fn trace_grossly_wrong_clock_never_steps() {
        let m = trace_metrics("gross_wrong");
        assert!(m.steps.is_empty(), "gross clock must not step: {:?}", m.steps);
        assert_eq!(m.final_freq, None);
        assert!(m.max_abs_ms > 3600.0 * 1000.0, "{m:?}");
        assert!(m.settling_s.is_none(), "{m:?}");
    }

    #[test]
    fn trace_holdover_continues_frequency_only() {
        let m = trace_metrics("holdover");
        assert!(m.steps.is_empty(), "{m:?}");
        assert!(m.holdover_drift_ppm.abs() < 2.0, "{m:?}");
        assert!((m.final_freq.unwrap() + 54e-6).abs() < 2e-6, "{m:?}");
        assert!((m.queries_per_hour - 16.3).abs() < 0.5, "{m:?}");
    }

    #[test]
    fn trace_report() {
        for trace in traces() {
            let m = run_trace(&trace);
            let steps = m
                .steps
                .iter()
                .map(|s| format!("{s:+.4}"))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "TRACE {:<18} polls={:3} median={:.4}ms p95={:.4}ms max={:.4}ms steps={} [{}] settle={:?}s qph={:.1} hold_ppm={:.3} freq={:?}",
                trace.name,
                m.polls,
                m.median_abs_ms,
                m.p95_abs_ms,
                m.max_abs_ms,
                m.steps.len(),
                steps,
                m.settling_s,
                m.queries_per_hour,
                m.holdover_drift_ppm,
                m.final_freq
            );
        }
    }
}
