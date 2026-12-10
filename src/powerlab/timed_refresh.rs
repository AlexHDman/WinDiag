//! A single rediscovery per explicit AIDA64 request. Animations are projections
//! of actual state transitions, never mouse clicks or synthetic sensor values.
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(24);
const PULSES: Duration = Duration::from_millis(1250);

#[derive(Default)]
pub(super) struct Sequence {
    waiting: Option<(u32, Instant)>,
    reading: Option<(u32, Instant)>,
    refresh_pulse: Option<Instant>,
    details_pulse: Option<Instant>,
}

impl Sequence {
    pub(super) fn arm(&mut self, index: u32, now: Instant) {
        if self.waiting.is_none() && self.reading.is_none() {
            self.waiting = Some((index, now + WAIT));
        }
    }
    pub(super) fn advance(
        &mut self,
        index: u32,
        aida_read: bool,
        complete: bool,
        now: Instant,
    ) -> bool {
        if let Some((from, deadline)) = self.waiting
            && ((index > from && aida_read) || now >= deadline)
        {
            self.waiting = None;
            self.reading = Some((index, now + WAIT));
            self.refresh_pulse = Some(now);
            return true;
        }
        if let Some((from, deadline)) = self.reading {
            if index > from && complete {
                self.details_pulse = Some(now);
                self.reading = None;
            } else if now >= deadline {
                self.reading = None;
            }
        }
        false
    }
    pub(super) fn highlights(&self, now: Instant) -> (f32, f32) {
        fn pulse(at: Option<Instant>, now: Instant) -> f32 {
            let Some(elapsed) = at.map(|t| now.saturating_duration_since(t)) else {
                return 0.;
            };
            if elapsed >= PULSES {
                return 0.;
            }
            let phase = 2.0 * std::f32::consts::PI * elapsed.as_secs_f32() / PULSES.as_secs_f32();
            phase.sin().powi(2)
        }
        (
            pulse(self.refresh_pulse, now),
            pulse(self.details_pulse, now),
        )
    }
    pub(super) fn animating(&self, now: Instant) -> bool {
        [self.refresh_pulse, self.details_pulse]
            .into_iter()
            .flatten()
            .any(|started| now.saturating_duration_since(started) < PULSES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rediscovery_once_and_details_only_after_a_new_complete_frame() {
        let t = Instant::now();
        let mut seq = Sequence::default();
        seq.arm(10, t);
        seq.arm(10, t + Duration::from_millis(100));
        assert!(!seq.advance(10, true, true, t));
        assert!(!seq.advance(11, false, true, t));
        assert!(seq.advance(12, true, true, t));
        assert!(!seq.advance(13, true, false, t));
        assert_eq!(seq.highlights(t + Duration::from_millis(300)).1, 0.);
        assert!(!seq.advance(14, true, true, t));
        let (refresh, details) = seq.highlights(t + Duration::from_millis(300));
        assert!(refresh > 0.5 && details > 0.5);
    }

    #[test]
    fn unavailable_aida_does_not_block_native_refresh() {
        let t = Instant::now();
        let mut seq = Sequence::default();
        seq.arm(0, t);
        assert!(seq.advance(0, false, false, t + WAIT));
        assert!(!seq.advance(0, false, false, t + WAIT + WAIT));
    }
}
