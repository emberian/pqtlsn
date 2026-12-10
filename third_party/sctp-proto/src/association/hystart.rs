//! HyStart++ (RFC 9406): leave the initial slow start when the round's minimum RTT rises, before
//! the queue it is building overflows, rather than at the first loss.

use core::time::Duration;

use crate::util::sna32gte;

const MIN_RTT_THRESH: Duration = Duration::from_millis(4);
const MAX_RTT_THRESH: Duration = Duration::from_millis(16);
const MIN_RTT_DIVISOR: u32 = 8;
const N_RTT_SAMPLE: u32 = 8;
const CSS_GROWTH_DIVISOR: u32 = 4;
const CSS_ROUNDS: u32 = 5;

#[derive(Debug, Default)]
pub(crate) struct HyStart {
    /// Off (configuration), or over: a loss, or the move to congestion avoidance.
    pub(crate) done: bool,
    /// The round ends once the cumulative ack reaches this TSN.
    window_end: Option<u32>,
    last_round_min: Option<Duration>,
    current_round_min: Option<Duration>,
    samples: u32,
    /// In conservative slow start: the minimum RTT that started it, and rounds spent there.
    css: Option<(Duration, u32)>,
}

impl HyStart {
    pub(crate) fn new(enabled: bool) -> Self {
        HyStart {
            done: !enabled,
            ..Default::default()
        }
    }

    /// cwnd growth in slow start is divided by this.
    pub(crate) fn growth_divisor(&self) -> u32 {
        if !self.done && self.css.is_some() {
            CSS_GROWTH_DIVISOR
        } else {
            1
        }
    }

    /// An RTT sample in slow start.
    pub(crate) fn on_rtt(&mut self, rtt: Duration) {
        if self.done {
            return;
        }
        self.current_round_min = Some(self.current_round_min.map_or(rtt, |m| m.min(rtt)));
        self.samples += 1;
        let (Some(cur), Some(last)) = (self.current_round_min, self.last_round_min) else {
            return;
        };
        if self.samples < N_RTT_SAMPLE {
            return;
        }
        match self.css {
            None => {
                let thresh = (last / MIN_RTT_DIVISOR).clamp(MIN_RTT_THRESH, MAX_RTT_THRESH);
                if cur >= last + thresh {
                    self.css = Some((cur, 0));
                }
            }
            // The rise was spurious: back to slow start.
            Some((baseline, _)) if cur < baseline => self.css = None,
            Some(_) => {}
        }
    }

    /// The cumulative ack advanced to `cum_tsn`; `last_sent` is the highest TSN sent. True
    /// when conservative slow start has run its rounds: slow start ends (ssthresh = cwnd).
    pub(crate) fn on_ack(&mut self, cum_tsn: u32, last_sent: u32) -> bool {
        if self.done {
            return false;
        }
        if self.window_end.is_some_and(|end| !sna32gte(cum_tsn, end)) {
            return false;
        }
        // A new round.
        self.window_end = Some(last_sent);
        if self.current_round_min.is_some() {
            self.last_round_min = self.current_round_min;
        }
        self.current_round_min = None;
        self.samples = 0;
        if let Some((baseline, rounds)) = self.css {
            if rounds + 1 >= CSS_ROUNDS {
                self.done = true;
                return true;
            }
            self.css = Some((baseline, rounds + 1));
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn rising_rtt_enters_css_then_ends_slow_start() {
        let mut h = HyStart::new(true);
        let mut tsn = 0;
        let mut round = |h: &mut HyStart, rtt: u64| {
            for _ in 0..N_RTT_SAMPLE {
                h.on_rtt(ms(rtt));
            }
            tsn += 10;
            h.on_ack(tsn, tsn + 10)
        };
        assert!(!round(&mut h, 150)); // the first round only opens the window
        assert!(!round(&mut h, 150));
        assert_eq!(h.growth_divisor(), 1);
        // 150 + clamp(150/8, 4, 16) = 166: a round at 170 ms enters CSS.
        assert!(!round(&mut h, 170));
        assert_eq!(h.growth_divisor(), CSS_GROWTH_DIVISOR);
        // RFC 9406 4.3: the partial round CSS was entered in counts as one of CSS_ROUNDS, so
        // slow start ends at the close of the (CSS_ROUNDS - 1)th full round after it.
        for _ in 0..CSS_ROUNDS - 2 {
            assert!(!round(&mut h, 170));
        }
        assert!(round(&mut h, 170));
        assert!(h.done);
        assert_eq!(h.growth_divisor(), 1);
    }

    #[test]
    fn steady_rtt_stays_in_slow_start_and_off_is_inert() {
        let mut h = HyStart::new(true);
        for i in 0..20u32 {
            for _ in 0..N_RTT_SAMPLE {
                h.on_rtt(ms(150 + u64::from(i % 3)));
            }
            assert!(!h.on_ack(i * 10, i * 10 + 10));
        }
        assert_eq!(h.growth_divisor(), 1);
        let mut off = HyStart::new(false);
        off.on_rtt(ms(1));
        off.on_rtt(ms(500));
        assert!(!off.on_ack(1, 2));
        assert_eq!(off.growth_divisor(), 1);
    }
}
