//! When is each frame of one message sent?

use std::time::Duration;

use crate::random::Random;

/// Gives the send times of one message, counted from the start of the program.
///
/// Real ECUs do not start together and are not perfectly punctual. So the first
/// frame comes at a random time within the first period, and each frame is up to
/// 2 % of a period late, that is, +-1 % around the average.
pub struct Schedule {
    planned: Duration,
    period: Duration,
    random: Random,
}

impl Schedule {
    pub fn new(period: Duration, seed: u64) -> Self {
        let mut random = Random::new(seed);
        let planned = random_time(&mut random, period);
        Schedule {
            planned,
            period,
            random,
        }
    }
}

impl Iterator for Schedule {
    type Item = Duration;

    fn next(&mut self) -> Option<Duration> {
        // The lateness is not added to `planned`, so it does not add up.
        let time = self.planned + random_time(&mut self.random, self.period / 50);
        self.planned += self.period;
        Some(time)
    }
}

/// A random time from 0 to `max`.
fn random_time(random: &mut Random, max: Duration) -> Duration {
    Duration::from_nanos(random.below(max.as_nanos() as u64 + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERIOD: Duration = Duration::from_millis(10);

    fn times(seed: u64) -> Vec<Duration> {
        Schedule::new(PERIOD, seed).take(10_000).collect()
    }

    #[test]
    fn same_seed_gives_the_same_times() {
        assert_eq!(times(7), times(7));
        assert_ne!(times(7), times(8));
    }

    #[test]
    fn lateness_is_random_but_does_not_add_up() {
        for seed in 0..20 {
            let planned = Schedule::new(PERIOD, seed).planned;
            assert!(planned <= PERIOD);
            let late: Vec<Duration> = times(seed)
                .iter()
                .zip(0..)
                .map(|(time, n)| *time - (planned + n * PERIOD))
                .collect();
            // 10 000 random values almost reach both ends of 0 to 200 us
            assert!(*late.iter().min().unwrap() < Duration::from_micros(2));
            assert!(*late.iter().max().unwrap() > Duration::from_micros(198));
            assert!(*late.iter().max().unwrap() <= Duration::from_micros(200));
        }
    }

    #[test]
    fn first_frames_are_spread_over_the_period() {
        let early = (0..1000)
            .filter(|seed| Schedule::new(PERIOD, *seed).planned < PERIOD / 2)
            .count();
        assert!((400..600).contains(&early), "{early} of 1000");
    }
}
