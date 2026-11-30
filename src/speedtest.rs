//! Speedtest core: the types shared by the test back ends (Cloudflare and
//! iperf3) and the UI, and the math that turns raw measurements into the
//! figures shown: latency median and jitter, and throughput that leaves out
//! the TCP ramp-up.

#![allow(dead_code)]

use std::time::Duration;

mod cloudflare;
mod iperf;

/// Where the throughput measurement runs.
pub enum Method {
    Cloudflare,
    /// `None` = Auto FR: pick a French iperf3 server.
    Iperf3 {
        server: Option<String>,
    },
}

pub struct SpeedParams {
    pub method: Method,
    pub streams: u8,
    pub duration: Duration,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Phase {
    Latency,
    Download,
    Upload,
}

#[derive(Clone, Copy)]
pub struct Latency {
    pub median: Duration,
    pub jitter: Duration,
}

pub struct SpeedResult {
    pub server: String,
    pub latency: Option<Latency>,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
}

pub enum SpeedEvent {
    Status(String),
    Server(String),
    /// `t` is seconds since the start of `phase`.
    Sample {
        phase: Phase,
        t: f64,
        bps: f64,
    },
    Done(Result<SpeedResult, String>),
}

/// Seconds of TCP ramp-up left out of a throughput measurement.
pub(crate) const RAMP_S: f64 = 1.0;

/// Median (lower middle value for an even count) and jitter (mean absolute
/// difference between consecutive samples, in arrival order).
pub(crate) fn latency_stats(samples: &[Duration]) -> Option<Latency> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort();
    let median = sorted[(sorted.len() - 1) / 2];

    let jitter = if samples.len() < 2 {
        Duration::ZERO
    } else {
        let total: Duration = samples
            .windows(2)
            .map(|w| w[0].max(w[1]) - w[0].min(w[1]))
            .sum();
        total / (samples.len() as u32 - 1)
    };
    Some(Latency { median, jitter })
}

/// Bits per second between the last point at or before `ramp_s` and the
/// final point. `points` are (seconds since phase start, total bytes so far).
pub(crate) fn trimmed_bps(points: &[(f64, u64)], ramp_s: f64) -> Option<f64> {
    if points.len() < 2 {
        return None;
    }
    let &(t0, b0) = points.iter().rev().find(|(t, _)| *t <= ramp_s)?;
    let &(t1, b1) = points.last()?;
    let elapsed = t1 - t0;
    if elapsed <= 0.0 {
        return None;
    }
    let bytes = b1.saturating_sub(b0) as f64;
    Some(bytes * 8.0 / elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_is_the_median_and_jitter_the_mean_step() {
        let ms = Duration::from_millis;
        let l = latency_stats(&[ms(10), ms(14), ms(12), ms(30), ms(11)]).unwrap();
        assert_eq!(l.median, ms(12));
        // |14-10| + |12-14| + |30-12| + |11-30| = 4 + 2 + 18 + 19 = 43, over 4
        assert_eq!(l.jitter, Duration::from_micros(10_750));
        assert!(latency_stats(&[]).is_none());
    }

    #[test]
    fn throughput_ignores_the_ramp_up_second() {
        // 0.5 MB in the first second, then 12.5 MB/s (100 Mbit/s) for 4 s.
        let pts = [
            (0.0, 0),
            (1.0, 500_000),
            (3.0, 25_500_000),
            (5.0, 50_500_000),
        ];
        assert_eq!(trimmed_bps(&pts, RAMP_S), Some(100_000_000.0));
        assert_eq!(trimmed_bps(&[(0.0, 0)], RAMP_S), None);
    }
}
