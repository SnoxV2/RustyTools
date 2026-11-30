//! Cloudflare HTTP speed client: latency from empty downloads, throughput
//! from repeated large downloads and uploads on speed.cloudflare.com.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(super) const SERVER: &str = "speed.cloudflare.com";

const TIMEOUT: Duration = Duration::from_secs(5);
const CHUNK: usize = 64 * 1024;
const DOWN_BYTES: u64 = 25_000_000;
const UP_BYTES: u64 = 10_000_000;

/// No overall or body timeout: a big transfer on a slow line runs until the
/// deadline. A stalled connection is caught by the per-read/write timeouts.
pub(super) fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(TIMEOUT))
        .timeout_recv_response(Some(TIMEOUT))
        .timeout_per_read(Some(TIMEOUT))
        .timeout_per_write(Some(TIMEOUT))
        .user_agent(concat!("RustyTools/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Reads `dur=<ms>` from a Server-Timing header such as
/// `cfRequestDuration;dur=12.3`.
pub(super) fn parse_server_timing(header: &str) -> Option<Duration> {
    let rest = header.split("dur=").nth(1)?;
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    let ms: f64 = rest[..end].parse().ok()?;
    Duration::try_from_secs_f64(ms / 1000.0).ok()
}

fn ended(deadline: Instant, stop: &AtomicBool) -> bool {
    stop.load(Ordering::Relaxed) || Instant::now() >= deadline
}

/// The user-facing cause of a failed request: rate limiting and outages get
/// plain advice, anything else is the error text.
fn describe(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(code @ (429 | 503)) => {
            let what = if *code == 429 {
                "is rate-limiting this IP"
            } else {
                "is unavailable"
            };
            format!("Cloudflare {what} (HTTP {code}). Wait a few minutes, or use iperf3.")
        }
        e => e.to_string(),
    }
}

/// `n` round trips, each net of the time Cloudflare reports spending on the
/// request. A first request opens the connection (TLS) and is not counted.
pub(super) fn latency_samples(
    agent: &ureq::Agent,
    n: usize,
    stop: &AtomicBool,
) -> Result<Vec<Duration>, String> {
    let url = format!("https://{SERVER}/__down?bytes=0");
    let get = || {
        let start = Instant::now();
        let resp = agent.get(&url).call().map_err(|e| describe(&e))?;
        let elapsed = start.elapsed();
        let server = resp
            .headers()
            .get("server-timing")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_server_timing)
            .unwrap_or_default();
        // Read the (empty) body to the end so the connection goes back to the pool.
        let _ = io::copy(&mut resp.into_body().into_reader(), &mut io::sink());
        Ok::<_, String>(elapsed.saturating_sub(server))
    };
    get()?;
    let mut samples = Vec::with_capacity(n);
    while samples.len() < n && !stop.load(Ordering::Relaxed) {
        samples.push(get()?);
    }
    Ok(samples)
}

/// Repeated 25 MB downloads until the deadline or `stop`.
pub(super) fn download(
    agent: &ureq::Agent,
    deadline: Instant,
    stop: &AtomicBool,
    counter: &AtomicU64,
) -> Result<(), String> {
    let url = format!("https://{SERVER}/__down?bytes={DOWN_BYTES}");
    let mut buf = vec![0u8; CHUNK];
    while !ended(deadline, stop) {
        let result = (|| -> Result<(), String> {
            let resp = agent.get(&url).call().map_err(|e| describe(&e))?;
            let mut body = resp.into_body().into_reader();
            while !ended(deadline, stop) {
                match body.read(&mut buf).map_err(|e| e.to_string())? {
                    0 => break,
                    n => {
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            if ended(deadline, stop) {
                return Ok(());
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Hands out zeros, counting them as ureq takes them, and ends the body
/// early at the deadline or on `stop`.
struct CountingBody<'a> {
    left: u64,
    deadline: Instant,
    stop: &'a AtomicBool,
    counter: &'a AtomicU64,
}

impl Read for CountingBody<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || ended(self.deadline, self.stop) {
            return Ok(0);
        }
        let n = buf.len().min(CHUNK).min(self.left as usize);
        buf[..n].fill(0);
        self.left -= n as u64;
        self.counter.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// Repeated 10 MB uploads until the deadline or `stop`.
pub(super) fn upload(
    agent: &ureq::Agent,
    deadline: Instant,
    stop: &AtomicBool,
    counter: &AtomicU64,
) -> Result<(), String> {
    let url = format!("https://{SERVER}/__up");
    while !ended(deadline, stop) {
        let mut body = CountingBody {
            left: UP_BYTES,
            deadline,
            stop,
            counter,
        };
        let sent = agent
            .post(&url)
            .send(ureq::SendBody::from_reader(&mut body));
        if let Err(e) = sent {
            if ended(deadline, stop) {
                return Ok(());
            }
            return Err(describe(&e));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn server_timing_duration() {
        assert_eq!(
            parse_server_timing("cfRequestDuration;dur=12.5"),
            Some(Duration::from_micros(12_500))
        );
        assert_eq!(
            parse_server_timing("cfL4;desc=\"?proto=TCP\", cfRequestDuration;dur=3"),
            Some(Duration::from_millis(3))
        );
        assert_eq!(parse_server_timing("nothing"), None);
    }

    #[test]
    fn rate_limit_and_outage_get_plain_advice() {
        assert_eq!(
            describe(&ureq::Error::StatusCode(429)),
            "Cloudflare is rate-limiting this IP (HTTP 429). Wait a few minutes, or use iperf3."
        );
        assert!(describe(&ureq::Error::StatusCode(503)).contains("unavailable (HTTP 503)"));
        assert_eq!(
            describe(&ureq::Error::StatusCode(404)),
            ureq::Error::StatusCode(404).to_string()
        );
    }

    #[test]
    #[ignore = "needs internet access"]
    fn real_cloudflare() {
        let agent = agent();
        let stop = AtomicBool::new(false);
        let lat = latency_samples(&agent, 3, &stop).unwrap();
        assert_eq!(lat.len(), 3);
        println!("latency: {lat:?}");

        let down = AtomicU64::new(0);
        let up = AtomicU64::new(0);
        let deadline = Instant::now() + Duration::from_secs(2);
        thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| download(&agent, deadline, &stop, &down).unwrap());
                s.spawn(|| upload(&agent, deadline, &stop, &up).unwrap());
            }
        });
        let (d, u) = (down.load(Ordering::Relaxed), up.load(Ordering::Relaxed));
        println!("downloaded {d} bytes, uploaded {u} bytes");
        assert!(d > 0 && u > 0);
    }
}
