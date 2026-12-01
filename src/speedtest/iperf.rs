//! iperf3 client (TCP only): speaks the esnet iperf3 control protocol to a
//! public or local iperf3 server and moves data on parallel streams.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::Server;

mod server;
pub(super) use server::serve;

/// Public French servers: operator, host and the port range they listen on.
pub const FR_SERVERS: &[(&str, &str, u16, u16)] = &[
    ("Scaleway", "ping.online.net", 5200, 5209),
    ("Moji", "iperf3.moji.fr", 5200, 5240),
    ("MilkyWan", "speedtest.milkywan.fr", 9200, 9240),
    ("Bouygues Telecom", "paris.bbr.iperf.bytel.fr", 9200, 9240),
];
pub(super) const DEFAULT_PORT: u16 = 5201;

// Control states (one signed byte), from esnet iperf_api.h.
const TEST_START: i8 = 1;
const TEST_RUNNING: i8 = 2;
const TEST_END: i8 = 4;
const PARAM_EXCHANGE: i8 = 9;
const CREATE_STREAMS: i8 = 10;
const EXCHANGE_RESULTS: i8 = 13;
const DISPLAY_RESULTS: i8 = 14;
const IPERF_DONE: i8 = 16;
const ACCESS_DENIED: i8 = -1;
const SERVER_ERROR: i8 = -2;

/// 36 random characters and a NUL, sent first on every connection.
const COOKIE_SIZE: usize = 37;
/// Largest JSON message accepted from the server.
const MAX_JSON: u32 = 1 << 20;
/// Bytes per write, also the read size given to the server ("len").
const BLOCK: usize = 128 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Control reads: each setup step, and the end exchange after the deadline.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// A sender stuck this long on one write has stalled.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often waits check for the end of the test.
const POLL: Duration = Duration::from_millis(100);

pub(super) enum IperfError {
    /// The server is running another client's test.
    Busy,
    Failed(String),
}

/// Servers to try: the custom one (`host`, `host:port` or `[v6]:port`), or
/// distinct random ports of the public host(s): three per host for Auto,
/// eight for a single chosen host (a busy port is common and quick to skip).
pub(super) fn candidates(server: &Server) -> Result<Vec<(String, u16)>, String> {
    let custom = match server {
        Server::Custom(custom) => custom,
        Server::Auto | Server::Public(_) => {
            let hosts: Vec<_> = FR_SERVERS
                .iter()
                .filter(|s| !matches!(server, Server::Public(h) if *h != s.1))
                .collect();
            let per_host = if hosts.len() == 1 { 8 } else { 3 };
            return Ok(random_ports(&hosts, per_host));
        }
    };

    let s = custom.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("missing ']' in {s}"))?;
        match after {
            "" => (host, None),
            _ => (
                host,
                Some(
                    after
                        .strip_prefix(':')
                        .ok_or_else(|| format!("invalid server: {s}"))?,
                ),
            ),
        }
    } else {
        match s.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            // No port, or a bare IPv6 address.
            _ => (s, None),
        }
    };
    if host.is_empty() {
        return Err("Enter your iperf3 server (host or host:port).".into());
    }
    let port = match port {
        None => DEFAULT_PORT,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| format!("invalid port: {p}"))?,
    };
    Ok(vec![(host.to_string(), port)])
}

/// `per_host` distinct random ports of each host's range, host by host.
fn random_ports(hosts: &[&(&str, &str, u16, u16)], per_host: usize) -> Vec<(String, u16)> {
    let mut rng = Rng::from_clock();
    let mut list = Vec::new();
    for &&(_, host, lo, hi) in hosts {
        let mut ports: Vec<u16> = Vec::new();
        while ports.len() < per_host.min(usize::from(hi - lo) + 1) {
            let port = lo + (rng.next() % u64::from(hi - lo + 1)) as u16;
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        list.extend(ports.into_iter().map(|p| (host.to_string(), p)));
    }
    list
}

/// Runs one iperf3 TCP test against `addr`: download when `reverse` (the
/// server sends), else upload. `counter` grows live with the bytes received
/// (download) or sent (upload). Returns the bytes received by the client
/// (download) or the bytes the server reports it received (upload).
pub(super) fn run_test(
    addr: SocketAddr,
    reverse: bool,
    streams: u8,
    duration: Duration,
    stop: &AtomicBool,
    counter: &AtomicU64,
) -> Result<u64, IperfError> {
    let streams = usize::from(streams.max(1));
    let cookie = make_cookie();
    let mut ctrl = Control {
        s: connect(addr)?,
        limit: Instant::now() + CONTROL_TIMEOUT,
    };
    ctrl.s
        .set_nodelay(true)
        .map_err(fail("control connection"))?;
    ctrl.s
        .write_all(&cookie)
        .map_err(fail("control connection"))?;
    ctrl.expect(PARAM_EXCHANGE)?;
    write_json(&mut ctrl.s, &params(reverse, streams, duration))
        .map_err(fail("control connection"))?;
    ctrl.limit = Instant::now() + CONTROL_TIMEOUT;
    ctrl.expect(CREATE_STREAMS)?;
    let mut data = Vec::with_capacity(streams);
    for _ in 0..streams {
        let mut s = connect(addr)?;
        s.write_all(&cookie).map_err(fail("data connection"))?;
        data.push(s);
    }
    ctrl.limit = Instant::now() + CONTROL_TIMEOUT;
    ctrl.expect(TEST_START)?;
    ctrl.expect(TEST_RUNNING)?;

    let start = Instant::now();
    let deadline = start + duration;
    let ended = AtomicBool::new(false);
    let failed = AtomicBool::new(false);
    let (waited, results) = thread::scope(|sc| {
        let workers: Vec<_> = data
            .iter_mut()
            .map(|s| {
                let (ended, failed) = (&ended, &failed);
                sc.spawn(move || {
                    let r = if reverse {
                        receive(s, ended, counter)
                    } else {
                        send(s, ended, counter)
                    };
                    if r.is_err() {
                        failed.store(true, Ordering::Relaxed);
                    }
                    r
                })
            })
            .collect();
        let waited = ctrl.wait_end(deadline, stop, &failed);
        ended.store(true, Ordering::Relaxed);
        let results: Vec<io::Result<u64>> = workers
            .into_iter()
            .map(|w| {
                w.join()
                    .unwrap_or_else(|_| Err(io::Error::other("stream thread panicked")))
            })
            .collect();
        (waited, results)
    });
    let elapsed = start.elapsed().as_secs_f64();
    waited?;
    let bytes = results
        .into_iter()
        .collect::<io::Result<Vec<u64>>>()
        .map_err(fail("data connection"))?;

    ctrl.s
        .write_all(&[TEST_END as u8])
        .map_err(fail("control connection"))?;
    ctrl.limit = Instant::now() + CONTROL_TIMEOUT;
    ctrl.expect(EXCHANGE_RESULTS)?;
    write_json(&mut ctrl.s, &results_json(&bytes, elapsed)).map_err(fail("control connection"))?;
    let server = ctrl.server_json()?;
    ctrl.expect(DISPLAY_RESULTS)?;
    // The measurement is complete: a lost goodbye changes nothing.
    let _ = ctrl.s.write_all(&[IPERF_DONE as u8]);

    if reverse {
        return Ok(bytes.iter().sum());
    }
    server_received(&server, streams, bytes.iter().sum())
}

/// The upload's byte count from the server's results: one entry per stream,
/// a total above 0, capped at what the client sent.
fn server_received(
    server: &serde_json::Value,
    streams: usize,
    sent: u64,
) -> Result<u64, IperfError> {
    let received: Option<f64> = server["streams"]
        .as_array()
        .filter(|list| list.len() == streams)
        .and_then(|list| list.iter().map(|s| s["bytes"].as_f64()).sum());
    match received {
        Some(b) if b >= 1.0 => Ok((b as u64).min(sent)),
        _ => Err(IperfError::Failed(
            "no byte count in the server's results".into(),
        )),
    }
}

/// TCP connect durations to `addr`; failed connects are left out. Each
/// connection closes at once, before sending anything, so the server does
/// not count it as a test.
pub(super) fn connect_times(addr: SocketAddr, n: usize) -> Vec<Duration> {
    (0..n)
        .filter_map(|_| {
            let t = Instant::now();
            TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
                .ok()
                .map(|_| t.elapsed())
        })
        .collect()
}

/// The control connection, whose reads give up at `limit`.
struct Control {
    s: TcpStream,
    limit: Instant,
}

impl Read for Control {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.limit.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.read(buf)
    }
}

impl Control {
    fn state(&mut self) -> Result<i8, IperfError> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b)
            .map_err(fail("control connection"))?;
        self.check(b[0] as i8)
    }

    /// Turns the refusal states into errors (SERVER_ERROR carries the
    /// server's iperf errno and system errno).
    fn check(&mut self, state: i8) -> Result<i8, IperfError> {
        match state {
            ACCESS_DENIED => Err(IperfError::Busy),
            SERVER_ERROR => {
                let mut e = [0u8; 8];
                self.read_exact(&mut e)
                    .map_err(fail("control connection"))?;
                let iperf = i32::from_be_bytes([e[0], e[1], e[2], e[3]]);
                let system = i32::from_be_bytes([e[4], e[5], e[6], e[7]]);
                Err(IperfError::Failed(format!(
                    "server error (iperf error {iperf}, system error {system})"
                )))
            }
            s => Ok(s),
        }
    }

    fn expect(&mut self, want: i8) -> Result<(), IperfError> {
        match self.state()? {
            s if s == want => Ok(()),
            s => Err(unexpected(s)),
        }
    }

    /// The server's results, or the error it sends instead (a JSON length
    /// starts with a zero byte, a negative state does not).
    fn server_json(&mut self) -> Result<serde_json::Value, IperfError> {
        let mut first = [0u8; 1];
        self.read_exact(&mut first)
            .map_err(fail("control connection"))?;
        if first[0] != 0 {
            let s = self.check(first[0] as i8)?;
            return Err(unexpected(s));
        }
        read_json(&mut first.as_slice().chain(&mut *self)).map_err(fail("server results"))
    }

    /// Waits for the deadline, `stop` or a failed stream, while watching
    /// the control connection: the server only writes there to give up.
    fn wait_end(
        &mut self,
        deadline: Instant,
        stop: &AtomicBool,
        failed: &AtomicBool,
    ) -> Result<(), IperfError> {
        let mut b = [0u8; 1];
        loop {
            let now = Instant::now();
            if now >= deadline || stop.load(Ordering::Relaxed) || failed.load(Ordering::Relaxed) {
                return Ok(());
            }
            self.limit = (now + POLL).min(deadline);
            match self.read(&mut b) {
                Ok(0) => {
                    return Err(IperfError::Failed(
                        "the server closed the connection".into(),
                    ))
                }
                Ok(_) => {
                    self.limit = Instant::now() + CONTROL_TIMEOUT;
                    let s = self.check(b[0] as i8)?;
                    return Err(unexpected(s));
                }
                Err(e) if is_timeout(&e) => {}
                Err(e) => return Err(fail("control connection")(e)),
            }
        }
    }
}

/// Upload stream: sends until the end of the test.
fn send(s: &mut TcpStream, ended: &AtomicBool, counter: &AtomicU64) -> io::Result<u64> {
    let buf = vec![0u8; BLOCK];
    let mut total = 0;
    while !ended.load(Ordering::Relaxed) {
        let n = s.write(&buf)? as u64;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        total += n;
        counter.fetch_add(n, Ordering::Relaxed);
    }
    Ok(total)
}

/// Download stream: counts what arrives until the end of the test.
fn receive(s: &mut TcpStream, ended: &AtomicBool, counter: &AtomicU64) -> io::Result<u64> {
    s.set_read_timeout(Some(POLL))?;
    let mut buf = vec![0u8; BLOCK];
    let mut total = 0;
    while !ended.load(Ordering::Relaxed) {
        match s.read(&mut buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                total += n as u64;
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn connect(addr: SocketAddr) -> Result<TcpStream, IperfError> {
    let s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| IperfError::Failed(format!("cannot connect to {addr}: {}", io_text(&e))))?;
    s.set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(fail("connection"))?;
    Ok(s)
}

fn params(reverse: bool, streams: usize, duration: Duration) -> String {
    let secs = duration.as_secs_f64().ceil().max(1.0) as u64;
    let reverse = if reverse { r#","reverse":true"# } else { "" };
    format!(
        r#"{{"tcp":true,"omit":0,"time":{secs},"num":0,"blockcount":0,"parallel":{streams}{reverse},"len":{BLOCK},"pacing_timer":1000,"client_version":"3.17"}}"#
    )
}

/// The results message (the client's, and the fake server's in the tests).
fn results_json(bytes: &[u64], secs: f64) -> String {
    let streams: Vec<String> = bytes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            format!(
                r#"{{"id":{},"bytes":{n},"retransmits":-1,"jitter":0,"errors":0,"packets":0,"start_time":0,"end_time":{secs}}}"#,
                stream_id(i)
            )
        })
        .collect();
    format!(
        r#"{{"cpu_util_total":0,"cpu_util_user":0,"cpu_util_system":0,"sender_has_retransmits":-1,"streams":[{}]}}"#,
        streams.join(",")
    )
}

fn make_cookie() -> [u8; COOKIE_SIZE] {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = Rng::from_clock();
    let mut cookie = [0u8; COOKIE_SIZE];
    for b in &mut cookie[..COOKIE_SIZE - 1] {
        *b = CHARS[(rng.next() % CHARS.len() as u64) as usize];
    }
    cookie
}

/// xorshift64, seeded from the clock: enough for ports and cookies.
struct Rng(u64);

impl Rng {
    fn from_clock() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        // splitmix64 finalizer, so close seeds give unrelated sequences.
        let mut z = nanos.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn unexpected(state: i8) -> IperfError {
    IperfError::Failed(format!("unexpected server state {state}"))
}

fn fail(context: &'static str) -> impl Fn(io::Error) -> IperfError {
    move |e| IperfError::Failed(format!("{context}: {}", io_text(&e)))
}

fn io_text(e: &io::Error) -> String {
    match e.kind() {
        _ if is_timeout(e) => "timed out".into(),
        io::ErrorKind::UnexpectedEof => "closed by the server".into(),
        _ => e.to_string(),
    }
}

/// Stream ids as esnet's `iperf_add_stream` numbers them: 1, then 3, 4, 5...
/// (a quirk kept for compatibility; the server rejects any other id).
fn stream_id(index: usize) -> usize {
    if index == 0 {
        1
    } else {
        index + 2
    }
}

fn write_json(s: &mut TcpStream, body: &str) -> io::Result<()> {
    let mut msg = (body.len() as u32).to_be_bytes().to_vec();
    msg.extend_from_slice(body.as_bytes());
    s.write_all(&msg)
}

fn read_json(s: &mut impl Read) -> io::Result<serde_json::Value> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len);
    if len == 0 || len > MAX_JSON {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad JSON length",
        ));
    }
    let mut body = vec![0u8; len as usize];
    s.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// A localhost iperf3 server for the tests: plays the server side of one
/// test at a time, for as many tests in a row as it is given.
#[cfg(test)]
pub(super) mod fake_server {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// Bytes read during the last upload test, per server address.
    static READ: Mutex<Vec<(SocketAddr, u64)>> = Mutex::new(Vec::new());

    /// `busy`: answer every test with ACCESS_DENIED. `drop_after_start`:
    /// close every connection right after TEST_RUNNING.
    pub fn spawn(busy: bool, drop_after_start: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || loop {
            let Ok((ctrl, _)) = listener.accept() else {
                return;
            };
            let _ = serve(&listener, ctrl, busy, drop_after_start);
        });
        addr
    }

    /// Bytes the server at `addr` read in its last upload test.
    pub fn bytes_read(addr: SocketAddr) -> u64 {
        let read = READ.lock().unwrap();
        read.iter()
            .rev()
            .find(|(a, _)| *a == addr)
            .map_or(0, |r| r.1)
    }

    fn serve(
        listener: &TcpListener,
        mut ctrl: TcpStream,
        busy: bool,
        drop: bool,
    ) -> io::Result<()> {
        let timeout = Some(Duration::from_secs(10));
        ctrl.set_read_timeout(timeout)?;
        ctrl.set_write_timeout(timeout)?;
        let mut cookie = [0u8; COOKIE_SIZE];
        ctrl.read_exact(&mut cookie)?;
        if busy {
            return send(&mut ctrl, ACCESS_DENIED);
        }
        send(&mut ctrl, PARAM_EXCHANGE)?;
        let params = read_json(&mut ctrl)?;
        let parallel = params["parallel"].as_u64().unwrap_or(1) as usize;
        let reverse = params["reverse"] == true;
        send(&mut ctrl, CREATE_STREAMS)?;
        let mut data = Vec::new();
        for _ in 0..parallel {
            let (mut s, _) = listener.accept()?;
            s.set_read_timeout(Some(Duration::from_millis(100)))?;
            s.set_write_timeout(Some(Duration::from_millis(200)))?;
            let mut c = [0u8; COOKIE_SIZE];
            s.read_exact(&mut c)?;
            if c != cookie {
                return Err(io::Error::other("wrong cookie"));
            }
            data.push(s);
        }
        send(&mut ctrl, TEST_START)?;
        send(&mut ctrl, TEST_RUNNING)?;
        if drop {
            return Ok(());
        }

        let ended = AtomicBool::new(false);
        let (end, counts) = thread::scope(|sc| {
            let ended = &ended;
            let workers: Vec<_> = data
                .iter_mut()
                .map(|s| {
                    sc.spawn(move || {
                        if reverse {
                            pour(s, ended)
                        } else {
                            drain(s, ended)
                        }
                    })
                })
                .collect();
            let end = state(&mut ctrl);
            ended.store(true, Ordering::Relaxed);
            let counts: Vec<u64> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            (end, counts)
        });
        if end? != TEST_END {
            return Err(io::Error::other("expected TEST_END"));
        }

        send(&mut ctrl, EXCHANGE_RESULTS)?;
        let client = read_json(&mut ctrl)?;
        let ids: Vec<u64> = client["streams"]
            .as_array()
            .map(|a| a.iter().filter_map(|s| s["id"].as_u64()).collect())
            .unwrap_or_default();
        // esnet numbering, written out apart from `stream_id`: 1, 3, 4, 5...
        let expected: Vec<u64> = std::iter::once(1).chain(3..).take(parallel).collect();
        if ids != expected {
            // esnet's get_results fails with IESTREAMID (208) on an unknown id.
            send(&mut ctrl, SERVER_ERROR)?;
            ctrl.write_all(&208i32.to_be_bytes())?;
            return ctrl.write_all(&0i32.to_be_bytes());
        }
        if !reverse {
            READ.lock()
                .unwrap()
                .push((listener.local_addr()?, counts.iter().sum()));
        }
        write_json(&mut ctrl, &results_json(&counts, 2.0))?;
        send(&mut ctrl, DISPLAY_RESULTS)?;
        match state(&mut ctrl)? {
            IPERF_DONE => Ok(()),
            _ => Err(io::Error::other("expected IPERF_DONE")),
        }
    }

    fn send(ctrl: &mut TcpStream, state: i8) -> io::Result<()> {
        ctrl.write_all(&state.to_be_bytes())
    }

    fn state(ctrl: &mut TcpStream) -> io::Result<i8> {
        let mut b = [0u8; 1];
        ctrl.read_exact(&mut b)?;
        Ok(b[0] as i8)
    }

    /// Upload: counts what arrives until TEST_END.
    fn drain(s: &mut TcpStream, ended: &AtomicBool) -> u64 {
        let mut buf = vec![0u8; 128 * 1024];
        let mut total = 0;
        while !ended.load(Ordering::Relaxed) {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => total += n as u64,
                Err(e) if is_timeout(&e) => {}
                Err(_) => break,
            }
        }
        total
    }

    /// Download: sends until TEST_END.
    fn pour(s: &mut TcpStream, ended: &AtomicBool) -> u64 {
        let buf = vec![0u8; 64 * 1024];
        let mut total = 0;
        while !ended.load(Ordering::Relaxed) {
            match s.write(&buf) {
                Ok(n) => total += n as u64,
                Err(_) => break,
            }
        }
        total
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn run(addr: SocketAddr, reverse: bool) -> (Result<u64, IperfError>, u64) {
        let stop = AtomicBool::new(false);
        let counter = AtomicU64::new(0);
        let r = run_test(addr, reverse, 2, Duration::from_secs(2), &stop, &counter);
        (r, counter.load(Ordering::Relaxed))
    }

    fn describe(r: &Result<u64, IperfError>) -> String {
        match r {
            Ok(n) => format!("Ok({n})"),
            Err(IperfError::Busy) => "Busy".into(),
            Err(IperfError::Failed(m)) => format!("Failed({m})"),
        }
    }

    #[test]
    fn custom_server_parsing() {
        let custom = |s: &str| candidates(&Server::Custom(s.into()));
        assert_eq!(custom("10.0.0.5").unwrap(), vec![("10.0.0.5".into(), 5201)]);
        assert_eq!(
            custom("srv.lan:5300").unwrap(),
            vec![("srv.lan".into(), 5300)]
        );
        assert_eq!(custom("[::1]:5202").unwrap(), vec![("::1".into(), 5202)]);
        assert!(custom("srv.lan:notaport").is_err());
        assert!(custom("  ").is_err());
        let in_range = |list: &[(String, u16)]| {
            list.iter().all(|(h, p)| {
                FR_SERVERS
                    .iter()
                    .any(|(_, fh, lo, hi)| fh == h && (lo..=hi).contains(&p))
            })
        };
        let auto = candidates(&Server::Auto).unwrap();
        assert_eq!(auto.len(), 12);
        assert!(in_range(&auto));
        // One chosen public host: only that host, on 8 distinct ports.
        let one = candidates(&Server::Public("ping.online.net")).unwrap();
        assert_eq!(one.len(), 8);
        assert!(in_range(&one) && one.iter().all(|(h, _)| h == "ping.online.net"));
        let mut ports: Vec<u16> = one.iter().map(|(_, p)| *p).collect();
        ports.sort();
        ports.dedup();
        assert_eq!(ports.len(), 8);
    }

    #[test]
    fn upload_reports_the_servers_byte_count() {
        let addr = fake_server::spawn(false, false);
        let (r, counter) = run(addr, false);
        let Ok(n) = r else {
            panic!("{}", describe(&r));
        };
        assert!(counter > 0);
        assert!(n > 0 && n <= counter);
        assert_eq!(n, fake_server::bytes_read(addr));
    }

    #[test]
    fn server_upload_counts_are_checked() {
        let json = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        let two = json(r#"{"streams":[{"bytes":100},{"bytes":50}]}"#);
        assert!(matches!(server_received(&two, 2, 1000), Ok(150)));
        // Never more than the client sent.
        assert!(matches!(server_received(&two, 2, 120), Ok(120)));
        // One entry per stream, and some bytes.
        assert!(server_received(&two, 3, 1000).is_err());
        assert!(server_received(&json(r#"{"streams":[]}"#), 0, 1000).is_err());
        let zero = json(r#"{"streams":[{"bytes":0}]}"#);
        assert!(server_received(&zero, 1, 1000).is_err());
        assert!(server_received(&json("{}"), 1, 1000).is_err());
    }

    #[test]
    fn download_counts_received_bytes() {
        let addr = fake_server::spawn(false, false);
        let (r, counter) = run(addr, true);
        let Ok(n) = r else {
            panic!("{}", describe(&r));
        };
        assert!(n > 0);
        assert_eq!(n, counter);
    }

    #[test]
    fn the_fake_server_serves_tests_in_a_row() {
        let addr = fake_server::spawn(false, false);
        assert!(run(addr, true).0.is_ok());
        assert!(run(addr, false).0.is_ok());
    }

    #[test]
    fn a_busy_server_is_reported_as_busy() {
        let addr = fake_server::spawn(true, false);
        assert!(matches!(run(addr, false).0, Err(IperfError::Busy)));
    }

    #[test]
    fn a_dropped_connection_is_an_error_not_a_hang() {
        for reverse in [false, true] {
            let addr = fake_server::spawn(false, true);
            let t = Instant::now();
            let (r, _) = run(addr, reverse);
            assert!(matches!(r, Err(IperfError::Failed(_))), "{}", describe(&r));
            assert!(t.elapsed() < Duration::from_secs(8));
        }
    }

    #[test]
    fn a_closed_port_fails_fast() {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let t = Instant::now();
        let (r, _) = run(addr, false);
        assert!(matches!(r, Err(IperfError::Failed(_))), "{}", describe(&r));
        assert!(t.elapsed() < Duration::from_secs(6));
    }

    #[test]
    fn connect_times_measures_each_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(connect_times(listener.local_addr().unwrap(), 3).len(), 3);
    }

    /// Upload then download (4 streams: ids 1, 3, 4, 5) against the first
    /// free Auto FR server. Needs the internet:
    /// `cargo test -- --ignored real_iperf --nocapture`
    #[test]
    #[ignore = "needs network access"]
    fn real_iperf() {
        use std::net::ToSocketAddrs;
        let stop = AtomicBool::new(false);
        let secs = Duration::from_secs(5);
        for (host, port) in candidates(&Server::Auto).unwrap() {
            let Some(addr) = (host.as_str(), port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut a| a.next())
            else {
                println!("{host}: no address");
                continue;
            };
            let sent = AtomicU64::new(0);
            let up = run_test(addr, false, 4, secs, &stop, &sent);
            println!(
                "{host}:{port} ({addr}) upload: {}, client sent {}",
                describe(&up),
                sent.load(Ordering::Relaxed)
            );
            match up {
                Err(IperfError::Failed(m)) if m.starts_with("server error") => panic!("{m}"),
                Err(_) => continue,
                Ok(n) => assert!(n > 1_000_000),
            }
            let received = AtomicU64::new(0);
            let down = run_test(addr, true, 4, secs, &stop, &received);
            println!("{host}:{port} download: {}", describe(&down));
            assert!(matches!(down, Ok(n) if n > 1_000_000));
            return;
        }
        panic!("every Auto server was busy or unreachable");
    }
}
