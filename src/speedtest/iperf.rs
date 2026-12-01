//! iperf3 client (TCP only): speaks the esnet iperf3 control protocol to a
//! public or local iperf3 server and moves data on parallel streams.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{Server, UdpStats};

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
/// UDP datagram size: fits a 1500-byte MTU with room for PPPoE or VPN headers.
const UDP_LEN: usize = 1400;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Control reads: each setup step, and the end exchange after the deadline.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// A sender stuck this long on one write has stalled.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often waits check for the end of the test.
const POLL: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(super) enum IperfError {
    /// The server is running another client's test.
    Busy,
    /// No answer to the UDP hello: UDP is blocked on the way (or by the
    /// server), whatever its port.
    UdpBlocked,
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

/// Which way the data flows, seen from the client.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Mode {
    Download,
    Upload,
    /// Both at once (iperf3 `--bidir`): the first half of the streams
    /// upload, the second half download.
    Both,
}

/// Whether the client sends on stream `i`, with `n` streams per direction.
fn client_sends(mode: Mode, i: usize, n: usize) -> bool {
    match mode {
        Mode::Upload => true,
        Mode::Download => false,
        Mode::Both => i < n,
    }
}

pub(super) struct Spec {
    pub mode: Mode,
    /// Per direction.
    pub streams: u8,
    pub duration: Duration,
    /// UDP at this total rate (bits/s) per direction; `None` = TCP.
    pub udp_bps: Option<u64>,
}

/// Live byte counts of a test, for the graph.
#[derive(Default)]
pub(super) struct Live {
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

/// One direction: the bytes the receiving side got, and its UDP figures.
pub(super) struct Measured {
    pub bytes: u64,
    pub udp: Option<UdpStats>,
}

/// The directions the test ran.
pub(super) struct Outcome {
    pub download: Option<Measured>,
    pub upload: Option<Measured>,
}

/// One stream's figures, as both sides report them in the results message.
/// A UDP sender's `packets` is the number it sent.
#[derive(Clone, Copy, Default)]
struct StreamReport {
    bytes: u64,
    packets: u64,
    lost: u64,
    out_of_order: Option<u64>,
    /// Seconds.
    jitter: f64,
}

enum Data {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

/// Runs one iperf3 test against `addr`. `live` grows with the bytes sent and
/// received.
pub(super) fn run_test(
    addr: SocketAddr,
    spec: &Spec,
    stop: &AtomicBool,
    live: &Live,
) -> Result<Outcome, IperfError> {
    let n = usize::from(spec.streams.max(1));
    let total = if spec.mode == Mode::Both { 2 * n } else { n };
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
    write_json(&mut ctrl.s, &params(spec, n)).map_err(fail("control connection"))?;
    ctrl.limit = Instant::now() + CONTROL_TIMEOUT;
    ctrl.expect(CREATE_STREAMS)?;
    let mut data = Vec::with_capacity(total);
    for _ in 0..total {
        data.push(match spec.udp_bps {
            None => {
                let mut s = connect(addr)?;
                s.write_all(&cookie).map_err(fail("data connection"))?;
                Data::Tcp(s)
            }
            Some(_) => Data::Udp(udp_connect(addr)?),
        });
    }
    ctrl.limit = Instant::now() + CONTROL_TIMEOUT;
    ctrl.expect(TEST_START)?;
    ctrl.expect(TEST_RUNNING)?;

    let rate = spec.udp_bps.map_or(0, |bps| (bps / n as u64).max(1));
    let start = Instant::now();
    let deadline = start + spec.duration;
    let ended = AtomicBool::new(false);
    let failed = AtomicBool::new(false);
    let (waited, results) = thread::scope(|sc| {
        let workers: Vec<_> = data
            .iter_mut()
            .enumerate()
            .map(|(i, d)| {
                let sends = client_sends(spec.mode, i, n);
                let counter = if sends { &live.sent } else { &live.received };
                let (ended, failed) = (&ended, &failed);
                sc.spawn(move || {
                    let r = match d {
                        Data::Tcp(s) if sends => send(s, ended, counter).map(tcp_report),
                        Data::Tcp(s) => receive(s, ended, counter).map(tcp_report),
                        Data::Udp(s) if sends => s.set_write_timeout(Some(POLL)).and_then(|()| {
                            udp_send(|b| s.send(b), rate, UDP_LEN, false, ended, counter)
                        }),
                        Data::Udp(s) => udp_receive(s, ended, counter),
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
        let results: Vec<io::Result<StreamReport>> = workers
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
    let reports = results
        .into_iter()
        .collect::<io::Result<Vec<StreamReport>>>()
        .map_err(fail("data connection"))?;

    ctrl.s
        .write_all(&[TEST_END as u8])
        .map_err(fail("control connection"))?;
    ctrl.limit = Instant::now() + CONTROL_TIMEOUT;
    ctrl.expect(EXCHANGE_RESULTS)?;
    write_json(&mut ctrl.s, &results_json(&reports, elapsed))
        .map_err(fail("control connection"))?;
    let server = ctrl.server_json()?;
    ctrl.expect(DISPLAY_RESULTS)?;
    // The measurement is complete: a lost goodbye changes nothing.
    let _ = ctrl.s.write_all(&[IPERF_DONE as u8]);

    let udp = spec.udp_bps.is_some();
    // The client's sending (`true`) or receiving streams.
    let streams = |sends: bool| (0..total).filter(move |&i| client_sends(spec.mode, i, n) == sends);
    let download = (spec.mode != Mode::Upload).then(|| {
        let mine: Vec<StreamReport> = streams(false).map(|i| reports[i]).collect();
        Measured {
            bytes: mine.iter().map(|r| r.bytes).sum(),
            udp: udp.then(|| udp_stats(&mine)),
        }
    });
    let upload = match spec.mode {
        Mode::Download => None,
        _ => {
            let ids: Vec<usize> = streams(true).map(stream_id).collect();
            let sent = streams(true).map(|i| reports[i].bytes).sum();
            Some(server_measured(&server, &ids, sent, udp)?)
        }
    };
    Ok(Outcome { download, upload })
}

fn tcp_report(bytes: u64) -> StreamReport {
    StreamReport {
        bytes,
        ..Default::default()
    }
}

/// The receiving side's UDP figures over its streams (mean jitter).
fn udp_stats(reports: &[StreamReport]) -> UdpStats {
    let jitter = reports.iter().map(|r| r.jitter).sum::<f64>() / reports.len().max(1) as f64;
    UdpStats {
        packets: reports.iter().map(|r| r.packets).sum(),
        lost: reports.iter().map(|r| r.lost).sum(),
        out_of_order: reports.iter().map(|r| r.out_of_order).sum(),
        jitter: Duration::try_from_secs_f64(jitter).unwrap_or_default(),
    }
}

/// The upload from the server's results: one entry per sending stream of
/// the client (`ids`), some bytes in all, capped at what was sent.
fn server_measured(
    server: &serde_json::Value,
    ids: &[usize],
    sent: u64,
    udp: bool,
) -> Result<Measured, IperfError> {
    let entries: Vec<StreamReport> = server["streams"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| {
            s["id"]
                .as_u64()
                .is_some_and(|id| ids.contains(&(id as usize)))
        })
        .map(|s| StreamReport {
            bytes: s["bytes"].as_f64().unwrap_or(0.0) as u64,
            packets: s["packets"].as_u64().unwrap_or(0),
            lost: s["errors"].as_u64().unwrap_or(0),
            out_of_order: s["outoforder"].as_u64(),
            jitter: s["jitter"].as_f64().unwrap_or(0.0),
        })
        .collect();
    let bytes: u64 = entries.iter().map(|r| r.bytes).sum();
    if entries.len() != ids.len() || bytes == 0 {
        return Err(IperfError::Failed(
            "no byte count in the server's results".into(),
        ));
    }
    Ok(Measured {
        bytes: bytes.min(sent),
        udp: udp.then(|| udp_stats(&entries)),
    })
}

/// A UDP stream to the server: esnet's hello datagram, then its reply.
fn udp_connect(addr: SocketAddr) -> Result<UdpSocket, IperfError> {
    let any: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(any).map_err(fail("UDP stream"))?;
    s.connect(addr).map_err(fail("UDP stream"))?;
    big_receive_buffer(&s);
    s.set_read_timeout(Some(CONTROL_TIMEOUT))
        .map_err(fail("UDP stream"))?;
    s.send(&UDP_HELLO).map_err(fail("UDP stream"))?;
    let mut b = [0u8; 4];
    match s.recv(&mut b) {
        Ok(4) if is_udp_reply(&b) => Ok(s),
        Ok(_) => Err(IperfError::Failed("unexpected UDP reply".into())),
        Err(e) if is_timeout(&e) => Err(IperfError::UdpBlocked),
        Err(e) => Err(fail("UDP stream")(e)),
    }
}

/// A large receive buffer, so this computer does not drop a fast UDP stream
/// before reading it (it would count as network loss).
fn big_receive_buffer(s: &UdpSocket) {
    let _ = socket2::SockRef::from(s).set_recv_buffer_size(4 << 20);
}

/// Sends numbered, timestamped datagrams of `len` bytes at `rate` bits/s
/// (0 = as fast as possible) until the end of the test.
fn udp_send(
    send: impl Fn(&[u8]) -> io::Result<usize>,
    rate: u64,
    len: usize,
    counters_64: bool,
    ended: &AtomicBool,
    counter: &AtomicU64,
) -> io::Result<StreamReport> {
    let mut buf = vec![0u8; len.max(16)];
    let start = Instant::now();
    let mut report = StreamReport::default();
    while !ended.load(Ordering::Relaxed) {
        if rate > 0 && report.bytes as f64 * 8.0 >= rate as f64 * start.elapsed().as_secs_f64() {
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        let seq = report.packets + 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        buf[0..4].copy_from_slice(&(now.as_secs() as u32).to_be_bytes());
        buf[4..8].copy_from_slice(&now.subsec_micros().to_be_bytes());
        if counters_64 {
            buf[8..16].copy_from_slice(&seq.to_be_bytes());
        } else {
            buf[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
        }
        match send(&buf) {
            Ok(n) => {
                report.packets = seq;
                report.bytes += n as u64;
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            // A full buffer, or Windows reporting an earlier ICMP error:
            // the datagram was not sent, try again.
            Err(e) if is_timeout(&e) || is_icmp_reset(&e) => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        }
    }
    Ok(report)
}

/// Download stream over UDP: the receiver's figures at the end of the test.
fn udp_receive(s: &UdpSocket, ended: &AtomicBool, counter: &AtomicU64) -> io::Result<StreamReport> {
    s.set_read_timeout(Some(POLL))?;
    let mut buf = vec![0u8; 65536];
    let mut rx = UdpReceiver::default();
    while !ended.load(Ordering::Relaxed) {
        match s.recv(&mut buf) {
            Ok(n) => {
                rx.datagram(&buf[..n], false);
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if is_timeout(&e) || is_icmp_reset(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(rx.report())
}

/// Receiver-side UDP figures, counted as esnet's iperf3 does: loss from the
/// gaps in the sequence numbers (a late datagram fills its gap back), and
/// the RFC 1889 jitter of the transit time.
#[derive(Default)]
struct UdpReceiver {
    report: StreamReport,
    last_transit: Option<f64>,
}

impl UdpReceiver {
    fn datagram(&mut self, buf: &[u8], counters_64: bool) {
        let r = &mut self.report;
        r.bytes += buf.len() as u64;
        let seq = match (counters_64, buf.get(8..16), buf.get(8..12)) {
            (true, Some(b), _) => u64::from_be_bytes(b.try_into().unwrap_or_default()),
            (false, _, Some(b)) => u32::from_be_bytes(b.try_into().unwrap_or_default()).into(),
            _ => return, // too short to carry a header
        };
        if seq > r.packets {
            r.lost += seq - r.packets - 1;
            r.packets = seq;
        } else {
            *r.out_of_order.get_or_insert(0) += 1;
            r.lost = r.lost.saturating_sub(1);
        }
        // The two clocks differ by a constant: it cancels out in the jitter.
        let be = |i: usize| {
            f64::from(u32::from_be_bytes([
                buf[i],
                buf[i + 1],
                buf[i + 2],
                buf[i + 3],
            ]))
        };
        let sent = be(0) + be(4) / 1e6;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        let transit = now - sent;
        if let Some(last) = self.last_transit {
            r.jitter += ((transit - last).abs() - r.jitter) / 16.0;
        }
        self.last_transit = Some(transit);
    }

    fn report(&self) -> StreamReport {
        StreamReport {
            out_of_order: Some(self.report.out_of_order.unwrap_or(0)),
            ..self.report
        }
    }
}

/// Windows reports an ICMP "port unreachable" received earlier as a reset on
/// a later UDP call; it says nothing about the datagram at hand.
fn is_icmp_reset(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
    )
}

/// esnet sends these as a host-order int: little-endian on x86 and ARM.
const UDP_HELLO: [u8; 4] = 0x3637_3839u32.to_le_bytes();
const UDP_REPLY: [u8; 4] = 0x3938_3736u32.to_le_bytes();

/// `value` or its legacy form (older iperf3), in either byte order.
fn udp_magic(b: &[u8], value: u32, legacy: u32) -> bool {
    [value, legacy]
        .iter()
        .any(|v| b == v.to_le_bytes() || b == v.to_be_bytes())
}

fn is_udp_reply(b: &[u8]) -> bool {
    udp_magic(b, 0x3938_3736, 987_654_321)
}

fn is_udp_hello(b: &[u8]) -> bool {
    udp_magic(b, 0x3637_3839, 123_456_789)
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
fn params(spec: &Spec, streams: usize) -> String {
    let secs = spec.duration.as_secs_f64().ceil().max(1.0) as u64;
    let mut extra = match spec.mode {
        Mode::Download => r#","reverse":true"#.to_string(),
        Mode::Both => r#","bidirectional":true"#.to_string(),
        Mode::Upload => String::new(),
    };
    let (proto, len) = match spec.udp_bps {
        None => ("tcp", BLOCK),
        Some(bps) => {
            // iperf3's bandwidth is per stream.
            extra += &format!(r#","bandwidth":{}"#, (bps / streams as u64).max(1));
            ("udp", UDP_LEN)
        }
    };
    format!(
        r#"{{"{proto}":true,"omit":0,"time":{secs},"num":0,"blockcount":0,"parallel":{streams}{extra},"len":{len},"pacing_timer":1000,"client_version":"3.17"}}"#
    )
}

/// The results message: one entry per stream, in creation order.
fn results_json(reports: &[StreamReport], secs: f64) -> String {
    let streams: Vec<String> = reports
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let ooo = r
                .out_of_order
                .map(|n| format!(r#","outoforder":{n}"#))
                .unwrap_or_default();
            format!(
                r#"{{"id":{},"bytes":{},"retransmits":-1,"jitter":{},"errors":{},"omitted_errors":0,"packets":{},"omitted_packets":0{ooo},"start_time":0,"end_time":{secs}}}"#,
                stream_id(i),
                r.bytes,
                r.jitter,
                r.lost,
                r.packets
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
        let reports: Vec<StreamReport> = counts.iter().map(|&b| tcp_report(b)).collect();
        write_json(&mut ctrl, &results_json(&reports, 2.0))?;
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
pub(super) mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A 2-stream TCP test (download when `reverse`): the bytes measured,
    /// and the live count.
    fn run(addr: SocketAddr, reverse: bool) -> (Result<u64, IperfError>, u64) {
        run_secs(addr, reverse, 2)
    }

    pub(in crate::speedtest) fn run_secs(
        addr: SocketAddr,
        reverse: bool,
        secs: u64,
    ) -> (Result<u64, IperfError>, u64) {
        let stop = AtomicBool::new(false);
        let live = Live::default();
        let spec = Spec {
            mode: if reverse {
                Mode::Download
            } else {
                Mode::Upload
            },
            streams: 2,
            duration: Duration::from_secs(secs),
            udp_bps: None,
        };
        let r = run_test(addr, &spec, &stop, &live)
            .map(|o| o.download.or(o.upload).map_or(0, |m| m.bytes));
        let counter = if reverse { &live.received } else { &live.sent };
        (r, counter.load(Ordering::Relaxed))
    }

    #[test]
    fn udp_loss_and_order_are_counted_like_iperf3() {
        let datagram = |seq: u32| {
            let mut b = vec![0u8; 20];
            b[8..12].copy_from_slice(&seq.to_be_bytes());
            b
        };
        let mut rx = UdpReceiver::default();
        for seq in [1, 2, 5, 3, 6] {
            rx.datagram(&datagram(seq), false);
        }
        // 3 and 4 were missing after 5, then 3 came late: 4 is lost.
        let r = rx.report();
        assert_eq!((r.packets, r.lost, r.out_of_order), (6, 1, Some(1)));
        assert_eq!(r.bytes, 100);
        // Too short for a header: bytes only.
        rx.datagram(&[0u8; 8], false);
        assert_eq!((rx.report().bytes, rx.report().packets), (108, 6));
        // 64-bit sequence numbers, when the client asks for them.
        let mut rx = UdpReceiver::default();
        let mut b = vec![0u8; 16];
        b[8..16].copy_from_slice(&3u64.to_be_bytes());
        rx.datagram(&b, true);
        assert_eq!((rx.report().packets, rx.report().lost), (3, 2));
    }

    #[test]
    fn udp_magic_numbers_are_accepted_in_both_byte_orders() {
        assert!(is_udp_hello(&UDP_HELLO) && is_udp_reply(&UDP_REPLY));
        assert!(is_udp_hello(&123_456_789u32.to_be_bytes()));
        assert!(is_udp_reply(&0x3938_3736u32.to_be_bytes()));
        // esnet picked values whose byte swap is the other one: the hello read
        // the other way round is the reply, so only the context tells them apart.
        assert_eq!(UDP_REPLY, 0x3637_3839u32.to_be_bytes());
    }

    fn describe(r: &Result<u64, IperfError>) -> String {
        match r {
            Ok(n) => format!("Ok({n})"),
            Err(IperfError::Busy) => "Busy".into(),
            Err(IperfError::UdpBlocked) => "UdpBlocked".into(),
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
        let up = |j: &serde_json::Value, ids: &[usize], sent| {
            server_measured(j, ids, sent, false).map(|m| m.bytes)
        };
        let two = json(r#"{"streams":[{"id":1,"bytes":100},{"id":3,"bytes":50}]}"#);
        assert!(matches!(up(&two, &[1, 3], 1000), Ok(150)));
        // Never more than the client sent.
        assert!(matches!(up(&two, &[1, 3], 120), Ok(120)));
        // Only the client's sending streams (both at once lists the others).
        assert!(matches!(up(&two, &[1], 1000), Ok(100)));
        // One entry per sending stream, and some bytes.
        assert!(up(&two, &[1, 3, 4], 1000).is_err());
        assert!(up(&json(r#"{"streams":[]}"#), &[], 1000).is_err());
        let zero = json(r#"{"streams":[{"id":1,"bytes":0}]}"#);
        assert!(up(&zero, &[1], 1000).is_err());
        assert!(up(&json("{}"), &[1], 1000).is_err());
        // UDP: the receiving server's figures.
        let udp =
            json(r#"{"streams":[{"id":1,"bytes":1000,"packets":100,"errors":2,"jitter":0.002}]}"#);
        let u = server_measured(&udp, &[1], 5000, true)
            .unwrap()
            .udp
            .unwrap();
        assert_eq!((u.packets, u.lost, u.out_of_order), (100, 2, None));
        assert!((u.jitter.as_secs_f64() - 0.002).abs() < 1e-9);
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

    /// Every mode (TCP and UDP at 50 Mbit/s; upload, download, both at once;
    /// 4 streams) against the public FR servers, each on the first free
    /// port. Needs the internet:
    /// `cargo test -- --ignored real_iperf --nocapture`
    #[test]
    #[ignore = "needs network access"]
    fn real_iperf() {
        use std::net::ToSocketAddrs;
        let stop = AtomicBool::new(false);
        let modes = [Mode::Upload, Mode::Download, Mode::Both];
        for udp_bps in [None, Some(50_000_000)] {
            for mode in modes {
                let spec = Spec {
                    mode,
                    streams: 4,
                    duration: Duration::from_secs(3),
                    udp_bps,
                };
                let mut done = false;
                for (host, port) in candidates(&Server::Auto).unwrap() {
                    let Some(addr) = (host.as_str(), port)
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut a| a.next())
                    else {
                        continue;
                    };
                    let live = Live::default();
                    match run_test(addr, &spec, &stop, &live) {
                        Ok(o) => {
                            for (name, m) in [("down", &o.download), ("up", &o.upload)] {
                                if let Some(m) = m {
                                    println!(
                                        "{mode:?} udp={udp_bps:?} {host}:{port} {name}: {} bytes, {:?}",
                                        m.bytes, m.udp
                                    );
                                    assert!(m.bytes > 100_000);
                                    assert_eq!(m.udp.is_some(), udp_bps.is_some());
                                }
                            }
                            done = true;
                            break;
                        }
                        Err(IperfError::Busy | IperfError::UdpBlocked) => continue,
                        Err(IperfError::Failed(e)) => {
                            println!("{mode:?} udp={udp_bps:?} {host}:{port}: {e}");
                            if e.starts_with("server error") {
                                panic!("{e}");
                            }
                        }
                    }
                }
                assert!(done, "{mode:?} udp={udp_bps:?}: no server took the test");
            }
        }
    }
}
