//! iperf3 server (TCP and UDP, one way or both at once): lets another
//! RustyTools, or any iperf3 client, run a test against this computer. One
//! test at a time: like esnet's iperf3, the server answers "busy" to other
//! clients meanwhile.

use std::net::{IpAddr, TcpListener};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Mutex;

use super::*;

/// Longest test accepted, in seconds, and most parallel streams (esnet's
/// own limit is 128).
const MAX_TIME_S: u64 = 300;
const MAX_STREAMS: u64 = 128;
/// Connections waiting for their cookie at once; more are dropped, so a port
/// scan or a flood cannot pile up threads.
const MAX_PENDING: usize = 64;
const ACCEPT_POLL: Duration = Duration::from_millis(100);

// esnet error codes (iperf_api.h), shown as text by an iperf3 client.
const IEDURATION: i32 = 5;
const IENUMSTREAMS: i32 = 6;
const IEUNIMP: i32 = 13;

/// The test in progress: its cookie, and where its data connections go
/// (with their accept order: a bidirectional test needs it).
struct Active {
    cookie: [u8; COOKIE_SIZE],
    streams: mpsc::Sender<(u64, TcpStream)>,
}

type Report<'a> = &'a (dyn Fn(String) + Sync);

/// Serves tests on `listener` until `stop`; `report` gets one line per test.
pub(in crate::speedtest) fn serve(listener: TcpListener, stop: &AtomicBool, report: Report) {
    if listener.set_nonblocking(true).is_err() {
        return report("cannot set up the server socket".into());
    }
    let active: Mutex<Option<Active>> = Mutex::new(None);
    let pending = AtomicUsize::new(0);
    let mut accepted = 0u64;
    thread::scope(|sc| {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, peer)) => {
                    if pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING {
                        pending.fetch_sub(1, Ordering::SeqCst);
                        continue; // dropped: closes the connection
                    }
                    accepted += 1;
                    let (seq, active, pending) = (accepted, &active, &pending);
                    sc.spawn(move || handle(s, peer, seq, active, pending, stop, report));
                }
                // Nothing to accept, or a transient error (e.g. out of sockets).
                Err(_) => thread::sleep(ACCEPT_POLL),
            }
        }
    });
}

/// Routes a new connection by its cookie: a data connection of the test in
/// progress, another client while busy, or a new test.
fn handle(
    mut s: TcpStream,
    peer: SocketAddr,
    seq: u64,
    active: &Mutex<Option<Active>>,
    pending: &AtomicUsize,
    stop: &AtomicBool,
    report: Report,
) {
    let mut cookie = [0u8; COOKIE_SIZE];
    // Windows sockets inherit non-blocking mode from the listener.
    let ok = s.set_nonblocking(false).is_ok()
        && s.set_read_timeout(Some(CONTROL_TIMEOUT)).is_ok()
        && s.set_write_timeout(Some(WRITE_TIMEOUT)).is_ok()
        && s.read_exact(&mut cookie).is_ok();
    pending.fetch_sub(1, Ordering::SeqCst);
    if !ok {
        return; // e.g. a latency probe, which closes before sending anything
    }
    let lock = || active.lock().unwrap_or_else(|e| e.into_inner());
    let streams = {
        let mut a = lock();
        match &*a {
            Some(test) if test.cookie == cookie => {
                let _ = test.streams.send((seq, s));
                return;
            }
            Some(_) => {
                let _ = s.write_all(&[ACCESS_DENIED as u8]);
                return;
            }
            None => {
                let (tx, rx) = mpsc::channel();
                *a = Some(Active {
                    cookie,
                    streams: tx,
                });
                rx
            }
        }
    };
    let result = run_one(s, &streams, stop, peer.ip());
    *lock() = None;
    let ip = peer.ip();
    report(match result {
        Ok(line) => format!("{ip}: {line}"),
        Err(e) => format!("{ip}: test failed: {e}"),
    });
}

/// Plays the server side of one test on `ctrl`, from `client`. Returns what
/// was measured.
fn run_one(
    mut ctrl: TcpStream,
    streams: &Receiver<(u64, TcpStream)>,
    stop: &AtomicBool,
    client: IpAddr,
) -> Result<String, String> {
    let io = |e: io::Error| io_text(&e);
    ctrl.set_nodelay(true).map_err(io)?;
    write_state(&mut ctrl, PARAM_EXCHANGE).map_err(io)?;
    let params = read_json(&mut ctrl).map_err(io)?;
    let parallel = params["parallel"].as_u64().unwrap_or(1);
    let time = params["time"].as_u64().unwrap_or(10);
    let udp = params["udp"] == true;
    let mode = if params["bidirectional"] == true {
        Mode::Both
    } else if params["reverse"] == true {
        Mode::Download
    } else {
        Mode::Upload
    };
    let refused = if (params["tcp"] == true) == udp {
        Some((IEUNIMP, "only TCP and UDP tests are supported"))
    } else if !(1..=MAX_STREAMS).contains(&parallel) {
        Some((IENUMSTREAMS, "too many parallel streams"))
    } else if time > MAX_TIME_S {
        Some((IEDURATION, "test too long"))
    } else {
        None
    };
    if let Some((code, why)) = refused {
        write_state(&mut ctrl, SERVER_ERROR).map_err(io)?;
        let mut e = code.to_be_bytes().to_vec();
        e.extend_from_slice(&0i32.to_be_bytes());
        let _ = ctrl.write_all(&e);
        return Err(why.into());
    }
    let n = parallel as usize;
    let total = if mode == Mode::Both { 2 * n } else { n };
    // Whether this server sends on stream `i`.
    let sends = |i: usize| !client_sends(mode, i, n);

    // UDP streams arrive at the control connection's own address and port.
    let udp_socket = if udp {
        let s = UdpSocket::bind(ctrl.local_addr().map_err(io)?).map_err(io)?;
        big_receive_buffer(&s);
        s.set_read_timeout(Some(POLL)).map_err(io)?;
        s.set_write_timeout(Some(POLL)).map_err(io)?;
        Some(s)
    } else {
        None
    };
    write_state(&mut ctrl, CREATE_STREAMS).map_err(io)?;
    let (mut tcp, peers) = match &udp_socket {
        None => (tcp_streams(streams, total, stop)?, Vec::new()),
        Some(s) => (Vec::new(), udp_hellos(s, total, client, stop)?),
    };
    write_state(&mut ctrl, TEST_START).map_err(io)?;
    write_state(&mut ctrl, TEST_RUNNING).map_err(io)?;

    // UDP sending: iperf3's per-stream rate (its default is 1 Mbit/s),
    // datagram size and sequence number size.
    let rate = params["bandwidth"].as_u64().unwrap_or(1_000_000);
    let len = params["len"].as_u64().unwrap_or(1460).clamp(16, 65_507) as usize;
    let counters_64 = matches!(params["udp_counters_64bit"].as_u64(), Some(v) if v != 0)
        || params["udp_counters_64bit"] == true;

    // A test ended by byte count may take longer than `time`: the grace
    // covers short ones. shortcut: longer `-n` tests are cut, fine for RustyTools.
    let deadline = Instant::now() + Duration::from_secs(time.max(1) + 10);
    let start = Instant::now();
    let ended = AtomicBool::new(false);
    let unused = AtomicU64::new(0);
    let (end, reports) = thread::scope(|sc| {
        let (ended, unused, peers) = (&ended, &unused, &peers);
        let mut workers = Vec::new();
        match &udp_socket {
            None => {
                for (i, s) in tcp.iter_mut().enumerate() {
                    let tx = sends(i);
                    workers.push(sc.spawn(move || {
                        let bytes = if tx { pour(s, ended) } else { drain(s, ended) };
                        vec![(i, tcp_report(bytes))]
                    }));
                }
            }
            Some(socket) => {
                let receives: Vec<bool> = (0..total).map(|i| !sends(i)).collect();
                if receives.contains(&true) {
                    workers.push(
                        sc.spawn(move || udp_drain(socket, peers, &receives, counters_64, ended)),
                    );
                }
                for (i, &peer) in peers.iter().enumerate().filter(|(i, _)| sends(*i)) {
                    workers.push(sc.spawn(move || {
                        let send = |b: &[u8]| socket.send_to(b, peer);
                        let r = udp_send(send, rate, len, counters_64, ended, unused);
                        vec![(i, r.unwrap_or_default())]
                    }));
                }
            }
        }
        let end = wait_test_end(&mut ctrl, deadline, stop);
        ended.store(true, Ordering::Relaxed);
        let mut reports = vec![StreamReport::default(); total];
        for w in workers {
            for (i, r) in w.join().unwrap_or_default() {
                reports[i] = r;
            }
        }
        (end, reports)
    });
    let elapsed = start.elapsed().as_secs_f64();
    end?;

    ctrl.set_read_timeout(Some(CONTROL_TIMEOUT)).map_err(io)?;
    write_state(&mut ctrl, EXCHANGE_RESULTS).map_err(io)?;
    read_json(&mut ctrl).map_err(io)?; // the client's results: not needed
    write_json(&mut ctrl, &results_json(&reports, elapsed)).map_err(io)?;
    write_state(&mut ctrl, DISPLAY_RESULTS).map_err(io)?;
    // The measurement is complete: a lost goodbye changes nothing.
    let mut done = [0u8; 1];
    let _ = ctrl.read_exact(&mut done);

    let side = |sent: bool| -> Vec<StreamReport> {
        (0..total)
            .filter(|&i| sends(i) == sent)
            .map(|i| reports[i])
            .collect()
    };
    let mbps = |r: &[StreamReport]| {
        r.iter().map(|r| r.bytes).sum::<u64>() as f64 * 8.0 / elapsed.max(0.001) / 1e6
    };
    let mut parts = Vec::new();
    if mode != Mode::Download {
        let received = side(false);
        let mut part = format!("received {:.1} Mbit/s", mbps(&received));
        if udp {
            let u = udp_stats(&received);
            part += &format!(
                " (loss {:.2}%, jitter {:.2} ms)",
                u.loss_pct(),
                u.jitter.as_secs_f64() * 1000.0
            );
        }
        parts.push(part);
    }
    if mode != Mode::Upload {
        parts.push(format!("sent {:.1} Mbit/s", mbps(&side(true))));
    }
    let proto = if udp { "UDP" } else { "TCP" };
    Ok(format!(
        "{proto}: {}, {n} streams, {elapsed:.0} s",
        parts.join(", ")
    ))
}

/// The test's `total` TCP data connections, in the order the client opened
/// them (it decides which ones send in a bidirectional test).
fn tcp_streams(
    streams: &Receiver<(u64, TcpStream)>,
    total: usize,
    stop: &AtomicBool,
) -> Result<Vec<TcpStream>, String> {
    let mut data = Vec::new();
    let limit = Instant::now() + CONTROL_TIMEOUT;
    while data.len() < total {
        if stop.load(Ordering::Relaxed) {
            return Err("server stopped".into());
        }
        match streams.recv_timeout(POLL) {
            Ok(s) => data.push(s),
            Err(RecvTimeoutError::Timeout) if Instant::now() < limit => {}
            Err(_) => return Err("the data connections did not arrive".into()),
        }
    }
    data.sort_by_key(|(seq, _)| *seq);
    // Short timeouts, so the streams notice the end of the test quickly even
    // when the client has stopped reading (shutdown does not unblock a send
    // on Windows).
    data.into_iter()
        .map(|(_, s)| {
            s.set_read_timeout(Some(POLL))
                .and_then(|()| s.set_write_timeout(Some(POLL)))
                .map(|()| s)
                .map_err(|e| io_text(&e))
        })
        .collect()
}

/// The test's `total` UDP streams: each one's hello datagram, answered, in
/// arrival order. Only from the control connection's host, so a forged
/// hello cannot aim the server's datagrams at someone else.
fn udp_hellos(
    s: &UdpSocket,
    total: usize,
    client: IpAddr,
    stop: &AtomicBool,
) -> Result<Vec<SocketAddr>, String> {
    let limit = Instant::now() + CONTROL_TIMEOUT;
    let mut peers = Vec::new();
    let mut b = [0u8; 64];
    while peers.len() < total {
        if stop.load(Ordering::Relaxed) {
            return Err("server stopped".into());
        }
        if Instant::now() >= limit {
            return Err("the UDP streams did not arrive (UDP blocked on the way?)".into());
        }
        match s.recv_from(&mut b) {
            Ok((4, peer)) if peer.ip() == client && is_udp_hello(&b[..4]) => {
                if !peers.contains(&peer) {
                    peers.push(peer);
                }
                let _ = s.send_to(&UDP_REPLY, peer);
            }
            Ok(_) => {}
            Err(e) if is_timeout(&e) || is_icmp_reset(&e) => {}
            Err(e) => return Err(io_text(&e)),
        }
    }
    Ok(peers)
}

/// Receives the client's UDP streams (`receives[i]`) on the shared socket
/// until the end of the test; their figures, by stream.
fn udp_drain(
    s: &UdpSocket,
    peers: &[SocketAddr],
    receives: &[bool],
    counters_64: bool,
    ended: &AtomicBool,
) -> Vec<(usize, StreamReport)> {
    let mut rx: Vec<UdpReceiver> = peers.iter().map(|_| UdpReceiver::default()).collect();
    let mut buf = vec![0u8; 65536];
    while !ended.load(Ordering::Relaxed) {
        match s.recv_from(&mut buf) {
            Ok((n, from)) => {
                if let Some(i) = peers.iter().position(|p| *p == from) {
                    if receives[i] {
                        rx[i].datagram(&buf[..n], counters_64);
                    }
                }
            }
            Err(e) if is_timeout(&e) || is_icmp_reset(&e) => {}
            // Unexpected: do not spin on it until the end of the test.
            Err(_) => thread::sleep(Duration::from_millis(1)),
        }
    }
    rx.iter()
        .enumerate()
        .filter(|(i, _)| receives[*i])
        .map(|(i, r)| (i, r.report()))
        .collect()
}

/// Waits for the client's TEST_END on the control connection.
fn wait_test_end(ctrl: &mut TcpStream, deadline: Instant, stop: &AtomicBool) -> Result<(), String> {
    ctrl.set_read_timeout(Some(POLL)).map_err(|e| io_text(&e))?;
    let mut b = [0u8; 1];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("server stopped".into());
        }
        if Instant::now() >= deadline {
            return Err("the client did not end the test in time".into());
        }
        match ctrl.read(&mut b) {
            Ok(0) => return Err("the client closed the connection".into()),
            Ok(_) if b[0] as i8 == TEST_END => return Ok(()),
            // e.g. CLIENT_TERMINATE, sent by iperf3 on Ctrl+C.
            Ok(_) => return Err("the client stopped the test".into()),
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(io_text(&e)),
        }
    }
}

fn write_state(ctrl: &mut TcpStream, state: i8) -> io::Result<()> {
    ctrl.write_all(&[state as u8])
}

/// Client upload: counts what arrives until the end of the test.
fn drain(s: &mut TcpStream, ended: &AtomicBool) -> u64 {
    let mut buf = vec![0u8; BLOCK];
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

/// Client download: sends until the end of the test.
fn pour(s: &mut TcpStream, ended: &AtomicBool) -> u64 {
    let buf = vec![0u8; BLOCK];
    let mut total = 0;
    while !ended.load(Ordering::Relaxed) {
        match s.write(&buf) {
            Ok(n) => total += n as u64,
            // A slow client: keep trying until the end of the test.
            Err(e) if is_timeout(&e) => {}
            Err(_) => break,
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct TestServer {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        lines: Arc<Mutex<Vec<String>>>,
        handle: thread::JoinHandle<()>,
    }

    /// A server on a free localhost port.
    fn spawn() -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let handle = {
            let (stop, lines) = (stop.clone(), lines.clone());
            thread::spawn(move || {
                serve(listener, &stop, &|l| lines.lock().unwrap().push(l));
            })
        };
        TestServer {
            addr,
            stop,
            lines,
            handle,
        }
    }

    fn test(addr: SocketAddr, reverse: bool, secs: u64) -> Result<u64, IperfError> {
        super::super::tests::run_secs(addr, reverse, secs).0
    }

    #[test]
    fn udp_and_both_directions_at_once_work() {
        let TestServer {
            addr, stop, lines, ..
        } = spawn();
        let no_stop = AtomicBool::new(false);
        let run = |mode, udp_bps| {
            let spec = Spec {
                mode,
                streams: 2,
                duration: Duration::from_secs(1),
                udp_bps,
            };
            run_test(addr, &spec, &no_stop, &Live::default()).unwrap()
        };
        let both = run(Mode::Both, None);
        for m in [both.download, both.upload] {
            assert!(m.is_some_and(|m| m.bytes > 1_000_000 && m.udp.is_none()));
        }
        for mode in [Mode::Upload, Mode::Download, Mode::Both] {
            let o = run(mode, Some(20_000_000));
            assert_eq!(o.download.is_some(), mode != Mode::Upload);
            assert_eq!(o.upload.is_some(), mode != Mode::Download);
            for m in [o.download, o.upload].into_iter().flatten() {
                // 20 Mbit/s for about 1 s: about 2.5 MB, nothing lost here.
                // A loaded CI runner sends slower (1.4 MB seen on Windows):
                // the floor only proves data flowed, the cap that the rate
                // is held.
                assert!(
                    (500_000..4_000_000).contains(&m.bytes),
                    "{mode:?}: {}",
                    m.bytes
                );
                let u = m.udp.unwrap();
                assert!(u.packets > 300 && u.loss_pct() < 5.0, "{mode:?}: {u:?}");
                assert!(u.out_of_order.is_some(), "our server reports it");
            }
        }
        stop.store(true, Ordering::Relaxed);
        let lines = lines.lock().unwrap();
        assert!(
            lines[0].starts_with("127.0.0.1: TCP: received "),
            "{lines:?}"
        );
        assert!(lines[0].contains(", sent "), "{lines:?}");
        assert!(
            lines[1].starts_with("127.0.0.1: UDP: received "),
            "{lines:?}"
        );
        assert!(lines[1].contains("loss"), "{lines:?}");
    }

    #[test]
    fn a_rustytools_client_measures_both_directions() {
        let TestServer {
            addr,
            stop,
            lines,
            handle,
        } = spawn();
        // Latency probes (connect then close) must not disturb the server.
        assert_eq!(connect_times(addr, 3).len(), 3);
        for reverse in [true, false] {
            let n = test(addr, reverse, 1).unwrap();
            assert!(n > 1_000_000, "{n}");
        }
        stop.store(true, Ordering::Relaxed);
        let t = Instant::now();
        handle.join().unwrap();
        assert!(t.elapsed() < Duration::from_secs(2));
        let lines = lines.lock().unwrap();
        assert!(lines[0].starts_with("127.0.0.1: TCP: sent "), "{lines:?}");
        assert!(
            lines[1].starts_with("127.0.0.1: TCP: received "),
            "{lines:?}"
        );
    }

    #[test]
    fn a_second_client_is_told_the_server_is_busy() {
        let TestServer { addr, stop, .. } = spawn();
        let first = thread::spawn(move || test(addr, true, 2).is_ok());
        thread::sleep(Duration::from_millis(500));
        assert!(matches!(test(addr, true, 1), Err(IperfError::Busy)));
        assert!(first.join().unwrap());
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn other_protocols_are_refused_with_an_iperf3_error() {
        let TestServer {
            addr, stop, lines, ..
        } = spawn();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&make_cookie()).unwrap();
        let mut b = [0u8; 9];
        s.read_exact(&mut b[..1]).unwrap();
        assert_eq!(b[0] as i8, PARAM_EXCHANGE);
        write_json(&mut s, r#"{"sctp":true,"time":10,"parallel":1}"#).unwrap();
        s.read_exact(&mut b).unwrap();
        assert_eq!(b[0] as i8, SERVER_ERROR);
        assert_eq!(i32::from_be_bytes([b[1], b[2], b[3], b[4]]), IEUNIMP);
        // The server is free again for the next client.
        assert!(test(addr, true, 1).is_ok());
        stop.store(true, Ordering::Relaxed);
        assert!(lines.lock().unwrap()[0].contains("only TCP"));
    }
}
