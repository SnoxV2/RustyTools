//! iperf3 server (TCP only): lets another RustyTools, or any iperf3 client,
//! run a test against this computer. One test at a time: like esnet's
//! iperf3, the server answers "busy" to other clients meanwhile.

use std::net::TcpListener;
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

/// The test in progress: its cookie, and where its data connections go.
struct Active {
    cookie: [u8; COOKIE_SIZE],
    streams: mpsc::Sender<TcpStream>,
}

type Report<'a> = &'a (dyn Fn(String) + Sync);

/// Serves tests on `listener` until `stop`; `report` gets one line per test.
pub(in crate::speedtest) fn serve(listener: TcpListener, stop: &AtomicBool, report: Report) {
    if listener.set_nonblocking(true).is_err() {
        return report("cannot set up the server socket".into());
    }
    let active: Mutex<Option<Active>> = Mutex::new(None);
    let pending = AtomicUsize::new(0);
    thread::scope(|sc| {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, peer)) => {
                    if pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING {
                        pending.fetch_sub(1, Ordering::SeqCst);
                        continue; // dropped: closes the connection
                    }
                    let (active, pending) = (&active, &pending);
                    sc.spawn(move || handle(s, peer, active, pending, stop, report));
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
                let _ = test.streams.send(s);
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
    let result = run_one(s, &streams, stop);
    *lock() = None;
    let ip = peer.ip();
    report(match result {
        Ok(line) => format!("{ip}: {line}"),
        Err(e) => format!("{ip}: test failed: {e}"),
    });
}

/// Plays the server side of one test on `ctrl`. Returns what was measured.
fn run_one(
    mut ctrl: TcpStream,
    streams: &Receiver<TcpStream>,
    stop: &AtomicBool,
) -> Result<String, String> {
    let io = |e: io::Error| io_text(&e);
    ctrl.set_nodelay(true).map_err(io)?;
    write_state(&mut ctrl, PARAM_EXCHANGE).map_err(io)?;
    let params = read_json(&mut ctrl).map_err(io)?;
    let parallel = params["parallel"].as_u64().unwrap_or(1);
    let time = params["time"].as_u64().unwrap_or(10);
    let reverse = params["reverse"] == true;
    let refused = if params["tcp"] != true || params["bidirectional"] == true {
        Some((
            IEUNIMP,
            "only TCP tests, one direction at a time, are supported",
        ))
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

    write_state(&mut ctrl, CREATE_STREAMS).map_err(io)?;
    let mut data = Vec::new();
    let limit = Instant::now() + CONTROL_TIMEOUT;
    while data.len() < parallel as usize {
        if stop.load(Ordering::Relaxed) {
            return Err("server stopped".into());
        }
        match streams.recv_timeout(POLL) {
            Ok(s) => data.push(s),
            Err(RecvTimeoutError::Timeout) if Instant::now() < limit => {}
            Err(_) => return Err("the data connections did not arrive".into()),
        }
    }
    // Short timeouts, so the streams notice the end of the test quickly even
    // when the client has stopped reading (shutdown does not unblock a send
    // on Windows).
    for s in &data {
        s.set_read_timeout(Some(POLL)).map_err(io)?;
        s.set_write_timeout(Some(POLL)).map_err(io)?;
    }
    write_state(&mut ctrl, TEST_START).map_err(io)?;
    write_state(&mut ctrl, TEST_RUNNING).map_err(io)?;

    // A test ended by byte count may take longer than `time`: the grace
    // covers short ones. shortcut: longer `-n` tests are cut, fine for RustyTools.
    let deadline = Instant::now() + Duration::from_secs(time.max(1) + 10);
    let start = Instant::now();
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
        let end = wait_test_end(&mut ctrl, deadline, stop);
        ended.store(true, Ordering::Relaxed);
        let counts: Vec<u64> = workers.into_iter().map(|w| w.join().unwrap_or(0)).collect();
        (end, counts)
    });
    let elapsed = start.elapsed().as_secs_f64();
    end?;

    ctrl.set_read_timeout(Some(CONTROL_TIMEOUT)).map_err(io)?;
    write_state(&mut ctrl, EXCHANGE_RESULTS).map_err(io)?;
    read_json(&mut ctrl).map_err(io)?; // the client's results: not needed
    write_json(&mut ctrl, &results_json(&counts, elapsed)).map_err(io)?;
    write_state(&mut ctrl, DISPLAY_RESULTS).map_err(io)?;
    // The measurement is complete: a lost goodbye changes nothing.
    let mut done = [0u8; 1];
    let _ = ctrl.read_exact(&mut done);

    let mbps = counts.iter().sum::<u64>() as f64 * 8.0 / elapsed.max(0.001) / 1e6;
    let (verb, side) = if reverse {
        ("sent", "its download")
    } else {
        ("received", "its upload")
    };
    Ok(format!(
        "{verb} {mbps:.1} Mbit/s over {elapsed:.0} s ({side}, {parallel} streams)"
    ))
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
        let counter = AtomicU64::new(0);
        let stop = AtomicBool::new(false);
        run_test(addr, reverse, 3, Duration::from_secs(secs), &stop, &counter)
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
            match test(addr, reverse, 1) {
                Ok(n) => assert!(n > 1_000_000, "{n}"),
                Err(IperfError::Busy) => panic!("busy"),
                Err(IperfError::Failed(m)) => panic!("{m}"),
            }
        }
        stop.store(true, Ordering::Relaxed);
        let t = Instant::now();
        handle.join().unwrap();
        assert!(t.elapsed() < Duration::from_secs(2));
        let lines = lines.lock().unwrap();
        assert!(lines[0].starts_with("127.0.0.1: sent "), "{lines:?}");
        assert!(lines[1].starts_with("127.0.0.1: received "), "{lines:?}");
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
    fn udp_tests_are_refused_with_an_iperf3_error() {
        let TestServer {
            addr, stop, lines, ..
        } = spawn();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&make_cookie()).unwrap();
        let mut b = [0u8; 9];
        s.read_exact(&mut b[..1]).unwrap();
        assert_eq!(b[0] as i8, PARAM_EXCHANGE);
        write_json(&mut s, r#"{"udp":true,"time":10,"parallel":1}"#).unwrap();
        s.read_exact(&mut b).unwrap();
        assert_eq!(b[0] as i8, SERVER_ERROR);
        assert_eq!(i32::from_be_bytes([b[1], b[2], b[3], b[4]]), IEUNIMP);
        // The server is free again for the next client.
        assert!(test(addr, true, 1).is_ok());
        stop.store(true, Ordering::Relaxed);
        assert!(lines.lock().unwrap()[0].contains("only TCP"));
    }
}
