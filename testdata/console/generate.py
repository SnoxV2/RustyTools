"""Writes the three demo station zips of testdata/console/.

One hour of logs, 2026-12-15 09:00 to 10:00 (Paris), from WS-01,
WS-02 and SRV-DC-01, with one incident of each kind the Console tells
apart. README.md lists them. Rerun after changing a scenario:

    python testdata/console/generate.py
"""

import json
import random
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARIS = timezone(timedelta(hours=1))
START = datetime(2026, 12, 15, 9, 0, 0, tzinfo=PARIS)
HOUR = 3600
random.seed(42)


def at(minute, second=0):
    return minute * 60 + second


# Lost stretches, in seconds from START: (from, to).
S1_SHARED = (at(5), at(5, 40))  # WS-01 + WS-02, SRV-DC-01 fine
S2_UPSTREAM = (at(10), at(10, 30))  # every station
S3_WS01_NIC = (at(15), at(15, 25))  # WS-01, first hop down
S4_WS02_WAN = (at(20), at(20, 35))  # WS-02, hop 1 answers
S5_SRV_CONN = (at(25), at(25, 30))  # SRV-DC-01 only
S6_PATH_1111 = (at(30), at(30, 30))  # 1.1.1.1 from both workstations
S7_8888_DOWN = (at(35), at(35, 30))  # 8.8.8.8 from everyone
S8_PATH_SRV = (at(40), at(40, 30))  # srv-dc-01 from WS-02
S9_PRINTER = (at(42), at(42, 40))  # prn-acct-01 from WS-01
S10_DNS_SRV = (at(45), at(45, 30))  # DNS 10.10.0.10 from WS-01
S11_DNS_ALL = (at(48), at(48, 30))  # every DNS server from WS-02
S12_SPIKE = (at(50), at(50, 20))  # 8.8.8.8 slow from WS-01
S13_BLIP = (at(52), at(52, 1))  # one lost ping, 1.1.1.1 from WS-02
S14_RESTART = (at(54, 50), at(55, 10))  # 8.8.8.8 from WS-02, across a ping restart
WS02_RESTART = at(55)  # WS-02 starts a new ping session here
ALWAYS = (0, HOUR)


def inside(t, *spans):
    return any(a <= t < b for a, b in spans)


# Which target each station loses, when.
LOST = {
    "WS-01": {
        "1.1.1.1": [S1_SHARED, S2_UPSTREAM, S3_WS01_NIC, S6_PATH_1111],
        "8.8.8.8": [S1_SHARED, S2_UPSTREAM, S3_WS01_NIC, S7_8888_DOWN],
        "srv-dc-01": [S1_SHARED, S2_UPSTREAM, S3_WS01_NIC],
        "prn-acct-01": [S1_SHARED, S2_UPSTREAM, S3_WS01_NIC, S9_PRINTER],
        "10.10.0.99": [ALWAYS],
    },
    "WS-02": {
        "1.1.1.1": [S1_SHARED, S2_UPSTREAM, S4_WS02_WAN, S6_PATH_1111, S13_BLIP],
        "8.8.8.8": [S1_SHARED, S2_UPSTREAM, S4_WS02_WAN, S7_8888_DOWN, S14_RESTART],
        "srv-dc-01": [S1_SHARED, S2_UPSTREAM, S4_WS02_WAN, S8_PATH_SRV],
    },
    "SRV-DC-01": {
        "1.1.1.1": [S2_UPSTREAM, S5_SRV_CONN],
        "8.8.8.8": [S2_UPSTREAM, S5_SRV_CONN, S7_8888_DOWN],
    },
}
ADDRESS = {
    "1.1.1.1": "1.1.1.1",
    "8.8.8.8": "8.8.8.8",
    "srv-dc-01": "10.10.0.10",
    "prn-acct-01": "10.10.0.50",
    "10.10.0.99": "10.10.0.99",
}
BASE_RTT = {"1.1.1.1": 9.0, "8.8.8.8": 14.0, "srv-dc-01": 0.6, "prn-acct-01": 1.2, "10.10.0.99": 0}
# The DNS server each station asks, and the ping target on the same path.
DNS = {
    "WS-01": {"10.10.0.10": "srv-dc-01", "8.8.8.8": "8.8.8.8"},
    "WS-02": {"10.10.0.10": "srv-dc-01", "8.8.8.8": "8.8.8.8"},
}
DNS_EXTRA = {"WS-01": {"10.10.0.10": [S10_DNS_SRV]}, "WS-02": {"10.10.0.10": [S11_DNS_ALL], "8.8.8.8": [S11_DNS_ALL]}}
# Traceroute: (target, hops), and the stretches where loss starts at a hop.
MTR = {
    "WS-01": (
        "8.8.8.8",
        ["10.10.0.1", "192.168.100.1", "62.34.0.5", "8.8.8.8"],
        [(S1_SHARED, 1), (S2_UPSTREAM, 1), (S3_WS01_NIC, 1), (S7_8888_DOWN, 4)],
    ),
    "WS-02": (
        "1.1.1.1",
        ["10.10.0.1", "192.168.100.1", "62.34.0.1", "1.1.1.1"],
        [(S1_SHARED, 1), (S2_UPSTREAM, 1), (S4_WS02_WAN, 2), (S6_PATH_1111, 3)],
    ),
}
STATIONS = {
    # id: (hostname, UTC offset it writes, clock error in seconds)
    "WS-01": ("WS-ACCT-01", PARIS, 0.0),
    "WS-02": ("WS-RECEPTION-02", PARIS, 0.8),
    "SRV-DC-01": ("SRV-DC-01", timezone.utc, -0.3),
}


def stamp(t, tz, skew, with_offset=True):
    when = (START + timedelta(seconds=t + skew)).astimezone(tz)
    text = when.strftime("%Y-%m-%d %H:%M:%S.") + f"{when.microsecond // 1000:03d}"
    if not with_offset:
        return text
    off = when.strftime("%z")
    return f"{text} {off[:3]}:{off[3:]}"


def file_stamp(t, tz):
    when = (START + timedelta(seconds=t)).astimezone(tz)
    return when.strftime("%Y%m%d_%H%M%S") + f"{when.microsecond // 1000:03d}"


def ping_files(sid):
    _, tz, skew = STATIONS[sid]
    sessions = [(0, HOUR)]
    if sid == "WS-02":
        sessions = [(0, WS02_RESTART), (WS02_RESTART, HOUR)]
    for begin, end in sessions:
        for target, lost in LOST[sid].items():
            lines = ["timestamp;target;ip;seq;status;rtt_ms;jitter_ms"]
            t, seq, last = float(begin), 0, None
            while t < end:
                if inside(t, *lost):
                    # Windows answers "General failure" when the NIC is down.
                    nic = sid == "WS-01" and inside(t, S3_WS01_NIC)
                    status = "ERROR: General failure" if nic else "TIMEOUT"
                    lines.append(f"{stamp(t, tz, skew)};{target};{ADDRESS[target]};{seq};{status};;")
                    t += 1.0 if nic else 2.0
                    last = None
                else:
                    rtt = BASE_RTT[target] * random.uniform(0.85, 1.25)
                    if sid == "WS-01" and target == "8.8.8.8" and inside(t, S12_SPIKE):
                        rtt = random.uniform(240, 320)
                    jitter = "" if last is None else f"{abs(rtt - last):.3f}"
                    lines.append(f"{stamp(t, tz, skew)};{target};{ADDRESS[target]};{seq};OK;{rtt:.3f};{jitter}")
                    last = rtt
                    t += 1.0
                seq += 1
            safe = target.replace(".", "_") if not target[0].isdigit() else target
            yield f"ping/ping_{file_stamp(begin, tz)}_{safe}.csv", lines


def mtr_file(sid):
    if sid not in MTR:
        return
    _, tz, skew = STATIONS[sid]
    target, hops, faults = MTR[sid]
    lines = ["timestamp;target;hop;ip;seq;status;rtt_ms"]
    for seq, t in enumerate(range(0, HOUR, 5)):
        first_lost = next((hop for span, hop in faults if inside(t, span)), None)
        for n, ip in enumerate(hops, start=1):
            when = stamp(t + n * 0.1, tz, skew)
            if first_lost is not None and n >= first_lost:
                lines.append(f"{when};{target};{n};{ip};{seq};TIMEOUT;")
            else:
                rtt = (1.0 + 4.0 * (n - 1)) * random.uniform(0.9, 1.2)
                lines.append(f"{when};{target};{n};{ip};{seq};OK;{rtt:.3f}")
    yield f"traceroute/mtr_{file_stamp(0, tz)}_{target}.csv", lines


def dns_file(sid):
    if sid not in DNS:
        return
    _, tz, skew = STATIONS[sid]
    # WS-02 runs an old version: no UTC offset in its DNS timestamps.
    with_offset = sid != "WS-02"
    lines = ["timestamp;server;type;query;status;rtt_ms;answer"]
    for t in range(0, HOUR, 5):
        for server, path in DNS[sid].items():
            when = stamp(t + 0.3, tz, skew, with_offset)
            fails = inside(t, *LOST[sid][path]) or inside(t, *DNS_EXTRA[sid].get(server, []))
            if fails:
                lines.append(f"{when};{server};A;intranet.corp.local;TIMEOUT;3000.000;")
            else:
                rtt = (2.0 if server.startswith("10.") else 18.0) * random.uniform(0.8, 1.3)
                lines.append(f"{when};{server};A;intranet.corp.local;OK;{rtt:.3f};10.10.0.20")
    yield f"dns/dnsmon_{file_stamp(0, tz)}.csv", lines


def text_files(sid):
    _, tz, skew = STATIONS[sid]
    if sid == "WS-01":
        yield f"speedtest/speedtest_{file_stamp(at(58), tz)}.csv", [
            "timestamp;server;test;download_mbps;upload_mbps;latency_ms;jitter_ms;download_latency_ms;"
            "upload_latency_ms;download_loss_pct;upload_loss_pct;download_udp_jitter_ms;upload_udp_jitter_ms",
            f"{stamp(at(58, 20), tz, skew)};10.10.0.10:5201;TCP;912.40;874.15;0.712;0.104;3.210;2.877;;;;",
        ]
    if sid == "WS-02":
        lines = ["timestamp;target;ip;payload;packet_size;attempt;result;rtt_ms"]
        for i, (payload, result) in enumerate(
            [(1472, "TOO_BIG"), (1400, "TOO_BIG"), (1372, "OK"), (1386, "TOO_BIG"), (1379, "OK"), (1382, "OK"), (1384, "TOO_BIG")]
        ):
            rtt = f"{random.uniform(12, 16):.3f}" if result == "OK" else ""
            lines.append(f"{stamp(at(57, i * 2), tz, skew)};8.8.8.8;8.8.8.8;{payload};{payload + 28};1;{result};{rtt}")
        yield f"mtu/mtu_{file_stamp(at(57), tz)}_8.8.8.8.csv", lines


def main():
    exported = START + timedelta(seconds=HOUR + 60)
    for sid, (hostname, tz, _) in STATIONS.items():
        off = exported.astimezone(tz).strftime("%z")
        station = {
            "id": sid,
            "hostname": hostname,
            "os": "windows",
            "utc_offset": f"{off[:3]}:{off[3:]}",
            "version": "1.5.3",
            "exported_utc": exported.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        name = f"rustytools-logs-{sid}-{exported.astimezone(timezone.utc):%Y%m%dT%H%MZ}.zip"
        with zipfile.ZipFile(HERE / name, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("station.json", json.dumps(station, indent=2))
            for gen in (ping_files, mtr_file, dns_file, text_files):
                for path, lines in gen(sid):
                    z.writestr(path, "\n".join(lines) + "\n")
        print(name)


if __name__ == "__main__":
    main()
