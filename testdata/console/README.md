# Console demo logs

Three station exports covering one hour, 2026-12-15 09:00 to 10:00 Paris time (08:00 to 09:00 UTC). Each kind of incident the Console tells apart shows up once.

The test `demo_zips_show_one_incident_of_each_kind` in `src/console.rs` loads these zips and checks the headlines below. After editing `generate.py`, regenerate the zips with `python testdata/console/generate.py`.

## Try it

In the Console, click **Import zip** and select all three zips, then choose the **All** period. Use **Imports folder** to remove them afterwards.

## Stations

| Station | Hostname | Logs | What it covers |
|---|---|---|---|
| WS-01 | WS-ACCT-01 | ping 1.1.1.1, 8.8.8.8, srv-dc-01, prn-acct-01, 10.10.0.99; traceroute to 8.8.8.8; DNS monitoring; one speedtest | Timestamps at +01:00; `ERROR: General failure` pings |
| WS-02 | WS-RECEPTION-02 | ping 1.1.1.1, 8.8.8.8, srv-dc-01, restarted at 09:55; traceroute to 1.1.1.1; DNS monitoring; one MTU test | Clock 0.8 s fast; DNS timestamps without offset (old version); `TOO_BIG` in the MTU test (not an incident) |
| SRV-DC-01 | SRV-DC-01 | ping 1.1.1.1, 8.8.8.8 | Timestamps in UTC (+00:00) |

## Expected incidents (Paris time)

| # | At | Headline | What happens |
|---|---|---|---|
| — | all hour | Never answered | 10.10.0.99 never answers WS-01: grey row, not numbered |
| 1 | 09:05 | Network shared by WS-01, WS-02 · from hop 1 | Both workstations lose everything for 40 s, SRV-DC-01 is fine; DNS fails too |
| 2 | 09:10 | Upstream of SRV-DC-01, WS-01, WS-02 · from hop 1 | Every station loses everything for 30 s |
| 3 | 09:15 | WS-01's connection (first hop down) | WS-01 alone, its gateway does not answer either |
| 4 | 09:20 | Past hop 1 from WS-02 | WS-02 alone, hop 1 answers, loss from hop 2 |
| 5 | 09:25 | SRV-DC-01's connection | SRV-DC-01 alone, no traceroute |
| 6 | 09:30 | Path from WS-01, WS-02 to 1.1.1.1 · from hop 3 | 1.1.1.1 lost from both workstations, SRV-DC-01 still reaches it |
| 7 | 09:35 | 8.8.8.8 or its network | 8.8.8.8 lost from every station |
| 8 | 09:40 | Path from WS-02 to srv-dc-01 | Only WS-02 loses the server; WS-01 reaches it |
| 9 | 09:42 | prn-acct-01 or the path to it | A printer only WS-01 watches |
| 10 | 09:45 | DNS server 10.10.0.10 | That server fails from WS-01, 8.8.8.8 answers |
| 11 | 09:48 | DNS resolution | Every DNS server fails from WS-02, pings pass |
| 12 | 09:50 | Path from WS-01 to 8.8.8.8 | Latency spike, 14 ms to about 280 ms for 20 s (orange band) |
| 13 | 09:52 | Path from WS-02 to 1.1.1.1 | One lost ping |
| 14, 15 | 09:54:50, 09:55 | Path from WS-02 to 8.8.8.8 | One outage across a ping restart: two incidents, one per log file |

With the **Stations** filter you can see more headlines. For example, with only SRV-DC-01 shown, incident 5 becomes "SRV-DC-01's connection or upstream".
