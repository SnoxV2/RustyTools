"""Sends files to VirusTotal and reports what its antivirus engines, sandboxes
and community say: `VT_API_KEY=... python3 virustotal.py FILE...`

With VT_SEND_ONLY=1 it stops once VirusTotal has accepted the files: they
are known and go through its antivirus engines and sandboxes, without waiting
for the results (a release does this; the report can be asked for later).

Writes a summary to the GitHub job page and the raw answers to vt-reports/.
A detection is a warning, not a failure: one engine out of 70 flagging an
unsigned program is usually a false positive, for a human to judge.
"""

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

API = os.environ.get("VT_API", "https://www.virustotal.com/api/v3")
KEY = os.environ.get("VT_API_KEY", "")
# The free API allows 4 requests a minute.
PAUSE = float(os.environ.get("VT_PAUSE", "16"))
# Sandboxes run the program after the antivirus scan, and take longer.
SANDBOX_WAIT = float(os.environ.get("VT_SANDBOX_WAIT", "900"))
ANALYSIS_TIMEOUT = 1800
SEND_ONLY = os.environ.get("VT_SEND_ONLY") == "1"
REPORTS = Path("vt-reports")


def call(url, body=None, content_type=None):
    """The JSON answer of one request, or None for a 404."""
    headers = {"x-apikey": KEY, "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    for attempt in range(5):
        time.sleep(PAUSE)
        request = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=300) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code != 429 and e.code < 500 or attempt == 4:
                sys.exit(f"::error::VirusTotal answered HTTP {e.code}: {e.read()[:300]!r}")
        except OSError as e:
            if attempt == 4:
                sys.exit(f"::error::VirusTotal cannot be reached: {e}")
        time.sleep(PAUSE * 2)


def upload(path):
    """Sends the file; returns the id of its analysis."""
    url = f"{API}/files"
    if path.stat().st_size > 32_000_000:
        url = call(f"{API}/files/upload_url")["data"]
    boundary = uuid.uuid4().hex
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{path.name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    )
    body = head.encode() + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    return call(url, body, f"multipart/form-data; boundary={boundary}")["data"]["id"]


def wait_for(analysis):
    deadline = time.monotonic() + ANALYSIS_TIMEOUT
    while True:
        report = call(f"{API}/analyses/{analysis}")
        if report and report["data"]["attributes"]["status"] == "completed":
            return report
        if time.monotonic() > deadline:
            return None


def save(name, report):
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / name).write_text(json.dumps(report, indent=2), encoding="utf-8")


def antivirus_lines(path, digest, report):
    lines = [f"## {path.name}", "", f"<https://www.virustotal.com/gui/file/{digest}>", ""]
    if report is None:
        return lines + ["The scan is still running: see the link.", ""]
    results = report["data"]["attributes"]["results"].values()
    flagged = [r for r in results if r["category"] in ("malicious", "suspicious")]
    clean = sum(r["category"] in ("undetected", "harmless") for r in results)
    lines += [f"**{len(flagged)} detection(s)** out of {len(flagged) + clean} engines.", ""]
    lines += [f"- {r['engine_name']}: `{r['result']}`" for r in flagged] + [""]
    if flagged:
        names = ", ".join(r["engine_name"] for r in flagged)
        print(f"::warning::{path.name} is flagged by {len(flagged)} engine(s): {names}")
    return lines


def section(title, found):
    found = sorted({" ".join(x.split()).replace("`", "'") for x in found})
    return [f"**{title}**", ""] + [f"- `{x}`" for x in found[:40]] + [""] if found else []


def sandbox_lines(report):
    runs = [run["attributes"] for run in (report or {}).get("data", [])]
    if not runs:
        return ["No sandbox report yet: see the Behavior tab of the link later.", ""]

    def each(field):
        return [x for run in runs for x in run.get(field) or []]

    return (
        section(
            "Sandboxes",
            [f"{r.get('sandbox_name')}: {', '.join(r.get('verdicts') or ['no verdict'])}" for r in runs],
        )
        + section(
            "MITRE ATT&CK techniques",
            [f"{t.get('id')} {t.get('signature_description')}" for t in each("mitre_attack_techniques")],
        )
        + section("Processes started", each("processes_created"))
        + section("Names resolved", [d.get("hostname") or "?" for d in each("dns_lookups")])
    )


def rule_lines(report):
    """The community rules that match the file, with what triggered them."""
    file = (report or {}).get("data", {}).get("attributes", {})
    sigma = [
        f"{rule.get('rule_level')}: {rule.get('rule_title')}: {context.get('values', 'no context')}"
        for rule in file.get("sigma_analysis_results", [])
        for context in rule.get("match_context") or [{}]
    ]
    yara = [f"{r.get('rule_name')}: {r.get('description')}" for r in file.get("crowdsourced_yara_results", [])]
    ids = [f"{r.get('alert_severity')}: {r.get('rule_msg')}" for r in file.get("crowdsourced_ids_results", [])]
    return (
        section("Tags", file.get("tags", []))
        + section("Sigma rules", sigma)
        + section("YARA rules", yara)
        + section("Network intrusion rules", ids)
    )


def contact_lines(title, report):
    """Addresses seen in the sandboxes: the system's own traffic is in there too."""
    found = []
    for contact in (report or {}).get("data", []):
        about = contact.get("attributes", {})
        flagged = about.get("last_analysis_stats", {}).get("malicious", 0)
        owner = about.get("as_owner") or about.get("registrar") or "unknown owner"
        found.append(f"{contact['id']} ({owner}), flagged by {flagged}")
    return section(title, found)


def comment_lines(report):
    return section("Comments", [c["attributes"]["text"] for c in (report or {}).get("data", [])])


def main(paths):
    if not KEY:
        print("::notice::No VT_API_KEY secret: nothing was sent to VirusTotal.")
        return
    files = [(p, hashlib.sha256(p.read_bytes()).hexdigest()) for p in paths]
    # Everything is sent first: VirusTotal knows the files even if the rest fails.
    analyses = []
    for path, digest in files:
        analyses.append(upload(path))
        print(f"sent {path.name} {digest}", flush=True)
    if SEND_ONLY:
        links = [f"- {path.name}: <https://www.virustotal.com/gui/file/{digest}>" for path, digest in files]
        summary = "\n".join(["## Sent to VirusTotal", "", *links, ""])
        print(summary)
        if "GITHUB_STEP_SUMMARY" in os.environ:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write(summary)
        return

    sections = []
    for (path, digest), analysis in zip(files, analyses):
        report = wait_for(analysis)
        save(f"{path.name}.antivirus.json", report)
        sections.append(antivirus_lines(path, digest, report))
        print(f"scanned {path.name}", flush=True)

    # The zips hold the same programs: only those are worth a sandbox report.
    time.sleep(SANDBOX_WAIT)
    for (path, digest), lines in zip(files, sections):
        if path.suffix != ".zip":
            report = call(f"{API}/files/{digest}/behaviours?limit=40")
            save(f"{path.name}.sandboxes.json", report)
            lines += sandbox_lines(report)
            for name, url, to_lines in (
                ("details", "", rule_lines),
                ("domains", "/contacted_domains?limit=40", lambda r: contact_lines("Domains contacted", r)),
                ("ips", "/contacted_ips?limit=40", lambda r: contact_lines("Addresses contacted", r)),
                ("comments", "/comments?limit=40", comment_lines),
            ):
                report = call(f"{API}/files/{digest}{url}")
                save(f"{path.name}.{name}.json", report)
                lines += to_lines(report)

    summary = "\n".join(line for lines in sections for line in lines)
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary)


if __name__ == "__main__":
    main([Path(p) for p in sys.argv[1:]])
