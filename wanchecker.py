#!/usr/bin/env python3
"""WANchecker: independent, local-first GNU/Linux WAN diagnostics."""
import argparse
import csv
import fcntl
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import re
import sqlite3
import statistics
import subprocess
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

DEFAULT = {
    "timezone": "Europe/Sarajevo",
    "ping_targets": {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google"},
    "https_targets": {"https://nettest.rak.ba/": "RAK website"},
}
STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home()/".local/state"))/"wanchecker"
CONFIG = Path(os.environ.get("XDG_CONFIG_HOME", Path.home()/".config"))/"wanchecker/config.json"


def valid(value):
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value >= 0)


def number(value):
    return f"{value:.2f}" if valid(value) else "N/A"


def p95(values):
    return sorted(values)[math.ceil(len(values)*.95)-1] if values else None


def run(argv, timeout):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, "LC_ALL": "C"})
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 124, ""


def load_config(path):
    cfg = {**DEFAULT, **(json.loads(path.read_text()) if path.exists() else {})}
    ZoneInfo(cfg["timezone"])
    for kind in ("ping_targets", "https_targets"):
        targets = cfg[kind]
        if not isinstance(targets, dict) or len(targets) > 12:
            raise ValueError(f"{kind}: expected at most 12 targets")
        for target, label in targets.items():
            if not isinstance(label, str) or not label.strip() or len(label) > 80:
                raise ValueError("Invalid target label")
            if kind == "ping_targets":
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", target):
                    raise ValueError(f"Invalid IPv4 host: {target}")
            else:
                url = urlsplit(target)
                if (url.scheme != "https" or not url.hostname or url.username
                        or url.password or url.query or url.fragment):
                    raise ValueError("HTTPS target must not contain credentials or query/fragment")
    return cfg


def ping(target):
    rc, out = run(["ping", "-4", "-n", "-c", "5", "-W", "2", "-w", "12", "--", target], 15)
    loss = re.search(r"([\d.]+)% packet loss", out)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", out)
    return {"rc": rc, "loss_pct": float(loss[1]) if loss else None,
            "avg_ms": float(rtt[2]) if rtt else None,
            "max_ms": float(rtt[3]) if rtt else None,
            "rtt_mdev_ms": float(rtt[4]) if rtt else None}


def https(url):
    rc, out = run(["curl", "-q", "-4", "-sS", "--proto", "=https",
                   "--connect-timeout", "8", "--max-time", "15", "-o", "/dev/null",
                   "-w", "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_total}",
                   "--", url], 18)
    result = {"rc": rc}
    try:
        status, *times = out.split()
        if len(times) != 4:
            raise ValueError("Unexpected output")
        result.update(http=int(status), **dict(zip(
            ("dns_s", "tcp_s", "tls_s", "total_s"), map(float, times))))
    except ValueError:
        result["http"] = None
    return result


def connect(path, readonly=False):
    if readonly:
        con = sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=30)
        con.execute("PRAGMA query_only=ON")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(path, timeout=30)
        for table in ("samples", "speed"):
            con.execute(f"CREATE TABLE IF NOT EXISTS {table} (ts INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        con.commit()
    return con


def probe(path, cfg):
    path.parent.mkdir(parents=True, exist_ok=True)
    with (path.parent/"measurement.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Skipped: another measurement holds the lock.")
            return
        now = int(time.time())
        data = {"ping": {t: ping(t) for t in cfg["ping_targets"]},
                "https": {t: https(t) for t in cfg["https_targets"]}}
        con = connect(path)
        try:
            with con:
                con.execute("INSERT INTO samples VALUES (?,?)", (now, json.dumps(data)))
        finally:
            con.close()
        print(json.dumps(data))


FIELDS = ("timestamp", "kind", "target", "rc", "rtt_ms", "max_ms", "jitter_ms",
          "loss_pct", "http_status", "dns_s", "tcp_s", "tls_s", "total_s",
          "download_mbps", "upload_mbps", "loaded_download_max_ms", "loaded_upload_max_ms")


def records(path, cfg):
    """Only allowlisted numeric fields and configured display labels leave the DB."""
    con = connect(path, readonly=True)
    try:
        con.execute("BEGIN")
        for ts, raw in con.execute("SELECT ts,data FROM samples ORDER BY ts"):
            data = json.loads(raw)
            for kind, mapping in (("ping", cfg["ping_targets"]), ("https", cfg["https_targets"])):
                for target, result in data.get(kind, {}).items():
                    if target not in mapping:
                        continue
                    row = {"timestamp": ts, "kind": kind, "target": mapping[target]}
                    keys = ({"rc":"rc", "avg_ms":"rtt_ms", "max_ms":"max_ms",
                             "rtt_mdev_ms":"jitter_ms", "loss_pct":"loss_pct"}
                            if kind == "ping" else
                            {"rc":"rc", "http":"http_status", "dns_s":"dns_s",
                             "tcp_s":"tcp_s", "tls_s":"tls_s", "total_s":"total_s"})
                    for src, dst in keys.items():
                        v = result.get(src)
                        if valid(v) or (src == "rc" and isinstance(v, int)):
                            row[dst] = v
                    yield row
        for ts, raw in con.execute("SELECT ts,data FROM speed ORDER BY ts"):
            data = json.loads(raw)
            method = data.get("method")
            row = {"timestamp": ts, "kind":"speed",
                   "target": {"rak-nettest":"RAK NetTest (acceptance unverified)",
                              "ookla-native":"Ookla (supplementary)"}.get(method, "Other throughput")}
            if isinstance(data.get("rc"), int):
                row["rc"] = data["rc"]
            if data.get("rc") == 0:
                keys = {"download_mbps":"download_mbps", "upload_mbps":"upload_mbps",
                        "ping_ms":"rtt_ms", "packet_loss_pct":"loss_pct",
                        "download_latency_max_ms":"loaded_download_max_ms",
                        "upload_latency_max_ms":"loaded_upload_max_ms"}
                for src, dst in keys.items():
                    if valid(data.get(src)):
                        row[dst] = data[src]
            yield row
    finally:
        con.close()


def summary(rows):
    lines = []
    for target in sorted({r["target"] for r in rows if r["kind"] == "ping"}):
        group = [r for r in rows if r["kind"] == "ping" and r["target"] == target]
        rtts = [r["rtt_ms"] for r in group if "rtt_ms" in r]
        loss = [r["loss_pct"] for r in group if "loss_pct" in r]
        lines.append(f"{target}: RTT median {number(statistics.median(rtts) if rtts else None)} ms; "
                     f"p95 {number(p95(rtts))} ms; loss events {sum(v>0 for v in loss)}/{len(loss)}; "
                     f"worst loss {number(max(loss) if loss else None)}%; RTT coverage {len(rtts)}/{len(group)}")
    return lines


def atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
        name = f.name
        try:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            os.unlink(name)
            raise
    try:
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def esc(value):
    return html.escape(str(value), quote=True)


def stamp(ts, tz):
    return datetime.fromtimestamp(ts, tz).isoformat(timespec="seconds")


def csv_text(rows, tz):
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=FIELDS)
    writer.writeheader()
    for row in rows:
        row = {**row, "timestamp": stamp(row["timestamp"], tz)}
        for key, value in row.items():
            if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                row[key] = "'"+value
        writer.writerow(row)
    return buf.getvalue()


def chart(rows, metric, label, start, end, tz, scale=None):
    values = [(r["timestamp"], r[metric]) for r in rows if metric in r]
    if not values:
        return ""
    top = scale or max(1, max(v for _, v in values))
    dots = []
    for ts, value in values:
        x = 54 + 690*(ts-start)/max(1,end-start)
        y = 190 - 160*min(value/top, 1)
        dots.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="2.6"><title>{esc(stamp(ts,tz))} — {value:.2f}</title></circle>')
    return (f'<figure><figcaption>{esc(label)}</figcaption><svg viewBox="0 0 760 220" role="img" '
            f'aria-label="{esc(label)}"><path d="M54 30V190H744" fill="none" stroke="#8290a0"/>'
            f'<text x="0" y="35">{top:.1f}</text><text x="20" y="190">0</text>'
            f'<text x="54" y="212">{esc(stamp(start,tz)[11:16])}</text>'
            f'<text x="704" y="212">{esc(stamp(end,tz)[11:16])}</text>'
            + "".join(dots) + "</svg></figure>")


def page(title, body):
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:15px system-ui;max-width:1100px;margin:auto;padding:1.5rem;color:#142438;background:#f6f8fb}a{color:#1456a0}h1{font-size:2rem}section,figure{background:white;padding:1rem;margin:1rem 0;border:1px solid #d8e0e8;border-radius:8px}svg{width:100%;max-height:260px}svg circle{fill:#2464ad}svg text{font-size:12px;fill:#42536b}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.4rem;border-bottom:1px solid #ddd}.scroll{overflow:auto}li{margin:.4rem 0}</style>""" + f"<title>{esc(title)}</title><h1>{esc(title)}</h1>"+body+"</html>"


def dashboard(path, cfg, dest):
    tz = ZoneInfo(cfg["timezone"])
    by_day = defaultdict(list)
    for row in records(path, cfg):
        by_day[datetime.fromtimestamp(row["timestamp"], tz).date()].append(row)
    index = []
    days = sorted(by_day, reverse=True)
    for day in days:
        rows = sorted(by_day[day], key=lambda r:r["timestamp"])
        start = int(datetime.combine(day, datetime.min.time(), tzinfo=tz).timestamp())
        end = int(datetime.combine(day+timedelta(days=1), datetime.min.time(), tzinfo=tz).timestamp())
        name = day.isoformat()
        csv = csv_text(rows, tz)
        atomic(dest/f"{name}.csv", csv)
        atomic(dest/f"{name}.csv.sha256", hashlib.sha256(csv.encode()).hexdigest()+"  "+name+".csv\n")
        sections = ["<p><a href='index.html'>All dates</a> · "
                    f"<a href='{name}.csv'>CSV</a> · <a href='{name}.csv.sha256'>SHA-256</a></p>",
                    "<p>Dots are observed samples, not interpolated estimates. Missing data is not proof of an outage. ICMP is not proof of fault location.</p>",
                    "<section>"+"<br>".join(map(esc, summary(rows)))+"</section>"]
        for kind, metrics in (("ping", (("rtt_ms","RTT (ms)",None),("loss_pct","Loss (%)",100))),
                              ("https", (("dns_s","DNS cumulative (s)",None),("tcp_s","TCP cumulative (s)",None),("tls_s","TLS cumulative (s)",None),("total_s","Total (s)",None))),
                              ("speed", (("download_mbps","Download (Mbps)",None),("upload_mbps","Upload (Mbps)",None)))):
            for target in sorted({r["target"] for r in rows if r["kind"] == kind}):
                group = [r for r in rows if r["kind"]==kind and r["target"]==target]
                sections.append(f"<section><h2>{esc(target)}</h2>")
                sections.extend(chart(group, key, label, start, end, tz, scale) for key,label,scale in metrics)
                sections.append("</section>")
        sections.append("<h2>Every retained observation (allowlisted targets)</h2><div class='scroll'><table><thead><tr>"+
                        "".join(f"<th>{esc(k)}</th>" for k in FIELDS)+"</tr></thead><tbody>")
        for r in rows:
            row = {**r, "timestamp":stamp(r["timestamp"],tz)}
            sections.append("<tr>"+"".join(f"<td>{esc(row.get(k,''))}</td>" for k in FIELDS)+"</tr>")
        sections.append("</tbody></table></div>")
        atomic(dest/f"{name}.html", page("WANchecker · "+name, "".join(sections)))
        index.append(f"<li><a href='{name}.html'>{name}</a> — {len(rows)} observations</li>")
    # No raw SQLite, URLs, credentials, result tokens or error strings are published.
    body = ("<p>Independent diagnostic history. All dates use "+esc(cfg["timezone"])+
            ". This is not a certified regulatory test. Historical Ookla is supplementary.</p>"
            f"<p>{len(days)} days · {sum(map(len,by_day.values()))} observations</p><ul>"+
            "".join(index)+"</ul>")
    atomic(dest/"index.html", page("WANchecker · Measurement history",body))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=CONFIG)
    p.add_argument("--db", type=Path, default=STATE/"measurements.sqlite3")
    p.add_argument("--output", type=Path, default=STATE/"dashboard")
    p.add_argument("command", choices=("probe","dashboard","report"))
    args = p.parse_args()
    cfg = load_config(args.config)
    if args.command == "probe":
        probe(args.db,cfg)
    elif args.command == "dashboard":
        dashboard(args.db,cfg,args.output)
        print(args.output/"index.html")
    else:
        tz = ZoneInfo(cfg["timezone"])
        now = int(time.time())
        rows = [r for r in records(args.db,cfg) if now-86400 <= r["timestamp"] < now]
        print("WANchecker · last 24 hours")
        print(stamp(now-86400,tz), "—",stamp(now,tz))
        print("\n".join(summary(rows)))
        print("Observed samples only; missing data is not an outage.")
        print("Official automated RAK measurements are not implemented.")


if __name__ == "__main__":
    main()
