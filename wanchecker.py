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


def chart(rows, metric, label, start, end, tz, scale=None, threshold=None):
    values = sorted((r["timestamp"], r[metric]) for r in rows if metric in r)
    if not values:
        return '<p class="muted">No valid observations.</p>'
    top = scale or max(.01, max(v for _,v in values)*1.08, (threshold or 0)*1.1)
    def x(t):
        return 60+680*(t-start)/max(1,end-start)
    def y(v):
        return 166-140*min(v/top,1)
    parts=[]
    for i in range(5):
        v=top*i/4
        parts.append(f'<path class="gridline" d="M60 {y(v):.2f}H740"/><text x="52" y="{y(v)+4:.2f}" text-anchor="end">{v:.3g}</text>')
    for i in range(7):
        t=start+(end-start)*i/6
        tick="24:00" if i==6 and datetime.fromtimestamp(t,tz).strftime("%H:%M:%S")=="00:00:00" else datetime.fromtimestamp(t,tz).strftime("%H:%M")
        parts.append(f'<path class="gridline" d="M{x(t):.2f} 26V166"/><text x="{x(t):.2f}" y="189" text-anchor="middle">{tick}</text>')
    if threshold is not None and threshold<=top:
        parts.append(f'<path class="threshold" d="M60 {y(threshold):.2f}H740"/>')
    # Connect consecutive observations only when their spacing is compatible
    # with the ten-minute probe schedule; leave longer gaps visible.
    if metric not in ("download_mbps","upload_mbps","loss_pct"):
        for (t1,v1),(t2,v2) in zip(values,values[1:]):
            if 0 < t2-t1 <= 900:
                parts.append(f'<path class="trace" d="M{x(t1):.2f} {y(v1):.2f}L{x(t2):.2f} {y(v2):.2f}"/>')
    for ts,v in values:
        alert=(metric=="loss_pct" and v>0 or threshold is not None and
               (v<threshold if metric in ("download_mbps","upload_mbps") else v>=threshold))
        cls="alert" if alert else "sample"
        parts.append(f'<circle class="{cls}" cx="{x(ts):.2f}" cy="{y(v):.2f}" r="{3.2 if alert else 2.1}"><title>{esc(stamp(ts,tz))} · {v:.3g}</title></circle>')
    note=f" · reference {threshold:g}" if threshold is not None else ""
    return f'<figure><figcaption>{esc(label)}<small>{len(values)} valid samples{note}</small></figcaption><svg viewBox="0 0 770 200" role="img" aria-label="{esc(label)}">'+"".join(parts)+"</svg></figure>"


def diagnostic_config(cfg):
    raw=cfg.get("diagnostics",{})
    if not isinstance(raw,dict):
        raw={}
    def ref(key):
        v=raw.get(key)
        return v if valid(v) else None
    return {"service":str(raw.get("service","Internet connection"))[:120],
            "gateway":raw.get("gateway_label"),"isp":raw.get("isp_hop_label"),
            "latency":ref("high_rtt_ms") or 100,
            "dl":ref("reference_download_mbps"),"ul":ref("reference_upload_mbps")}


def assess(rows,cfg):
    d=diagnostic_config(cfg)
    targets={}
    for name in sorted({r["target"] for r in rows if r["kind"]=="ping"}):
        group=[r for r in rows if r["kind"]=="ping" and r["target"]==name]
        vals=[r["rtt_ms"] for r in group if "rtt_ms" in r]
        loss=[r["loss_pct"] for r in group if "loss_pct" in r]
        targets[name]={"n":len(group),"valid":len(vals),"median":statistics.median(vals) if vals else None,
                       "p95":p95(vals),"high":sum(v>=d["latency"] for v in vals),
                       "loss_n":len(loss),"events":sum(v>0 for v in loss),"peak":max(loss) if loss else None}
    speeds={}
    for method in sorted({r["target"] for r in rows if r["kind"]=="speed"}):
        group=[r for r in rows if r["kind"]=="speed" and r["target"]==method]
        good=[r for r in group if r.get("rc")==0 and "download_mbps" in r and "upload_mbps" in r]
        s={"attempts":len(group),"valid":len(good)}
        for key,ref in (("download_mbps",d["dl"]),("upload_mbps",d["ul"])):
            vals=[r[key] for r in good]
            s[key]={"median":statistics.median(vals) if vals else None,"n":len(vals),
                    "below":sum(v<ref for v in vals) if ref is not None else None,"ref":ref}
        loaded=[r[k] for r in good for k in ("loaded_download_max_ms","loaded_upload_max_ms") if k in r]
        s["loaded_peak"]=max(loaded) if loaded else None
        speeds[method]=s
    https=[r for r in rows if r["kind"]=="https"]
    fails=sum(r.get("rc")!=0 or not r.get("http_status") for r in https)
    flags=any(v["high"] or v["events"] for v in targets.values()) or bool(fails) or any(
        (s[k]["below"] or 0)>0 for s in speeds.values() for k in ("download_mbps","upload_mbps"))
    return d,targets,speeds,flags


def card(title,value,note,tone="neutral"):
    return f'<article class="kpi {tone}"><span>{esc(title)}</span><strong>{esc(value)}</strong><small>{esc(note)}</small></article>'


def diagnosis(rows,cfg):
    d,targets,speeds,flags=assess(rows,cfg)
    gateway=targets.get(d["gateway"],{})
    isp=targets.get(d["isp"],{})
    other={k:v for k,v in targets.items() if k!=d["gateway"] and v["p95"] is not None}
    worst=max(other,key=lambda k:other[k]["p95"]) if other else None
    losses={k:v for k,v in targets.items() if k!=d["gateway"] and v["peak"] is not None}
    loss_name=max(losses,key=lambda k:losses[k]["peak"]) if losses else None
    local_good=(gateway.get("valid",0)>0 and gateway.get("valid")==gateway.get("n")
                and gateway.get("loss_n")==gateway.get("n") and gateway.get("peak")==0
                and gateway.get("p95",999)<=5)
    evidence=any(v["valid"] or v["loss_n"] for v in targets.values()) or any(s["valid"] for s in speeds.values()) or any(r["kind"]=="https" and r.get("rc")==0 and r.get("http_status") for r in rows)
    status=("Connection degradation observed" if flags else "No threshold breach observed in available samples" if evidence else "Insufficient measurement data")
    findings=[]
    if local_good:
        findings.append("Local gateway responses stable in this window: p95 ≤ 5 ms, no observed packet loss.")
    if isp.get("high"):
        findings.append(f"Configured ISP hop: {isp['high']}/{isp['valid']} RTT samples at or above {d['latency']:g} ms.")
    if worst:
        v=other[worst]
        findings.append(f"{worst}: p95 RTT {number(v['p95'])} ms; {v['high']}/{v['valid']} elevated samples.")
    if loss_name and losses[loss_name]["events"]:
        v=losses[loss_name]
        findings.append(f"{loss_name}: loss in {v['events']}/{v['loss_n']} observed cycles; worst {number(v['peak'])}%.")
    https=[r for r in rows if r["kind"]=="https"]
    fails=sum(r.get("rc")!=0 or not r.get("http_status") for r in https)
    if fails:
        findings.append(f"HTTPS: {fails}/{len(https)} transport failures (not proof of an access outage).")
    for method,s in speeds.items():
        for key,label in (("download_mbps","Download"),("upload_mbps","Upload")):
            v=s[key]
            if v["below"]:
                findings.append(f"{method}: {v['below']}/{v['n']} valid {label.lower()} samples below {v['ref']:g} Mbps reference.")
    cards=[card("Local gateway · p95",number(gateway.get("p95"))+" ms",
                f"{gateway.get('valid',0)} valid RTT samples","good" if local_good else "neutral"),
           card("ISP hop · median",number(isp.get("median"))+" ms",
                f"{isp.get('high',0)}/{isp.get('valid',0)} elevated samples","bad" if isp.get("high") else "neutral"),
           card("External RTT · worst p95",number(other[worst]["p95"] if worst else None)+" ms",
                worst or "No data","bad" if worst and other[worst]["p95"]>=d["latency"] else "neutral"),
           card("External packet loss · peak",number(losses[loss_name]["peak"] if loss_name else None)+"%",
                loss_name or "No data","bad" if loss_name and losses[loss_name]["peak"]>0 else "neutral")]
    rak_valid=sum(s["valid"] for k,s in speeds.items() if k.startswith("RAK"))
    findings.append(f"{rak_valid} stored RAK result(s); regulatory acceptance unverified." if rak_valid else "No valid RAK throughput result in this window.")
    return (f'<section class="status {"degraded" if flags else "neutral"}"><div class="eyebrow">DIAGNOSTIC ASSESSMENT · {esc(d["service"])}</div>'
            f'<h2>{esc(status)}</h2><p>Independent observations, not a certified line test or determination of ISP fault.</p></section>'
            +'<div class="kpis">'+"".join(cards)+"</div>"
            +'<section><h2>What the measurements show</h2><ul>'
            +"".join(f'<li>{esc(f)}</li>' for f in findings)
            +'</ul><p class="muted">Elevated RTT or packet loss can occur at several points in the network. Direct DSL synchronization, SNR, attenuation, CRC/FEC and retrain counters are not collected. For DSL service, request provider investigation of the access line and aggregation path; avoid router changes without coordination.</p></section>')


def throughput(rows,cfg):
    _,_,speeds,_=assess(rows,cfg)
    body=['<section><h2>Throughput evidence</h2><p class="muted">Historical supplementary tests are not official RAK measurements. Configured package references are not verified individual contract limits.</p>']
    if not speeds:
        body.append('<p class="muted">No throughput attempts recorded. Diagnostic probes do not measure bandwidth.</p>')
    for method,s in speeds.items():
        body.append(f'<h3>{esc(method)}</h3><p>{s["valid"]}/{s["attempts"]} attempts returned valid download and upload. Failed attempts are not zero throughput.</p><div class="kpis">')
        for key,label in (("download_mbps","Download"),("upload_mbps","Upload")):
            v=s[key]
            note=f'{v["below"]}/{v["n"]} below {v["ref"]:g} Mbps reference' if v["ref"] is not None else f'{v["n"]} valid samples; no reference configured'
            body.append(card(label+" · median",number(v["median"])+" Mbps",note,"bad" if v["below"] else "neutral"))
        body.append(card("Loaded latency · peak",number(s["loaded_peak"])+" ms","Maximum recorded during transfer"))
        body.append("</div>")
    return "".join(body)+"</section>"


def target_table(rows,cfg):
    d,targets,_,_=assess(rows,cfg)
    body=['<section><h2>Latency and packet loss by destination</h2><div class="scroll"><table><thead><tr><th>Destination</th><th>Median RTT</th><th>p95 RTT</th><th>Elevated ≥ '+esc(d["latency"])+' ms</th><th>Loss events</th><th>Peak loss</th><th>Valid RTT</th></tr></thead><tbody>']
    for name,v in targets.items():
        cells=[esc(name),number(v["median"])+" ms",number(v["p95"])+" ms",f'{v["high"]}/{v["valid"]}',f'{v["events"]}/{v["loss_n"]}',number(v["peak"])+"%",f'{v["valid"]}/{v["n"]}']
        body.append("<tr>"+"".join(f"<td>{c}</td>" for c in cells)+"</tr>")
    return "".join(body)+"</tbody></table></div></section>"


def page(title,body):
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{color-scheme:light dark;--bg:#f1f5f9;--panel:#fff;--text:#152438;--muted:#526478;--border:#d9e2ec;--blue:#1766a5;--bad:#b91c1c;--good:#087747;--warnbg:#fff2ef;--grid:#dfe7ef}
@media(prefers-color-scheme:dark){:root{--bg:#101722;--panel:#182433;--text:#e6edf6;--muted:#a9b8ca;--border:#344458;--blue:#80bfff;--bad:#ff9990;--good:#68d6a3;--warnbg:#352427;--grid:#36465a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}header{background:var(--panel);border-bottom:1px solid var(--border)}.top,main{max-width:1440px;margin:auto;padding:1rem 2rem}.top{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap}.brand{font-size:1.3rem;font-weight:800;letter-spacing:-.04em}.brand span{color:var(--blue)}nav,.links{display:flex;gap:1rem;flex-wrap:wrap}a{color:var(--blue);text-underline-offset:3px}h1{font-size:clamp(1.55rem,3vw,2.3rem);letter-spacing:-.035em;margin:.8rem 0}h2{font-size:1.15rem;margin:0 0 .6rem}h3{font-size:1rem}p{margin:.4rem 0 .8rem}.muted,small{color:var(--muted)}.eyebrow{font-size:.7rem;letter-spacing:.09em;font-weight:750;color:var(--muted);margin-bottom:.5rem}section,details,.kpi,figure{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:1rem;margin:1rem 0}.status.degraded{background:var(--warnbg);border-left:5px solid var(--bad)}.status h2{font-size:1.5rem}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:12px}.kpi{margin:0;display:flex;flex-direction:column;gap:.3rem}.kpi span{font-size:.83rem;color:var(--muted)}.kpi strong{font-size:clamp(1.4rem,3vw,2rem);letter-spacing:-.035em;font-variant-numeric:tabular-nums}.kpi.bad strong{color:var(--bad)}.kpi.good strong{color:var(--good)}.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,430px),1fr));gap:12px}figure{margin:0;padding:.8rem;min-width:0}figcaption{font-weight:650}figcaption small{display:block;font-weight:400}svg{width:100%;display:block;overflow:visible}svg text{font-size:11px;fill:var(--muted)}.gridline{stroke:var(--grid);fill:none}.threshold{stroke:var(--bad);stroke-dasharray:5 4;fill:none}.trace{stroke:var(--blue);stroke-width:1.1;fill:none;opacity:.45}.sample{fill:var(--blue);opacity:.8}.alert{fill:var(--bad)}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}td,th{text-align:left;padding:.55rem;border-bottom:1px solid var(--border);white-space:nowrap}th{color:var(--muted);font-size:.78rem}.scroll{overflow:auto}summary{cursor:pointer;font-weight:700}li{margin:.35rem 0}.archive a{font-weight:650}footer{padding:1rem 0;color:var(--muted);font-size:.8rem}@media(max-width:600px){main,.top{padding:.8rem}}
</style>""" + f"<title>{esc(title)}</title><header><div class='top'><div class='brand'>WAN<span>checker</span></div><nav><a href='index.html'>Overview &amp; archive</a><a href='https://github.com/ebosnic/wanchecker'>Source code</a></nav></div></header><main><h1>{esc(title)}</h1>"+body+"<footer>WANchecker · Independent GNU/Linux network diagnostics · No third-party analytics</footer></main></html>"


def dashboard(path,cfg,dest):
    tz=ZoneInfo(cfg["timezone"])
    by_day=defaultdict(list)
    for row in records(path,cfg):
        by_day[datetime.fromtimestamp(row["timestamp"],tz).date()].append(row)
    days=sorted(by_day,reverse=True)
    archive=[]
    d=diagnostic_config(cfg)
    all_rows=[r for day in days for r in by_day[day]]
    for day in days:
        rows=sorted(by_day[day],key=lambda r:r["timestamp"])
        start=int(datetime.combine(day,datetime.min.time(),tzinfo=tz).timestamp())
        end=int(datetime.combine(day+timedelta(days=1),datetime.min.time(),tzinfo=tz).timestamp())
        name=day.isoformat()
        csv=csv_text(rows,tz)
        atomic(dest/f"{name}.csv",csv)
        atomic(dest/f"{name}.csv.sha256",hashlib.sha256(csv.encode()).hexdigest()+"  "+name+".csv\n")
        sections=[f'<div class="links"><a href="index.html">All dates</a><a href="{name}.csv">Download CSV</a><a href="{name}.csv.sha256">SHA-256</a></div>',
                  f'<p class="muted">Local day · {esc(cfg["timezone"])} · Last observation {esc(stamp(rows[-1]["timestamp"],tz))}</p>',
                  diagnosis(rows,cfg),throughput(rows,cfg),target_table(rows,cfg),
                  '<h2>Observed time series</h2><p class="muted">Red indicates a diagnostic threshold breach or nonzero loss. Lines guide the eye between nearby observations; no additional samples are inferred. Blank periods are not proof of outages.</p>']
        for kind,metrics in (
            ("ping",(("rtt_ms","RTT (ms)",None,d["latency"]),("loss_pct","Packet loss (%)",100,None))),
            ("speed",(("download_mbps","Download (Mbps)",None,d["dl"]),("upload_mbps","Upload (Mbps)",None,d["ul"]))),
            ("https",(("dns_s","DNS cumulative (s)",None,None),("tcp_s","TCP cumulative (s)",None,None),("tls_s","TLS cumulative (s)",None,None),("total_s","Total (s)",None,None)))):
            for target in sorted({r["target"] for r in rows if r["kind"]==kind}):
                group=[r for r in rows if r["kind"]==kind and r["target"]==target]
                sections.append(f'<section><h2>{esc(target)}</h2><div class="charts">')
                sections.extend(chart(group,key,label,start,end,tz,scale,5 if kind=="ping" and key=="rtt_ms" and target==d["gateway"] else threshold) for key,label,scale,threshold in metrics)
                sections.append("</div></section>")
        sections.append("<details><summary>Raw observations (allowlisted fields)</summary><div class='scroll'><table><thead><tr>"+
                        "".join(f"<th>{esc(k)}</th>" for k in FIELDS)+"</tr></thead><tbody>")
        for r in rows:
            row={**r,"timestamp":stamp(r["timestamp"],tz)}
            sections.append("<tr>"+"".join(f"<td>{esc(row.get(k,''))}</td>" for k in FIELDS)+"</tr>")
        sections.append("</tbody></table></div></details>")
        atomic(dest/f"{name}.html",page("Connection diagnostics · "+name,"".join(sections)))
        _,targets,speeds,flags=assess(rows,cfg)
        high=sum(v["high"] for v in targets.values())
        loss=sum(v["events"] for v in targets.values())
        archive.append(f'<tr><td><a href="{name}.html">{name}</a></td><td>{"Threshold breach" if flags else "See available samples"}</td><td>{high}</td><td>{loss}</td><td>{len(rows)}</td><td><a href="{name}.csv">CSV</a> · <a href="{name}.csv.sha256">SHA-256</a></td></tr>')
    now=int(time.time())
    recent=[r for r in all_rows if now-86400<=r["timestamp"]<=now]
    last=max((r["timestamp"] for r in all_rows),default=None)
    recent_charts=[]
    for target in [d["isp"], *[k for k in cfg["ping_targets"].values() if k not in (d["gateway"],d["isp"])]]:
        group=[r for r in recent if r["kind"]=="ping" and r["target"]==target]
        if group:
            recent_charts.append(chart(group,"rtt_ms",target+" · RTT (ms)",now-86400,now,tz,None,d["latency"]))
    body=(f'<p class="muted">Generated {esc(stamp(now,tz))} · Last observation {esc(stamp(last,tz) if last is not None else "none")} · {len(days)} retained dates</p>'
          +'<div class="eyebrow">LAST 24 HOURS</div>'+diagnosis(recent,cfg)+target_table(recent,cfg)
          +'<h2>All retained throughput measurements</h2>'+throughput(all_rows,cfg)+'<h2>Recent external latency</h2><div class="charts">'+''.join(recent_charts)+'</div>'
          +'<section class="archive"><h2>Daily evidence archive</h2><p class="muted">Elevated and loss counts are destination-level observations, not unique outages.</p><div class="scroll"><table><thead><tr><th>Date</th><th>Assessment</th><th>Elevated RTT</th><th>Loss events</th><th>Observations</th><th>Evidence</th></tr></thead><tbody>'
          +"".join(archive)+"</tbody></table></div></section>")
    atomic(dest/"index.html",page("Internet connection quality",body))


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
