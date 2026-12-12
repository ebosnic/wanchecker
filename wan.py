#!/usr/bin/python3
"""Baton upgrade for the existing AhiTARD WAN monitor (Python stdlib)."""
import csv
import fcntl
import html
import io
import json
import math
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import wan_legacy as old

TARGETS = {
    "192.168.1.1": "LAN",
    "31.176.208.1": "BH Telecom",
    "1.1.1.1": "Cloudflare",
    "8.8.8.8": "Google",
    "lg.de.introserv.com": "Frankfurt",
    "lg.uk.introserv.com": "London",
}
old.TARGETS = list(TARGETS)
old.TARGET_LABELS = TARGETS
METHOD = "rak-nettest"

def valid(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0

def read_window(end):
    with old.db() as con:
        return tuple([
            (t, json.loads(d)) for t, d in con.execute(
                f"SELECT ts,data FROM {table} WHERE ts>=? AND ts<? ORDER BY ts",
                (end-86400, end))
        ] for table in ("samples", "speed"))

def p95(v):
    return sorted(v)[math.ceil(len(v)*.95)-1] if v else None

def fmt(v):
    return f"{v:.2f}" if valid(v) else "N/A"

def metrics(rows, target):
    probes = [d.get("ping", {}).get(target, {}) for _, d in rows]
    rtt = [p["avg_ms"] for p in probes if valid(p.get("avg_ms"))]
    loss = [p["loss_pct"] for p in probes if valid(p.get("loss_pct"))]
    return (rtt, loss)

def hourly(rows, target, start):
    bins = [[] for _ in range(24)]
    for t, d in rows:
        v = d.get("ping", {}).get(target, {}).get("avg_ms")
        n = (t-start)//3600
        if 0 <= n < 24 and valid(v):
            bins[n].append(v)
    return [statistics.median(x) if x else None for x in bins]

def graph(values, start):
    # Each column is one hour. Explicit missing values; no fabricated zeroes.
    peak = max((v for v in values if v is not None), default=0)
    step = max(25, math.ceil(peak/200)*25)
    out = ["  ms |" + " "*72]
    for level in range(8, 0, -1):
        out.append(f"{level*step:4} |" + "".join(
            " # " if v is not None and v >= level*step else " . " if v is not None and v > (level-1)*step else "   " for v in values).rstrip())
    out.append("   0 +" + "-"*72)
    out.append("      " + "".join(" ? " if v is None else "   " for v in values).rstrip())
    out.append(" sat  " + "".join(datetime.fromtimestamp(start+i*3600,old.TZ).strftime("%H")+" " for i in range(24)).rstrip())
    out.append("# = puni korak; . = djelimicni; ? = nema RTT uzorka")
    return out

def rak_url(url):
    p = urlsplit(url)
    return p.scheme == "https" and p.hostname == "nettest.rak.ba" and p.username is None and p.password is None and p.path.startswith("/open-data-results/") and len(p.path.split("/")[-1]) >= 32

def rak():
    cfg = old.config()
    argv = cfg.get("rak_command")
    # No invented CLI: administrator must configure a verified RAK adapter.
    if not isinstance(argv,list) or not argv or not all(isinstance(x,str) for x in argv):
        print("RAK adapter not configured; no measurement performed.")
        return
    with (old.BASE/"measurement.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = int(time.time())
        with old.db() as con:
            last = con.execute("SELECT MAX(ts) FROM speed WHERE json_extract(data,'$.method')=?", (METHOD,)).fetchone()[0]
            if last is not None and now-last < 86400:
                print("RAK: minimum 24 hours between attempts; skipped.")
                return
            result = {"method": METHOD, "rc": 125, "error": "Interrupted or in progress"}
            con.execute("INSERT INTO speed VALUES(?,?)", (now,json.dumps(result)))
        rc,out,err = old.run(argv, 420)
        result = {"method": METHOD, "rc": rc, "error": err[:300]}
        if rc == 0:
            try:
                raw = json.loads(out)
                for k in ("download_mbps","upload_mbps","ping_ms"):
                    if not valid(raw.get(k)):
                        raise ValueError("Missing or invalid " + k)
                if not rak_url(raw.get("result_url","")):
                    raise ValueError("Official public result URL required")
                result.update({k:raw[k] for k in ("download_mbps","upload_mbps","ping_ms","result_url")})
                result["method"] = METHOD
                result["rc"] = 0
            except (ValueError, TypeError, AttributeError) as e:
                result.update(rc=1,error=str(e))
        with old.db() as con:
            con.execute("UPDATE speed SET data=? WHERE ts=?", (json.dumps(result),now))
        print(json.dumps(result))

def probe():
    # Skip rather than measure latency during a locally initiated RAK test.
    with (old.BASE/"measurement.lock").open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print("Probe skipped: active throughput measurement")
            return
        old.probe()

def report_data(end):
    rows,speeds = read_window(end)
    cfg = old.config()
    start = end-86400
    lines = [
        "AHITARD | DNEVNI WAN IZVJESTAJ",
        "Period: " + datetime.fromtimestamp(start,old.TZ).strftime("%d.%m.%Y %H:%M %Z") + " - " + datetime.fromtimestamp(end,old.TZ).strftime("%d.%m.%Y %H:%M %Z"),
        cfg.get("subscriber_reference",""),
        f"ICMP/HTTPS ciklusi: {len(rows)} (novi raspored: svakih 10 min)",
        "",
        "ODREDISTE       p50 ms   p95 ms  >=100ms   GUBITAK",
    ]
    findings=[]
    for target,label in TARGETS.items():
        rtt,loss=metrics(rows,target)
        high=sum(v>=100 for v in rtt)
        events=sum(v>0 for v in loss)
        total=sum(v==100 for v in loss)
        median=statistics.median(rtt) if rtt else None
        lines.append(f"{label:14} {fmt(median):>7} {fmt(p95(rtt)):>8} {(str(high)+"/"+str(len(rtt)) if rtt else "N/A"):>9} {fmt(statistics.mean(loss) if loss else None):>7}%")
        if events:
            findings.append(f"{label}: gubitak u {events}/{len(loss)} ciklusa; najgori {max(loss):.2f}%; bez odgovora {total}.")
        if high:
            findings.append(f"{label}: RTT >=100 ms u {high}/{len(rtt)} validnih ciklusa.")
        if not loss and not rtt:
            findings.append(f"{label}: nema historijskih uzoraka u periodu.")
        elif len(loss)<len(rows):
            findings.append(f"{label}: nedostaje {len(rows)-len(loss)} ICMP uzoraka.")
    for url in old.URLS:
        checks=[d.get("https",{}).get(url) for _,d in rows]
        checks=[x for x in checks if isinstance(x,dict)]
        failures=sum(x.get("rc")!=0 or not x.get("http") for x in checks)
        if failures:
            findings.append(f"HTTPS {url}: {failures}/{len(checks)} gresaka transporta.")
    lines += ["","RAK NETTEST"]
    rak_rows=[s for _,s in speeds if s.get("method")==METHOD]
    good=[s for s in rak_rows if s.get("rc")==0 and all(valid(s.get(k)) for k in ("download_mbps","upload_mbps","ping_ms")) and rak_url(s.get("result_url",""))]
    if good:
        s=good[-1]
        lines += [f"DL {s['download_mbps']:.2f} Mbps | UL {s['upload_mbps']:.2f} Mbps | RTT {s['ping_ms']:.2f} ms",s["result_url"],"Regulatorna prihvatljivost automatizacije nije potvrđena."]
        package=cfg.get("published_package",{})
        for key,b in (("download_mbps","download_baseline_mbps"),("upload_mbps","upload_baseline_mbps")):
            if valid(package.get(b)) and valid(package.get("minimum_guaranteed_percent")):
                limit=package[b]*package["minimum_guaranteed_percent"]/100
                if s[key]<limit:
                    findings.append(f"RAK {key}: {s[key]:.2f} Mbps ispod referentnih {limit:.2f} Mbps (profil nije potvrđen).")
    else:
        lines += ["Nema validnog RAK mjerenja u ovom periodu.",f"Pokusaji: {len(rak_rows)}; bez automatskog ponavljanja."]
    lines += ["","UOCENA ODSTUPANJA",*(findings or ["Nema uocenih odstupanja u dostupnim uzorcima."]),"","WAN RTT - satne medijane"]
    for target in ("31.176.208.1","lg.de.introserv.com","lg.uk.introserv.com"):
        vals = hourly(rows,target,start)
        if any(v is not None for v in vals):
            lines += ["",TARGETS[target],*graph(vals,start)]
    lines += ["","Molimo provjeru DSL profila, pristupnog cvora i agregacijskog uplinka.","Ne mijenjati konfiguraciju rutera bez prethodnog dogovora.","ICMP nije dokaz lokacije kvara. Izostali uzorci nisu prekid.","Detalji: CSV i SHA-256; historijska Ookla mjerenja nisu RAK."]
    if cfg.get("dashboard_url"):
        lines += ["Pregled: "+cfg["dashboard_url"]]
    output=io.StringIO()
    w=csv.writer(output)
    w.writerow(["timestamp_utc","type","target","result_json"])
    for t,d in rows:
        for kind,items in d.items():
            for target,result in items.items():
                w.writerow([datetime.fromtimestamp(t,timezone.utc).isoformat(),kind,target,json.dumps(result,ensure_ascii=False)])
    for t,d in speeds:
        w.writerow([datetime.fromtimestamp(t,timezone.utc).isoformat(),"supplementary_speed",d.get("method","unknown"),json.dumps(d,ensure_ascii=False)])
    return "\n".join(lines)+"\n",output.getvalue()

def dashboard():
    # Local sanitized static dashboard: no subscriber IDs, IP of subscriber,
    # raw logs, result references, recipient addresses, or credentials.
    end=int(time.time())
    rows,_=read_window(end)
    start=end-86400
    sections=[]
    for target,label in TARGETS.items():
        rtt,loss=metrics(rows,target)
        vals=hourly(rows,target,start)
        scale=max(200,max((v for v in vals if v is not None),default=0))
        bars=[]
        for i,v in enumerate(vals):
            if v is None:
                bars.append(f'<rect x="{42+i*25}" y="20" width="20" height="160" fill="#ddd"/>')
                continue
            h=v/scale*160
            color="#b91c1c" if v>=100 else "#2563eb"
            bars.append(f'<rect x="{42+i*25}" y="{180-h:.2f}" width="20" height="{h:.2f}" fill="{color}"><title>{v:.2f} ms</title></rect>')
        labels="".join(f'<text x="{42+i*25}" y="198" font-size="11">{datetime.fromtimestamp(start+i*3600,old.TZ):%H}</text>' for i in range(0,24,2))
        sections.append(f'<section><h2>{html.escape(label)}</h2><p>p95: {fmt(p95(rtt))} ms | loss events: {sum(v>0 for v in loss)}/{len(loss)} | worst: {fmt(max(loss) if loss else None)}%</p><svg viewBox="0 0 650 210" role="img" aria-label="Hourly RTT in ms"><text x="0" y="20">{scale:.0f}</text><text x="15" y="180">0</text>{"".join(bars)}{labels}</svg></section>')
    page='<!doctype html><html lang="bs"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>WAN checker</title><style>body{font:16px system-ui;max-width:850px;margin:auto;padding:1rem;color:#17202a}section{border-top:1px solid #ddd}svg{width:100%;max-width:800px}h2{font-size:1.1rem}</style><h1>WAN checker — 24h</h1><p>Hourly median RTT in milliseconds; gray = missing data. Diagnostic thresholds, not legal limits.</p>'+''.join(sections)
    dest=Path(old.config().get("dashboard_path","/var/lib/ahitard/wan/dashboard/index.html"))
    dest.parent.mkdir(parents=True,exist_ok=True)
    old.atomic(dest,page.encode("utf-8"))
    print(dest)

old.report_data = report_data

if __name__ == "__main__":
    os.umask(0o077)
    cmd=sys.argv[1]
    if cmd=="probe":
        probe()
        try:
            dashboard()
        except OSError as e:
            print(f"Dashboard generation failed: {e}", file=sys.stderr)
    elif cmd in ("speed","rak"):
        rak()
    elif cmd=="report":
        old.report()
    elif cmd=="retry":
        old.retry()
    elif cmd=="dashboard":
        dashboard()
    elif cmd=="preview":
        print(report_data(int(time.time()))[0])
    elif cmd=="test-mail":
        msg, recipients, _ = old.prepare(test=True)
        if old.send(msg,recipients):
            raise SystemExit("Test recipient refused")
    else:
        raise SystemExit("Unknown operation")
