import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from zoneinfo import ZoneInfo

import wanchecker as w


class HistoryTest(unittest.TestCase):
    def test_missing_and_percentile(self):
        self.assertIsNone(w.p95([]))
        self.assertFalse(w.valid(None))
        self.assertFalse(w.valid(True))
        self.assertEqual(w.p95([1, 2, 3, 100]), 100)

    def test_history_privacy_and_speed_separation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "test.sqlite3"
            cfg = {"timezone": "Europe/Sarajevo",
                   "ping_targets": {"192.0.2.1": "Gateway"},
                   "https_targets": {"https://example.com/": "Website"}}
            con = w.connect(db)
            with con:
                con.executemany("INSERT INTO samples VALUES (?,?)", [
                    (1700000000, json.dumps({"ping": {
                        "192.0.2.1": {"avg_ms": 10, "loss_pct": 0, "error": "SECRET"},
                        "192.0.2.2": {"avg_ms": 20, "loss_pct": 0}}})),
                    (1700086400, json.dumps({"ping": {
                        "192.0.2.1": {"avg_ms": None, "loss_pct": 100, "rc": 1}}})),
                ])
                con.executemany("INSERT INTO speed VALUES (?,?)", [
                    (1700000000, json.dumps({"method":"ookla-native", "rc":0,
                                            "download_mbps": 8, "upload_mbps": .5,
                                            "result_url":"https://example.com/SECRET"})),
                    (1700086400, json.dumps({"method":"rak-nettest", "rc":1,
                                            "download_mbps": 0, "error":"SECRET"})),
                ])
            con.close()
            rows = list(w.records(db,cfg))
            self.assertEqual(len(rows), 4)
            self.assertEqual(rows[1]["loss_pct"],100)
            self.assertNotIn("rtt_ms",rows[1])
            self.assertIn("Ookla",rows[2]["target"])
            self.assertNotIn("download_mbps",rows[3])
            out = root/"dashboard"
            w.dashboard(db,cfg,out)
            self.assertEqual(len(list(out.glob("*.html"))), 3)
            self.assertEqual(len(list(out.glob("*.csv"))), 2)
            for f in out.iterdir():
                self.assertNotIn("SECRET", f.read_text())
                self.assertNotIn("192.0.2.2", f.read_text())
            for f in out.glob("*.csv"):
                import hashlib
                self.assertEqual(hashlib.sha256(f.read_bytes()).hexdigest(),
                                 f.with_suffix(".csv.sha256").read_text().split()[0])

    def test_config_rejects_option_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"config.json"
            path.write_text(json.dumps({"ping_targets":{"--help":"Bad"}}))
            with self.assertRaises(ValueError):
                w.load_config(path)

    def test_csv_formula_protection(self):
        data = w.csv_text([{"timestamp":1700000000,"kind":"ping","target":"=1+1"}],
                          ZoneInfo("UTC"))
        self.assertIn("'=1+1", data)

    def test_diagnostic_breach_and_missing_throughput(self):
        cfg={"diagnostics":{"gateway_label":"Gateway","isp_hop_label":"ISP",
                            "reference_upload_mbps":.7,"reference_download_mbps":7}}
        rows=[
            {"timestamp":1,"kind":"ping","target":"Gateway","rtt_ms":.5,"loss_pct":0},
            {"timestamp":1,"kind":"ping","target":"ISP","rtt_ms":160,"loss_pct":0},
            {"timestamp":2,"kind":"speed","target":"Ookla (supplementary)","rc":0,
             "download_mbps":8.7,"upload_mbps":.53},
            {"timestamp":3,"kind":"speed","target":"Ookla (supplementary)","rc":1},
        ]
        _,targets,speeds,flags=w.assess(rows,cfg)
        self.assertTrue(flags)
        self.assertEqual(targets["ISP"]["high"],1)
        s=speeds["Ookla (supplementary)"]
        self.assertEqual(s["attempts"],2)
        self.assertEqual(s["valid"],1)
        self.assertEqual(s["upload_mbps"]["below"],1)
        self.assertEqual(s["upload_mbps"]["median"],.53)
        self.assertIn("Connection degradation observed",w.diagnosis(rows,cfg))
        self.assertIn("1/1 below 0.7 Mbps",w.throughput(rows,cfg))
        self.assertIn("Insufficient measurement data",w.diagnosis([],cfg))

    def test_chart_does_not_bridge_long_gap(self):
        rows=[{"timestamp":t,"rtt_ms":v} for t,v in [(0,20),(600,160),(2400,40)]]
        svg=w.chart(rows,"rtt_ms","Latency",0,3600,ZoneInfo("UTC"),None,100)
        self.assertEqual(svg.count('class="trace"'),1)
        self.assertEqual(svg.count('class="alert"'),1)
        self.assertIn('class="threshold"',svg)


if __name__ == "__main__":
    unittest.main()
