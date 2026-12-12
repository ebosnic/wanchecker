# WANchecker

Independent, local-first GNU/Linux internet connection monitoring, initiated in Bosnia and Herzegovina. Designed for subscribers of any ISP.

**Status: development preview.** The original AhiTARD deployment is running on an existing host; the standalone implementation in this branch is awaiting installation and runtime validation. It is not affiliated with RAK, BH Telecom or any ISP, and its diagnostics are not certified regulatory measurements.

## What is included

- Configurable IPv4 ICMP probes: average/max RTT, RTT variation and packet loss.
- HTTPS checks with DNS, TCP, TLS and total cumulative timings.
- Native user-level systemd timer every ten minutes.
- Local SQLite history, compatible with the original AhiTARD samples/speed table format.
- Static, date-by-date HTML history, charts, per-observation tables, CSV and SHA-256.
- Historical supplementary Ookla throughput results labeled separately from RAK.
- Local-only reporting by default; no credentials, external analytics or automatic email.
- Experimental read-only RAK browser investigation tool (does not start measurements).

## Quick start (Fedora)

Install dependencies using the distribution package manager:

```sh
sudo dnf install python3 iputils curl git
git clone https://github.com/ebosnic/wanchecker.git
cd wanchecker
git switch scrum-42-public-preview
python3 -m unittest discover -s tests -v
bash install.sh
```

Review `~/.config/wanchecker/config.json`. Add your own gateway and, optionally, a known ISP hop. Use non-identifying display labels; only configured targets appear in the exported dashboard. Then:

```sh
systemctl --user start wanchecker.service
systemctl --user enable --now wanchecker.timer
systemctl --user list-timers wanchecker.timer
journalctl --user -u wanchecker.service -n 20
```

User services normally depend on a user session; for unattended operation discuss enabling lingering for the account with the system administrator. The installer does not enable the timer, send email or run throughput tests.

Default data and dashboard are under `~/.local/state/wanchecker/` (or XDG_STATE_HOME). Open the dashboard index.html locally in a browser. To run without systemd:

```sh
python3 wanchecker.py probe
python3 wanchecker.py dashboard
python3 wanchecker.py report
```

For a separate configuration and database, pass `--config`, `--db` and `--output` before the command. Existing database dashboards are generated in read-only mode. Do not put output in the same location as a private database or configuration. Use a new empty output directory when changing the disclosure policy: previously generated files are not automatically removed.

## Methodology and limitations

The tool measures the network path from the host where it is installed. An Ethernet-connected host is preferable when assessing fixed broadband. ICMP responses can be deprioritized; latency at an intermediate hop alone is not proof of a fault. Unavailable measurements are distinct from observed packet loss. HTTPS status codes are separate from transport failures; a 401 or 403 can indicate a reachable service.

This preview does not implement automated RAK throughput tests. The experimental history tool only inspects a user-supplied Chromium profile. Follow the regulator's official procedure for formal complaints: https://nettest.rak.ba/

The static archive excludes raw error messages, raw target URLs, result tokens, subscriber identifiers and database files; nevertheless, review labels, timestamps and measurement values before sharing. Do not expose the data directory itself. Use an authenticated HTTPS reverse proxy to a reviewed export directory for remote access.

## Existing AhiTARD deployments

`wan.py` is the legacy compatibility wrapper, not the standalone entry point. It requires a separately installed private `wan_legacy.py`. Do not replace a running deployment with the preview without testing. Existing SMTP delivery, retries and RAK scheduling are not provided by the standalone preview.

## Development

```sh
python3 -m unittest discover -s tests -v
bash -n install.sh
```

Repository issues and pull requests are welcome. The public release license is pending the repository owner's selection; public visibility alone does not grant an open-source license.
