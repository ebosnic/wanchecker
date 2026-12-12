#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ $EUID == 0 ]] || { echo "Run with sudo"; exit 1; }
app=/opt/ahitard/wan
conf=/etc/ahitard/wan/config.json
test -f "$app/wan.py"
test -f "$conf"
test -f /var/lib/ahitard/wan/measurements.sqlite3
stamp=$(date +%Y%m%d-%H%M%S)
backup="$app/upgrade-backup-$stamp"
install -d -m 0700 "$backup"
cp -a "$app/wan.py" "$conf" "$backup/"
if [[ ! -f "$app/wan_legacy.py" ]]; then
    install -m 0700 "$app/wan.py" "$app/wan_legacy.py"
fi
python3 -m py_compile wan.py "$app/wan_legacy.py"
systemctl stop ahitard-wan-probe.timer ahitard-wan-speed.timer
systemctl stop ahitard-wan@probe.service ahitard-wan@speed.service
install -m 0755 wan.py "$app/wan.py"
restorecon "$app/wan.py" "$app/wan_legacy.py" || :
for item in probe speed; do
    dir="/etc/systemd/system/ahitard-wan-$item.timer.d"
    install -d "$dir"
    if [[ -e "$dir/90-wanchecker.conf" ]]; then
        cp -a "$dir/90-wanchecker.conf" "$backup/$item.timer.conf"
    fi
done
cat > /etc/systemd/system/ahitard-wan-probe.timer.d/90-wanchecker.conf <<'EOF'
[Timer]
OnCalendar=
OnCalendar=*-*-* *:00/10:00 Europe/Sarajevo
AccuracySec=1s
EOF
cat > /etc/systemd/system/ahitard-wan-speed.timer.d/90-wanchecker.conf <<'EOF'
[Timer]
OnCalendar=
OnCalendar=*-*-* 11:50:00 Europe/Sarajevo
AccuracySec=1s
Persistent=false
EOF
systemctl daemon-reload
systemctl enable --now ahitard-wan-probe.timer
# RAK remains disabled until a verified adapter is configured.
systemctl disable --now ahitard-wan-speed.timer
python3 "$app/wan.py" preview
python3 "$app/wan.py" dashboard
echo "Backup: $backup"
echo "RAK timer disabled pending verified adapter. Report and retry timers unchanged."
systemctl list-timers --all 'ahitard-wan*'
