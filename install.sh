#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if (( EUID == 0 )); then
    echo "Run as a regular user, not root." >&2
    exit 1
fi
if [[ ${XDG_CONFIG_HOME:-$HOME/.config} != "$HOME/.config" ]]; then
    echo "Custom XDG_CONFIG_HOME: use manual installation from README." >&2
    exit 1
fi
for cmd in python3 ping curl systemctl; do
    command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd"; exit 1; }
done
umask 077
install -d "$HOME/.local/share/wanchecker" "$HOME/.config/wanchecker" "$HOME/.config/systemd/user"
install -m 0644 wanchecker.py "$HOME/.local/share/wanchecker/"
if [[ ! -e "$HOME/.config/wanchecker/config.json" ]]; then
    install -m 0600 config.example.json "$HOME/.config/wanchecker/config.json"
fi
install -m 0644 systemd/wanchecker.{service,timer} "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
echo "Review ~/.config/wanchecker/config.json, then enable with:"
echo "systemctl --user enable --now wanchecker.timer"
echo "Nothing enabled automatically. No external email or throughput test configured."
