#!/usr/bin/env bash
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
dashboard=honeyhive-dashboard.service
monitor=honeyhive-monitor@.service
instances=(honeyhive-monitor@sqlite_log_monitor.py.service honeyhive-monitor@web_log_monitor.py.service honeyhive-monitor@database_log_monitor.py.service)

fail() { printf 'HoneyHive setup: %s\n' "$1" >&2; exit 1; }

case ${1:---check} in
    --check | --apply) ;;
    *) fail 'Use bash install.sh --check or bash install.sh --apply.' ;;
esac
[[ $EUID -ne 0 ]] || fail 'Run this as the Ubuntu account that will own HoneyHive. The installer uses sudo for system services.'
[[ $root == "$HOME/HoneyHive" ]] || fail 'Extract the HoneyHive folder directly into your Ubuntu home directory. The SSH collector uses ~/HoneyHive for its journals.'
for cmd in python3 docker systemctl sudo; do
    command -v "$cmd" >/dev/null || fail "Install the prerequisite $cmd. See README.md."
done
python3 -c 'import sys, ensurepip; assert sys.version_info >= (3, 10)' || fail 'Install Python 3.10 or later with python3-venv.'
docker compose version >/dev/null || fail 'Install the Docker Compose v2 plugin.'
[[ -d /run/systemd/system ]] || fail 'Run on Ubuntu with systemd active.'
for source in backend/app.py backend/hh_admin.py backend/sqlite_log_monitor.py backend/web_log_monitor.py backend/database_log_monitor.py requirements.txt schema.sql; do
    [[ -s $root/$source ]] || fail "Required application file is missing: $source."
done
[[ $root != *$'\n'* && $root != *$'\r'* ]] || fail 'Use a directory path without line breaks.'

systemd_path=${root//\\/\\\\}
systemd_path=${systemd_path//\"/\\\"}
systemd_path=${systemd_path//%/%%}
owner=$(id -un)

dashboard_unit() {
    printf '%s\n' '[Unit]' 'Description=HoneyHive authenticated dashboard' 'After=network.target' '[Service]' 'Type=simple'
    printf 'User=%s\nWorkingDirectory="%s"\nExecStart="%s/.venv/bin/python" -B "%s/tools/initialize.py" dashboard\n' "$owner" "$systemd_path" "$systemd_path" "$systemd_path"
    printf '%s\n' 'UMask=0077' 'NoNewPrivileges=true' 'Restart=on-failure' 'RestartSec=5' '[Install]' 'WantedBy=multi-user.target'
}

monitor_unit() {
    printf '%s\n' '[Unit]' 'Description=HoneyHive evidence collector (%i)' 'After=docker.service' 'Wants=docker.service' '[Service]' 'Type=simple'
    printf 'User=%s\nWorkingDirectory="%s"\nExecStart="%s/.venv/bin/python" -B -u "%s/backend/%%i"\n' "$owner" "$systemd_path" "$systemd_path" "$systemd_path"
    printf '%s\n' 'UMask=0077' 'NoNewPrivileges=true' 'Restart=on-failure' 'RestartSec=5' '[Install]' 'WantedBy=multi-user.target'
}

for name in "$dashboard" "$monitor"; do
    definition=dashboard_unit
    [[ $name != "$monitor" ]] || definition=monitor_unit
    for directory in /etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
        existing=$directory/$name
        if [[ -e $existing || -L $existing ]]; then
            if [[ $directory != /etc/systemd/system || -L $existing ]] || ! cmp -s <("$definition") "$existing"; then
                fail "An existing $name belongs to another installation. Use a fresh Ubuntu VM."
            fi
        fi
    done
done

if [[ ${1:---check} == --check ]]; then
    printf '%s\n' 'Preflight passed. The existing application, services and evidence were left untouched.'
    exit 0
fi

sudo -v
if sudo docker info >/dev/null 2>&1; then
    :
else
    fail 'Start Docker on this VM, then run setup again.'
fi

if [[ ! -x $root/.venv/bin/python ]]; then
    python3 -m venv "$root/.venv"
fi
"$root/.venv/bin/python" -m pip install -r "$root/requirements.txt"
"$root/.venv/bin/python" -B "$root/tools/initialize.py" initialize
bash "$root/decoys/start.sh"

dashboard_unit | sudo tee "/etc/systemd/system/$dashboard" >/dev/null
monitor_unit | sudo tee "/etc/systemd/system/$monitor" >/dev/null
sudo chmod 0644 "/etc/systemd/system/$dashboard" "/etc/systemd/system/$monitor"
sudo systemctl daemon-reload
sudo systemctl enable --now "$dashboard" "${instances[@]}"
printf '%s\n' 'HoneyHive started. Open http://127.0.0.1:5000/ inside Ubuntu and use the administrator account created during setup.'
