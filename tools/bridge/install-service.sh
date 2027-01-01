#!/usr/bin/env bash
# Run as your login user. Linux uses sudo only for system installation.
set -euo pipefail
name=lwip-acm-bridge
source_dir=$(cd "$(dirname "$0")" && pwd)
bridge=$source_dir/$name.py
config=/etc/$name.conf
template=$source_dir/$name.conf
os=$(uname -s)
python=
remove=0
die() { echo "$*" >&2; exit 1; }
if [[ $os == Linux && $EUID != 0 && ${1:-} != --help && ${1:-} != -h ]]; then
    exec sudo -- /bin/bash "$source_dir/install-service.sh" "$@"
fi
while (($#)); do
    case "$1" in
        --uninstall) remove=1 ;;
        --python) python=${2:?Missing Python path}; shift ;;
        --python=*) python=${1#*=} ;;
        --help|-h) echo "Usage: bash install-service.sh [--python PATH] [--uninstall]"; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
    shift
done

if [[ $os == Darwin ]]; then
    (( EUID != 0 )) || die "Run without sudo in your macOS login session."
    label=com.cagstech.$name
    domain=gui/$(id -u)
    plist=$HOME/Library/LaunchAgents/$label.plist
    dest=$HOME/Library/Application\ Support/$name
    logs=$HOME/Library/Logs/$name
    unload() {
        if launchctl print "$domain/$label" >/dev/null 2>&1; then
            launchctl bootout "$domain/$label"
            # It returns before the bridge has quit; bootstrap fails until then.
            for ((i = 0; i < 100; i++)); do
                launchctl print "$domain/$label" >/dev/null 2>&1 || return 0
                sleep 0.1
            done
            die "The old service is still stopping. Run this again in a moment."
        fi
    }
    if (( remove )); then
        unload
        rm -f "$plist" "$dest/$name.py"
        echo "Removed LaunchAgent. Logs remain in $logs."
        exit 0
    fi
    python=$("${python:-python3}" -c 'import sys; assert sys.version_info >= (3,10); print(sys.executable)') ||
        die "Python 3.10+ required. Use --python PATH."
    if [[ ! -e $config ]]; then
        echo "Creating $config (requires administrator privileges)"
        sudo install -o root -g wheel -m 644 "$template" "$config"
    fi
    "$python" "$bridge" --config "$config" --check-config
    mkdir -p "$dest" "$logs" "$(dirname "$plist")"
    tmp=$(mktemp -d)
    trap 'rm -f "$tmp/service.plist"; rmdir "$tmp"' EXIT
    "$python" - "$source_dir/services/$label.plist" "$dest/$name.py" "$logs" "$config" > "$tmp/service.plist" <<'PYTHON'
import os, plistlib, sys
template, bridge, logs, config = sys.argv[1:]
with open(template, "rb") as source:
    agent = plistlib.load(source)
agent["ProgramArguments"] = [sys.executable, bridge, "--config", config]
agent["StandardErrorPath"] = os.path.join(logs, "launchd-stderr.log")
plistlib.dump(agent, sys.stdout.buffer)
PYTHON
    plutil -lint "$tmp/service.plist"
    unload
    install -m 600 "$bridge" "$dest/$name.py"
    install -m 600 "$tmp/service.plist" "$plist"
    launchctl enable "$domain/$label"
    launchctl bootstrap "$domain" "$plist"
    echo "Settings: $config"
    echo "Installed $label for this login. Logs in $logs/bridge.log"
    exit 0
fi

[[ $os == Linux ]] || die "Use install-service.ps1 on Windows."
dest=/usr/local/lib/$name
unit=/etc/systemd/system/$name.service
rule=/etc/udev/rules.d/70-$name.rules
if (( remove )); then
    if [[ -f $unit ]]; then systemctl disable --now "$name.service"; fi
    rm -f "$unit" "$rule" "$dest/$name.py"
    systemctl daemon-reload
    udevadm control --reload-rules
    echo "Removed service. Reconnect the calculator to reset USB permissions."
    echo "The locked account and /var/lib/$name logs are retained."
    exit 0
fi
[[ -z $python || $python == /usr/bin/python3 ]] || die "Linux uses /usr/bin/python3 with the distribution PyUSB package."
for cmd in systemctl systemd-sysusers udevadm runuser; do
    command -v "$cmd" >/dev/null || die "Missing $cmd. Linux requires systemd and udev."
done
for file in "$bridge" "$template" "$source_dir/services/70-$name.rules" "$source_dir/services/$name.service"; do
    [[ -r $file ]] || die "Missing $file. Extract the entire bridge directory."
done
/usr/bin/python3 -I -c 'import sys, usb.core, usb.backend.libusb1 as lib; assert sys.version_info >= (3,10) and lib.get_backend()' ||
    die "Install Python 3.10+, PyUSB and libusb for /usr/bin/python3 first."
systemd-sysusers - <<EOF
u $name - "lwIP ACM bridge" /var/lib/$name
EOF
[[ $(id -u "$name") != 0 ]] || die "Invalid service account"
if [[ ! -e $config ]]; then
    install -m 644 "$template" "$config"
fi
# Validate as the service account, even if the source directory is private.
runuser -u "$name" -- /usr/bin/python3 -I - --userspace --config "$config" --check-config < "$bridge"
install -d -m 755 "$dest" /etc/udev/rules.d
install -m 644 "$bridge" "$dest/$name.py"
install -m 644 "$source_dir/services/70-$name.rules" "$rule"
install -m 644 "$source_dir/services/$name.service" "$unit"
udevadm control --reload-rules
udevadm trigger --subsystem-match=usb --attr-match=idVendor=16c0 --attr-match=idProduct=05e1
systemctl daemon-reload
systemctl enable "$name.service"
systemctl restart "$name.service"
systemctl is-active "$name.service"
echo "Settings: $config"
echo "Installed $name at boot. Check journalctl -u $name"
