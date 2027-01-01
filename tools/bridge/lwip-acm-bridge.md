# lwip-acm-bridge: CDC-ACM internet bridge

`lwip-acm-bridge.py` gives a TI-84 Plus CE running lwIP-CE in USB device mode
outbound IPv4 access through a macOS, Linux or Windows computer. It carries Ethernet
frames over the calculator's CDC-ACM serial interface. The calculator is the
network client and the computer forwards its traffic. The bridge
opens no network listener and no remote command interface.

The script and installers are in `tools/bridge/` in both the source tree and the release ZIP. Keep the `services/` directory alongside them.

## Install a background service

Run the installer from the directory containing `lwip-acm-bridge.py`.
Each installer copies the bridge, starts it immediately, and registers it
for automatic startup. Rerun the installer after updating the release.
Use only one bridge per calculator. The service waits for USB device
`16c0:05e1` and reconnects after unplugging. Connect only trusted devices.
They can access network services reachable from the host.

The services use the socket proxy. Crypto offload is disabled by default. They need
no passwordless sudo rules, TAP, or firewall changes. If you tried an older
installer, review its `/etc/sudoers.d/lwip-acm-bridge` and Linux
`/etc/udev/rules.d/70-lwip-ce.rules` entries separately. This installer
leaves those files alone.

### Linux with systemd and udev

Install Python 3.10+, PyUSB and libusb for `/usr/bin/python3`. On Debian
or Ubuntu use `sudo apt install python3 python3-usb libusb-1.0-0`.
Run the following as your normal user. The installer requests sudo for
system setup. The bridge starts at boot under a locked service account.
A udev rule grants its group access to the calculator's USB device.

```sh
bash install-service.sh
systemctl status lwip-acm-bridge
journalctl -u lwip-acm-bridge -f
```

To remove it, run `bash install-service.sh --uninstall` and reconnect
the calculator. The account and logs in `/var/lib/lwip-acm-bridge/` remain.

### macOS

Run `bash install-service.sh` from your logged-in desktop without sudo.
The installer requests administrator access once to create the system configuration file.
Use `--python /path/to/python3` to select a persistent Python installation.
The LaunchAgent runs at each login. Check it with
`launchctl print "gui/$(id -u)/com.cagstech.lwip-acm-bridge"`.
Logs are in `~/Library/Logs/lwip-acm-bridge/`.
Run `bash install-service.sh --uninstall` to remove it.

### Windows (experimental)

Use desktop Python 3.10+ with `pythonw.exe` and the Windows CDC serial
driver. Confirm the calculator appears under Ports in Device Manager.
Run in a normal PowerShell session. Use the same Python installation for
both commands.

```powershell
python -m pip install pyserial
.\install-service.ps1
Get-ScheduledTask -TaskName 'lwip-acm-bridge-*'
```

The task starts at sign-in and runs without a console while you are logged
in. To choose an interpreter pass `-Python 'C:\path\to\python.exe'`.
Logs are in `%LOCALAPPDATA%\lwip-acm-bridge\bridge.log`.
Remove the task with `.\install-service.ps1 -Uninstall`.

## Configure the service

Edit the installed file. The installers create it on first use and preserve
it during updates and removal. The macOS and Linux file applies to all
service installations on that computer. Windows settings are per user.

| Platform | File | Apply changes |
|---|---|---|
| Linux | `/etc/lwip-acm-bridge.conf` | `sudo systemctl restart lwip-acm-bridge` |
| macOS | `/etc/lwip-acm-bridge.conf` | `launchctl kickstart -k "gui/$(id -u)/com.cagstech.lwip-acm-bridge"` |
| Windows | `%LOCALAPPDATA%\lwip-acm-bridge\bridge.conf` | Stop and start your `lwip-acm-bridge-…` task in Task Scheduler |

Use `sudoedit /etc/lwip-acm-bridge.conf` on Linux or macOS. On Windows,
open the file in a text editor and save as UTF-8. Restarting interrupts
active connections. Reconnect the calculator to renew its DHCP settings.

The [sample configuration](lwip-acm-bridge.conf) lists every option.
Edit existing lines under `[bridge]`. Use plain values without quotes.

- `accelerate_crypto = true` enables the [crypto responder](#crypto-offload-and-secrets)
  on a trusted host. The default is `false`. Install `python3-cryptography`
  for the Linux system Python or run `python -m pip install cryptography`
  with the interpreter selected during macOS or Windows setup.
- `host_ip` and `client_ip` set the two link addresses. Use different
  addresses on the same /24. `dns` and `ntp` set the IPv4 servers advertised by DHCP.
- `port = auto` selects the calculator by USB identity. macOS and Windows
  also accept a specific port such as `/dev/cu.usbmodem13101` or `COM3`.
  A manual port bypasses identity matching. Linux uses libusb and requires `auto`.
- `debug = true` logs frame metadata. `quiet = false` enables periodic traffic counters.

To check settings before restarting, run the following from the extracted
bridge directory using the service's Python interpreter.

```sh
# macOS or Linux
python3 lwip-acm-bridge.py --config /etc/lwip-acm-bridge.conf --check-config
```

```powershell
# Windows
python lwip-acm-bridge.py --config "$env:LOCALAPPDATA\lwip-acm-bridge\bridge.conf" --check-config
```

A bad setting or missing dependency prevents startup. On Windows, check
`startup.log` next to the configuration file. Manual runs only read a file
when passed `--config FILE`. Explicit command-line options override the
file, including `--no-accelerate-crypto`, `--no-debug` and `--no-quiet`.

## Manual requirements

- Python 3.10 or later.
- **macOS:** access to the calculator’s serial port. No elevated privileges are required.
- **Windows:** desktop Python and `pyserial`.
- **Linux:** `pyusb` (`dnf install python3-pyusb`, `apt install
  python3-usb`, or `pip install pyusb`), plus `iproute2` and `nftables` for TAP mode.
  `sudo` access is needed for temporary TAP and firewall setup unless you
  do the one-time setup in [Linux without root](#linux-without-root). If USB
  access is not already granted by udev, `getfacl` and `setfacl` are needed
  for a temporary device ACL.
- **Optional:** Python's `cryptography` package, only for
  `--accelerate-crypto`.

## Run manually

```sh
# macOS
python3 lwip-acm-bridge.py

# Linux, socket proxy with USB permissions already granted
python3 lwip-acm-bridge.py --userspace

# Linux, temporary TAP
python3 lwip-acm-bridge.py

# Linux, unprivileged, after the one-time setup below
python3 lwip-acm-bridge.py --tap lwipce0
```

The bridge waits for the calculator (USB VID:PID `16c0:05e1`), connects, and
runs until Ctrl+C. After a disconnect it waits for the calculator again;
`--once` exits instead. `--seconds N` stops after N seconds.
The script runs as your user and prompts through `sudo` only for host
networking commands. Invoke it without `sudo`; starting it with `sudo`
exits immediately so the packet loop cannot run as root or trigger a second
authentication after dropping privileges. It writes a timestamped, levelled log to
the platform's per-user log directory by default:
`~/Library/Logs/lwip-acm-bridge/bridge.log` on macOS (visible in
Console.app), and `$XDG_STATE_HOME/lwip-acm-bridge/bridge.log` on Linux,
which falls back to `~/.local/state` when the variable is unset. The log contains
settings changes, restoration results, errors and counters. `--debug` adds
frame directions and byte counts; packet bytes and decoded packet contents
are never logged. Log files use mode `0600` on Unix or the local profile permissions on Windows, and rotate at 10 MiB
with three backups. `--log-file /var/log/lwip-acm-bridge.log` is available
when your user has write access there.

### Options

| Option | Effect |
|---|---|
| `--odevice IFACE` (or `--uplink`) | Linux only. Selects the NAT interface. Defaults to the interface carrying the default route. |
| `--host-ip IP` | The computer's address on the link. Default `10.84.0.1`. |
| `--client-ip IP` | The address DHCP gives the calculator. Default `10.84.0.10`. |
| `--dns IP` | DNS server advertised by DHCP. Default `1.1.1.1`. |
| `--ntp IP` | NTP server advertised by DHCP. Default `162.159.200.1`. |
| `--accelerate-crypto` | Answer the calculator's crypto offload requests locally. See [Crypto offload and secrets](#crypto-offload-and-secrets). |
| `--quiet` | Suppress periodic packet counters. |
| `--debug` | Log frame directions and byte counts, without packet contents. |
| `--log-file PATH` | Write the log to PATH instead of the default user log path. |
| `--port PATH` | macOS or Windows. Select a serial port manually, for example `COM3`. |
| `--userspace` | Linux socket proxy. Requires existing USB permissions. |
| `--tap IFACE` | Linux only: TAP interface to use. See below. |
| `--print-setup` | Linux only: print the one-time setup commands and exit. |

## How it works

Frames on the USB link carry a two-byte big-endian length prefix, so serial
read and write boundaries do not affect frame boundaries. The bridge answers
DHCP for the calculator. All platforms support IPv4 only.

### Socket proxy

The bridge opens the calculator USB link, asserts DTR and
answers ARP. It uses ordinary TCP and UDP sockets with the host's routing
table. It does not create a tunnel or modify PF or IP forwarding.
The bridge answers ICMP echo requests locally, so a successful ping tests
the USB link only. Use a TCP connection to check remote connectivity.

### Linux TAP mode

The bridge talks to the calculator directly over libusb. It detaches the
`cdc_acm` kernel driver while it runs and reattaches it on exit. Frames go
through a TAP interface, which is layer 2, so the kernel handles ARP itself.
If udev has not granted USB access, it asks `sudo` to grant the invoking user
access to this USB device node for the session and removes that ACL on close.

The bridge asks `sudo` to create a temporary TAP interface `lwipceN` owned
by your user, then asks `sudo` for these setup changes:

- enables IPv4 forwarding on that interface and on the uplink only, not the
  global `ip_forward` switch. The uplink's original value is restored on
  exit.
- adds a uniquely named nftables table with a masquerade rule for the
  calculator's address on the uplink.
- if firewalld is running, adds a runtime forwarding rule limited to the
  calculator's source address, TAP and uplink.

All of these are undone on exit. Without firewalld, the bridge warns if any
forward chain has a drop policy, because that chain can still discard the
calculator's traffic. Docker installs such a chain.

#### Linux without root

`--print-setup` prints the root commands that set up a persistent TAP
interface owned by your user, its address, forwarding, the NAT rule, and a
udev rule that grants USB access to the logged-in user:

```sh
python3 lwip-acm-bridge.py --print-setup   # review, then run the commands as root
python3 lwip-acm-bridge.py --tap lwipce0
```

The network part of the manual setup lasts until reboot. The udev rule is
permanent. With `--tap` pointing at an existing interface, the bridge uses
it as configured and changes nothing on the host. It warns if the
interface's address does not match `--host-ip` or if the interface is down.
The printed output includes the commands to undo the setup.

## Crypto offload and secrets

> **Warning:** `--accelerate-crypto` routes X25519 and P-256 operations,
> ML-KEM-512/768, signature checks and random bytes through the host, as far as
> its `cryptography` package supports them. Ephemeral private scalars, the
> ML-KEM private seed and shared secrets pass through host process memory and are not guaranteed to be wiped (Python's immutable
> bytes/int objects and the interpreter's copying prevent this). Core dumps
> are disabled on macOS and Linux while the flag is active. On Windows,
> the bridge does not disable crash dumps. Swap and privileged local access
> remain risks on all platforms. If your threat model includes a compromised or
> untrusted host, leave this flag off.

The bridge does not log key material. With offload disabled, it drops
crypto control frames.

What the bridge does to limit exposure:

- zeroes its receive buffer once each frame has been taken out of it.
- on Linux, marks itself non-dumpable, so crash handlers such as
  `systemd-coredump` can't capture its memory and other processes running as
  your user can't attach a debugger or read it.
- relies on `python3-cryptography` to clear the key material it holds
  itself. That doesn't cover the copies Python makes before the key reaches
  it.

Leaving the flag off keeps all key operations on the calculator. The Wi-Fi
bridge firmware is the alternative when you want offload without these
host-side limits.

## Cleanup caveat

On Linux, cleanup runs on normal exit, Ctrl+C, and bridge errors.
A forced kill (`SIGKILL`) or power loss skips it.

- **Linux:** inspect `sudo nft list tables` for a stale
  `lwip_ce_bridge_*` table, delete only that table, remove the corresponding
  TAP, and restore uplink forwarding to its recorded prior value. Remove any
  matching runtime firewalld direct rule.
