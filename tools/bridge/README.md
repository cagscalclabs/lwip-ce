# Share internet over USB with lwIP-CE

Extract the whole ZIP. Open a terminal in `lwip/tools/bridge/` and keep
the `services/` folder beside the installers. Use Python 3.10 or newer.
Choose one setup below. Only one bridge can use the calculator at a time.

## Linux

On Debian or Ubuntu, install the dependencies and start the systemd service.

```sh
sudo apt install python3 python3-usb libusb-1.0-0
bash install-service.sh
systemctl status lwip-acm-bridge
```

Other distributions need systemd, udev, libusb and PyUSB for `/usr/bin/python3`.
The installer requests sudo for setup. The service runs at boot under a
dedicated account. Its systemd unit and USB access rule are in `services/`.

## macOS

Run these commands from your desktop login without sudo.

```sh
bash install-service.sh
launchctl print "gui/$(id -u)/com.cagstech.lwip-acm-bridge"
```

The installer requests sudo once to create the system configuration.
It fills in the LaunchAgent template in `services/` with the
paths for your account. The bridge starts now and at future logins.

## Windows (experimental)

Use desktop Python with `pythonw.exe`. Open PowerShell as your normal user.

```powershell
python -m pip install pyserial
.\install-service.ps1
Get-ScheduledTask -TaskName 'lwip-acm-bridge-*'
```

The installer creates the scheduled task directly for your account and
starts it immediately. It runs at sign-in. Check that the calculator
appears under Ports in Device Manager.

## Settings

The installer creates `/etc/lwip-acm-bridge.conf` on Linux and macOS or
`%LOCALAPPDATA%\lwip-acm-bridge\bridge.conf` on Windows. Edit the installed
file and restart the service. Updates and uninstall preserve your settings.

Crypto offload is optional and disabled by default. On a trusted host,
install the Python `cryptography` package and change `accelerate_crypto`
to `true`. This exposes key material to the host. Windows crash dumps
may retain it. See [configuration and restart instructions](lwip-acm-bridge.md#configure-the-service)
for details, including network addresses, server selection and logging.

## Connect and check

Connect the calculator with a USB data cable and start an lwIP-CE application
in USB device mode. The bridge waits for the calculator and reconnects
automatically. Try a TCP connection to verify internet access. The bridge
answers pings locally. Only connect trusted devices, since they can reach
network services available to the host.

For a foreground run on macOS or Linux, stop any installed bridge first,
then use `bash start-bridge.sh`. Linux needs USB access for your user.
On Windows use `python lwip-acm-bridge.py`. Press Ctrl+C to stop.

## Update or remove

Rerun the installer from the new release to update the installed copy.
Use `bash install-service.sh --uninstall` on Linux or macOS, or
`.\install-service.ps1 -Uninstall` on Windows. Logs are retained.

See the [full bridge guide](lwip-acm-bridge.md) for log locations,
manual options and Linux TAP networking.
