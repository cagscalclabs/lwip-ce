Usage Guide: Wi-Fi
===================

lwIP-CE can reach a Wi-Fi network through the **lwIP-CE Wi-Fi bridge**, an
ESP32-S3 or ESP32-P4 board running the firmware from
`lwIP-CE-WiFi-bridge <https://github.com/alessiodam/lwIP-CE-WiFi-bridge>`_, checked
out in ``wifi_bridge/`` as a submodule. The calculator plugs
into the bridge with its stock USB cable and gets an ordinary Ethernet
interface. Everything that works over a USB Ethernet adapter (DHCP, TCP, UDP,
TLS, DNS) works the same way over the bridge.

On top of the link, the bridge exposes a control channel. Programs use it
through ``<lwip/wireless/wifi.h>`` to read the connection state, scan, and
manage saved networks. The lwIP-CE app uses the same API for its Wi-Fi screen.

.. code-block:: text

    ┌────────────┐   USB    ┌──────────────────┐   802.11   ┌──────────┐
    │ Calculator │────────▶│ lwIP-CE Wi-Fi    │ ·  ·  ·  · │ Wi-Fi    │
    │ (device)   │  stock   │ bridge (host)    │            │ network  │
    └────────────┘  cable   └──────────────────┘            └──────────┘

Hardware
--------

One of these boards:

- **The lwIP-CE bridge board** (firmware target ``esp32s3``, the default). The design is in
  ``wifi_bridge/hardware``: KiCad project, BOM and placement files in ``fab/``,
  and a printable enclosure. It is built around an ESP32-S3-WROOM-1-N16R8. The
  USB-C port powers the board and carries the console through a CH340K, which
  also handles reset and boot for flashing. The S3's own USB drives the USB-A
  port for the calculator. The red LED blinks quickly while the bridge
  boots, blinks once a second while it joins a network, and stays lit while it
  is on Wi-Fi. Otherwise it flashes briefly every 3 seconds.
- **A Waveshare ESP32-P4 Module Dev Kit** (target ``esp32p4``), which reaches its
  ESP32-C6 Wi-Fi co-processor over SDIO. It works as is.

You also need:

- The cable that came with the calculator, plugged into the board's USB-A port.
  No OTG adapter is needed: the calculator is the USB device and the bridge is
  the USB host.
- A 5 V supply for the board. The bridge powers the calculator's USB port, so
  the calculator charges while it is connected.

Setting Up
----------

Flash the bridge once, then install lwIP-CE on the calculator as usual (see
:doc:`getting-started`). Fetch the firmware first if the checkout lacks it
(``git submodule update --init wifi_bridge``). The submodule is pinned to a
bridge release known to work with this lwIP-CE commit, and the pin is moved by
hand when the bridge protocol changes. To build the bridge's newest code
instead, run ``git submodule update --remote wifi_bridge``; it may need a newer
``src/wireless/wifi_proto.h`` than your checkout has, so update lwIP-CE too if
it fails to build. It builds for the bridge board by default.
For the ESP32-P4 kit, switch the target once (this resets
``wifi_bridge/sdkconfig``; ``set-target esp32s3`` switches back):

.. code-block:: text

    idf.py -C wifi_bridge set-target esp32p4

The bridge board's console shows up as ``/dev/ttyUSB0`` (CH340K); the ESP32-P4
kit's as ``/dev/ttyACM0``.

.. code-block:: text

    idf.py -C wifi_bridge -p /dev/ttyUSB0 build flash    # build and flash the bridge
    idf.py -C wifi_bridge -p /dev/ttyUSB0 monitor        # bridge log

Building the firmware needs ESP-IDF v6.1. The firmware has its own
Semantic Versioning version. Its
`releases <https://github.com/alessiodam/lwIP-CE-WiFi-bridge/releases>`_ ship
``lwip_wifi_bridge-<target>-<version>-merged.bin``, which flashes at offset
``0x0``:

.. code-block:: text

    esptool.py --chip esp32s3 write_flash 0x0 lwip_wifi_bridge-esp32s3-<version>-merged.bin

The bridge board can also be flashed from the browser with a released
firmware: see :ref:`flash-bridge`.

The bridge starts with no saved networks. Open the lwIP-CE app on the
calculator, choose **Wi-Fi**, then **Scan for networks** or **Add a network**.
The bridge stores up to 8 networks and joins the best saved one in range on its
own. When a working connection drops it looks for a network right away; after a
failed join it retries every 15 seconds. A network typed in by name is marked
hidden, so the bridge also tries it when it does not show up in a scan.

How the Link Behaves
--------------------

- The calculator's interface comes up when the bridge attaches over USB, but
  its *link* is only up while the bridge is connected to Wi-Fi. When Wi-Fi drops,
  the link goes down and DHCP runs again once Wi-Fi is back, exactly like
  unplugging an Ethernet cable.
- The calculator is directly on the Wi-Fi network: it gets its address from the
  network's DHCP server and is reachable by other devices on that network. There
  is no NAT on the bridge, so a server running on the calculator can be reached
  at the calculator's address.
- The calculator uses the bridge's Wi-Fi MAC address, because a Wi-Fi station
  may only send frames from its own address. As a result, the calculator usually
  gets the same address every time from the same network.

Crypto Offload
--------------

The bridge can also take over the slow parts of TLS. Two settings in the
lwIP-CE app's **Security** section control it, and both are on by default:

**Bridge crypto**
    The bridge computes the X25519 and P-256 key exchanges and checks the RSA,
    ECDSA P-256 and ECDSA P-384 signatures on the server's certificate chain and
    CertificateVerify, using its hardware accelerators. Firmware 2.3.0 and later
    also decapsulate ML-KEM-512 and ML-KEM-768 and verify ML-DSA-44 signatures.
    The calculator still runs the rest of TLS (key schedule, record encryption,
    certificate parsing and policy) itself.

**Bridge TRNG**
    The bridge's hardware random number generator becomes the main entropy
    source. Once the calculator's own generator is seeded, the bridge's output
    is mixed with it into a fresh 192-bit generator, and each new TLS handshake
    reseeds it with fresh bridge output. Because the calculator's own state is
    part of the mix, a faulty bridge cannot make the output predictable. The
    calculator stops collecting its own entropy in the background meanwhile.
    Until the bridge answers (and whenever it is unplugged) the calculator's
    own source is used alone.

A third setting, **ARMAccel**, has nothing to do with the bridge. It lets the
coprocessor inside Python models compute the cryptography of lwIP-CE, once the
`ARMAccel-CE <https://github.com/alessiodam/ARMAccel-CE>`_ app has installed its firmware there. That covers AES, SHA-2, SHA-3,
PBKDF2, RSA, X25519, P-256, P-384, ML-KEM and ML-DSA. Random numbers still come
from the calculator; with ARMAccel 0.3.0 or newer, noise measured by the
coprocessor is mixed in as an extra source. It needs the optional ``ARMACCEL`` library on the
calculator and about 18 KB of free RAM, half of which the library takes while
the program runs; without them, lwIP-CE works as on any other model. Keys never leave
the calculator. Short messages stay on the main processor, because sending them
would take longer. When both are on, the coprocessor goes first, and the bridge
takes what it cannot do. Programs can turn it off for themselves with
``lwip_use_armaccel(false)``, but cannot turn it on when this setting is off.

Offloading never changes a verdict. Signature checks run in parallel with the
rest of the handshake, and the handshake waits for all of them before it sends
its Finished message or hands any data to the program. If the bridge does not
answer within two seconds, or cannot decide (for example, an unusual key), the
calculator runs that operation itself. With an older bridge firmware, or with
another USB Ethernet adapter, nothing is offloaded.

The key exchange's ephemeral private key and the random bytes cross the USB
cable to and from the bridge, so the bridge is part of the trusted hardware.

Programs can use the same operations directly: ``lwip_wifi_x25519()``,
``lwip_wifi_rsa_verify()``, ``lwip_wifi_random()``, and the SHA-384 and SHA-512
hashes ``lwip_wifi_sha384()`` and ``lwip_wifi_sha512()`` (at most
``LWIP_WIFI_SHA_MAX`` bytes per call) wait for the bridge's
answer, and ``lwip_wifi_crypto_caps()`` reports which ones are available. Call
them from the main loop, not from a socket callback.

Wi-Fi Control API
-----------------

Include the header:

.. code-block:: c

    #include <lwip/wireless/wifi.h>

The calls work while ``lwip_network_up()`` is active. Each one sends a
request to the bridge, keeps servicing USB and lwIP timers while it waits, and
returns once the bridge answers or the call times out. They can be called from
your main loop like any other blocking helper; do not call them from inside an
lwIP or USB callback.

Requests never reach the wireless network and work while Wi-Fi is down, so
they are also how a program gets the calculator online in the first place.
Saved passwords stay on the bridge: no call can read one back. Do not call
them from the event callback either: a call made while another one is waiting
returns ``LWIP_WIFI_ERR_BUSY``.

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Function
     - Purpose
   * - ``lwip_wifi_available()``
     - ``true`` once a bridge is attached over USB. Returns immediately.
   * - ``lwip_wifi_get_state(&state)``
     - Connection state: connected or not, SSID, RSSI, channel, BSSID, the
       slot of the joined network, how many networks are saved, and why the
       bridge last left a network (``LWIP_WIFI_REASON_*``: not found, wrong
       password, signal lost, turned away, other).
   * - ``lwip_wifi_list_profiles(profiles, max, &count)``
     - Saved networks in preference order: slot, SSID, security, flags.
   * - ``lwip_wifi_scan(networks, max, &count)``
     - Networks in range: SSID, RSSI, channel, security. Takes a few seconds.
   * - ``lwip_wifi_save_profile(slot, ssid, password, security, flags, &saved)``
     - Adds a network (``slot = LWIP_WIFI_SLOT_NONE``) or edits the one in
       ``slot``. When editing, ``NULL`` or ``""`` keeps the stored password.
       Saving a name that is already stored updates that entry.
   * - ``lwip_wifi_save_enterprise_profile(slot, ssid, username, password, flags, &saved)``
     - The same for a WPA2/WPA3-Enterprise network. When editing, an empty
       username or password keeps the stored one.
   * - ``lwip_wifi_forget_profile(slot)``
     - Deletes a saved network.
   * - ``lwip_wifi_enable_profile(slot, enabled)``
     - A disabled network is skipped when the bridge picks one to join.
   * - ``lwip_wifi_prefer_profile(slot)``
     - Moves a saved network to the top of the preference order.
   * - ``lwip_wifi_connect(slot)``
     - Joins a saved network now. ``LWIP_WIFI_SLOT_NONE`` resumes automatic
       joining after a disconnect.
   * - ``lwip_wifi_disconnect()``
     - Leaves the current network and stops automatic joining until the next
       ``lwip_wifi_connect()``.
   * - ``lwip_wifi_bridge_version(out, size)``
     - The bridge firmware's version string. Empty when the firmware is too old
       to report one; the lwIP-CE app's Wi-Fi screen then asks you to update it.
   * - ``lwip_wifi_set_event_cb(fn, arg)``
     - Registers a callback that receives the new state whenever the bridge
       joins or leaves a network. Pass ``NULL`` to remove it.

``lwip_wifi_connect()`` returns once the bridge has started joining. Joining
takes a few seconds; wait for the event callback (or poll
``lwip_wifi_get_state()``) to learn whether it worked. A wrong password shows
up as the bridge never reporting ``connected``.

Return codes:

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Code
     - Meaning
   * - ``LWIP_WIFI_OK``
     - The bridge carried out the request.
   * - ``LWIP_WIFI_ERR_NO_BRIDGE``
     - No bridge is attached (for example, a USB Ethernet adapter is in use, or
       nothing is plugged in).
   * - ``LWIP_WIFI_ERR_TIMEOUT``
     - The bridge did not answer in time. Requests that change the connection
       wait up to 6 seconds, a scan up to 10 seconds, others 2 seconds.
   * - ``LWIP_WIFI_ERR_BAD_REQUEST``
     - The request was malformed, for example an empty or over-long SSID.
   * - ``LWIP_WIFI_ERR_NOT_FOUND``
     - The slot does not hold a saved network.
   * - ``LWIP_WIFI_ERR_FULL``
     - All 8 slots are in use.
   * - ``LWIP_WIFI_ERR_MEM``
     - lwIP could not allocate a buffer for the request.
   * - ``LWIP_WIFI_ERR_BUSY``
     - Another request is still waiting, or the bridge cannot scan right now
       (for example while it is joining a network). Try again shortly.

Security values are the ``LWIP_WIFI_SEC_*`` constants: open, WEP, WPA, WPA2,
WPA3, WPA2/WPA3 and Enterprise. Profile flags are
``LWIP_WIFI_PROFILE_ENABLED``, ``LWIP_WIFI_PROFILE_HIDDEN`` (tried even when a
scan does not see it), ``LWIP_WIFI_PROFILE_ACTIVE`` (the network the bridge
is joined to) and ``LWIP_WIFI_PROFILE_CHECK_SERVER`` (Enterprise only, see
below). A profile saved without ``LWIP_WIFI_PROFILE_ENABLED`` is stored
disabled.

Enterprise networks (eduroam and most school and office networks) sign in with
a username and password over PEAP or TTLS, whichever the network offers. The
username is sent as the outer identity too. With
``LWIP_WIFI_PROFILE_CHECK_SERVER`` the bridge only joins if the network's
certificate chains to a CA in ESP-IDF's built-in bundle. Many enterprise
networks use a private CA, so this check can fail on them. Without it, the
bridge cannot tell the real network from a look-alike, and a look-alike can
capture enough of the sign-in to attack the password offline.

Example
~~~~~~~

Join a network if the bridge is offline, then wait for it to connect:

.. code-block:: c

    #include <lwip.h>
    #include <lwip/wireless/wifi.h>

    static volatile bool online;

    static void on_wifi(const lwip_wifi_state_t *state, void *arg)
    {
        (void)arg;
        online = state->connected;
    }

    static bool go_online(const char *ssid, const char *password)
    {
        lwip_wifi_state_t state;
        uint8_t slot;
        uint32_t start;

        while (!lwip_wifi_available())
            lwip_service_events();

        lwip_wifi_set_event_cb(on_wifi, NULL);
        if (lwip_wifi_get_state(&state) == LWIP_WIFI_OK && state.connected)
            return true;

        if (lwip_wifi_save_profile(LWIP_WIFI_SLOT_NONE, ssid, password, LWIP_WIFI_SEC_WPA2,
                                   LWIP_WIFI_PROFILE_ENABLED, &slot) != LWIP_WIFI_OK)
            return false;
        if (lwip_wifi_connect(slot) != LWIP_WIFI_OK)
            return false;

        start = lwip_now_ms();
        while (!online && lwip_now_ms() - start < 15000)
            lwip_service_events();
        return online;
    }

Once the bridge is connected, the interface behaves like any other: wait for a
DHCP lease and use sockets as described in :doc:`using-the-network`.

The release examples are intentionally transport-neutral. Start from
``examples/template`` for a new application, ``examples/pcb`` for lwIP's
native callback API, or ``examples/socket`` for the higher-level lwIP-CE
socket API. The same socket and PCB interfaces work over either supported
network adapter. ``examples/wifi_api`` demonstrates bridge discovery, scanning,
and saved-profile management and writes its complete results to the
``WIFILOG`` AppVar.

The Wi-Fi Screen
----------------

Running the lwIP-CE app directly opens its settings; **Wi-Fi** shows the
bridge's state at the top and the saved networks below, followed by **Scan for
networks**, **Add a network**, **Join automatically** / **Disconnect** and
**Service mode**. Opening
a saved network offers connect, change password, rename, change security,
skip or use when joining, move to top, and forget. The screen updates on its
own when the bridge joins or leaves a network.

Text entry cycles through four key sets with **alpha**: lower case, upper case,
digits, and symbols. In password fields, **mode** shows or hides the text.

Service Mode
------------

**Service mode** makes the bridge open its own Wi-Fi network,
``lwip-bridge-XXXX``, while it keeps bridging the calculator. The screen shows
the network name, a new random password and a QR code that phones scan to join.
Then open ``http://192.168.4.1`` in a browser for the bridge's status, live
logs, a live packet capture of the calculator's traffic for Wireshark, and
firmware updates without a USB cable. See the bridge's README for the details.

Service mode stays on after you leave the screen, so you can run your own
program and watch its traffic. Press **del** on the screen to turn it off; the
bridge also turns it off when it restarts. It needs bridge firmware 2.2.0 or
newer.

The capture keeps only the header of the bridge's control frames, because they
carry Wi-Fi passwords and key material. Everything else the calculator sends
and receives is in the capture, including DNS and unencrypted HTTP, so share
the service mode password only with people who may see that traffic.
