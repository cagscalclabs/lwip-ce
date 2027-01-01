Getting Started
===============

.. _quick-install:

Quick-Install lwIP-CE
-----------------------

For end users who don't want to concern themselves with internals, this section will provide a tool to easily install the latest release of lwIP-CE to your calculator.

.. raw:: html

  <details>
    <summary>Pre-Install Instructions (click to reveal)</summary>

- Plug the calculator into this computer with its USB cable and leave it on the home screen.
- Quit TI Connect CE and anything else that talks to the calculator. Only one
  program can hold the USB link.
- On Windows, the browser can only open the calculator through the WinUSB
  driver. If the calculator does not show up in the list, switch its driver to
  WinUSB with `Zadig <https://zadig.akeo.ie/>`_. TI Connect CE does not work
  again until its driver is restored.
- If an older lwIP-CE version is installed, the tool removes it and runs
  GarbageCollect before installing the update. If the installed version is
  current or newer, or its version cannot be read, the tool stops without
  changing it.

.. raw:: html

  </details>

Press **Install** and pick the calculator. The page may reload once on your
first visit; this is expected.

.. raw:: html

   <link rel="stylesheet" href="_static/tools.css">
   <div id="installer" class="tool">
     <p id="inst-release" class="tool-status"></p>
     <div class="tool-row">
       <button id="inst-start" class="btn" disabled>Install</button>
       <progress id="inst-progress" max="1" value="0" hidden></progress>
     </div>
     <p id="inst-status" class="tool-status"></p>
     <details id="inst-details">
       <summary>Log</summary>
       <pre id="inst-log"></pre>
     </details>
   </div>
   <script type="module" src="_static/installer.js"></script>

On OS 5.5 and newer, TI blocks assembly programs, so the page sends the files
but cannot start ``prgmLWIPINST``. Jailbreak the calculator with
`arTIfiCE <https://yvantt.github.io/arTIfiCE/>`_ and run ``prgmLWIPINST`` from
there.

The transfers use `tilibs <https://github.com/debrouxl/tilibs>`_, the
libraries behind TiLP, built for the browser as in Adrien Bertrand's
`WebTILP <https://github.com/adriweb/tilibs>`_. tilibs is licensed under the
GNU GPL v2; the build used here comes from that repository and from
``tools/web-installer/`` in this one.


.. _flash-bridge:

Flashing the Wi-Fi Bridge
--------------------------

Flash a release of the Wi-Fi bridge firmware from the browser. This needs
Web Serial, which Chrome, Edge and Opera have on desktop. The list shows every
`lwIP-CE Wi-Fi bridge release <https://github.com/alessiodam/lwIP-CE-WiFi-bridge/releases>`_,
newest version first, and selects the newest stable one.

Plug the bridge board into this computer through its USB-C port. Choose a
release and the board, then press **Flash** and pick the board's serial port.
Flashing replaces everything on the board, saved networks included.

.. raw:: html

   <div id="flasher" class="tool">
     <div class="tool-fields">
       <label>Release<select id="fw-release"></select></label>
       <label>Board<select id="fw-board"></select></label>
       <label>Baud rate<select id="fw-baud">
         <option>115200</option>
         <option>460800</option>
         <option selected>921600</option>
       </select></label>
     </div>
     <div class="tool-row">
       <button id="fw-flash" class="btn" disabled>Flash</button>
       <progress id="fw-progress" max="1" value="0" hidden></progress>
     </div>
     <p id="fw-status" class="tool-status"></p>
     <details id="fw-details">
       <summary>Log</summary>
       <pre id="fw-log"></pre>
     </details>
   </div>

If flashing fails at 921600 baud, try a lower rate. To flash from the command
line instead, see :doc:`using-wifi`.

Setting Up Wi-Fi from the Browser
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The bridge can also be given its networks from here, so they do not have to be
typed on the calculator. This needs bridge firmware 1.0.0 or newer. Plug the
bridge in and press **Connect**; right after flashing, the page connects on its
own. A network saved here is joined right away, and the page reports whether
the bridge got on.

.. raw:: html

   <div id="wifi" class="tool">
     <div class="tool-row">
       <p id="wifi-status" class="tool-status">Not connected to the bridge.</p>
       <button id="wifi-connect" class="btn btn-neutral" disabled>Connect</button>
     </div>
     <fieldset id="wifi-panel" disabled>
       <h4>Saved networks</h4>
       <table class="tool-table"><tbody id="wifi-saved"></tbody></table>
       <h4>Add a network</h4>
       <form id="wifi-form">
         <div class="tool-fields">
           <label>Networks in range<span class="tool-row">
             <select id="wifi-nearby"><option value="">Scan to list networks</option></select>
             <button type="button" id="wifi-scan" class="btn btn-neutral">Scan</button>
           </span></label>
           <label>Network name<input id="wifi-ssid" required autocomplete="off"></label>
           <label>Security<select id="wifi-security">
             <option value="0">Open</option>
             <option value="1">WEP</option>
             <option value="2">WPA</option>
             <option value="3" selected>WPA2</option>
             <option value="4">WPA3</option>
             <option value="5">WPA2/WPA3</option>
             <option value="6">Enterprise</option>
           </select></label>
           <label id="wifi-username-row" hidden>Username<input id="wifi-username" autocomplete="off"></label>
           <label id="wifi-password-row">Password<input id="wifi-password" type="password" autocomplete="off"></label>
         </div>
         <div class="tool-checks">
           <label><input id="wifi-show" type="checkbox"> Show password</label>
           <label><input id="wifi-hidden" type="checkbox"> Hidden network</label>
           <label id="wifi-check-row" hidden><input id="wifi-check" type="checkbox" checked> Check the server certificate</label>
         </div>
         <div class="tool-row">
           <button id="wifi-save" class="btn">Save and join</button>
         </div>
         <p id="wifi-result" class="tool-status"></p>
       </form>
     </fieldset>
   </div>
   <script type="module" src="_static/flasher.js"></script>


Manual Installation
-------------------

Download ``lwip.zip`` from the `latest release
<https://github.com/cagscalclabs/lwip-ce/releases/latest>`_ and unpack it.
These are the files that go on the calculator; the rest of the release is for
developers (see :doc:`developing`):

.. code-block:: text

   lwip/
   ├── lwip.8xv                  # LibLoad stub that programs load lwIP-CE through
   ├── lwIPCERT.8xv              # root certificate store, needed for TLS
   ├── TRUSTSTORE.txt            # when the bundled certificate store was made
   ├── appinst/
   │   ├── lwIPINST.8xp          # installer program (prgmLWIPINST, run once)
   │   └── LWIP.0.8xv ... LWIP.N.8xv  # the Application, split into AppVars
   ├── tools/                    # host tools, e.g. the ACM bridge (see below)
   └── lwip.h, lwip/, ...        # developer files: headers, lwip.lib, examples

``appinst/`` contains the lwIP-CE installer: a set of AppVars and the installer program. Send the entire contents of that directory and ``lwip.8xv`` to your TI-84+ CE, then run ``prgmLWIPINST``. This installs lwIP-CE as a TI Flash Application.

For TLS (HTTPS and other secure connections), also send ``lwIPCERT.8xv``, the root certificate store bundled with the release. Without it, TLS connections fail certificate validation. ``TRUSTSTORE.txt`` in the release records when the bundled store was created. Newer root sets are published at the `truststore-latest <https://github.com/cagscalclabs/lwip-ce/releases/tag/truststore-latest>`_ release; send a newer ``lwIPCERT.8xv`` to replace the bundled one. If a newer store uses a format your lwIP-CE version doesn't support, TLS reports a truststore version mismatch; update lwIP-CE as well.

.. note::

    The installer cannot overwrite an Application that already exists. To update, delete the old Application first, then run ``GarbageCollect`` if the calculator asks for it, before installing the new version.


Using lwIP-CE Application (as End User)
----------------------------------------

Programs that only use the cryptography or parser APIs need nothing else. Programs that use the network need one of these connections:

.. list-table::
   :header-rows: 1
   :widths: 26 20 54

   * - Connection
     - Cable
     - Notes
   * - USB CDC Ethernet adapter
     - OTG cable
     - Any adapter of the CDC-ECM or CDC-NCM class. Some Ethernet-to-Wi-Fi
       adapters also work, if they speak CDC Ethernet on the USB side and
       support Wi-Fi Protected Setup (WPS).
   * - lwIP-CE Wi-Fi bridge
     - Stock cable
     - An ESP32 board running the bridge firmware. See :doc:`using-wifi`.
   * - ACM bridge *(since v3.2.1)*
     - Stock cable
     - A macOS, Linux or Windows computer running the bridge in
       ``tools/bridge/`` of the release. It shares the computer's internet connection with the
       calculator. No extra hardware is needed. See :doc:`acm-bridge`.

The calculator picks the mode from the cable. On an OTG cable it acts as the USB host for an adapter. On the stock cable it acts as a USB device for the Wi-Fi bridge or the computer. Programs don't need to know which connection is in use.

.. code-block:: text

    ┌────────────┐   USB   ┌──────────────────┐  Ethernet  ┌────────┐
    │ Calculator │────────▶│ CDC Ethernet     │───────────▶│ Router │
    └────────────┘   OTG   │ adapter          │            └────────┘
                     cable └──────────────────┘

    ┌────────────┐   USB   ┌──────────────────┐   802.11   ┌────────┐
    │ Calculator │────────▶│ CDC Ethernet +   │ ·  ·  ·  · │  Wi-Fi │
    └────────────┘   OTG   │ Wi-Fi adapter    │            │ network│
                     cable └──────────────────┘            └────────┘

    ┌────────────┐   USB   ┌──────────────────┐   802.11   ┌────────┐
    │ Calculator │────────▶│ lwIP-CE Wi-Fi    │ ·  ·  ·  · │  Wi-Fi │
    └────────────┘  stock  │ bridge (ESP32)   │            │ network│
                    cable  └──────────────────┘            └────────┘

    ┌────────────┐   USB   ┌──────────────────┐   uplink   ┌────────┐
    │ Calculator │────────▶│ Computer running │───────────▶│Internet│
    └────────────┘  stock  │ the ACM bridge   │  (NAT)     └────────┘
                    cable  └──────────────────┘

lwIP-CE Configuration Wizard
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When the end user runs the lwIP-CE app directly on the calculator, a configuration wizard opens. Use the arrow keys to move, **enter** to open an item, **left**/**right** to change a value, and **clear** to save and quit. Settings are persisted to an AppVar and loaded by the stack at startup. This allows the user to have some control over network-specific security-critical settings. For example, a user may decide that they do not want their calculator connecting to anything requiring TLS, regardless of what the application they are running does. Disabling TLS in the wizard is a hard-stop on any TLS connection.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Effect
   * - Wi-Fi
     - Saved networks, scanning and connecting through the lwIP-CE Wi-Fi
       bridge. Shows the joined network, and updates on its own. See
       :doc:`using-wifi`.
   * - Hostname
     - Device hostname advertised over DHCP.
   * - Timezone / DST
     - UTC offset and daylight-saving toggle, used by SNTP to set the
       real-time clock. **For TLS, this setting plus the device clock are relevant to certificate expiry checks. If both are not properly set by the user, certificate validation will fail.**
   * - Enable TLS
     - When off, any attempt by an application to open a TLS socket fails
       immediately. Gives the end user final authority over whether the
       calculator makes encrypted connections.
   * - Revocation checking
     - Off by default. When on, each server certificate that names an OCSP
       responder is checked for revocation during the TLS handshake. A
       revoked certificate, or a responder that cannot be reached or gives an
       invalid answer, aborts the connection. A certificate that names no
       OCSP responder is not checked, and some public CAs no longer run one. Needs a working network path to
       the responder over plain HTTP (port 80 unless the URL says otherwise).
   * - Enable Hybrid ML-KEM
     - Off by default. When on, TLS connections offer hybrid post-quantum key
       exchange (X25519MLKEM768 and SecP256r1MLKEM768, ML-KEM-768 combined
       with a classical curve) and send an X25519MLKEM768 key share first. A
       server without hybrid support asks for a classical share instead.
       The extra ML-KEM work adds about 2.5–4 s per handshake. Applications
       cannot change this setting.
   * - Enable Pure ML-KEM/DSA
     - Off by default. When on, TLS connections also offer the standalone
       post-quantum groups MLKEM768 and MLKEM512 (ranked after the hybrid
       groups and reached through a HelloRetryRequest, since the first
       ClientHello still carries a classical or hybrid share). The setting
       also turns on ML-DSA-44 signatures. ``mldsa44`` is then offered in
       both signature lists, and ML-DSA-44 server certificates (leaf,
       intermediate or truststore root), CertificateVerify signatures and
       OCSP responses are verified. With the setting off, a server that
       presents an ML-DSA-44 certificate is refused with an
       ``unsupported_certificate`` alert (error ``E0324``). Applications
       cannot change this setting.
   * - ARMAccel
     - On by default. On Python models with
       `ARMAccel-CE <https://github.com/alessiodam/ARMAccel-CE>`_ installed,
       the built-in ARM coprocessor does the cryptography. It has no effect on
       other models. Applications can opt out, but cannot turn it on when this
       setting is off. See :doc:`using-wifi`.
   * - Bridge crypto / Bridge TRNG
     - On by default. Let a connected bridge compute key exchanges and check
       signatures, and supply random bytes. See :doc:`using-wifi`.
   * - Capture limit / Packet capture
     - Largest packet capture AppVar, and a viewer for captured packets.

These are end-user settings, not build-time flags — application code cannot
override them.

AppVars Created by lwIP-CE
~~~~~~~~~~~~~~~~~~~~~~~~~~

lwIP-CE creates a small number of AppVars for persistent configuration and
optional runtime data. Names are shown with their exact spelling below.

.. list-table:: Runtime-created AppVars
   :header-rows: 1
   :widths: 18 27 55

   * - Name
     - Created when
     - Contents and lifecycle
   * - ``lwIPCFG``
     - The configuration wizard saves its settings.
     - Archived configuration containing the hostname, time settings, TLS,
       revocation-checking and capture toggles, logging policy, and bridge
       options. If it is missing or
       invalid, lwIP-CE uses defaults; the wizard recreates it when settings are
       saved.
   * - ``lwIPPCAP``
     - Packet capture is enabled and the first captured records are flushed.
     - Packet records from all capturing interfaces, each stamped with the
       calculator's time of day (the same clock as log lines). The file grows only to the
       configured 4, 8, 16, or 32 KiB limit, after which capture stops. It can
       be viewed and deleted from the configuration application.
   * - ``lwIPLog``
     - File logging is enabled and buffered events are flushed.
     - The active plain-text event and traceback log. It is capped at 16 KiB;
       when full, it is rotated into an archive slot and a new active log is
       created.
   * - ``lwIPLg00`` through ``lwIPLg08``
     - ``lwIPLog`` rotates.
     - Archived log files. The configured archive count is between one and
       nine; once full, the oldest slot is replaced. Rotated slots are archived
       so they survive a RAM clear.
   * - ``lwIPLgMD``
     - The first log rotation completes.
     - Three-byte archived ring metadata identifying the oldest log slot, the
       occupied slot count, and the configured maximum. Delete it together with
       the log files rather than editing it independently.
   * - ``lwIPPSKC``
     - ``lwip_stop()`` saves one or more unexpired TLS session tickets.
     - TLS 1.3 resumption cache for up to eight hosts. It is deleted when no
       live entries remain; deleting it merely forces later connections to use
       full handshakes.

.. danger::

   ``lwIPPSKC`` contains unencrypted TLS resumption key material. The
   calculator has no secure-storage facility, so do not share this AppVar.
   lwIP-CE validates its structure and ticket lifetime when loading it, but
   cannot protect it from a local attacker with access to calculator storage.

The following related AppVars are **not** created automatically by the runtime:

- ``lwIPCERT`` is the signed truststore distributed through the project's
  ``truststore-latest`` release. lwIP-CE reads it but does not generate it.
- Private-key and certificate-chain AppVars are supplied and named by the
  application. ``tools/helpers/lwip-cert-converter`` creates these files on the host.
- ``lwip.8xv`` and ``LWIP.N.8xv`` are installation/LibLoad artifacts shipped
  in the release, not runtime state.
- Saved Wi-Fi profiles are stored by the lwIP-CE Wi-Fi bridge and are not
  calculator AppVars.

Avoid deleting or editing runtime AppVars while lwIP-CE is active. Diagnostic
AppVars may still have buffered data waiting to be flushed, and the ticket
cache is rewritten during orderly shutdown.

Building from Source
--------------------

Run ``make dylib`` with the CE C toolchain and `ce-libify
<https://github.com/alessiodam/toolchain_libify>`_ installed. The stock
``convbin`` in a CEdev release cannot link the X25519 code and fails with
``Unsupported relocation type: 7 (expected R_Z80_24)``. Build ``convbin`` from
the ``R_Z80_BYTE012`` branch of `mateoconlechuga/convbin
<https://github.com/mateoconlechuga/convbin>`_ and copy it over
``$CEDEV/bin/convbin``, as the CI workflows do.
