API Guide: Basics
==================

This section will help you get set up to develop applications that use the lwIP-CE API.

Set the BSSHEAP Constraint
~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. danger::

    **Before doing anything else:** add the following line to your makefile for any project that links against lwIP-CE:

    .. code-block:: text

        BSSHEAP_LOW = 0xD06AC6

    lwIP-CE reserves a 6 KiB window at the bottom of the default ``BSSHEAP_LOW``. Without this line, your program's BSS and lwIP-CE's reserved memory will overlap and cause unpredictable failures. See :doc:`technical-details` for why this window exists.

    lwIP-CE 3.4.0 and earlier reserved 8 KiB and required ``BSSHEAP_LOW = 0xD072C6``. That older value still works with 4.0.0; it only leaves 2 KiB of your heap unused. A program built with ``0xD06AC6`` must not run with lwIP-CE 3.4.0 or earlier installed, because their 8 KiB window would overlap your BSS. A program linked against the 4.0.0 library is protected: libload refuses to load it with an older lwIP-CE installed.

Release Contents
~~~~~~~~~~~~~~~~

``lwip.zip`` from each `release <https://github.com/cagscalclabs/lwip-ce/releases>`_
unpacks to:

.. code-block:: text

   lwip/
   ├── lwip.h                    # app-facing socket API and batch-include for lwip/core/*
   ├── cryptography.h            # crypto/TLS primitives batch-include
   ├── parsers.h                 # parsers batch-include
   ├── wireless.h                # Wi-Fi control batch-include
   ├── lwip.lib                  # LibLoad symbols for linking against lwIP-CE
   ├── lwip/
   │   ├── core/                 # lower-level lwIP core, netif, socket, PCB headers
   │   │   ├── altcp.h
   │   │   ├── altcp_tls.h
   │   │   ├── dns.h
   │   │   ├── ip4.h
   │   │   ├── netif.h
   │   │   ├── pbuf.h
   │   │   └── ...
   │   ├── cryptography/         # lower-level crypto/TLS helper headers
   │   │   ├── aes.h
   │   │   ├── hash.h
   │   │   ├── hkdf.h
   │   │   ├── rsa.h
   │   │   ├── truststore.h
   │   │   ├── x509.h
   │   │   └── ...
   │   ├── parsers/              # zero-copy parsers and LZSS
   │   │   ├── json.h
   │   │   ├── xml.h
   │   │   ├── url.h
   │   │   └── lzss.h
   │   └── wireless/             # Wi-Fi bridge control
   │       └── wifi.h
   ├── examples/                 # example programs (socket, pcb, wifi_api, ...) and a template
   ├── tools/
   │   ├── bridge/               # ACM bridge: share a computer's connection over USB
   │   │   ├── README.md         # setup guide
   │   │   ├── lwip-acm-bridge.py
   │   │   ├── install-service.sh, install-service.ps1  # run it in the background
   │   │   └── ...
   │   └── lwip-cert-converter   # converts keys and certificate chains to AppVars
   ├── lwip.8xv                  # LibLoad stub (calculator file)
   ├── lwIPCERT.8xv              # root certificate store (calculator file)
   ├── TRUSTSTORE.txt            # when the bundled certificate store was made
   ├── appinst/
   │   ├── lwIPINST.8xp          # installer program (prgmLWIPINST, run once)
   │   └── LWIP.0.8xv ... LWIP.N.8xv  # split Application AppVars (calculator files)
   ├── README.md
   ├── CHANGELOG.md
   └── SECURITY.md

The calculator files are what end users install; see :doc:`getting-started`.

Install lwIP-CE Headers and .lib File
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In order to use lwIP-CE in your applications you will need to make sure the lwIP-CE headers and .lib file are installed into the correct locations.

- Copy ``lwip.h``, ``parsers.h``, ``wireless.h`` and ``cryptography.h`` into ``$CEDEV/include``.
- Copy the entire ``lwip`` folder into ``$CEDEV/include``.
- Copy ``lwip.lib`` into ``$CEDEV/lib/libload``.

Once that is done, you can reference the lwIP-CE headers in code as you would any other LibLoad or C standard header. Some examples:

.. code-block:: c

    #include <lwip.h>                   // for lwip main API
    #include <cryptography.h>           // for cryptography batch-include
    #include <parsers.h>                // for parsers batch-include
    #include <lwip/core/altcp.h>        // for ALTCP lwIP core
    #include <lwip/parsers/json.h>      // for JSON parser
    #include <lwip/wireless/wifi.h>     // for Wi-Fi bridge control
    #include <lwip/cryptography/hash.h> // for hash API

Initialize the Dylib
~~~~~~~~~~~~~~~~~~~~~

``lwip_start()`` must be the first lwIP-CE call in your program. It first patches the lwIP-CE
LibLoad function table to call into the lwIP application and then initializes the stack's
memory subsystem and timers. The RNG starts on its first use. It does not bring up the USB Ethernet interface; use ``lwip_network_up()`` for that.

.. code-block:: c

   #include <lwip.h>

   int main(void)
   {
       if (!lwip_start()) {
           /* lwip_get_start_errstring() returns a human-readable reason */
           return 1;
       }

       /* crypto and parser APIs are available here */

       /* if you also need networking: */
       if (!lwip_network_up()) {
           return 1;
       }

       while (1) {
           lwip_service_events();
           /* app work */
       }
   }

``lwip_start()`` returns ``true`` on success and ``false`` on failure.
``lwip_get_start_errstring()`` returns a human-readable string describing the
failure. ``lwip_get_start_errno()`` returns a numeric code.

If ``lwip_start()`` is skipped, all exports resolve to no-ops that clear all
registers. The same happens on a version mismatch between the LibLoad stub
and the resident app. See :doc:`technical-details` for details on the
LibLoad bootstrap.

For cryptography or parser-only programs (no networking), ``lwip_start()`` is sufficient —
``lwip_network_up()`` is not needed. See :doc:`using-cryptography` for
the cryptography API and :doc:`parsing` for the parser API.

Call ``lwip_stop()`` before your program exits. It closes open connections and
takes the calculator out of USB network mode. A program that exits without it
leaves the calculator in that mode, and a connected PC cannot reach the
calculator over the TI link until the cable is unplugged and plugged back in.

``lwip_service_events()`` must be called regularly from your main loop while
networking is active (again, not needed for cryptography or parser-only code). Incoming packets, TCP timers, and connection state changes are all processed when this function runs. If it is not called often enough or too often, connections will stall or time out, or timing race conditions may occur. Once per tick is reasonable for most use cases.