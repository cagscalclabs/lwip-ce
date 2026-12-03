Usable API
==========

lwIP-CE is forked from lwIP, but it is not a full desktop-style lwIP port. A lot
of upstream surface area is either removed or intentionally not exposed because
the calculator is not a true OS target: no async runtime, no multitasking, no
real filesystem, no BSD sockets layer, and not much above the PCB/raw API level.

The headers below are the curated API that exists for this implementation. The
release places two umbrella headers at the root: ``lwip.h`` for stack/socket
use and ``cryptography.h`` for direct crypto use. Lower-level headers live
under ``lwip/core/`` and ``lwip/cryptography/``.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Header group
     - Purpose
   * - :doc:`lwip.h <lwip>`
     - Root-level stack globbing header file and socket API for
       applications that want a simpler
       path than working directly at PCB level.
   * - :doc:`cryptography.h <crypto>`
     - Root-level cryptography globbing header file.
   * - :doc:`lwip/core/ <core>`
     - Lower-level ``lwip/core/*.h`` includes, curated and modified to match
       what is actually available in this implementation.
   * - :doc:`lwip/cryptography/ <crypto>`
     - Lower-level primitives that can be used outside the network stack,
       with a per-header reference.
   * - :doc:`parsers.h <parsers>`
     - Root-level parsers umbrella header.
   * - :doc:`lwip/parsers/ <parsers>`
     - JSON, XML, and URL-encoding parsers. No heap allocation; cursor-based,
       zero-copy slices into the input buffer.
   * - :doc:`wireless.h <wireless>`
     - Root-level Wi-Fi umbrella header.
   * - :doc:`lwip/wireless/ <wireless>`
     - Control of the lwIP-CE Wi-Fi bridge: state, scanning, saved networks,
       change events.

For stack usage and a full socket example, start with :doc:`../developing`.

.. toctree::
   :hidden:

   lwip
   core
   crypto
   parsers
   wireless
