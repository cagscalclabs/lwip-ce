API Guide: Compression
======================

``lwip/parsers/lzss.h`` provides LZSS compression for data your program wants
to store or send in less space. Typical uses are caching downloaded pages or
API responses in an appvar, or shrinking data before writing it to flash.
lwIP-CE uses it for its own archived logs (see `Compressed logs`_).

The compressor and decompressor are eZ80 assembly tuned for speed. Text
typically compresses to 30–45% of its size, and decompression runs at more
than 1 MB/s (see `Benchmarks`_).

Include ``parsers.h`` or ``lwip/parsers/lzss.h``. As with every lwIP-CE API,
call ``lwip_start()`` first; you don't need ``lwip_network_up()``.

.. warning::

   Before ``lwip_start()`` the library isn't wired up, and every call,
   including these, returns 0.

Choosing an interface
---------------------

Both interfaces produce and read the same stream format, so data written by
one can be read by the other.

.. list-table::
   :header-rows: 1
   :widths: 22 39 39

   * -
     - One-shot
     - Streaming
   * - Functions
     - ``lzss_compress()``, ``lzss_decompress()``
     - ``lzss_encoder_*``, ``lzss_decoder_*``
   * - Input
     - The whole buffer at once
     - Any number of pieces, of any size
   * - Output
     - Into a buffer you provide
     - Handed to a callback in batches
   * - Heap
     - None
     - Encoder about 5 KiB + chunk, decoder about 4 KiB + chunk
   * - Use when
     - Source and destination both fit in RAM
     - Data arrives over the network, or is larger than you can hold twice

The streaming encoder's output is byte-identical to ``lzss_compress()`` on the
same data, however you split the input.

One-shot
--------

``lzss_compress()`` returns the compressed length, or ``LZSS_ERR`` if the
output doesn't fit. ``LZSS_COMPRESS_BOUND(n)`` is the worst case for an
``n``-byte input (every byte stored as a literal: ``n + ceil(n / 8)``), so an
output buffer of that size never fails. A smaller buffer is fine if you know
your data compresses; an exact-fit buffer works.

The stream has no header. Store the original length yourself if the reader
needs it to size its output buffer.

.. code-block:: c

   #include <lwip.h>
   #include <parsers.h>
   #include <stdlib.h>

   /* page, page_len: data to store */
   size_t cap = LZSS_COMPRESS_BOUND(page_len);
   uint8_t *packed = malloc(cap);
   size_t packed_len = lzss_compress(page, page_len, packed, cap);
   if (packed_len == LZSS_ERR) {
       /* cannot happen with a COMPRESS_BOUND-sized buffer */
   }

   /* later: original_len saved alongside the data */
   uint8_t *page2 = malloc(original_len);
   size_t n = lzss_decompress(packed, packed_len, page2, original_len);
   if (n != original_len) {
       /* LZSS_ERR: damaged or truncated stream, or it didn't fit */
   }

``lzss_decompress()`` can read straight from an archived appvar: pass the
pointer from ``ti_GetDataPtr()``. It rejects malformed input instead of
reading or writing out of bounds, so it is safe on data received from the
network.

Streaming
---------

Create an encoder or decoder, feed it with ``_write()`` calls, and end the
stream with ``_finish()``. Output goes to your callback, which returns
``false`` to abort. After ``_finish()`` the object is reset and can start
another stream.

**Compress a download into an appvar as it arrives:**

.. code-block:: c

   #include <lwip.h>
   #include <parsers.h>
   #include <fileioc.h>

   static bool to_appvar(const void *data, size_t len, void *user)
   {
       uint8_t handle = *(uint8_t *)user;
       return ti_Write(data, len, 1, handle) == 1;
   }

   uint8_t handle = ti_Open("PageCach", "w");
   lzss_encoder_t *enc = lzss_encoder_new(0);   /* 0 = default chunk (1 KiB) */

   /* for each received piece: */
   lzss_encoder_write(enc, piece, piece_len, to_appvar, &handle);

   /* at the end of the download: */
   lzss_encoder_finish(enc, to_appvar, &handle);
   lzss_encoder_free(enc);
   ti_Close(handle);

**Decompress in pieces:**

.. code-block:: c

   static bool show(const void *data, size_t len, void *user)
   {
       /* render or copy data[0 .. len) */
       return true;
   }

   lzss_decoder_t *dec = lzss_decoder_new(0);
   lzss_decoder_write(dec, packed, packed_len, show, NULL); /* or several calls */
   if (lzss_decoder_finish(dec) != LZSS_OK) {
       /* LZSS_E_TRUNCATED: the stream ended inside a token */
   }
   lzss_decoder_free(dec);

Pieces may split the stream anywhere. A ``_write()`` returns
``LZSS_E_CORRUPT`` for a malformed stream and ``LZSS_E_ABORTED`` if your
callback returned ``false``.

The ``chunk`` argument of ``_new()`` sets how much the object stages at a
time. Larger chunks cost heap but are faster: the encoder slides its 4 KiB
window once per chunk. Feed large pieces where you can; many tiny writes add
per-call overhead.

Constraints
-----------

- **Fast RAM.** The compression loops run from the 0xE30800 fast-RAM window
  (``ti.cursorImage``), which the TLS cryptography also uses. Don't call these
  functions from inside a crypto operation. Running TLS or crypto inside a
  streaming callback is fine; the encoder saves its state around callbacks.
- **Interrupts.** The compressor disables interrupts while it works and
  restores them before returning. Compressing a large buffer in one call can
  hold them off for tens of milliseconds (about 20 ms per 12 KB of text).
  The decompressor leaves interrupts alone.
- **Ratio.** The compressor is greedy, with one hash lookup per position. It
  trades some ratio for speed. Data that is already compressed or encrypted
  grows by up to 12.5%.

Stream format
-------------

The format is byte-aligned so that decoding needs no bit shifting.

- The stream is a sequence of groups: one flag byte, then up to 8 tokens.
- Flag bits are read most significant first. 0 means a literal, 1 a match.
- A literal is one byte, copied as is.
- A match is two bytes, ``b0`` and ``b1``. It copies ``length`` bytes from
  ``distance`` bytes back in the output, one byte at a time, so a short
  distance repeats a pattern:

  - ``distance = ((b1 & 0x0F) << 8 | b0) + 1`` (1–4096)
  - ``length = (b1 >> 4) + 3`` (3–18)

- The last group may have fewer than 8 tokens. Its unused flag bits are 0.
  An empty input compresses to zero bytes.

Host tool
---------

``tools/lzss/lzss.py`` is a bit-exact Python model of the calculator's
compressor. Use it to prepare data on a PC or read data pulled off the
calculator:

.. code-block:: console

   $ python3 tools/lzss/lzss.py c page.html page.lz     # compress
   $ python3 tools/lzss/lzss.py d page.lz page.html     # decompress
   $ python3 tools/lzss/lzss.py log lwIPLg03.8xv log.txt  # read a log slot

Compressed logs
---------------

When file logging is on, lwIP-CE writes to the ``lwIPLog`` appvar in RAM.
When it reaches 16 KiB, it is compressed into an archived slot appvar
(``lwIPLg00`` to ``lwIPLg99``) and a new log begins. Log text typically
shrinks to 15–35%. In the CEmu run below, a full 16,384-byte log produced a
2,328-byte slot (14%).

The **Log archive size** setting in the lwIP-CE app (16–240 KiB, default 32)
caps the total flash the slots use. After each rotation, the oldest slots are
deleted until the archive fits. The newest slot is always kept. The app's log
viewer opens compressed slots directly. To read one on a PC, copy it off the
calculator and use ``lzss.py log``.

Benchmarks
----------

Measured in CEmu, not on hardware. Treat the numbers as relative: real
calculators can differ, especially in how much LCD refresh slows RAM access.

.. list-table::
   :header-rows: 1
   :widths: 34 22 22 22

   * - 12,000-byte input
     - Compressed size
     - Compress
     - Decompress
   * - English-like text
     - 4,565 bytes (38%)
     - 19.9 ms (~600 KB/s)
     - 11 ms (~1.1 MB/s)
   * - Random bytes (incompressible)
     - 13,500 bytes (113%)
     - 54 ms (~220 KB/s)
     - 8 ms (~1.5 MB/s)
   * - ``memcpy()``, for scale
     -
     -
     - 1.7 ms

Test conditions:

- Emulator: CEmu autotester built from CEmu commit ``7c4aa0b9``, emulating a
  TI-84 Plus CE at 48 MHz, with the program running from the home screen
  (16-bit LCD mode).
- Library: lwIP-CE commit ``9847f5bfe``, installed as a dylib and called
  through ``lzss_compress()`` and ``lzss_decompress()`` after
  ``lwip_start()``.
- Timing: libc ``clock()`` (32,768 Hz timer). Text compression is the average
  of 10 runs; the other figures are single runs, rounded to the millisecond.
- Input: the deterministic generators in
  ``tests/unit/parsers_lzss/gen_vectors.py``. The text is a stream of short
  English and networking words; the random data is an LCG byte stream.

The log-slot figure in `Compressed logs`_ comes from the
``tests/unit/log_archive`` unit test, run in the same CEmu build.
