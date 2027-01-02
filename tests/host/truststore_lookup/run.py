#!/usr/bin/env python3
"""Look up roots in a store that changes after startup.

truststore.c is compiled unchanged, with a reference SHA-256 and a signature check that always passes. Lookups hash only
the parts of the store that they read, so this flips bytes everywhere and checks that no lookup returns a changed entry.
"""
from pathlib import Path
import re
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]

with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / 'test'
    # Its includes are for the calculator; test.c brings its own.
    source = (root / 'src/tls/core/truststore.c').read_text()
    (Path(tmp) / 'truststore_under_test.c').write_text(re.sub(r'^#include .*$', '', source, flags=re.M))
    subprocess.run(['cc', '-std=c11', '-O2', '-g', '-Wall', '-Wno-format', '-fsanitize=address,undefined',
                    '-fno-sanitize-recover=all', '-I', tmp, '-I', str(root / 'src/tls/includes'), str(here / 'test.c'),
                    '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
