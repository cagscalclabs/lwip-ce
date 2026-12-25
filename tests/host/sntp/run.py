#!/usr/bin/env python3
"""Run the production SNTP client against a mock UDP/DNS/timer layer.

sntp.c is compiled unchanged, with lwIP's own headers and the SNTP settings
taken from the production lwipopts.h (no CE SDK required).
"""
from pathlib import Path
import re
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]
opts = (root / 'src/include/lwipopts.h').read_text()
# Whole #define directives, continuation lines included.
defines = re.findall(r'^#define (?:SNTP_|LWIP_DHCP_GET_NTP)(?:[^\n]*\\\n)*[^\n]*\n', opts, re.M)
for name in ('SNTP_SERVER_ADDRESSES', 'SNTP_CHECK_RESPONSE', 'SNTP_GET_SYSTEM_TIME_NTP'):
    assert any(name in d for d in defines), name

with tempfile.TemporaryDirectory() as tmp:
    inc = Path(tmp)
    (inc / 'arch').mkdir()
    (inc / 'arch/cc.h').write_text('#include <stdlib.h>\n')
    (inc / 'lwipopts.h').write_text('''#include <stdint.h>
#define NO_SYS 1
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_DHCP 1
#define LWIP_DNS 1
uint32_t lwip_ce_rand(void);
#define LWIP_RAND lwip_ce_rand
void lwip_sntp_set_time(uint32_t seconds);
void lwip_ce_sntp_nonce(uint32_t nonce[2]);
''' + ''.join(defines))
    binary = inc / 'test'
    subprocess.run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror', '-g',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    '-I', str(inc), '-I', str(root / 'src/include'),
                    str(root / 'src/apps/sntp/sntp.c'), str(here / 'test.c'),
                    '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
