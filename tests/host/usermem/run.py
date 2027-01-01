#!/usr/bin/env python3
"""Host test for src/drivers/usermem.c.

Runs the production code against a model of TI-OS user RAM: a program area,
variables after it, and InsertMem/DelMem that really move them. Claims and
releases blocks in every order, with foreign claims in between, and checks
that no block in use moves or changes and that the variables survive.

Run: python3 tests/host/usermem/run.py
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]

PROLOGUE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define RAM 200000u
#define VARS 5000u
static unsigned char ram[RAM];
static size_t prgm = 20000, free_ram = 100000;
static size_t os_MemChk(void **p) { *p = ram + prgm + VARS; return free_ram; }
'''

TEST = r'''
#define MUST(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
void usermem_os_insert(void *at, size_t n)
{
    MUST((unsigned char *)at == ram + prgm && n <= free_ram);
    memmove((unsigned char *)at + n, at, VARS);
    free_ram -= n;
}
void usermem_os_delete(void *at, size_t n)
{
    MUST((unsigned char *)at + n == ram + prgm);
    memmove(at, (unsigned char *)at + n, VARS);
    free_ram += n;
}

struct user { unsigned char *at; size_t size, least, want; unsigned char fill; };
static struct user users[2] = {{0, 0, 9083, 9083, 0xA5}, {0, 0, 2048, 16384, 0x5A}};

static void check(void)
{
    for (size_t i = 0; i < VARS; i++) MUST(ram[prgm + i] == (unsigned char)(i * 7));
    for (int u = 0; u < 2; u++)
        for (size_t i = 0; users[u].at && i < users[u].size; i++) MUST(users[u].at[i] == users[u].fill);
}
static bool claim(struct user *u)
{
    u->at = usermem_claim(u->least, u->want, &u->size);
    if (!u->at) return false;
    MUST(u->size >= u->least && u->at + u->size <= ram + prgm);
    memset(u->at, u->fill, u->size);
    return true;
}
static void release(struct user *u) { usermem_release(u->at); u->at = NULL; }

int main(void)
{
    size_t foreign = 0;
    for (size_t i = 0; i < VARS; i++) ram[prgm + i] = (unsigned char)(i * 7);

    /* Either order of release gives everything back. */
    for (int order = 0; order < 4; order++)
    {
        MUST(claim(&users[order & 1]) && claim(&users[!(order & 1)]));
        check();
        release(&users[order >> 1]); check();
        release(&users[!(order >> 1)]); check();
        MUST(prgm == 20000 && free_ram == 100000);
    }
    /* Turning the library off and on below the swap block does not grow it. */
    MUST(claim(&users[0]) && claim(&users[1]));
    size_t top = prgm;
    for (int i = 0; i < 20; i++) { release(&users[0]); MUST(claim(&users[0])); check(); MUST(prgm == top); }
    release(&users[0]); release(&users[1]);
    MUST(prgm == 20000);
    /* Too little RAM: the library needs all it asks for, swap takes less. */
    free_ram = 18000;
    MUST(!claim(&users[0]) && claim(&users[1]) && users[1].size == 8192);
    release(&users[1]);
    free_ram = 4000;
    MUST(!claim(&users[1]) && prgm == 20000);
    free_ram = 100000;

    srand(1);
    for (long step = 0; step < 20000; step++)
    {
        struct user *u = &users[rand() % 2];
        if (rand() % 8 == 0)           /* another library takes or leaves space */
        {
            if (foreign) { usermem_os_delete(ram + prgm - foreign, foreign); prgm -= foreign; foreign = 0; }
            else if (free_ram > 1000) { foreign = 500; usermem_os_insert(ram + prgm, foreign); prgm += foreign; }
            /* Only ever on top: a claim above it pins it. */
            if (foreign) { check(); if (u->at) release(u); check(); usermem_os_delete(ram + prgm - foreign, foreign); prgm -= foreign; foreign = 0; }
        }
        else if (u->at) release(u);
        else MUST(claim(u));
        check();
        MUST(prgm - 20000 + free_ram == 100000);
    }
    for (int u = 0; u < 2; u++) if (users[u].at) release(&users[u]);
    usermem_release(NULL);
    MUST(prgm == 20000 && free_ram == 100000);
    printf("usermem: PASS\n");
    return 0;
}
'''


def main() -> int:
    body = (root / "src/drivers/usermem.c").read_text()
    for old, new in (('#include <ti/vars.h> /* os_MemChk */', ''),
                     ('((uint8_t *)0xD1A881)', '(ram)'),
                     ('(*(volatile size_t *)0xD0118C)', '(prgm)')):
        assert body.count(old) == 1, old
        body = body.replace(old, new)
    with tempfile.TemporaryDirectory(prefix="usermem_") as td:
        src, exe = Path(td) / "test.c", Path(td) / "test"
        src.write_text(PROLOGUE + body + TEST)
        subprocess.run(["cc", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        f"-I{root / 'src/drivers'}", str(src), "-o", str(exe)], check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
