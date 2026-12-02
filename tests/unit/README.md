# Running calculator units locally

The units run in [CEbox](https://github.com/alessiodam/CEbox), in CI and on a
developer machine. You need a calculator ROM that you are authorized to use;
the ROM is not stored in this repository.

Build the current lwIP release, which also copies the installer files into
`tests/common`, add `clibs.8xg` and the truststore there, then build the units:

```sh
make dylib
curl -fsSL -o tests/common/clibs.8xg \
  https://github.com/CE-Programming/libraries/releases/latest/download/clibs.8xg
curl -fsSL -o tests/common/lwIPCERT.8xv \
  https://github.com/cagscalclabs/lwip-ce/releases/download/truststore-latest/lwIPCERT.8xv
for unit in tests/unit/*/makefile; do make -C "$(dirname "$unit")"; done
```

`tests/unit.test.lua` installs lwIP once, then runs every unit program on its
own copy of that calculator and checks the screen at each key prompt:

```sh
cebox test tests/unit.test.lua --rom /path/to/ce.rom --timeout 600
```

A new unit is a folder under `tests/unit` plus one line in the `UNITS` table of
`tests/unit.test.lua` with its program name and the number of key prompts.

To build lwIP and run the complete locally reproducible test workflow in one
command:

```sh
CEBOX_ROM=/path/to/ce.rom make run-tests
```

This runs calculator units, host tests, ACVP host validation, all fuzz targets,
and the informational primitive benchmark. The fuzz duration matches CI's
five-minute default; set `FUZZ_SECONDS=30` for a shorter development pass.

The live network, calculator ACVP, and DAST-style stages require Linux root
network namespaces and the truststore signing key. Enable those explicitly:

```sh
CEBOX_ROM=/path/to/ce.rom \
TRUSTSTORE_SIGNER_FILE=/secure/path/to/key.pem \
LOCAL_NETWORK_TESTS=1 \
make run-tests
```

CodeQL, GitHub artifact lifecycle checks, and PR-context RFC review remain
CI-only because they depend on GitHub services rather than repository tools.
