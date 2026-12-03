#!/usr/bin/env python3
"""Keep ce-libify's fixed-offset app version in sync with the public version."""

from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[3]
HEADER = ROOT / "src/lwIP.h"
CONFIG = ROOT / "ce-libify.toml"

header = HEADER.read_text()
match = re.search(r'^#define LWIP_CE_VERSION_STRING "([0-9]+\.[0-9]+\.[0-9]+)"$', header, re.M)
if not match:
    raise SystemExit(f"Could not read LWIP_CE_VERSION_STRING from {HEADER}")

source_version = match.group(1)
app_version = tomllib.loads(CONFIG.read_text())["app"]["version"]
if app_version != source_version:
    raise SystemExit(
        f"ce-libify.toml app version is {app_version}, but src/lwIP.h declares "
        f"{source_version}; the app's fixed-offset version string must match."
    )

print(f"lwIP-CE app version metadata matches: {source_version}")
