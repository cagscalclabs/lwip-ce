#!/usr/bin/env python3
"""Mirror the newest lwIP-CE release's calculator files for the browser installer.

GitHub's release download host sends no CORS headers, so the installer page
cannot fetch lwip.zip itself. The documentation workflow runs this script to
copy the calculator files onto the Pages site instead.

Usage: fetch_release.py <output dir> [owner/repo]

Picks the highest-numbered release whose tag is exactly vX.Y.Z and that is
neither a draft nor a pre-release, downloads its lwip.zip, and writes every
.8xp and .8xv in it to <output dir>/files/ plus <output dir>/manifest.json:

    {"tag": "v3.3.0", "files": [{"file": "files/LWIP0.8xv", "name": "LWIP0",
      "type": 21, "archived": true, "size": 65276}, ...],
     "run": {"name": "LWIPINST", "type": 6}}

Programs are listed last so every AppVar is on the calculator before the
installer runs. Set GITHUB_TOKEN to avoid the anonymous API rate limit.
"""
import io
import hashlib
import json
import os
import re
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
ASSET = "lwip.zip"
PROGRAM_TYPES = {0x05, 0x06}


def get(url, accept="application/vnd.github+json"):
    request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "lwip-ce-docs"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def newest_release(repo):
    best = None
    page = 1
    while True:
        releases = json.loads(get(f"https://api.github.com/repos/{repo}/releases?per_page=100&page={page}"))
        if not releases:
            break
        for release in releases:
            match = TAG.match(release["tag_name"])
            if not match or release["draft"] or release["prerelease"]:
                continue
            if not any(a["name"] == ASSET for a in release["assets"]):
                continue
            version = tuple(int(x) for x in match.groups())
            if best is None or version > best[0]:
                best = (version, release)
        page += 1
    if best is None:
        sys.exit(f"no vX.Y.Z release of {repo} carries {ASSET}")
    return best[1]


def var_header(data, filename):
    """Name, type and archived flag of a single-variable TI-8x file."""
    if data[:8] != b"**TI83F*" or len(data) < 0x46:
        sys.exit(f"{filename} is not a TI-83+/84+ variable file")
    vtype = data[0x3B]
    name = data[0x3C:0x44].rstrip(b"\0").decode("latin-1")
    archived = bool(data[0x45] & 0x80) if data[0x37] == 0x0D else False
    return name, vtype, archived


def main():
    out = Path(sys.argv[1])
    repo = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("GITHUB_REPOSITORY", "cagscalclabs/lwip-ce")
    release = newest_release(repo)
    asset = next(a for a in release["assets"] if a["name"] == ASSET)
    archive_data = get(asset["url"], "application/octet-stream")
    archive = zipfile.ZipFile(io.BytesIO(archive_data))

    shutil.rmtree(out, ignore_errors=True)
    (out / "files").mkdir(parents=True)
    files, run = [], None
    for info in archive.infolist():
        filename = Path(info.filename).name
        if info.is_dir() or Path(filename).suffix.lower() not in (".8xp", ".8xv"):
            continue
        data = archive.read(info)
        name, vtype, archived = var_header(data, info.filename)
        (out / "files" / filename).write_bytes(data)
        entry = {"file": f"files/{filename}", "name": name, "type": vtype, "archived": archived, "size": len(data)}
        if vtype in PROGRAM_TYPES:
            if run is not None:
                sys.exit(f"{ASSET} holds more than one program; cannot tell which one installs")
            run = {"name": name, "type": vtype}
        files.append(entry)
    if run is None:
        sys.exit(f"{ASSET} in {release['tag_name']} holds no installer program")

    files.sort(key=lambda f: (f["type"] in PROGRAM_TYPES, f["name"]))
    manifest = {
        "tag": release["tag_name"],
        "url": release["html_url"],
        "digest": hashlib.sha256(archive_data).hexdigest(),
        "files": files,
        "run": run,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(f"{release['tag_name']}: {len(files)} files, runs prgm{run['name']}")


if __name__ == "__main__":
    main()
