#!/usr/bin/env python3
"""Wait for sibling workflow runs on the same commit and report their results.

The CI pipeline is split into independent workflows (Build, Host Tests,
Deploy Tests, SAST, Adversarial, RFC compliance) that all start from the same
push or pull_request event. A job that needs another workflow's outcome (the
emulator jobs need Build's lwip-latest artifact; Merge Ready needs every
result) calls this script, which polls the Actions API for the newest run of
each named workflow file on the same head SHA and event, waits until each has
completed, and writes a JSON summary:

    {"build.yml": {"run_id": 123, "conclusion": "success", "html_url": "..."},
     "sast.yml":  {"run_id": null, "conclusion": "missing", ...}}

Exit status: 0 when every workflow concluded with an accepted conclusion
(default: success), 1 otherwise (including a timeout or a run that never
appeared within --appear-timeout).

Only the standard library is used; the token comes from GITHUB_TOKEN or
GH_TOKEN and needs actions: read.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")

Fetch = Callable[[str], dict]


def http_fetch(path: str) -> dict:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    request = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    # The API occasionally answers 5xx or an empty body; retry before failing.
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.loads(response.read() or b"{}")
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code < 500 and exc.code != 429:
                raise
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GitHub API kept failing for {path}")


def newest_run(fetch: Fetch, repo: str, workflow: str, sha: str, event: str | None) -> dict | None:
    """The most recently created run of `workflow` for `sha` (and `event`)."""
    query = {"head_sha": sha, "per_page": "50"}
    if event:
        query["event"] = event
    path = (f"/repos/{repo}/actions/workflows/{urllib.parse.quote(workflow)}/runs?"
            + urllib.parse.urlencode(query))
    runs = fetch(path).get("workflow_runs", [])
    runs = [run for run in runs if run.get("head_sha") == sha
            and (not event or run.get("event") == event)]
    if not runs:
        return None
    return max(runs, key=lambda run: (run.get("created_at", ""), run.get("run_attempt", 0)))


def wait(fetch: Fetch, repo: str, workflows: list[str], sha: str, event: str | None,
         *, timeout: float, appear_timeout: float, interval: float,
         clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], None] = time.sleep,
         log: Callable[[str], None] = lambda message: print(message, flush=True)) -> dict:
    start = clock()
    results: dict[str, dict] = {}
    pending = list(workflows)
    while pending:
        elapsed = clock() - start
        still = []
        for workflow in pending:
            run = newest_run(fetch, repo, workflow, sha, event)
            if run is None:
                if elapsed >= appear_timeout:
                    results[workflow] = {"run_id": None, "conclusion": "missing", "html_url": None}
                    log(f"{workflow}: no run for {sha[:12]} after {int(elapsed)} s")
                else:
                    still.append(workflow)
                continue
            if run.get("status") != "completed":
                still.append(workflow)
                continue
            results[workflow] = {"run_id": run["id"], "conclusion": run.get("conclusion") or "unknown",
                                 "html_url": run.get("html_url")}
            log(f"{workflow}: {results[workflow]['conclusion']} ({run.get('html_url')})")
        pending = still
        if not pending:
            break
        if clock() - start >= timeout:
            for workflow in pending:
                run = newest_run(fetch, repo, workflow, sha, event)
                results[workflow] = {"run_id": run["id"] if run else None,
                                     "conclusion": "timed_out",
                                     "html_url": run.get("html_url") if run else None}
                log(f"{workflow}: still running after {int(timeout)} s")
            break
        log(f"waiting for: {', '.join(pending)} ({int(clock() - start)} s)")
        sleep(interval)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("workflows", nargs="+", help="workflow file names, e.g. build.yml")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--sha", required=True)
    parser.add_argument("--event", help="only runs triggered by this event (push, pull_request, ...)")
    parser.add_argument("--timeout", type=float, default=3600, help="seconds to wait in total")
    parser.add_argument("--appear-timeout", type=float, default=300,
                        help="seconds to wait for a run to be created before calling it missing")
    parser.add_argument("--interval", type=float, default=30)
    parser.add_argument("--accept", default="success",
                        help="comma-separated accepted conclusions (default: success)")
    parser.add_argument("--output", help="write the JSON summary here")
    args = parser.parse_args()
    if not args.repo:
        parser.error("--repo (or GITHUB_REPOSITORY) is required")
    results = wait(http_fetch, args.repo, args.workflows, args.sha, args.event,
                   timeout=args.timeout, appear_timeout=args.appear_timeout,
                   interval=args.interval)
    text = json.dumps(results, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    accepted = {item.strip() for item in args.accept.split(",") if item.strip()}
    return 0 if all(result["conclusion"] in accepted for result in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
