"""Consistency checks for the split CI workflows (.github/workflows).

Build, Host Tests, Deploy Tests, SAST, Adversarial and RFC compliance run
independently; Pipeline's Merge Ready polls them by file name. These checks
keep the pieces from drifting apart.
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github/workflows"
CI = ["build.yml", "host-tests.yml", "deploy-tests.yml", "sast.yml", "adversarial.yml", "rfc-compliance.yml"]


def load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text())


def test_every_ci_workflow_exists_and_detects_changes() -> None:
    for name in CI:
        jobs = load(name)["jobs"]
        assert "changes" in jobs, name
        for job_name, job in jobs.items():
            if job_name in ("changes", "cleanup_rom", "report"):
                continue
            assert "changes" in (job.get("needs") or []) or job_name == "changes", (name, job_name)


def test_every_needs_names_an_existing_job() -> None:
    # A dangling `needs` (e.g. after renaming a job id) makes GitHub reject the
    # whole file: the run shows only its path and starts no jobs.
    for name in CI + ["pipeline.yml"]:
        jobs = load(name)["jobs"]
        for job_name, job in jobs.items():
            needs = job.get("needs") or []
            for need in [needs] if isinstance(needs, str) else needs:
                assert need in jobs, (name, job_name, need)


def test_detect_changes_covers_every_ci_workflow() -> None:
    action = (ROOT / ".github/actions/detect-changes/action.yml").read_text()
    for name in CI + ["pipeline.yml"]:
        assert f".github/workflows/{name}" in action, name


def test_merge_ready_polls_every_ci_workflow() -> None:
    script = load("pipeline.yml")["jobs"]["results"]["steps"][1]["run"]
    polled = set(re.findall(r"[\w-]+\.yml", script))
    assert polled == set(CI), polled
    jobs = load("pipeline.yml")["jobs"]
    assert jobs["can_merge"]["name"] == "Merge Ready"
    assert jobs["deploy"]["name"] == "Deploy master"


def test_emulator_jobs_install_this_commits_build() -> None:
    for name in ("deploy-tests.yml", "adversarial.yml"):
        for job_name, job in load(name)["jobs"].items():
            for step in job.get("steps", []):
                if step.get("uses") == "./.github/actions/emulator-env":
                    assert "await_build" in job["needs"], (name, job_name)
                    assert step["with"].get("build-run-id"), (name, job_name)
            if any(step.get("uses") == "./.github/actions/prepare-rom" for step in job.get("steps", [])):
                cleanup = load(name)["jobs"]["cleanup_rom"]
                assert cleanup["if"] == "always()"


def test_tls_campaign_shard_count_matches_matrix() -> None:
    workflow = load("adversarial.yml")
    shards = workflow["jobs"]["tls_adversarial_testing"]["strategy"]["matrix"]["shard"]
    assert shards == list(range(1, int(workflow["env"]["TLS_CAMPAIGN_SHARDS"]) + 1))


def test_rfc_compliance_runs_only_on_pull_requests() -> None:
    triggers = load("rfc-compliance.yml")[True]  # YAML 1.1 reads the `on` key as True
    assert set(triggers) == {"pull_request"}


if __name__ == "__main__":
    test_every_ci_workflow_exists_and_detects_changes()
    test_every_needs_names_an_existing_job()
    test_detect_changes_covers_every_ci_workflow()
    test_merge_ready_polls_every_ci_workflow()
    test_emulator_jobs_install_this_commits_build()
    test_tls_campaign_shard_count_matches_matrix()
    test_rfc_compliance_runs_only_on_pull_requests()
    print("workflow layout self-test: PASS")
