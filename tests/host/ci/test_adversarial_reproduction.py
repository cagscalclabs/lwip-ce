"""Reproduction logic of the adversarial campaign (.github/scripts/run_nettests.py).

A failed case is re-run in fresh boots; it fails the campaign only if it
reproduces (or the calculator showed possible acceptance of a mutation). The
timing screens re-run when significant and fail only on a same-direction
significant repeat. The emulator is replaced by a scripted fake.
"""
import argparse
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import types
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[3] / ".github/scripts"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("run_nettests", SCRIPTS / "run_nettests.py")
RUN = importlib.util.module_from_spec(SPEC)
sys.modules["run_nettests"] = RUN
SPEC.loader.exec_module(RUN)
import tls_adversary_summary as SUMMARY  # noqa: E402

S2C_APPLIED = {"event": "probe-applied", "direction": "s2c"}
C2S_APPLIED = {"event": "probe-applied", "direction": "c2s"}
ALERT_THEN_RST = [S2C_APPLIED,
                  {"event": "client-record-after-mutation", "reaction_seconds": 0.05, "likely_alert": True},
                  {"event": "forward-error", "reaction_seconds": 0.06}]
DATA_AFTER_MUTATION = [S2C_APPLIED,
                       {"event": "client-record-after-mutation", "reaction_seconds": 0.05, "likely_alert": False}]
# After a client-to-server mutation the calculator's next record is its normal
# flight (run 47579357833: client-finished-flip, clienthello-duplicate).
DATA_AFTER_C2S_MUTATION = [C2S_APPLIED] + DATA_AFTER_MUTATION[1:]


class FakeEmulator:
    """Plays a script: trial directory name -> (passed, proxy events, metrics)."""

    def __init__(self, script, cpa=None):
        self.script = script
        self.cpa = cpa or {}
        self.trials: list[str] = []

    def run(self, command, **_):
        if any(str(part).endswith("tls_chosen_plaintext_timing.py") for part in command):
            output = Path(command[command.index("--output") + 1])
            p, delta = self.cpa["repro" if "-repro" in str(output) else "first"]
            output.write_text(json.dumps({"blocked_comparison": {
                "two_sided_p_student_t": p, "mean_B_minus_A_ms_per_100_record_batch": delta}}))
            return types.SimpleNamespace(stdout="", returncode=0)
        env = dict(item.split("=", 1) for item in command if isinstance(item, str) and "=" in item
                   and item.split("=", 1)[0].isupper())
        trial = Path(env["NETTEST_OUTPUT_DIR"])
        self.trials.append(trial.name)
        passed, events, metrics = self.script(trial.name)
        rows = Path(command[command.index("--rows") + 1])
        rows.write_text(json.dumps([{"test": "TLS - probe", "grade": "Pass" if passed else "Fail"}]))
        (trial / "proxy-events.json").write_text(json.dumps({"events": events, "mutation_applied": True}))
        Path(command[command.index("--metrics") + 1]).write_text(json.dumps({"tls": metrics}))
        return types.SimpleNamespace(stdout="", returncode=0 if passed else 1)


def campaign(script, pattern: str, cpa=None) -> tuple[dict, FakeEmulator]:
    fake = FakeEmulator(script, cpa)
    RUN.subprocess = types.SimpleNamespace(run=fake.run, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT,
                                           TimeoutExpired=subprocess.TimeoutExpired)
    RUN.command = lambda *a, **k: types.SimpleNamespace(stdout="", returncode=0)
    RUN.kill_namespace_processes = lambda ns: []
    tmp = Path(tempfile.mkdtemp())
    args = argparse.Namespace(adversarial_campaign="smoke", shard=(1, 1), adversarial_filter=pattern,
                              artifacts_dir=tmp, tests_dir=tmp, timeout=90_000, process_timeout=180,
                              convbin=None)
    RUN.run_adversarial_campaign(args, RUN.namespace_for(0))
    return json.loads((tmp / "adversarial-smoke" / "campaign.json").read_text()), fake


def by_id(document: dict) -> dict:
    return {case["case_id"]: case for case in document["probes"]}


def test_failure_that_does_not_reproduce_is_flaky_not_failed() -> None:
    def script(trial):
        return (trial != "clienthello-flip-gcm-r01"), ALERT_THEN_RST, {}
    document, fake = campaign(script, r"^clienthello-flip")
    case = by_id(document)["clienthello-flip-gcm-r01"]
    assert case["status"] == "flaky" and case["attempts"] == 2 and case["failed_attempts"] == 1
    assert document["status"] == "passed"
    assert fake.trials == ["clienthello-flip-gcm-r01", "clienthello-flip-gcm-r01-attempt2"]


def test_reproduced_failure_fails_after_every_attempt() -> None:
    document, fake = campaign(lambda trial: (False, ALERT_THEN_RST, {}), r"^app-c2s-flip")
    case = by_id(document)["app-c2s-flip-gcm-r01"]
    assert case["status"] == "fail" and case["attempts"] == RUN.MAX_ATTEMPTS
    assert document["status"] == "failed"


def test_possible_acceptance_fails_immediately_without_retry() -> None:
    document, fake = campaign(lambda trial: (False, DATA_AFTER_MUTATION, {}), r"^app-s2c-flip")
    case = by_id(document)["app-s2c-flip-gcm-r01"]
    assert case["status"] == "fail" and case["accepted_mutation"] and case["attempts"] == 1


def test_calculator_records_after_a_client_side_mutation_are_not_acceptance() -> None:
    # The rule keys on the mutation's direction, not the probe name, so any
    # smoke probe exercises it.
    document, fake = campaign(lambda trial: (True, DATA_AFTER_C2S_MUTATION, {}), r"^app-c2s-flip")
    assert document["probes"]
    for case in document["probes"]:
        assert case["status"] == "pass" and not case["accepted_mutation"], case["case_id"]
    assert document["status"] == "passed"


def aead_script(offset0_ms: float, repro_offset0_ms: float):
    def script(trial):
        match = re.match(r"aead-bitflip-(\w+)-offset-(\d+)-r(\d+)", trial)
        if not match:
            return True, [], {}
        cipher, offset, repeat = match.group(1), int(match.group(2)), int(match.group(3))
        base = 100.0 + repeat * 0.01
        if offset == 0:
            base += repro_offset0_ms if trial.endswith("-repro") else offset0_ms
        return True, ALERT_THEN_RST, {f"tls_aead_{cipher}_offset_{offset}_response_ms": {"value": base}}
    return script


def test_cca_effect_that_reproduces_fails_the_campaign() -> None:
    document, fake = campaign(aead_script(30.0, 30.0), r"^aead-(baseline|bitflip)-gcm")
    outcome = document["timing_reproduction"]["aead-gcm"]
    assert outcome["reproduced"] and document["status"] == "failed"
    assert sum(t.endswith("-repro") for t in fake.trials) == RUN.AEAD_CCA_REPEATS * len(RUN.AEAD_CCA_OFFSETS)
    cca_text, _ = SUMMARY.timing_report(document["probes"], document["timing_reproduction"])
    # (Only the GCM block runs here, so the plan is otherwise "incomplete".)
    assert cca_text.startswith("FAIL — timing difference reproduced") and "REPRODUCED" in cca_text


def test_cca_effect_that_does_not_reproduce_passes_with_note() -> None:
    document, _ = campaign(aead_script(30.0, 0.0), r"^aead-(baseline|bitflip)-gcm")
    outcome = document["timing_reproduction"]["aead-gcm"]
    assert not outcome["reproduced"] and document["status"] == "passed"
    cca_text, _ = SUMMARY.timing_report(document["probes"], document["timing_reproduction"])
    assert "did not reproduce" in cca_text and "timing difference reproduced" not in cca_text


def test_no_effect_runs_no_reproduction() -> None:
    document, fake = campaign(aead_script(0.0, 0.0), r"^aead-(baseline|bitflip)-gcm")
    assert document["timing_reproduction"] == {}
    assert not any(t.endswith("-repro") for t in fake.trials)


def test_cpa_effect_reproduces_in_a_fresh_session() -> None:
    document, fake = campaign(lambda trial: (True, [], {}), r"^aead-plaintext-timing",
                              cpa={"first": (0.01, 2.0), "repro": (0.02, 1.5)})
    assert document["timing_reproduction"]["cpa"]["reproduced"] and document["status"] == "failed"
    assert fake.trials == ["aead-plaintext-timing-gcm-r01", "aead-plaintext-timing-gcm-r01-repro"]


def test_cpa_effect_in_the_other_direction_does_not_reproduce() -> None:
    document, _ = campaign(lambda trial: (True, [], {}), r"^aead-plaintext-timing",
                           cpa={"first": (0.01, 2.0), "repro": (0.01, -2.0)})
    assert not document["timing_reproduction"]["cpa"]["reproduced"] and document["status"] == "passed"


def test_cpa_without_effect_is_not_repeated() -> None:
    document, fake = campaign(lambda trial: (True, [], {}), r"^aead-plaintext-timing",
                              cpa={"first": (0.4, 0.3)})
    assert document["timing_reproduction"] == {} and len(fake.trials) == 1


if __name__ == "__main__":
    test_failure_that_does_not_reproduce_is_flaky_not_failed()
    test_reproduced_failure_fails_after_every_attempt()
    test_possible_acceptance_fails_immediately_without_retry()
    test_calculator_records_after_a_client_side_mutation_are_not_acceptance()
    test_cca_effect_that_reproduces_fails_the_campaign()
    test_cca_effect_that_does_not_reproduce_passes_with_note()
    test_no_effect_runs_no_reproduction()
    test_cpa_effect_reproduces_in_a_fresh_session()
    test_cpa_effect_in_the_other_direction_does_not_reproduce()
    test_cpa_without_effect_is_not_repeated()
    print("adversarial reproduction self-test: PASS")
