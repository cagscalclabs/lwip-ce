"""Every capability acvp-live registers must be answerable by acvp_client.

The live server returns vector sets tagged with the registered revision
(e.g. FIPS203-tr1). If the client's dispatch does not know that revision the
set fails in the run step ("unsupported ACVP capability") before grading.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests/validation/acvp"))
import acvp_client  # noqa: E402

CAPABILITY_FILES = [ROOT / "tests/acvp-live/capabilities.json",
                    ROOT / "tests/validation/acvp/capabilities.json"]


def registrations(path: Path) -> list[dict]:
    document = json.loads(path.read_text())
    if isinstance(document, dict):
        document = document.get("algorithms", [])
    return [item for item in document if isinstance(item, dict) and "algorithm" in item]


def unused_backend(op: int, payload: bytes) -> bytes:
    raise AssertionError("an empty vector set must not reach the calculator")


def test_client_dispatches_every_registered_revision() -> None:
    for path in CAPABILITY_FILES:
        for item in registrations(path):
            vector = {"vsId": 1, "algorithm": item["algorithm"], "revision": item["revision"],
                      "testGroups": []}
            if "mode" in item:
                vector["mode"] = item["mode"]
            try:
                acvp_client.process_document([{"acvVersion": "1.0"}, vector], unused_backend)
            except acvp_client.AcvpError as error:
                assert "unsupported ACVP capability" not in str(error), (path.name, item["algorithm"],
                                                                          item["revision"], str(error))


def test_tr1_expanded_key_groups_are_answered() -> None:
    answers = {acvp_client.OP_MLKEM_DECAPS: bytes(32), acvp_client.OP_MLKEM_EK_CHECK: b"\1",
               acvp_client.OP_MLKEM_DK_CHECK: b"\1",
               acvp_client.OP_MLDSA44_SIGGEN: bytes(acvp_client.MLDSA44_SIG_LEN)}
    backend = lambda op, payload: answers[op]  # noqa: E731
    mlkem = {"vsId": 2, "algorithm": "ML-KEM", "mode": "encapDecap", "revision": "FIPS203-tr1",
             "testGroups": [
                 {"tgId": 1, "parameterSet": "ML-KEM-768", "function": "decapsulation",
                  "keyFormat": "expanded", "tests": [{"tcId": 1, "dk": "00", "c": "00"}]},
                 {"tgId": 2, "parameterSet": "ML-KEM-512", "function": "encapsulationKeyCheck",
                  "tests": [{"tcId": 2, "ek": "00"}]},
                 {"tgId": 3, "parameterSet": "ML-KEM-512", "function": "decapsulationKeyCheck",
                  "keyFormat": "expanded", "tests": [{"tcId": 3, "dk": "00"}]}]}
    mldsa = {"vsId": 3, "algorithm": "ML-DSA", "mode": "sigGen", "revision": "FIPS204-tr1",
             "testGroups": [{"tgId": 1, "parameterSet": "ML-DSA-44", "keyFormat": "expanded",
                             "deterministic": True, "signatureInterface": "external",
                             "preHash": "pure",
                             "tests": [{"tcId": 1, "message": "7C", "sk": "00", "context": ""}]}]}
    out = acvp_client.process_document([{"acvVersion": "1.0"}, mlkem, mldsa], backend)
    responses = out[1:] if isinstance(out, list) else [out]
    assert [len(g["tests"]) for g in responses[0]["testGroups"]] == [1, 1, 1]
    assert len(responses[1]["testGroups"][0]["tests"][0]["signature"]) == 2 * acvp_client.MLDSA44_SIG_LEN


def test_seed_format_signing_key_is_refused() -> None:
    mldsa = {"vsId": 4, "algorithm": "ML-DSA", "mode": "sigGen", "revision": "FIPS204-tr1",
             "testGroups": [{"tgId": 1, "parameterSet": "ML-DSA-44", "keyFormat": "seed",
                             "deterministic": True, "signatureInterface": "external",
                             "preHash": "pure", "tests": [{"tcId": 1, "message": "", "sk": "00"}]}]}
    try:
        acvp_client.process_document([{"acvVersion": "1.0"}, mldsa], unused_backend)
    except acvp_client.AcvpError as error:
        assert "expanded" in str(error)
    else:
        raise AssertionError("a seed-format key must not be signed with")


if __name__ == "__main__":
    test_client_dispatches_every_registered_revision()
    test_tr1_expanded_key_groups_are_answered()
    test_seed_format_signing_key_is_refused()
    print("acvp-live capability dispatch self-test: PASS")
