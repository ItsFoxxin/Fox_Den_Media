"""FR-03 consumer interfaces: how consumers treat v1/v2 locks, plus the shared accessor and CLI.

The consolidated consumer PR flipped the former `*_today_*` pins deliberately: 1.0.0 consumers
accept schema 2 only and refuse schema 1.
"""
import json
from pathlib import Path
import pytest
from scripts import release_contracts_v2 as c
from scripts.release_contracts_v2 import ContractError
from tests.platform.fr01_fixtures import (
    SRC, baseline_digest, h, lock_bytes, make_baseline, make_init, make_lock_v2, make_receipt, receipt_bytes,
)
from tests.platform.test_release_lock import COMPOSE, make_lock, render

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-12-21T13:00:00Z"


def test_rollback_binding_accessor():
    assert c.rollback_binding(make_lock_v2()) == (c.TARGET_INITIAL, baseline_digest())
    assert c.rollback_binding(make_lock_v2("1.0.1")) == (c.TARGET_AUTH, "1.0.0", h("prev"))
    bad = make_lock_v2(); bad["rollback"] = {"version": "0.9.1", "lock_sha256": "d" * 64}  # v1 shape
    with pytest.raises(ContractError):
        c.rollback_binding(bad)
    with pytest.raises(ContractError):
        c.rollback_binding({"version": "1.0.0"})


def test_security_disposition_lock_coverage_accepts_v2_refuses_v1_for_1_0_0():
    from scripts.verify_security_dispositions import validate_lock_coverage

    def context(lock):
        images = {}
        for name, record in lock["images"].items():
            repo, _, digest = record["ref"].partition("@")
            images[name] = {"image_repository": repo, "manifest_digest": digest,
                            "platform_digest": "sha256:" + record["platform_digest"],
                            "trivy_report_sha256": "0" * 64, "spdx_sbom_sha256": "1" * 64}
        return {"source_sha": SRC, "r3_run_id": lock["publisher"]["run_id"], "images": images}

    v1 = make_lock()
    with pytest.raises(Exception):
        validate_lock_coverage(v1, context(v1))  # schema 1 is refused for 1.0.0
    v2 = make_lock_v2()
    validate_lock_coverage(v2, context(v2))
    assert {k: v for k, v in v1.items() if k not in ("schema_version", "rollback")} == \
           {k: v for k, v in v2.items() if k not in ("schema_version", "rollback")}


def test_r4_rollback_receipt_validation_and_v1_lock_refused():
    from scripts.r4_release_ready import ReleaseEvidenceError, validate_rollback
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt = make_receipt(lock_raw, lock)
    receipt["authenticated_by"]["run_id"] = 5
    raw = receipt_bytes(receipt)
    assert validate_rollback(raw, lock_raw, lock, SRC, 5, 1)["disposition"] == "accepted"
    for bad_run, bad_src in ((6, SRC), (5, "b" * 40)):
        with pytest.raises(ReleaseEvidenceError):
            validate_rollback(raw, lock_raw, lock, bad_src, bad_run, 1)
    rejected = dict(receipt, disposition="rejected")
    with pytest.raises(ReleaseEvidenceError):
        validate_rollback(receipt_bytes(rejected), lock_raw, lock, SRC, 5, 1)
    with pytest.raises(ReleaseEvidenceError):
        validate_rollback(raw, lock_raw + b" ", lock, SRC, 5, 1)  # lock bytes digest must match
    legacy = {"schema_version": 1, "source_sha": SRC}  # old report shape
    with pytest.raises(ReleaseEvidenceError):
        validate_rollback(json.dumps(legacy).encode(), lock_raw, lock, SRC, 5, 1)
    for attempt in (2, None, True):  # re-run of the acceptance run must not satisfy another attempt's receipt
        with pytest.raises(ReleaseEvidenceError):
            validate_rollback(raw, lock_raw, lock, SRC, 5, attempt)

    with pytest.raises(c.ContractError):
        c.verify_lock_bytes(lock_bytes(make_lock()))  # v1 lock for 1.0.0


def _write(tmp_path):
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt_raw = receipt_bytes(make_receipt(lock_raw, lock))
    files = {"lock": lock_raw, "receipt": receipt_raw, "compose": COMPOSE,
             "rendered": json.dumps(render(lock)).encode(),
             "baseline": json.dumps(make_baseline()).encode(),
             "init": json.dumps(make_init(lock_raw, receipt_raw)).encode()}
    paths = {}
    for name, data in files.items():
        paths[name] = tmp_path / (name + ".json")
        paths[name].write_bytes(data)
    return paths


def test_cli_lock_baseline_receipt_init(tmp_path, capsys):
    p = _write(tmp_path)
    assert c.main(["lock", str(p["lock"]), "--compose", str(p["compose"]), "--rendered", str(p["rendered"]),
                   "--source-sha", SRC]) == 0
    assert c.main(["baseline", str(p["baseline"])]) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == baseline_digest()
    assert c.main(["receipt", str(p["receipt"]), "--lock", str(p["lock"]), "--baseline-sha256", baseline_digest()]) == 0
    assert c.main(["init", str(p["init"]), "--lock", str(p["lock"]), "--receipt", str(p["receipt"]),
                   "--baseline-sha256", baseline_digest(), "--source-sha", SRC, "--now", NOW]) == 0


def test_cli_rejects_with_sanitized_code_only(tmp_path, capsys):
    p = _write(tmp_path)
    with pytest.raises(SystemExit) as info:
        c.main(["lock", str(p["lock"]), "--compose", str(p["compose"]), "--rendered", str(p["rendered"]),
                "--source-sha", "f" * 40])
    assert info.value.code == 1
    with pytest.raises(SystemExit) as info:
        c.main(["init", str(p["init"]), "--lock", str(p["lock"]), "--receipt", str(p["receipt"]),
                "--baseline-sha256", baseline_digest(), "--source-sha", SRC, "--now", "2027-06-01T00:00:00Z"])
    assert info.value.code == 1
    err = capsys.readouterr().err
    assert "FR01_" in err and str(tmp_path) not in err
    (tmp_path / "dup.json").write_bytes(b'{"a":1,"a":2}')
    with pytest.raises(SystemExit):
        c.main(["baseline", str(tmp_path / "dup.json")])
    assert "FR01_DUPLICATE_KEY" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        c.main(["baseline", str(tmp_path / "missing.json")])
