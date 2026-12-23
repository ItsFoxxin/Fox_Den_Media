"""FR-03 readiness: pins how today's consumers treat v2 locks, plus the shared accessor and CLI.

The `*_today_*` tests assert CURRENT consumer behaviour (schema-1 only). They exist so the
consolidated consumer PR must flip them deliberately; PR #148 itself changes no consumer.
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


def test_security_disposition_lock_coverage_today_rejects_v2_and_accepts_v1():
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
    validate_lock_coverage(v1, context(v1))  # schema 1 / 1.0.0 passes today
    v2 = make_lock_v2()
    with pytest.raises(Exception):  # FR-03 (consumer PR) must accept schema 2 here; v1 must then be refused for 1.0.0
        validate_lock_coverage(v2, context(v2))
    # Everything except schema_version and rollback is identical, so the change is confined to those two fields.
    assert {k: v for k, v in v1.items() if k not in ("schema_version", "rollback")} == \
           {k: v for k, v in v2.items() if k not in ("schema_version", "rollback")}


def test_release_publication_and_r4_today_hard_wire_schema_1_rollback_shape():
    from scripts.r4_release_ready import validate_rollback
    from scripts.release_lock import validate_lock
    v2 = make_lock_v2()
    with pytest.raises(Exception):
        validate_lock(v2)  # r4 L450 calls the v1 verifier directly
    report = {"schema_version": 1, "source_sha": SRC, "release_version": "1.0.0", "previous_version": "0.9.1",
              "previous_lock_sha256": "d" * 64, "backup_manifest_sha256": "a" * 64,
              "restore_report_sha256": "b" * 64, "acceptance_run_id": 5, "decision": "pass",
              "evidence_url": "https://github.com/ItsFoxxin/Fox_Den_Media/actions/runs/5"}
    with pytest.raises(Exception):
        validate_rollback(report, v2, SRC, 5)  # indexes lock["rollback"]["version"]: absent in the initial target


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
