"""FR-04 (#144): independent acceptance producer core. Synthetic data only; no evidence is signed or collected."""
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import release_acceptance as acc
from scripts import release_contracts_v2 as c
from scripts import r4_release_ready as r4
from scripts.release_lock import FIRST_PARTY
from tests.platform.fr01_fixtures import (
    SRC, baseline_digest, lock_bytes, make_baseline, make_lock_v2,
)

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-12-21T09:00:00Z"


def baseline_bytes(b=None):
    return (json.dumps(b or make_baseline(), indent=2, sort_keys=True) + "\n").encode()


def notes_for(lock_raw, lock, source=SRC):
    body = ["# Release 1.0.0 (synthetic fixture)", ""]
    body += [f"## {h}\nSynthetic section." for h in r4.NOTE_HEADINGS]
    body += ["", f"Source {source}", f"Lock {hashlib.sha256(lock_raw).hexdigest()}"]
    body += [lock["images"][name]["ref"] for name in FIRST_PARTY]
    return ("\n".join(body) + "\n").encode()


@pytest.fixture
def inputs():
    lock = make_lock_v2()
    raw = lock_bytes(lock)
    return dict(lock_raw=raw, baseline_raw=baseline_bytes(), notes_raw=notes_for(raw, lock),
                source_sha=SRC, disposition="accepted", run_id=4242, run_attempt=1, now=NOW,
                actor="ItsFoxxin", triggering_actor="ItsFoxxin")


def produce(inp):
    return acc.build(**inp)


def test_positive_receipt_is_exactly_what_the_r4_consumer_validates(inputs):
    notes, raw = produce(inputs)
    assert notes == inputs["notes_raw"]  # exact bytes, never rewritten
    lock = c.verify_lock_bytes(inputs["lock_raw"], expected_source=SRC)
    receipt = r4.validate_rollback(raw, inputs["lock_raw"], lock, SRC, 4242, 1)  # real consumer
    assert receipt["authenticated_by"] == {"workflow": acc.WORKFLOW, "run_id": 4242, "run_attempt": 1}
    assert receipt["baseline_manifest_sha256"] == baseline_digest()
    assert raw == acc.serialize_receipt(json.loads(raw))  # deterministic bytes
    r4.validate_notes(notes.decode(), SRC, receipt["lock_sha256"], lock)


def test_receipt_is_wrong_run_for_a_different_acceptance_run(inputs):
    _, raw = produce(inputs)
    lock = c.verify_lock_bytes(inputs["lock_raw"], expected_source=SRC)
    with pytest.raises(r4.ReleaseEvidenceError):
        r4.validate_rollback(raw, inputs["lock_raw"], lock, SRC, 4243, 1)
    with pytest.raises(r4.ReleaseEvidenceError):  # R4 now also binds the run attempt
        r4.validate_rollback(raw, inputs["lock_raw"], lock, SRC, 4242, 2)


@pytest.mark.parametrize("disposition", ["rejected", "suspended", "ACCEPTED", "", None, "accepted "])
def test_non_accepted_or_malformed_disposition_never_produces_a_receipt(inputs, disposition):
    inputs["disposition"] = disposition
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_NOT_ACCEPTED"


@pytest.mark.parametrize("actor", ["someone-else", "", None, "ItsFoxxin2", "attacker"])
def test_only_the_owner_may_dispatch(inputs, actor):
    inputs["actor"] = actor
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_ACTOR"


@pytest.mark.parametrize("run_id,attempt", [(0, 1), (-1, 1), (1, 0), ("9", 1), (True, 1), (1, None)])
def test_bad_run_identity(inputs, run_id, attempt):
    inputs["run_id"], inputs["run_attempt"] = run_id, attempt
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_RUN_IDENTITY"


def test_wrong_source_sha_is_rejected(inputs):
    inputs["source_sha"] = "b" * 40
    with pytest.raises(acc.AcceptanceError):
        produce(inputs)


@pytest.mark.parametrize("mutate", [
    lambda b: b["owner_acceptance"].update(owner="someone-else"),
    lambda b: b["independent_review"].update(reviewed_at="2026-12-20T12:00:00Z"),  # review after owner acceptance
    lambda b: b["evidence"].pop("b05_isolation"),
    lambda b: b.update(release_version="0.9.9"),
    lambda b: b.update(unexpected="field"),
    lambda b: b["datasets"].clear(),
    lambda b: b["evidence"]["effective_access"].update(status="unverified"),
])
def test_invalid_baselines_are_rejected(inputs, mutate):
    baseline = make_baseline()
    mutate(baseline)
    inputs["baseline_raw"] = baseline_bytes(baseline)
    with pytest.raises(acc.AcceptanceError):
        produce(inputs)


def test_baseline_not_bound_by_the_lock_is_rejected(inputs):
    baseline = make_baseline()
    baseline["effective_configuration"]["compose_effective_sha256"] = "e" * 64  # valid but different digest
    inputs["baseline_raw"] = baseline_bytes(baseline)
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_BASELINE_BINDING"


@pytest.mark.parametrize("raw", [b"", b"\xff\xfe", b"{", b"[]", b'{"a":1,"a":2}', b"1e999", b"x" * (c.MAX_BASELINE_BYTES + 1)])
def test_malformed_baseline_bytes(inputs, raw):
    inputs["baseline_raw"] = raw
    with pytest.raises(acc.AcceptanceError):
        produce(inputs)


@pytest.mark.parametrize("raw", [b"", b"\xff\xfe", b"{", b"[]", b'{"schema_version": 1}'])
def test_malformed_lock_bytes(inputs, raw):
    inputs["lock_raw"] = raw
    with pytest.raises(acc.AcceptanceError):
        produce(inputs)


def test_schema_1_lock_is_refused_for_1_0_0(inputs):
    lock = make_lock_v2()
    lock["schema_version"] = 1
    lock["rollback"] = {"version": "0.9.1", "lock_sha256": "d" * 64}
    inputs["lock_raw"] = lock_bytes(lock)
    with pytest.raises(acc.AcceptanceError):
        produce(inputs)


def test_authenticated_release_target_is_not_supported_for_1_0_0(inputs):
    lock = make_lock_v2("1.0.1")
    inputs["lock_raw"] = lock_bytes(lock)
    inputs["notes_raw"] = notes_for(inputs["lock_raw"], lock)
    with pytest.raises(acc.AcceptanceError):
        produce(inputs)


@pytest.mark.parametrize("now", ["2026-12-20T11:00:00Z", "2026-12-19T00:00:00Z", "not-a-time", "2026-12-21T13:00:00", "", None])
def test_stale_or_malformed_clock(inputs, now):
    inputs["now"] = now
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code in {"ACC_ORDER", "ACC_CLOCK"}


@pytest.mark.parametrize("mutate", [
    lambda t, lock: t.replace(SRC, "c" * 40),                 # wrong source
    lambda t, lock: t.replace(hashlib.sha256(lock_bytes(make_lock_v2())).hexdigest(), "f" * 64),  # wrong lock hash
    lambda t, lock: t + "TODO write this\n",                  # placeholder
    lambda t, lock: t.replace("## Rollback", "## Other"),     # missing heading
    lambda t, lock: t + "password: hunter2hunter2\n",         # sensitive value
    lambda t, lock: t + "NAS at 192.168.1.20\n",              # private address
    lambda t, lock: t.replace(lock["images"]["portal"]["ref"], "ghcr.io/x/y@sha256:" + "0" * 64),
])
def test_bad_release_notes_are_rejected(inputs, mutate):
    lock = c.verify_lock_bytes(inputs["lock_raw"])
    inputs["notes_raw"] = mutate(inputs["notes_raw"].decode(), lock).encode()
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_NOTES"


@pytest.mark.parametrize("raw", [b"", b"\xff\xfe\xfd", b"a" * (acc.MAX_NOTES_BYTES + 1)])
def test_missing_or_undecodable_notes(inputs, raw):
    inputs["notes_raw"] = raw
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_NOTES"


def test_error_codes_never_echo_input(inputs):
    inputs["notes_raw"] = b"SECRET-SENTINEL-" + inputs["notes_raw"]
    inputs["baseline_raw"] = b'{"SECRET-SENTINEL": '
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert "SECRET-SENTINEL" not in str(e.value) and e.value.code.startswith("ACC_")


def _cli(tmp_path, inp, **over):
    d = tmp_path / "in"
    d.mkdir(exist_ok=True)
    (d / "lock.json").write_bytes(inp["lock_raw"])
    (d / "baseline.json").write_bytes(inp["baseline_raw"])
    (d / "notes.md").write_bytes(inp["notes_raw"])
    args = {"--source-sha": SRC, "--disposition": "accepted", "--run-id": "4242", "--run-attempt": "1",
            "--now": NOW, "--actor": "ItsFoxxin", "--triggering-actor": "ItsFoxxin", "--output": str(tmp_path / "out")}
    args.update(over)
    cmd = [sys.executable, "-m", "scripts.release_acceptance", "--lock", str(d / "lock.json"),
           "--baseline", str(d / "baseline.json"), "--notes", str(d / "notes.md")]
    for k, v in args.items():
        cmd += [k, v]
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env={"PYTHONPATH": str(ROOT)})


def test_cli_writes_exact_files_and_refuses_overwrite(tmp_path, inputs):
    res = _cli(tmp_path, inputs)
    assert res.returncode == 0, res.stderr
    out = tmp_path / "out"
    assert sorted(p.name for p in out.iterdir()) == ["release-notes.md", "rollback-report.json"]
    assert (out / "release-notes.md").read_bytes() == inputs["notes_raw"]
    assert _cli(tmp_path, inputs).returncode == 1  # output dir already exists: no overwrite


def test_cli_fail_closed_writes_nothing(tmp_path, inputs):
    res = _cli(tmp_path, inputs, **{"--disposition": "suspended"})
    assert res.returncode == 1 and "ACC_NOT_ACCEPTED" in res.stderr
    assert not (tmp_path / "out").exists()


def test_workflow_contract():
    path = ROOT / ".github/workflows/release-acceptance.yml"
    text = path.read_text()
    wf = yaml.safe_load(text)
    on = wf.get("on", wf.get(True))
    assert set(on) == {"workflow_dispatch"}  # manual only
    assert wf["permissions"] == {"contents": "read"}
    job = wf["jobs"]["accept"]
    assert job["environment"] == "release-acceptance"
    assert job["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    assert "refs/heads/main" in job["if"] and "workflow_dispatch" in job["if"]
    assert "packages: write" not in text and "contents: write" not in text
    assert text.count("actions/attest@") == 1 and "release-notes.md" in text and "rollback-report.json" in text
    assert "foxden-release-acceptance-v1.0.0" in text  # artifact name R4 downloads
    # every third-party action is pinned to a full SHA
    for step in job["steps"]:
        if "uses" in step:
            assert "@" in step["uses"] and len(step["uses"].split("@")[1].split()[0]) == 40, step["uses"]
    assert "pull_request" not in text and "secrets." not in text


def test_triggering_actor_must_also_be_owner(inputs):
    inputs["triggering_actor"] = "someone-else"  # e.g. a re-run by another user
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_ACTOR"


def test_stale_owner_acceptance_is_rejected_at_the_24h_boundary(inputs):
    # fixture owner acceptance: 2026-12-20T11:00:00Z
    inputs["now"] = "2026-12-21T11:00:00Z"
    produce(inputs)  # exactly 24 h is allowed
    inputs["now"] = "2026-12-21T11:00:01Z"
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code == "ACC_STALE"


def test_oversized_variable_inputs_fail_closed(inputs):
    inputs["notes_raw"] = inputs["notes_raw"] + b"x" * acc.MAX_INPUT_BYTES
    with pytest.raises(acc.AcceptanceError) as e:
        produce(inputs)
    assert e.value.code in {"ACC_INPUT_TOO_LARGE", "ACC_NOTES"}
