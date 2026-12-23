"""Synthetic tests for the schema-2 release-lock producer (no registry, no NAS)."""
import hashlib
import json

import pytest

from scripts import release_contracts_v2 as c
from scripts import release_lock_producer as p
from scripts.release_lock import FIRST_PARTY, UPSTREAM

SRC = "a" * 40
RUN = 12345
COMPOSE = b"services:\n  portal: {}\n"
BASELINE = "e" * 64
ALL = ["music", "media", "managed", "browser", "jellyfin"]


def evidence(component, **over):
    data = {"component": component, "image": FIRST_PARTY[component], "source_sha": SRC,
            "digest": "sha256:" + "b" * 64, "platform": "linux/amd64",
            "platform_digest": "sha256:" + "c" * 64, "workflow": "ghcr-candidates.yml", "run_id": RUN}
    data.update(over)
    return json.dumps(data).encode()


def inputs(profiles=ALL):
    cands = {n: evidence(n) for n in FIRST_PARTY}
    names = {"nginx", "browser", "jellyfin", "gluetun", "qbittorrent"}
    if "browser" not in profiles:
        names.discard("browser")
    if "jellyfin" not in profiles:
        names.discard("jellyfin")
    if "managed" not in profiles:
        names -= {"gluetun", "qbittorrent"}
    pins = {n: {"ref": f"{UPSTREAM[n]}@sha256:{'b' * 64}", "platform_digest": "c" * 64} for n in names}
    return dict(version="1.0.0", source_sha=SRC, compose_raw=COMPOSE, profiles=list(profiles),
                candidates=cands, upstream_raw=json.dumps(pins).encode(), run_id=RUN,
                baseline_sha256=BASELINE)


def test_initial_lock_is_schema2_and_verifies_from_bytes():
    raw = p.build(**inputs())
    lock = c.verify_lock_bytes(raw, compose=COMPOSE, expected_source=SRC)
    assert lock["schema_version"] == 2
    assert c.rollback_binding(lock) == (c.TARGET_INITIAL, BASELINE)
    assert lock["compose_sha256"] == hashlib.sha256(COMPOSE).hexdigest()
    assert lock["images"]["music"]["platform_digest"] == "c" * 64
    assert lock["services"]["music"] == lock["services"]["music-worker"] == "music"
    assert p.build(**inputs()) == raw  # deterministic


def test_minimal_profiles_need_only_their_upstream_pins():
    raw = p.build(**inputs(["music"]))
    assert set(json.loads(raw)["images"]) == {"portal", "music", "nginx"}


def test_authenticated_release_target_for_later_versions():
    kw = inputs()
    kw.update(version="1.0.1", baseline_sha256=None, rollback_version="1.0.0", rollback_lock_sha256="d" * 64)
    lock = json.loads(p.build(**kw))
    assert lock["rollback"] == {"target_type": "authenticated-release", "version": "1.0.0",
                                "lock_sha256": "d" * 64}


@pytest.mark.parametrize("mutation, code", [
    (lambda k: k.update(baseline_sha256=None), "LOCKP_ROLLBACK_MISSING"),
    (lambda k: k.update(rollback_version="0.9.1", rollback_lock_sha256="d" * 64), "LOCKP_ROLLBACK_MIXED"),
    (lambda k: k.update(baseline_sha256=None, rollback_version="0.9.1", rollback_lock_sha256="d" * 64),
     "LOCKP_ROLLBACK_TARGET"),
    (lambda k: k.update(version="1.0.1"), "LOCKP_ROLLBACK_TARGET"),
    (lambda k: k.update(baseline_sha256="E" * 64), "LOCKP_FR01_FIELD_INVALID"),
    (lambda k: k.update(run_id=999), "LOCKP_EVIDENCE_RUN"),
    (lambda k: k.update(run_id=0), "LOCKP_RUN_IDENTITY"),
    (lambda k: k.update(source_sha="f" * 40), "LOCKP_EVIDENCE_SOURCE"),
    (lambda k: k.update(profiles=["music", "music"]), "LOCKP_PROFILES"),
    (lambda k: k.update(profiles=["bogus"]), "LOCKP_PROFILES"),
    (lambda k: k["candidates"].pop("media"), "LOCKP_EVIDENCE_MISSING"),
    (lambda k: k["candidates"].update(media=evidence("media", workflow="other.yml")), "LOCKP_EVIDENCE_RUN"),
    (lambda k: k["candidates"].update(media=evidence("media", platform="linux/arm64")),
     "LOCKP_EVIDENCE_PLATFORM"),
    (lambda k: k["candidates"].update(media=evidence("media", digest="latest")), "LOCKP_EVIDENCE_DIGEST"),
    (lambda k: k["candidates"].update(media=evidence("media", image="ghcr.io/attacker/x")),
     "LOCKP_EVIDENCE_IDENTITY"),
    (lambda k: k["candidates"].update(media=evidence("portal")), "LOCKP_EVIDENCE_IDENTITY"),
    (lambda k: k["candidates"].update(media=b'{"component":"media","component":"x"}'),
     "LOCKP_EVIDENCE_MALFORMED"),
    (lambda k: k["candidates"].update(media=evidence("media", extra=1)), "LOCKP_EVIDENCE_SHAPE"),
])
def test_rejections_use_stable_codes(mutation, code):
    kw = inputs()
    mutation(kw)
    with pytest.raises(p.ProducerError) as err:
        p.build(**kw)
    assert err.value.code == code


def test_upstream_pins_are_exact_and_policy_bound():
    kw = inputs()
    pins = json.loads(kw["upstream_raw"])
    extra = {**pins, "rogue": pins["nginx"]}
    for bad, code in [
        (extra, "LOCKP_UPSTREAM_SET"),
        ({k: v for k, v in pins.items() if k != "nginx"}, "LOCKP_UPSTREAM_SET"),
        ({**pins, "nginx": {**pins["nginx"], "ref": "docker.io/evil/nginx@sha256:" + "b" * 64}},
         "LOCKP_UPSTREAM_REF"),
        ({**pins, "nginx": {**pins["nginx"], "ref": "docker.io/library/nginx:latest"}}, "LOCKP_UPSTREAM_REF"),
        ({**pins, "nginx": {**pins["nginx"], "platform_digest": "x"}}, "LOCKP_UPSTREAM_DIGEST"),
        ({**pins, "nginx": {"ref": pins["nginx"]["ref"]}}, "LOCKP_UPSTREAM_SHAPE"),
    ]:
        kw["upstream_raw"] = json.dumps(bad).encode()
        with pytest.raises(p.ProducerError) as err:
            p.build(**kw)
        assert err.value.code == code


def test_rendered_compose_must_match_and_have_no_build():
    kw = inputs()
    lock = json.loads(p.build(**kw))
    rendered = {"services": {s: {"image": lock["images"][i]["ref"]} for s, i in lock["services"].items()}}
    assert p.build(**kw, rendered_raw=json.dumps(rendered).encode())
    rendered["services"]["portal"]["build"] = "."
    with pytest.raises(p.ProducerError):
        p.build(**kw, rendered_raw=json.dumps(rendered).encode())


def test_cli_writes_once_with_private_mode(tmp_path, capsys):
    kw = inputs()
    cand = tmp_path / "cand"
    cand.mkdir()
    for n, raw in kw["candidates"].items():
        (cand / f"{n}.json").write_bytes(raw)
    (tmp_path / "up.json").write_bytes(kw["upstream_raw"])
    (tmp_path / "compose.yaml").write_bytes(COMPOSE)
    out = tmp_path / "release-lock.json"
    argv = ["--version", "1.0.0", "--source-sha", SRC, "--compose", str(tmp_path / "compose.yaml"),
            "--candidates", str(cand), "--upstream", str(tmp_path / "up.json"), "--r3-run-id", str(RUN),
            "--baseline-sha256", BASELINE, "--output", str(out)] + [x for pr in ALL for x in ("--profile", pr)]
    assert p.main(argv) == 0
    assert out.stat().st_mode & 0o777 == 0o600
    assert c.verify_lock_bytes(out.read_bytes(), compose=COMPOSE)["schema_version"] == 2
    assert p.main(argv) == 1  # never overwrites
    assert "LOCKP_OUTPUT" in capsys.readouterr().err
    # the shared consumer CLI accepts the produced bytes
    assert "schema 2" in _lock_cli(tmp_path, out, lock=out.read_bytes(), capsys=capsys)


def _lock_cli(tmp_path, out, lock, capsys):
    lk = json.loads(lock)
    rendered = tmp_path / "rendered.json"
    rendered.write_text(json.dumps({"services": {s: {"image": lk["images"][i]["ref"]}
                                                 for s, i in lk["services"].items()}}))
    assert c.main(["lock", str(out), "--compose", str(tmp_path / "compose.yaml"),
                   "--rendered", str(rendered), "--source-sha", SRC]) == 0
    return capsys.readouterr().out


def test_cli_rejects_missing_evidence_without_output(tmp_path, capsys):
    out = tmp_path / "l.json"
    (tmp_path / "c.yaml").write_bytes(COMPOSE)
    (tmp_path / "u.json").write_text("{}")
    (tmp_path / "cand").mkdir()
    assert p.main(["--version", "1.0.0", "--source-sha", SRC, "--compose", str(tmp_path / "c.yaml"),
                   "--candidates", str(tmp_path / "cand"), "--upstream", str(tmp_path / "u.json"),
                   "--r3-run-id", "1", "--baseline-sha256", BASELINE, "--output", str(out)]) == 1
    assert not out.exists()
    assert "LOCKP_EVIDENCE_MISSING" in capsys.readouterr().err
