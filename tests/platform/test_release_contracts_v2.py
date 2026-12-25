"""FR-01 contract tests: schema/validator drift, positive and negative cases."""
import copy
import json
import os
from pathlib import Path
import pytest
from scripts import release_contracts_v2 as c
from scripts.release_contracts_v2 import ContractError
from scripts.release_lock import ReleaseLockError, validate_lock
from tests.platform.fr01_fixtures import (
    SRC, h, lock_bytes, make_baseline, make_init, make_lock_v2, make_receipt, baseline_digest, receipt_bytes,
)
from tests.platform.test_release_lock import COMPOSE, make_lock, render

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/fr01"


def schema(name):
    return json.loads((ROOT / "docs" / name).read_text())


def fails(code, fn, *args, **kwargs):
    with pytest.raises(ContractError) as info:
        fn(*args, **kwargs)
    assert info.value.code == code, info.value
    assert info.value.code in c.ERROR_CODES


# ---------------------------------------------------------------- schema drift
def test_schemas_match_validator_key_sets():
    assert set(schema("release-lock-v2.schema.json")["required"]) == c.LOCK_V2_KEYS
    assert set(schema("operational-baseline-v1.schema.json")["required"]) == c.BASELINE_KEYS
    assert set(schema("rollback-receipt-v2.schema.json")["required"]) == c.RECEIPT_KEYS
    assert set(schema("first-release-initialization-v1.schema.json")["required"]) == c.INIT_KEYS
    targets = schema("release-lock-v2.schema.json")["properties"]["rollback"]["oneOf"]
    assert {t["properties"]["target_type"]["const"]: set(t["required"]) for t in targets} == c.TARGET_KEYS
    assert tuple(schema("rollback-receipt-v2.schema.json")["properties"]["disposition"]["enum"]) == c.DISPOSITIONS


def test_v2_schema_keeps_v1_identity_requirements():
    v1, v2 = schema("release-lock-v1.schema.json"), schema("release-lock-v2.schema.json")
    for key in v1["properties"]:
        if key not in ("schema_version", "rollback"):
            assert v1["properties"][key] == v2["properties"][key]
    assert v2["properties"]["schema_version"] == {"const": 2}


def test_fixture_files_validate_and_match_builders():
    lock_raw = (FIXTURES / "release-lock-v2-initial.json").read_bytes()
    lock = c.verify_lock_bytes(lock_raw)
    assert lock == make_lock_v2()
    baseline = json.loads((FIXTURES / "operational-baseline-v1.json").read_text())
    assert baseline == make_baseline()
    c.validate_baseline(baseline)
    receipt = c.parse_document((FIXTURES / "rollback-receipt-v2.json").read_bytes(), max_bytes=c.MAX_RECEIPT_BYTES)
    c.validate_receipt(receipt, lock_raw=lock_raw, lock=lock, baseline_sha256=baseline_digest(baseline))
    receipt_raw = (FIXTURES / "rollback-receipt-v2.json").read_bytes()
    c.validate_initialization(json.loads((FIXTURES / "first-release-initialization-v1.json").read_text()),
                              now="2026-12-21T13:00:00Z", baseline_sha256=baseline_digest(), source_sha=SRC,
                              lock_raw=lock_raw, receipt_raw=receipt_raw)


try:
    import jsonschema
except ImportError:  # optional locally; mandatory in CI (see test_json_schema_cross_check_is_not_silently_skipped)
    jsonschema = None

JSONSCHEMA_REQUIRED = os.environ.get("CI") == "true" or os.environ.get("FOXDEN_REQUIRE_JSONSCHEMA") == "1"


def test_json_schema_cross_check_is_not_silently_skipped():
    """In CI the schema/validator agreement test must run, never skip for a missing optional package."""
    if jsonschema is None and not JSONSCHEMA_REQUIRED:
        pytest.skip("jsonschema not installed (not required here; CI and FOXDEN_REQUIRE_JSONSCHEMA=1 require it)")
    assert jsonschema is not None, "jsonschema is required in CI so the release schemas are cross-checked"


@pytest.mark.skipif(jsonschema is None and not JSONSCHEMA_REQUIRED, reason="jsonschema not installed")
def test_json_schema_agrees_with_validator():
    assert jsonschema is not None, "jsonschema is required in CI"
    raw = make_lock_v2()
    jsonschema.validate(raw, schema("release-lock-v2.schema.json"))
    jsonschema.validate(make_baseline(), schema("operational-baseline-v1.schema.json"))
    jsonschema.validate(make_init(), schema("first-release-initialization-v1.schema.json"))
    lb = lock_bytes(raw)
    jsonschema.validate(make_receipt(lb, raw), schema("rollback-receipt-v2.schema.json"))
    bad = make_lock_v2()
    bad["rollback"]["extra"] = 1
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, schema("release-lock-v2.schema.json"))
    auth_100 = make_lock_v2(rollback={"target_type": "authenticated-release", "version": "0.9.1", "lock_sha256": h("x")})
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(auth_100, schema("release-lock-v2.schema.json"))


# ------------------------------------------------------------------ lock v2
def test_lock_v2_initial_and_authenticated_valid():
    c.validate_lock_v2(make_lock_v2(), compose=COMPOSE, rendered=render(make_lock_v2()), expected_source=SRC)
    c.validate_lock_v2(make_lock_v2("1.0.1"), compose=COMPOSE, expected_source=SRC)


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(source_sha="f" * 40),
    lambda d: d.update(platform="linux/arm64"),
    lambda d: d["images"]["music"].update(ref="ghcr.io/itsfoxxin/fox-den-media-music:latest"),
    lambda d: d["images"]["portal"].update(source_sha="f" * 40),
    lambda d: d["publisher"].update(source_sha="f" * 40),
    lambda d: d["services"].update({"rogue": "portal"}),
    lambda d: d.update(secrets={"T": "x"}),
])
def test_lock_v2_retains_root_identity_rules(mutation):
    data = make_lock_v2()
    mutation(data)
    with pytest.raises(ReleaseLockError):
        c.validate_lock_v2(data, compose=COMPOSE, expected_source=SRC)


@pytest.mark.parametrize("version,rollback,code", [
    ("1.0.0", {"target_type": "authenticated-release", "version": "0.9.1", "lock_sha256": "d" * 64}, "FR01_ROLLBACK_TARGET"),
    ("1.0.1", {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "d" * 64}, "FR01_ROLLBACK_TARGET"),
    ("1.0.0", {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "D" * 64}, "FR01_FIELD_INVALID"),
    ("1.0.0", {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "d" * 63}, "FR01_FIELD_INVALID"),
    ("1.0.0", {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "d" * 64, "version": "0.9.0"}, "FR01_SCHEMA_SHAPE"),
    ("1.0.0", {"target_type": "initial-operational-baseline"}, "FR01_SCHEMA_SHAPE"),
    ("1.0.0", {"version": "0.9.0", "lock_sha256": "d" * 64}, "FR01_ROLLBACK_TARGET"),
    ("1.0.0", {"target_type": "something-else"}, "FR01_ROLLBACK_TARGET"),
    ("1.0.1", {"target_type": "authenticated-release", "version": "1.0.1", "lock_sha256": "d" * 64}, "FR01_ROLLBACK_ORDER"),
    ("1.0.1", {"target_type": "authenticated-release", "version": "1.0.2", "lock_sha256": "d" * 64}, "FR01_ROLLBACK_ORDER"),
    ("1.0.1", {"target_type": "authenticated-release", "version": "1.0", "lock_sha256": "d" * 64}, "FR01_FIELD_INVALID"),
    ("1.0.1", {"target_type": "authenticated-release", "version": "1.0.0", "lock_sha256": "g" * 64}, "FR01_FIELD_INVALID"),
])
def test_lock_v2_rollback_target_negatives(version, rollback, code):
    data = make_lock_v2(version, rollback=rollback)
    fails(code, c.validate_lock_v2, data)


def test_v2_rejects_v1_rollback_shape_and_v1_rejects_v2():
    data = make_lock_v2()
    data["rollback"] = {"version": "0.9.1", "lock_sha256": "d" * 64}
    fails("FR01_ROLLBACK_TARGET", c.validate_lock_v2, data)
    v2_as_v1 = make_lock_v2(); v2_as_v1["schema_version"] = 1
    with pytest.raises(ReleaseLockError):
        validate_lock(v2_as_v1)


def v1_historical():
    lock = make_lock(); lock["version"] = "1.0.1"; lock["rollback"] = {"version": "1.0.0", "lock_sha256": "d" * 64}
    return lock


def test_v1_lock_for_1_0_0_is_rejected_by_dispatcher_only():
    v1 = make_lock()  # version 1.0.0 with a fabricated predecessor: the downgrade
    fails("FR01_ROLLBACK_TARGET", c.verify_lock_bytes, lock_bytes(v1))
    validate_lock(v1, compose=COMPOSE, expected_source=SRC)  # the historical verifier itself is unchanged


def test_historical_v1_unchanged_and_no_fallback():
    v1 = v1_historical()
    raw = lock_bytes(v1)
    assert c.verify_lock_bytes(raw, compose=COMPOSE, expected_source=SRC) == v1
    validate_lock(v1, compose=COMPOSE, expected_source=SRC)  # original verifier still accepts it
    bad_v1 = copy.deepcopy(v1); bad_v1["platform"] = "linux/arm64"
    fails("FR01_V1_COMPAT", c.verify_lock_bytes, lock_bytes(bad_v1))
    # An invalid v2 lock, even if it would be a valid v1 once relabelled, never falls back.
    bad_v2 = make_lock_v2(rollback={"target_type": "authenticated-release", "version": "0.9.1", "lock_sha256": "d" * 64})
    fails("FR01_ROLLBACK_TARGET", c.verify_lock_bytes, lock_bytes(bad_v2))
    relabelled = v1_historical(); relabelled["schema_version"] = 2
    fails("FR01_ROLLBACK_TARGET", c.verify_lock_bytes, lock_bytes(relabelled))
    for version in (0, 3, "2", True, None, 1.5):
        data = v1_historical(); data["schema_version"] = version
        with pytest.raises(ContractError):
            c.verify_lock_bytes(json.dumps(data).encode())


# ------------------------------------------------------------- bounded parsing
@pytest.mark.parametrize("raw,code", [
    (b'{"a":1,"a":2}', "FR01_DUPLICATE_KEY"),
    (b'{"a":{"b":1,"b":1}}', "FR01_DUPLICATE_KEY"),
    (b'{"a":NaN}', "FR01_NON_FINITE_NUMBER"),
    (b'{"a":Infinity}', "FR01_NON_FINITE_NUMBER"),
    (b'{"a":1.0}', "FR01_FLOAT_NOT_ALLOWED"),
    (b'{"a":1e3}', "FR01_FLOAT_NOT_ALLOWED"),
    (b'\xef\xbb\xbf{"a":1}', "FR01_INPUT_ENCODING"),
    (b'{"a":"\xff"}', "FR01_INPUT_ENCODING"),
    (b'{"a":', "FR01_INPUT_SYNTAX"),
    (b'[1]', "FR01_SCHEMA_SHAPE"),
    (b'"x"', "FR01_SCHEMA_SHAPE"),
    (b'{"a":' + b'[' * 50 + b']' * 50 + b'}', "FR01_LIMIT_EXCEEDED"),
    (b'{"a":[' + b'1,' * 600 + b'1]}', "FR01_LIMIT_EXCEEDED"),
    (b'{"a":"' + b'x' * 2000 + b'"}', "FR01_LIMIT_EXCEEDED"),
    (b'{"a":9007199254740993}', "FR01_LIMIT_EXCEEDED"),
    (b'{"a":1}' + b' ' * 100, "FR01_INPUT_TOO_LARGE"),
])
def test_parser_rejects_hostile_input(raw, code):
    fails(code, c.parse_document, raw, max_bytes=64)  if code == "FR01_INPUT_TOO_LARGE" else \
        fails(code, c.parse_document, raw, max_bytes=c.MAX_LOCK_BYTES)


def test_parser_deep_recursion_is_rejected_not_crashed():
    with pytest.raises(ContractError):
        c.parse_document(b'{"a":' + b'[' * 100000 + b']' * 100000 + b'}', max_bytes=1 << 20)


def test_canonical_bytes_are_stable_and_lock_bytes_are_exact():
    a = {"b": 1, "a": ["é", {"z": 1, "y": 2}]}
    assert c.canonical_bytes(a) == '{"a":["é",{"y":2,"z":1}],"b":1}'.encode()
    assert c.canonical_bytes(a) == c.canonical_bytes(json.loads(json.dumps(a, indent=4)))
    lock = make_lock_v2()
    raw_a, raw_b = lock_bytes(lock), json.dumps(lock).encode()
    assert c.exact_bytes_digest(raw_a) != c.exact_bytes_digest(raw_b)  # whitespace changes the exact-byte identity


# ---------------------------------------------------------------- baseline
def test_baseline_valid_and_digest_changes_with_content():
    c.validate_baseline(make_baseline())
    other = make_baseline(); other["deployment"]["profiles"] = ["music"]
    assert c.baseline_digest(other) != c.baseline_digest(make_baseline())


def test_baseline_known_source_accepted():
    b = make_baseline(); b["source"] = {"state": "known", "source_sha": SRC, "provenance_commitment_sha256": h("prov")}
    c.validate_baseline(b)


@pytest.mark.parametrize("mutation,code", [
    (lambda b: b.update(release_version="1.0.1"), "FR01_ROLLBACK_TARGET"),
    (lambda b: b.update(repository="x/y"), "FR01_BINDING_MISMATCH"),
    (lambda b: b.update(extra=1), "FR01_SCHEMA_SHAPE"),
    (lambda b: b["deployment"].update(profiles=["music", "music"]), "FR01_FIELD_INVALID"),
    (lambda b: b["deployment"].update(profiles=["browser"]), "FR01_FIELD_INVALID"),
    (lambda b: b["deployment"].update(platform="linux/arm64"), "FR01_FIELD_INVALID"),
    (lambda b: b.update(source={"state": "known"}), "FR01_SCHEMA_SHAPE"),
    (lambda b: b.update(source={"state": "unknown", "source_sha": SRC}), "FR01_SCHEMA_SHAPE"),
    (lambda b: b["images"]["portal"].update(config_id="a" * 64), "FR01_FIELD_INVALID"),
    (lambda b: b["images"]["portal"].update(config_id="sha256:" + h("portal-manifest")), "FR01_DIGEST_CONFUSION"),
    (lambda b: b["images"]["portal"]["recovery"].update(manifest_ref="ghcr.io/itsfoxxin/fox-den-media-portal:latest"), "FR01_FIELD_INVALID"),
    (lambda b: b["images"]["jellyfin"]["recovery"].update(load_verified=False), "FR01_EVIDENCE_INCOMPLETE"),
    (lambda b: b["images"]["jellyfin"]["recovery"].update(method="nope"), "FR01_SCHEMA_SHAPE"),
    (lambda b: b["images"].update(rogue=b["images"]["portal"]), "FR01_FIELD_INVALID"),
    (lambda b: b.update(images={}), "FR01_SCHEMA_SHAPE"),
    (lambda b: b.update(datasets=[]), "FR01_EVIDENCE_INCOMPLETE"),
    (lambda b: b["datasets"].reverse(), "FR01_FIELD_INVALID"),
    (lambda b: b["datasets"][0].update(protection="hope"), "FR01_FIELD_INVALID"),
    (lambda b: b["evidence"].pop("b05_isolation"), "FR01_SCHEMA_SHAPE"),
    (lambda b: b["evidence"]["effective_access"].update(status="pending"), "FR01_EVIDENCE_INCOMPLETE"),
    (lambda b: b["evidence"]["effective_access"].update(commitment_sha256=h("b04_metadata")), "FR01_EVIDENCE_INCOMPLETE"),
    (lambda b: b["independent_review"].update(reviewer="itsfoxxin"), "FR01_EVIDENCE_INCOMPLETE"),
    (lambda b: b["independent_review"].update(reviewed_at="2026-12-21T00:00:00Z"), "FR01_EVIDENCE_INCOMPLETE"),
    (lambda b: b.pop("owner_acceptance"), "FR01_SCHEMA_SHAPE"),
    (lambda b: b["owner_acceptance"].update(accepted_at="yesterday"), "FR01_FIELD_INVALID"),
])
def test_baseline_negatives(mutation, code):
    b = make_baseline(); mutation(b)
    fails(code, c.validate_baseline, b)


# ------------------------------------------------------------------ receipt
def receipt_pair(version="1.0.0"):
    lock = make_lock_v2(version); raw = lock_bytes(lock)
    return lock, raw, make_receipt(raw, lock)


def test_receipt_binds_lock_bytes_and_baseline_first_release():
    lock, raw, rc = receipt_pair()
    c.validate_receipt(rc, lock_raw=raw, lock=lock, baseline_sha256=baseline_digest())


def test_receipt_subsequent_release():
    lock, raw, rc = receipt_pair("1.0.1")
    assert rc["baseline_manifest_sha256"] is None
    c.validate_receipt(rc, lock_raw=raw, lock=lock)


@pytest.mark.parametrize("mutation,code", [
    (lambda r: r.update(disposition="maybe"), "FR01_DISPOSITION_INVALID"),
    (lambda r: r.update(lock_sha256="e" * 64), "FR01_BINDING_MISMATCH"),
    (lambda r: r.update(baseline_manifest_sha256="e" * 64), "FR01_BINDING_MISMATCH"),
    (lambda r: r.update(baseline_manifest_sha256=None), "FR01_BINDING_MISMATCH"),
    (lambda r: r.update(source_sha="b" * 40), "FR01_BINDING_MISMATCH"),
    (lambda r: r.update(repository="other/repo"), "FR01_BINDING_MISMATCH"),
    (lambda r: r.update(schema_version="foxden.rollback-receipt.v1"), "FR01_SCHEMA_UNKNOWN"),
    (lambda r: r["authenticated_by"].update(workflow=".github/workflows/evil.yml"), "FR01_FIELD_INVALID"),
    (lambda r: r["authenticated_by"].update(run_attempt=0), "FR01_FIELD_INVALID"),
    (lambda r: r["authenticated_by"].update(run_id=True), "FR01_FIELD_INVALID"),
    (lambda r: r["authenticated_by"].pop("run_id"), "FR01_SCHEMA_SHAPE"),
    (lambda r: r["authenticated_by"].update(attestation_subject_sha256="a" * 64), "FR01_SCHEMA_SHAPE"),
    (lambda r: r.update(extra="x"), "FR01_SCHEMA_SHAPE"),
])
def test_receipt_negatives(mutation, code):
    lock, raw, rc = receipt_pair(); mutation(rc)
    fails(code, c.validate_receipt, rc, lock_raw=raw, lock=lock, baseline_sha256=baseline_digest())


def test_receipt_rejects_lock_reserialized_or_different_baseline():
    lock, raw, rc = receipt_pair()
    fails("FR01_BINDING_MISMATCH", c.validate_receipt, rc, lock_raw=json.dumps(lock).encode())
    fails("FR01_BINDING_MISMATCH", c.validate_receipt, rc, baseline_sha256="0" * 64)
    other = copy.deepcopy(lock); other["rollback"]["baseline_manifest_sha256"] = "0" * 64
    fails("FR01_BINDING_MISMATCH", c.validate_receipt, rc, lock=other)


def test_receipt_authenticated_predecessor_requires_predecessor_binding():
    lock, raw, rc = receipt_pair("1.0.1")
    rc["rollback_target"]["lock_sha256"] = "0" * 64
    fails("FR01_BINDING_MISMATCH", c.validate_receipt, rc, lock=lock)
    rc2 = make_receipt(raw, lock); rc2["baseline_manifest_sha256"] = "a" * 64
    fails("FR01_BINDING_MISMATCH", c.validate_receipt, rc2)


# ------------------------------------------------- initialization authorization
NOW = "2026-12-21T13:00:00Z"


def init_ctx():
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt = make_receipt(lock_raw, lock); receipt_raw = receipt_bytes(receipt)
    return lock, lock_raw, receipt, receipt_raw, make_init(lock_raw, receipt_raw)


def check_init(init, lock_raw, receipt_raw):
    c.validate_initialization(init, now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC,
                              lock_raw=lock_raw, receipt_raw=receipt_raw)


def test_initialization_valid_and_bound_after_receipt():
    _, lock_raw, _, receipt_raw, init = init_ctx()
    check_init(init, lock_raw, receipt_raw)
    assert init["purpose"] == "first-release-initialization"


@pytest.mark.parametrize("mutation,code", [
    (lambda i: i.update(version="1.0.1"), "FR01_APPROVAL_INVALID"),
    (lambda i: i.update(purpose="release-publication"), "FR01_APPROVAL_INVALID"),
    (lambda i: i.pop("purpose"), "FR01_SCHEMA_SHAPE"),
    (lambda i: i.pop("lock_sha256"), "FR01_SCHEMA_SHAPE"),
    (lambda i: i.pop("receipt_sha256"), "FR01_SCHEMA_SHAPE"),
    (lambda i: i.pop("owner"), "FR01_SCHEMA_SHAPE"),
    (lambda i: i.pop("approval_identity"), "FR01_SCHEMA_SHAPE"),
    (lambda i: i["owner"].pop("identity_commitment_sha256"), "FR01_SCHEMA_SHAPE"),
    (lambda i: i["eligibility"].update(no_authenticated_release_exists=False), "FR01_APPROVAL_INVALID"),
    (lambda i: i.update(expires_at=i["issued_at"]), "FR01_APPROVAL_INVALID"),
    (lambda i: i.update(expires_at="2026-12-23T12:00:00Z"), "FR01_APPROVAL_INVALID"),
    (lambda i: i.update(single_use_nonce="short"), "FR01_FIELD_INVALID"),
    (lambda i: i.update(approved_source_sha="b" * 40), "FR01_BINDING_MISMATCH"),
    (lambda i: i.update(baseline_manifest_sha256="b" * 64), "FR01_BINDING_MISMATCH"),
    (lambda i: i.update(lock_sha256="b" * 64), "FR01_BINDING_MISMATCH"),
    (lambda i: i.update(receipt_sha256="b" * 64), "FR01_BINDING_MISMATCH"),
    (lambda i: i.update(receipt_sha256=i["lock_sha256"]), "FR01_DIGEST_CONFUSION"),
    (lambda i: i.update(extra="x"), "FR01_SCHEMA_SHAPE"),
])
def test_initialization_negatives(mutation, code):
    _, lock_raw, _, receipt_raw, init = init_ctx(); mutation(init)
    fails(code, c.validate_initialization, init, now=NOW, baseline_sha256=baseline_digest(),
          source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)


def test_initialization_rejects_reserialized_lock_or_receipt_and_stale_time():
    lock, lock_raw, receipt, receipt_raw, init = init_ctx()
    base = dict(now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, **{**base, "lock_raw": json.dumps(lock).encode()})
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, **{**base, "receipt_raw": json.dumps(receipt).encode()})
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, **{**base, "now": "2026-12-23T00:00:00Z"})
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, **{**base, "now": "2026-12-20T00:00:00Z"})
    fails("FR01_FIELD_INVALID", c.validate_initialization, init, **{**base, "now": "2026-02-30T00:00:00Z"})


def test_initialization_api_is_fail_closed_on_missing_bindings():
    _, lock_raw, _, receipt_raw, init = init_ctx()
    with pytest.raises(TypeError):  # every binding input is a required keyword
        c.validate_initialization(init)
    with pytest.raises(TypeError):
        c.validate_initialization(init, now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC)
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now=None, baseline_sha256=baseline_digest(),
          source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)


def _signed(lock, mutate_receipt=None, mutate_init=None):
    lock_raw = lock_bytes(lock)
    receipt = make_receipt(lock_raw, lock)
    if mutate_receipt:
        mutate_receipt(receipt)
    receipt_raw = receipt_bytes(receipt)
    init = make_init(lock_raw, receipt_raw)
    if mutate_init:
        mutate_init(init)
    return init, lock_raw, receipt_raw


def test_c1_receipt_baseline_must_match_the_locks_own_rollback_target():
    lock = make_lock_v2()
    # Receipt (self-consistently) attests baseline Y while the lock's rollback names baseline X.
    def other_baseline(r):
        r["rollback_target"] = {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "7" * 64}
        r["baseline_manifest_sha256"] = "7" * 64
    init, lock_raw, receipt_raw = _signed(lock, other_baseline)
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, now=NOW, baseline_sha256=baseline_digest(),
          source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)


def test_c1_lock_must_be_v2_initial_target_for_same_version_source_baseline():
    now = dict(now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC)
    auth = make_lock_v2("1.0.1")  # authenticated-release lock cannot be initialized
    init, lock_raw, receipt_raw = _signed(auth)
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, lock_raw=lock_raw, receipt_raw=receipt_raw, **now)
    other = make_lock_v2(); other["source_sha"] = "b" * 40
    for p in other["images"].values():
        if p["source_sha"]: p["source_sha"] = "b" * 40
    other["publisher"]["source_sha"] = "b" * 40
    init, lock_raw, receipt_raw = _signed(other)
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, lock_raw=lock_raw, receipt_raw=receipt_raw,
          **now)
    v1 = make_lock()  # schema-1 lock is never accepted as the initialization lock
    init, lock_raw, receipt_raw = _signed(v1)
    with pytest.raises(ContractError):
        c.validate_initialization(init, lock_raw=lock_raw, receipt_raw=receipt_raw, **now)


@pytest.mark.parametrize("login", ["someone-else", "ItsFoxxin2", "itsfoxxi"])
def test_c2_owner_is_pinned_to_repository_owner(login):
    _, lock_raw, _, receipt_raw, init = init_ctx(); init["owner"]["login"] = login
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now=NOW, baseline_sha256=baseline_digest(),
          source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)
    b = make_baseline(); b["owner_acceptance"]["owner"] = login
    fails("FR01_APPROVAL_INVALID", c.validate_baseline, b)


def test_c2_owner_pin_is_case_insensitive():
    _, lock_raw, _, receipt_raw, init = init_ctx(); init["owner"]["login"] = "itsfoxxin"
    c.validate_initialization(init, now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC,
                              lock_raw=lock_raw, receipt_raw=receipt_raw)


def test_c3_malformed_input_never_escapes_as_bare_exception():
    bad_values = [None, True, 0, [], {}, [1, "a"], [[]], {"a": []}, "x", 2 ** 70, ["a", None]]
    lock_doc, baseline = make_lock_v2(), make_baseline()
    lock_raw = lock_bytes(lock_doc)
    receipt = make_receipt(lock_raw, lock_doc)
    receipt_raw = receipt_bytes(receipt)
    init = make_init(lock_raw, receipt_raw)

    def paths(value, prefix=()):
        yield prefix
        if isinstance(value, dict):
            for key, item in value.items():
                yield from paths(item, prefix + (key,))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                yield from paths(item, prefix + (index,))

    def run(kind, doc):
        if kind == "lock": c.validate_lock_v2(doc)
        elif kind == "baseline": c.validate_baseline(doc)
        elif kind == "receipt": c.validate_receipt(doc, lock=lock_doc, lock_raw=lock_raw)
        else:
            c.validate_initialization(doc, now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC,
                                      lock_raw=lock_raw, receipt_raw=receipt_raw)

    for kind, doc in (("lock", lock_doc), ("baseline", baseline), ("receipt", receipt), ("init", init)):
        for path in paths(doc):
            if not path:
                continue
            for bad in bad_values:
                mutated = copy.deepcopy(doc); node = mutated
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = bad
                try:
                    run(kind, mutated)
                except ContractError as exc:
                    assert exc.code in c.ERROR_CODES
                    assert "Traceback" not in str(exc)
                except ReleaseLockError:
                    pass  # v1-reused invariants raise the base class; still sanitized
                # any other exception type fails the test


@pytest.mark.parametrize("stamp", ["2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z", "9999-99-99T99:99:99Z",
                                   "2026-12-20T25:00:00Z"])
def test_c3_impossible_dates_rejected_without_echo(stamp):
    b = make_baseline(); b["independent_review"]["reviewed_at"] = stamp
    with pytest.raises(ContractError) as info:
        c.validate_baseline(b)
    assert info.value.code == "FR01_FIELD_INVALID" and stamp not in str(info.value)


@pytest.mark.parametrize("disposition", ["rejected", "suspended"])
def test_initialization_requires_accepted_receipt(disposition):
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt = make_receipt(lock_raw, lock); receipt["disposition"] = disposition
    receipt_raw = receipt_bytes(receipt)
    fails("FR01_DISPOSITION_INVALID", c.validate_initialization, make_init(lock_raw, receipt_raw),
          now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)


def test_initialization_receipt_must_bind_same_lock_and_baseline():
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    other = make_lock_v2(); other["compose_sha256"] = "9" * 64; other_raw = lock_bytes(other)
    receipt_raw = receipt_bytes(make_receipt(other_raw, other))
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, make_init(lock_raw, receipt_raw),
          now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)
    wrong_baseline = make_lock_v2(rollback={"target_type": "initial-operational-baseline",
                                            "baseline_manifest_sha256": "8" * 64})
    wb_raw = lock_bytes(wrong_baseline); rb_raw = receipt_bytes(make_receipt(wb_raw, wrong_baseline))
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, make_init(wb_raw, rb_raw),
          now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=wb_raw, receipt_raw=rb_raw)


def test_error_codes_are_documented():
    text = (ROOT / "docs/release-rollback-contracts-v2.md").read_text()
    for code in c.ERROR_CODES:
        assert code in text, code
    for disposition in c.DISPOSITIONS:
        assert f"`{disposition}`" in text


def test_no_document_embeds_its_own_exact_byte_digest():
    """Acyclic commitments: a document cannot contain the digest of its own bytes."""
    lock, lock_raw, receipt, receipt_raw, init = init_ctx()
    baseline = make_baseline()
    for raw, doc in ((lock_raw, lock), (receipt_raw, receipt),
                     (json.dumps(init, indent=2, sort_keys=True).encode(), init),
                     (c.canonical_bytes(baseline), baseline)):
        assert c.exact_bytes_digest(raw) not in json.dumps(doc)
    assert "attestation_subject_sha256" not in receipt["authenticated_by"]
    with pytest.raises(ContractError):  # a self-referential field is rejected as unexpected
        c.validate_receipt({**receipt, "authenticated_by": {**receipt["authenticated_by"],
                            "attestation_subject_sha256": "a" * 64}})


# ------------------------------------------------------------------ Part B evidence
# Characterization of the EXISTING `owner_decision` (scripts/r4_release_ready.py). These pin what
# it proves today so that docs/release-rollback-v2-consumer-plan.md stays honest. The "gap" tests
# assert CURRENT behaviour; a consumer PR that hardens owner_decision must flip them deliberately.
from scripts.r4_release_ready import owner_decision  # noqa: E402

TOKEN_PREFIX = "FOX_DEN_FIRST_RELEASE_INIT_CONFIRMED"


def _token(src=SRC, baseline="b" * 64, lock="c" * 64, receipt="d" * 64):
    return f"{TOKEN_PREFIX} 1.0.0 {src} {baseline} {lock} {receipt}"


def _comment(body, ident=1, login="ItsFoxxin", assoc="OWNER", created="2026-12-21T12:00:00Z", updated=None):
    return {"id": ident, "user": {"login": login}, "author_association": assoc, "body": body,
            "created_at": created, "updated_at": updated or created}


ISSUE = {"number": 7, "state": "open", "pull_request": None}


def test_owner_decision_proves_owner_purpose_and_exact_binding():
    token = _token()
    assert owner_decision(ISSUE, [_comment(token)], 7, token)["approved_by"] == "ItsFoxxin"
    for wrong in (_comment(token, login="someone-else"), _comment(token, assoc="CONTRIBUTOR")):
        with pytest.raises(Exception):
            owner_decision(ISSUE, [wrong], 7, token)
    # purpose, source, baseline, lock and receipt are all inside the exact-match body
    for changed in (_token().replace(TOKEN_PREFIX, "FOX_DEN_SOURCE_PROMOTION_CONFIRMED"),
                    _token(src="e" * 40), _token(baseline="e" * 64), _token(lock="e" * 64), _token(receipt="e" * 64)):
        with pytest.raises(Exception):
            owner_decision(ISSUE, [_comment(changed)], 7, token)
    with pytest.raises(Exception):  # closed issue / pull request are refused
        owner_decision({**ISSUE, "state": "closed"}, [_comment(token)], 7, token)
    with pytest.raises(Exception):
        owner_decision({**ISSUE, "pull_request": {}}, [_comment(token)], 7, token)


def test_owner_decision_known_gaps_stale_edited_replayed_unordered():
    token = _token()
    ancient = _comment(token, created="2020-01-01T00:00:00Z")
    edited = _comment(token, created="2026-12-21T12:00:00Z", updated="2026-12-22T12:00:00Z")
    for comment in (ancient, edited):  # GAP: no expiry, no 24h cap, no edit detection
        assert owner_decision(ISSUE, [comment], 7, token)["decision"] == "approved"
    # GAP: no run/attempt or context binding: the same comment is accepted again in any later run
    first = owner_decision(ISSUE, [_comment(token)], 7, token)
    assert owner_decision(ISSUE, [_comment(token)], 7, token) == first
    # GAP: approval time is returned but never ordered against receipt/acceptance completion
    assert first["approved_at"] == "2026-12-21T12:00:00Z"
    assert "approved_at" not in token


def test_f03_directives_are_inert_for_owner_decision_and_initialization_token_is_inert_for_f03():
    from scripts.release_publication import DIRECTIVE_MARKER
    assert DIRECTIVE_MARKER not in _token()  # F-03 ignores comments without its marker
    f03 = "APPROVE_FOXDEN_RELEASE_V2 v1.0.0 run=1.1 intent=sha256:" + "a" * 64
    with pytest.raises(Exception):
        owner_decision(ISSUE, [_comment(f03)], 7, _token())  # exact-match only: no cross-context reuse


def test_expiry_boundaries_and_24h_cap():
    _, lock_raw, _, receipt_raw, init = init_ctx()
    args = dict(baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)
    c.validate_initialization(init, now=init["issued_at"], **args)            # inclusive start
    c.validate_initialization(init, now="2026-12-22T11:59:59Z", **args)       # last valid second
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now=init["expires_at"], **args)  # exclusive end
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now="2026-12-21T11:59:59Z", **args)
    exactly = {**init, "expires_at": "2026-12-22T12:00:00Z"}                    # exactly 24h
    c.validate_initialization(exactly, now=NOW, **args)
    over = {**init, "expires_at": "2026-12-22T12:00:01Z"}                       # 24h + 1s
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, over, now=NOW, **args)


def test_authorization_is_not_transferable_between_artifact_sets():
    """Substitution / cross-context: one valid authorization never validates another lock or receipt."""
    lock_a = make_lock_v2(); raw_a = lock_bytes(lock_a)
    rec_a = receipt_bytes(make_receipt(raw_a, lock_a))
    init_a = make_init(raw_a, rec_a)
    lock_b = make_lock_v2(); lock_b["compose_sha256"] = "7" * 64; raw_b = lock_bytes(lock_b)
    rec_b = receipt_bytes(make_receipt(raw_b, lock_b))
    args = dict(now=NOW, baseline_sha256=baseline_digest(), source_sha=SRC)
    c.validate_initialization(init_a, lock_raw=raw_a, receipt_raw=rec_a, **args)
    for lock_raw, receipt_raw in ((raw_b, rec_b), (raw_a, rec_b), (raw_b, rec_a)):
        fails("FR01_BINDING_MISMATCH", c.validate_initialization, init_a, lock_raw=lock_raw,
              receipt_raw=receipt_raw, **args)
    # Same artifacts, different nonce/approval identity: both validate structurally (replay is a
    # consumption-store concern owned by FR-06; the document supplies the single-use key).
    other = {**init_a, "single_use_nonce": h("other"), "approval_identity": "init-approval-0002"}
    c.validate_initialization(other, lock_raw=raw_a, receipt_raw=rec_a, **args)
    assert other["single_use_nonce"] != init_a["single_use_nonce"]


@pytest.mark.parametrize("issued", ["2026-12-21T09:00:00Z", "2026-12-21T08:59:59Z"])
def test_authorization_must_follow_the_accepted_receipt(issued):
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt = make_receipt(lock_raw, lock); receipt["issued_at"] = "2026-12-21T09:00:00Z"
    receipt_raw = receipt_bytes(receipt)
    init = make_init(lock_raw, receipt_raw); init["issued_at"] = issued
    init["expires_at"] = "2026-12-22T08:00:00Z"
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now="2026-12-21T10:00:00Z",
          baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)


# -------------------------------------------------- review M1 (leap seconds), M2 (rendered parser)
LEAP = ["2026-12-31T23:59:60Z", "2026-12-31T23:59:61Z"]


@pytest.mark.parametrize("stamp", LEAP)
def test_m1_leap_seconds_rejected_in_every_timestamp_field(stamp):
    b = make_baseline(); b["independent_review"]["reviewed_at"] = stamp
    fails("FR01_FIELD_INVALID", c.validate_baseline, b)
    b = make_baseline(); b["owner_acceptance"]["accepted_at"] = stamp
    fails("FR01_FIELD_INVALID", c.validate_baseline, b)
    lock, lock_raw, receipt, receipt_raw, init = init_ctx()
    r = {**receipt, "issued_at": stamp}
    fails("FR01_FIELD_INVALID", c.validate_receipt, r)
    args = dict(baseline_sha256=baseline_digest(), source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)
    fails("FR01_FIELD_INVALID", c.validate_initialization, {**init, "issued_at": stamp}, now=NOW, **args)
    fails("FR01_FIELD_INVALID", c.validate_initialization, {**init, "expires_at": stamp}, now=NOW, **args)
    fails("FR01_FIELD_INVALID", c.validate_initialization, init, now=stamp, **args)


def test_m1_schemas_exclude_leap_seconds():
    pattern = json.loads(json.dumps(schema("rollback-receipt-v2.schema.json")))["properties"]["issued_at"]["pattern"]
    import re
    assert re.fullmatch(pattern, "2026-12-21T09:00:59Z") and not re.fullmatch(pattern, "2026-12-21T09:00:60Z")
    for name in ("operational-baseline-v1.schema.json", "first-release-initialization-v1.schema.json"):
        assert "[0-5][0-9]Z" in (ROOT / "docs" / name).read_text()
        assert "[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" not in (ROOT / "docs" / name).read_text()


@pytest.mark.parametrize("raw,code", [
    (b'{"a":' + b'[' * 100000 + b']' * 100000 + b'}', "FR01_INPUT_SYNTAX"),
    (b'{"a":' + b'[' * 40 + b']' * 40 + b'}', "FR01_LIMIT_EXCEEDED"),
    (b'{"a":1,"a":2}', "FR01_DUPLICATE_KEY"),
    (b'{"a":NaN}', "FR01_NON_FINITE_NUMBER"),
    (b'{"a":"\xff"}', "FR01_INPUT_ENCODING"),
    (b'[1]', "FR01_SCHEMA_SHAPE"),
    (b'x' * (c.MAX_RENDERED_BYTES + 1), "FR01_INPUT_TOO_LARGE"),
])
def test_m2_rendered_parser_is_bounded_and_coded(raw, code):
    fails(code, c.parse_rendered, raw)
    assert c.parse_rendered(b'{"services":{"a":{"cpus":0.5}}}')["services"]["a"]["cpus"] == 0.5


def test_m2_cli_lock_rendered_deep_nesting_has_stable_code_and_no_traceback(tmp_path, capsys):
    from tests.platform.test_fr01_consumer_interfaces import _write
    p = _write(tmp_path)
    p["rendered"].write_bytes(b'{"services":' + b'[' * 50000 + b']' * 50000 + b'}')
    with pytest.raises(SystemExit) as info:
        c.main(["lock", str(p["lock"]), "--compose", str(p["compose"]), "--rendered", str(p["rendered"]),
                "--source-sha", SRC])
    assert info.value.code == 1
    err = capsys.readouterr().err
    assert "FR01_INPUT_SYNTAX" in err and "Traceback" not in err and "[[[" not in err
    p["rendered"].write_bytes(b'{"services":{},"services":{}}')
    with pytest.raises(SystemExit):
        c.main(["lock", str(p["lock"]), "--compose", str(p["compose"]), "--rendered", str(p["rendered"]),
                "--source-sha", SRC])
    assert "FR01_DUPLICATE_KEY" in capsys.readouterr().err


def test_n1_nonce_must_differ_from_bound_digests():
    _, lock_raw, _, receipt_raw, init = init_ctx()
    init["single_use_nonce"] = init["lock_sha256"]
    fails("FR01_DIGEST_CONFUSION", c.validate_initialization, init, now=NOW, baseline_sha256=baseline_digest(),
          source_sha=SRC, lock_raw=lock_raw, receipt_raw=receipt_raw)
