"""FR-01 contract tests: schema/validator drift, positive and negative cases."""
import copy
import json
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
except ImportError:  # optional cross-check; not a repository dependency
    jsonschema = None


@pytest.mark.skipif(jsonschema is None, reason="jsonschema not installed")
def test_json_schema_agrees_with_validator():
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


def test_historical_v1_unchanged_and_no_fallback():
    v1 = make_lock()
    raw = lock_bytes(v1)
    assert c.verify_lock_bytes(raw, compose=COMPOSE, expected_source=SRC) == v1
    validate_lock(v1, compose=COMPOSE, expected_source=SRC)  # original verifier still accepts it
    bad_v1 = copy.deepcopy(v1); bad_v1["platform"] = "linux/arm64"
    fails("FR01_V1_COMPAT", c.verify_lock_bytes, lock_bytes(bad_v1))
    # An invalid v2 lock, even if it would be a valid v1 once relabelled, never falls back.
    bad_v2 = make_lock_v2(rollback={"target_type": "authenticated-release", "version": "0.9.1", "lock_sha256": "d" * 64})
    fails("FR01_ROLLBACK_TARGET", c.verify_lock_bytes, lock_bytes(bad_v2))
    relabelled = make_lock(); relabelled["schema_version"] = 2
    fails("FR01_ROLLBACK_TARGET", c.verify_lock_bytes, lock_bytes(relabelled))
    for version in (0, 3, "2", True, None, 1.5):
        data = make_lock(); data["schema_version"] = version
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
    (lambda b: b["independent_review"].update(reviewer="Owner-One"), "FR01_EVIDENCE_INCOMPLETE"),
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
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, lock_raw=json.dumps(lock).encode())
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, init, receipt_raw=json.dumps(receipt).encode())
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now="2026-12-23T00:00:00Z")
    fails("FR01_APPROVAL_INVALID", c.validate_initialization, init, now="2026-12-20T00:00:00Z")


@pytest.mark.parametrize("disposition", ["rejected", "suspended"])
def test_initialization_requires_accepted_receipt(disposition):
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt = make_receipt(lock_raw, lock); receipt["disposition"] = disposition
    receipt_raw = receipt_bytes(receipt)
    fails("FR01_DISPOSITION_INVALID", c.validate_initialization, make_init(lock_raw, receipt_raw),
          receipt_raw=receipt_raw)


def test_initialization_receipt_must_bind_same_lock_and_baseline():
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    other = make_lock_v2(); other["compose_sha256"] = "9" * 64; other_raw = lock_bytes(other)
    receipt_raw = receipt_bytes(make_receipt(other_raw, other))
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, make_init(lock_raw, receipt_raw),
          receipt_raw=receipt_raw)
    wrong_baseline = make_lock_v2(rollback={"target_type": "initial-operational-baseline",
                                            "baseline_manifest_sha256": "8" * 64})
    wb_raw = lock_bytes(wrong_baseline); rb_raw = receipt_bytes(make_receipt(wb_raw, wrong_baseline))
    fails("FR01_BINDING_MISMATCH", c.validate_initialization, make_init(wb_raw, rb_raw), receipt_raw=rb_raw)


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
