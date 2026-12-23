"""R2/R3 release-lock producer (schema 2; Issue #143 follow-up).

Assembles a candidate ``release-lock.json`` (schema 2, typed rollback target) from
already-published R3 candidate evidence. It talks to no registry, holds no key, creates
no tag or release and writes only the one output file. The result is a *candidate*:
R4/R5 still verify manifests, provenance, scans and approvals independently.

Inputs are bound strictly:

* ``--candidates``  directory with ``portal.json``, ``music.json`` and ``media.json`` as
  uploaded by ``ghcr-candidates.yml`` (same source SHA, same run, linux/amd64);
* ``--upstream``    owner-reviewed JSON ``{name: {"ref": "...@sha256:...", "platform_digest": "..."}}``
  for exactly the enabled upstream images;
* ``--compose``     the authoritative Compose file (its SHA-256 is recorded);
* rollback: ``--baseline-sha256`` (version 1.0.0 only, ``initial-operational-baseline``) or
  ``--rollback-version`` with ``--rollback-lock-sha256`` (``authenticated-release``).

The output is deterministic (sorted keys, two-space indent, trailing newline) and is
re-verified from its exact bytes with ``release_contracts_v2.verify_lock_bytes`` before it is
written. A rejected lock is never written. Errors are stable codes that never echo input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from scripts import release_contracts_v2 as c
from scripts.release_lock import (FIRST_PARTY, PROFILE_SERVICES, SERVICE_IMAGE, UPSTREAM,
                                  selected_services)

PUBLISHER_WORKFLOW = "ghcr-candidates.yml"
PLATFORM = "linux/amd64"
MAX_EVIDENCE_BYTES = 16 * 1024
MAX_COMPOSE_BYTES = 1 << 20
SHA256_REF = re.compile(r"sha256:[0-9a-f]{64}\Z")
EVIDENCE_KEYS = {"component", "image", "source_sha", "digest", "platform", "platform_digest",
                 "workflow", "run_id"}


class ProducerError(ValueError):
    """Stable failure; ``code`` never echoes input content."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _need(ok: bool, code: str) -> None:
    if not ok:
        raise ProducerError(code)


def serialize_lock(lock: dict[str, Any]) -> bytes:
    return (json.dumps(lock, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _digest(value: Any) -> bool:
    return type(value) is str and SHA256_REF.fullmatch(value) is not None


def candidate_image(component: str, raw: bytes, *, source_sha: str, run_id: int) -> dict[str, Any]:
    """Validate one R3 evidence file and return its lock image entry."""
    _need(len(raw) <= MAX_EVIDENCE_BYTES, "LOCKP_EVIDENCE_SIZE")
    try:
        data = c.parse_document(raw, max_bytes=MAX_EVIDENCE_BYTES)
    except c.ContractError:
        raise ProducerError("LOCKP_EVIDENCE_MALFORMED") from None
    _need(set(data) == EVIDENCE_KEYS, "LOCKP_EVIDENCE_SHAPE")
    _need(data["component"] == component and data["image"] == FIRST_PARTY[component],
          "LOCKP_EVIDENCE_IDENTITY")
    _need(data["source_sha"] == source_sha, "LOCKP_EVIDENCE_SOURCE")
    _need(data["workflow"] == PUBLISHER_WORKFLOW and type(data["run_id"]) is int
          and data["run_id"] == run_id, "LOCKP_EVIDENCE_RUN")
    _need(data["platform"] == PLATFORM, "LOCKP_EVIDENCE_PLATFORM")
    _need(_digest(data["digest"]) and _digest(data["platform_digest"]), "LOCKP_EVIDENCE_DIGEST")
    return {"ref": f"{data['image']}@{data['digest']}", "platform": PLATFORM,
            "platform_digest": data["platform_digest"].removeprefix("sha256:"),
            "source_sha": source_sha}


def upstream_image(name: str, entry: Any) -> dict[str, Any]:
    _need(type(entry) is dict and set(entry) == {"ref", "platform_digest"}, "LOCKP_UPSTREAM_SHAPE")
    ref, platform_digest = entry["ref"], entry["platform_digest"]
    _need(type(ref) is str and c.REF.fullmatch(ref) is not None
          and ref.split("@", 1)[0] == UPSTREAM[name], "LOCKP_UPSTREAM_REF")
    _need(type(platform_digest) is str and c.SHA256.fullmatch(platform_digest) is not None,
          "LOCKP_UPSTREAM_DIGEST")
    return {"ref": ref, "platform": PLATFORM, "platform_digest": platform_digest, "source_sha": None}


def rollback_target(*, version: str, baseline_sha256: str | None, rollback_version: str | None,
                    rollback_lock_sha256: str | None) -> dict[str, Any]:
    if baseline_sha256 is not None:
        _need(rollback_version is None and rollback_lock_sha256 is None, "LOCKP_ROLLBACK_MIXED")
        _need(version == c.INITIAL_RELEASE, "LOCKP_ROLLBACK_TARGET")
        return {"target_type": c.TARGET_INITIAL, "baseline_manifest_sha256": baseline_sha256}
    _need(rollback_version is not None and rollback_lock_sha256 is not None, "LOCKP_ROLLBACK_MISSING")
    _need(version != c.INITIAL_RELEASE, "LOCKP_ROLLBACK_TARGET")
    return {"target_type": c.TARGET_AUTH, "version": rollback_version, "lock_sha256": rollback_lock_sha256}


def build(*, version: str, source_sha: str, compose_raw: bytes, profiles: list[str],
          candidates: dict[str, bytes], upstream_raw: bytes, run_id: int,
          baseline_sha256: str | None = None, rollback_version: str | None = None,
          rollback_lock_sha256: str | None = None, rendered_raw: bytes | None = None) -> bytes:
    """Return the exact lock bytes or raise ProducerError."""
    try:
        _need(type(run_id) is int and run_id >= 1, "LOCKP_RUN_IDENTITY")
        _need(set(candidates) == set(FIRST_PARTY), "LOCKP_EVIDENCE_MISSING")
        _need(len(compose_raw) <= MAX_COMPOSE_BYTES, "LOCKP_COMPOSE_SIZE")
        _need(len(profiles) == len(set(profiles)) and set(profiles) <= set(PROFILE_SERVICES),
              "LOCKP_PROFILES")
        services = {name: SERVICE_IMAGE[name] for name in sorted(selected_services(set(profiles)))}
        used = set(services.values())
        images = {name: candidate_image(name, candidates[name], source_sha=source_sha, run_id=run_id)
                  for name in sorted(FIRST_PARTY) if name in used}
        _need(set(images) | (used - set(FIRST_PARTY)) == used, "LOCKP_EVIDENCE_MISSING")
        try:
            pins = c.parse_document(upstream_raw, max_bytes=MAX_EVIDENCE_BYTES)
        except c.ContractError:
            raise ProducerError("LOCKP_UPSTREAM_MALFORMED") from None
        needed = used - set(FIRST_PARTY)
        _need(set(pins) == needed, "LOCKP_UPSTREAM_SET")
        for name in sorted(needed):
            images[name] = upstream_image(name, pins[name])
        lock = {
            "schema_version": c.LOCK_V2_SCHEMA, "version": version, "source_sha": source_sha,
            "compose_sha256": hashlib.sha256(compose_raw).hexdigest(), "platform": PLATFORM,
            "profiles": list(profiles), "images": images, "services": services,
            "rollback": rollback_target(version=version, baseline_sha256=baseline_sha256,
                                        rollback_version=rollback_version,
                                        rollback_lock_sha256=rollback_lock_sha256),
            "publisher": {"workflow": PUBLISHER_WORKFLOW, "run_id": run_id, "source_sha": source_sha},
        }
        raw = serialize_lock(lock)
        rendered = c.parse_rendered(rendered_raw) if rendered_raw is not None else None
        # Round-trip the exact bytes through the consumer-facing dispatcher (no fallback to v1).
        verified = c.verify_lock_bytes(raw, compose=compose_raw, rendered=rendered,
                                       expected_source=source_sha)
        _need(verified["schema_version"] == c.LOCK_V2_SCHEMA, "LOCKP_SCHEMA")
        return raw
    except ProducerError:
        raise
    except c.ContractError as exc:
        raise ProducerError("LOCKP_" + exc.code) from None
    except (ValueError, KeyError, TypeError):
        raise ProducerError("LOCKP_MALFORMED") from None


def _read(path: Path, limit: int, code: str) -> bytes:
    _need(path.is_file() and not path.is_symlink(), code)
    raw = path.read_bytes()
    _need(len(raw) <= limit, code)
    return raw


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--compose", type=Path, required=True)
    p.add_argument("--rendered", type=Path, help="private build-free rendered Compose JSON (optional extra check)")
    p.add_argument("--profile", action="append", default=[], dest="profiles")
    p.add_argument("--candidates", type=Path, required=True)
    p.add_argument("--upstream", type=Path, required=True)
    p.add_argument("--r3-run-id", type=int, required=True)
    p.add_argument("--baseline-sha256")
    p.add_argument("--rollback-version")
    p.add_argument("--rollback-lock-sha256")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        candidates = {name: _read(a.candidates / f"{name}.json", MAX_EVIDENCE_BYTES, "LOCKP_EVIDENCE_MISSING")
                      for name in FIRST_PARTY}
        raw = build(version=a.version, source_sha=a.source_sha,
                    compose_raw=_read(a.compose, MAX_COMPOSE_BYTES, "LOCKP_COMPOSE_SIZE"),
                    profiles=a.profiles, candidates=candidates,
                    upstream_raw=_read(a.upstream, MAX_EVIDENCE_BYTES, "LOCKP_UPSTREAM_MALFORMED"),
                    run_id=a.r3_run_id, baseline_sha256=a.baseline_sha256,
                    rollback_version=a.rollback_version, rollback_lock_sha256=a.rollback_lock_sha256,
                    rendered_raw=_read(a.rendered, c.MAX_RENDERED_BYTES, "LOCKP_RENDERED")
                    if a.rendered else None)
        fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
    except ProducerError as exc:
        print(f"lock producer rejected: {exc.code}", file=sys.stderr)
        return 1
    except OSError:
        print("lock producer rejected: LOCKP_OUTPUT", file=sys.stderr)
        return 1
    print(f"candidate lock written: schema 2 sha256 {hashlib.sha256(raw).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
