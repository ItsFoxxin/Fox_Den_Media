#!/usr/bin/env python3
"""Release-acceptance evidence producer (consumed by R4, ghcr-verify.yml).

Offline and side-effect free apart from writing the output directory. The
``release-acceptance.yml`` workflow authenticates the GitHub runs, attested
inputs, environment and live API responses *before* calling this program; this
program independently validates their structure and bindings, then emits the
two files the R4 consumer requires (``release-notes.md`` and
``rollback-report.json``) plus a provenance record.

It never manufactures operational acceptance. The only source of the
backup/restore evidence digests and of the "pass" decision is a comment
written by the repository owner on the approval issue after real, separately
performed copied-state NAS acceptance. CI success, a green run or any
workflow-supplied value is not a substitute and cannot create that comment.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

from scripts.release_lock import FIRST_PARTY, ReleaseLockError, validate_lock
from scripts import r4_release_ready as r4

REPO = r4.REPO
OWNER = "ItsFoxxin"
ACCEPTANCE_WORKFLOW = r4.ACCEPTANCE_WORKFLOW
SECURITY_WORKFLOW = ".github/workflows/trivy-digest-security.yml"
ARTIFACT = "foxden-release-acceptance-v1.0.0"
RECORD_SCHEMA = "foxden.release-acceptance.record.v1"
RELEASE_VERSION = "1.0.0"
RECORD_COMMAND = "FOX_DEN_NAS_ACCEPTANCE_RECORDED"
REVOKE_COMMAND = "FOX_DEN_NAS_ACCEPTANCE_REVOKED"
MAX_RECORD_AGE = timedelta(days=7)
MAX_NARRATIVE_BYTES = 256 * 1024
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
SHA = re.compile(r"[0-9a-f]{40}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
RECORD = re.compile(
    RECORD_COMMAND + r" v1 ([0-9a-f]{40})" + r" ([0-9a-f]{64})" * 5 + r"\Z")
REVOKE = re.compile(REVOKE_COMMAND + r" v1 ([0-9a-f]{40})\Z")
TOKENS = {
    "{{FULL_MAIN_SOURCE_SHA}}": lambda source, lock_hash, lock: source,
    "{{64_CHARACTER_RELEASE_LOCK_SHA256}}": lambda source, lock_hash, lock: lock_hash,
    **{"{{GHCR_" + name.upper() + "_NAME_AT_DIGEST}}":
       (lambda component: lambda source, lock_hash, lock:
        lock["images"][component]["ref"])(name) for name in FIRST_PARTY},
}


class AcceptanceError(ValueError):
    """Release acceptance evidence is missing, malformed, stale or unbound."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise AcceptanceError(reason)


def read_json(path: Path):
    def no_dupes(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON field: " + key)
            result[key] = value
        return result
    require(path.is_file() and not path.is_symlink(), "Missing or symlinked input: " + path.name)
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_dupes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AcceptanceError("Malformed JSON input: " + path.name) from exc


def sha_file(path: Path) -> str:
    require(path.is_file() and not path.is_symlink(), "Missing or symlinked input: " + path.name)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_stamp(value) -> datetime:
    require(type(value) is str and bool(STAMP.fullmatch(value)), "Malformed timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def login(value) -> str | None:
    return value.get("login") if type(value) is dict else None


def verify_acceptance_run(run: dict, *, source: str, run_id: int) -> None:
    """The running acceptance job is the trusted workflow on main, started by the owner."""
    require(type(run) is dict and type(run_id) is int and run_id > 0,
            "Missing acceptance run identity")
    require(run.get("id") == run_id and
            run.get("repository", {}).get("full_name") == REPO and
            str(run.get("path", "")).split("@")[0] == ACCEPTANCE_WORKFLOW and
            run.get("event") == "workflow_dispatch" and
            run.get("head_sha") == source and run.get("head_branch") == "main" and
            run.get("status") == "in_progress",
            "Acceptance producer is not the trusted workflow on the exact main source")
    require(type(run.get("run_attempt")) is int and run["run_attempt"] > 0,
            "Missing acceptance run attempt")
    require(login(run.get("actor")) == OWNER and
            login(run.get("triggering_actor")) == OWNER,
            "Acceptance operator is not the authorized repository owner")
    parse_stamp(run.get("created_at"))


def verify_security_run(run: dict, *, source: str, run_id: int,
                        acceptance_created: str) -> None:
    require(type(run) is dict and type(run_id) is int and run_id > 0,
            "Missing security (C) run identity")
    require(run.get("id") == run_id and
            run.get("repository", {}).get("full_name") == REPO and
            str(run.get("path", "")).split("@")[0] == SECURITY_WORKFLOW and
            run.get("event") == "workflow_dispatch" and
            run.get("head_sha") == source and run.get("head_branch") == "main" and
            run.get("status") == "completed" and run.get("conclusion") == "success",
            "Security run is not a successful trusted run of the exact source")
    require(parse_stamp(run.get("created_at")) < parse_stamp(acceptance_created),
            "Security run does not precede this acceptance run")


def attestation_binds_run(entries, data: bytes, *, run: int, attempt: int,
                          repo: str = REPO) -> bool:
    """True only if a verified attestation of these bytes names this run attempt."""
    if type(entries) is not list:
        return False
    actual = hashlib.sha256(data).hexdigest()
    invocation_id = f"https://github.com/{repo}/actions/runs/{run}/attempts/{attempt}"
    for entry in entries:
        result = entry.get("verificationResult") if type(entry) is dict else None
        statement = result.get("statement") if type(result) is dict else None
        if type(statement) is not dict:
            continue
        predicate = statement.get("predicate")
        details = predicate.get("runDetails") if type(predicate) is dict else None
        metadata = details.get("metadata") if type(details) is dict else None
        subjects = statement.get("subject")
        if (type(metadata) is dict and metadata.get("invocationId") == invocation_id and
                type(subjects) is list and any(
                    type(item) is dict and type(item.get("digest")) is dict and
                    item["digest"].get("sha256") == actual for item in subjects)):
            return True
    return False


def plausible_digest(value: str) -> bool:
    return (type(value) is str and bool(HASH.fullmatch(value)) and
            value != EMPTY_SHA256 and len(set(value)) >= 8)


def owner_record(issue: dict, comments: list, issue_number: int, *, source: str,
                 now: datetime, not_before: datetime) -> dict:
    """Newest authentic owner NAS-acceptance record for this exact source."""
    require(type(issue_number) is int and issue_number > 0 and type(issue) is dict and
            issue.get("number") == issue_number and issue.get("pull_request") is None and
            issue.get("state") == "open", "Invalid acceptance approval issue")
    require(type(comments) is list, "Missing acceptance record comments")
    records, revocations = [], []
    for comment in comments:
        require(type(comment) is dict, "Malformed issue comment response")
        user = comment.get("user")
        body = comment.get("body")
        if not (type(user) is dict and user.get("login") == OWNER and
                user.get("type") == "User" and
                comment.get("author_association") == "OWNER" and type(body) is str):
            continue
        text = body.strip()
        if not (text.startswith(RECORD_COMMAND) or text.startswith(REVOKE_COMMAND)):
            continue
        ident = comment.get("id")
        created = comment.get("created_at")
        require(type(ident) is int and ident > 0 and
                comment.get("updated_at") == created,
                "Edited or malformed owner acceptance comment")
        stamp = parse_stamp(created)
        if text.startswith(RECORD_COMMAND):
            match = RECORD.fullmatch(text)
            require(match is not None, "Malformed owner acceptance record")
            if match.group(1) == source:
                records.append((stamp, ident, match.groups()))
        else:
            match = REVOKE.fullmatch(text)
            require(match is not None, "Malformed owner acceptance revocation")
            if match.group(1) == source:
                revocations.append((stamp, ident))
    require(bool(records), "Owner NAS acceptance record missing for this source")
    stamp, ident, fields = max(records)
    require(not any(item > (stamp, ident) for item in revocations),
            "Owner NAS acceptance record was revoked")
    require(not_before <= stamp <= now, "Owner acceptance record predates the security run or is from the future")
    require(now - stamp <= MAX_RECORD_AGE, "Owner acceptance record is stale")
    names = ("source_sha", "lock_sha256", "previous_lock_sha256",
             "backup_manifest_sha256", "restore_report_sha256", "narrative_sha256")
    result = dict(zip(names, fields))
    digests = [result[name] for name in names[1:]]
    require(all(plausible_digest(value) for value in digests) and
            result["backup_manifest_sha256"] != result["restore_report_sha256"],
            "Implausible or placeholder backup/restore evidence digest")
    result.update(comment_id=ident, created_at=stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                  record_url=f"https://github.com/{REPO}/issues/{issue_number}#issuecomment-{ident}")
    return result


def render_notes(narrative: bytes, *, source: str, lock_hash: str, lock: dict) -> str:
    require(0 < len(narrative) <= MAX_NARRATIVE_BYTES and b"\0" not in narrative,
            "Release-notes narrative is missing, empty or oversized")
    try:
        text = narrative.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AcceptanceError("Release-notes narrative is not UTF-8") from exc
    require("EDITORIAL TEMPLATE ONLY" not in text, "Release-notes template was not completed")
    for token, value in TOKENS.items():
        text = text.replace(token, value(source, lock_hash, lock))
    require("{{" not in text and "}}" not in text,
            "Release-notes narrative has unresolved placeholders")
    if not text.endswith("\n"):
        text += "\n"
    try:
        r4.validate_notes(text, source, lock_hash, lock)
    except r4.ReleaseEvidenceError as exc:
        raise AcceptanceError(str(exc)) from exc
    return text


def canonical(data: dict) -> str:
    return json.dumps(data, sort_keys=True, indent=2) + "\n"


def produce(*, source: str, publisher_run_id: int, security_run_id: int,
            acceptance_run_id: int, approval_issue: int, security_dir: Path,
            compose_path: Path, acceptance_run_path: Path, security_run_path: Path,
            issue_path: Path, comments_path: Path, narrative_path: Path,
            output: Path, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    require(type(source) is str and bool(SHA.fullmatch(source)), "Bad source SHA")
    require(all(type(v) is int and v > 0 for v in
                (publisher_run_id, security_run_id, acceptance_run_id, approval_issue)) and
            len({publisher_run_id, security_run_id, acceptance_run_id}) == 3,
            "Bad or reused run identities")
    require(not output.exists() or not any(output.iterdir()),
            "Refusing to overwrite acceptance output")
    run = read_json(acceptance_run_path)
    verify_acceptance_run(run, source=source, run_id=acceptance_run_id)
    security_run = read_json(security_run_path)
    verify_security_run(security_run, source=source, run_id=security_run_id,
                        acceptance_created=run["created_at"])
    lock_path = security_dir / "release-lock.json"
    lock = read_json(lock_path)
    rendered = read_json(security_dir / "rendered-release-compose.json")
    require(compose_path.is_file() and not compose_path.is_symlink(), "Missing Compose file")
    try:
        validate_lock(lock, compose=compose_path.read_bytes(), rendered=rendered,
                      expected_source=source)
    except ReleaseLockError as exc:
        raise AcceptanceError("Invalid release lock: " + str(exc)) from exc
    require(lock["version"] == RELEASE_VERSION and
            lock["publisher"]["run_id"] == publisher_run_id,
            "Lock is not the 1.0.0 candidate of the named R3 publisher run")
    lock_hash = sha_file(lock_path)
    record = owner_record(
        read_json(issue_path), read_json(comments_path), approval_issue,
        source=source, now=now, not_before=parse_stamp(security_run["created_at"]))
    require(record["lock_sha256"] == lock_hash,
            "Owner acceptance record is bound to a different release lock")
    require(record["previous_lock_sha256"] == lock["rollback"]["lock_sha256"],
            "Owner acceptance record is bound to a different rollback lock")
    narrative = narrative_path.read_bytes() if (
        narrative_path.is_file() and not narrative_path.is_symlink()) else b""
    require(hashlib.sha256(narrative).hexdigest() == record["narrative_sha256"],
            "Release notes differ from the narrative the owner reviewed")
    notes = render_notes(narrative, source=source, lock_hash=lock_hash, lock=lock)
    report = {
        "schema_version": 1, "source_sha": source, "release_version": RELEASE_VERSION,
        "previous_version": lock["rollback"]["version"],
        "previous_lock_sha256": lock["rollback"]["lock_sha256"],
        "backup_manifest_sha256": record["backup_manifest_sha256"],
        "restore_report_sha256": record["restore_report_sha256"],
        "acceptance_run_id": acceptance_run_id, "decision": "pass",
        "evidence_url": f"https://github.com/{REPO}/actions/runs/{acceptance_run_id}",
    }
    try:  # prove the exact consumer accepts these bytes before anything is written
        r4.validate_rollback(report, lock, source, acceptance_run_id)
    except r4.ReleaseEvidenceError as exc:
        raise AcceptanceError(str(exc)) from exc
    report_text = canonical(report)
    provenance = {
        "schema": RECORD_SCHEMA, "source_sha": source, "version": RELEASE_VERSION,
        "acceptance_run_id": acceptance_run_id, "run_attempt": run["run_attempt"],
        "operator": OWNER, "publisher_run_id": publisher_run_id,
        "security_run_id": security_run_id, "release_lock_sha256": lock_hash,
        "narrative_sha256": record["narrative_sha256"],
        "release_notes_sha256": hashlib.sha256(notes.encode()).hexdigest(),
        "rollback_report_sha256": hashlib.sha256(report_text.encode()).hexdigest(),
        "evidence_basis": "owner-recorded copied-state NAS acceptance",
        "owner_record": {k: record[k] for k in ("comment_id", "created_at", "record_url")},
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "release-notes.md").write_text(notes, encoding="utf-8")
    (output / "rollback-report.json").write_text(report_text, encoding="utf-8")
    (output / "acceptance-record.json").write_text(canonical(provenance), encoding="utf-8")
    return provenance


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("produce")
    make.add_argument("--source-sha", required=True)
    for name in ("publisher-run-id", "security-run-id", "acceptance-run-id", "approval-issue"):
        make.add_argument("--" + name, type=int, required=True)
    for name in ("security-dir", "compose-path", "acceptance-run-path", "security-run-path",
                 "issue-path", "comments-path", "narrative-path", "output"):
        make.add_argument("--" + name, type=Path, required=True)
    bind = sub.add_parser("attestation-binds")
    bind.add_argument("--file", type=Path, required=True)
    bind.add_argument("--attestation", type=Path, required=True)
    bind.add_argument("--run", type=int, required=True)
    bind.add_argument("--attempt", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "attestation-binds":
            require(args.file.is_file() and not args.file.is_symlink(), "Missing file")
            require(attestation_binds_run(
                read_json(args.attestation), args.file.read_bytes(),
                run=args.run, attempt=args.attempt),
                "Signed subject not bound to the authenticated run attempt")
            return 0
        produce(source=args.source_sha, publisher_run_id=args.publisher_run_id,
                security_run_id=args.security_run_id,
                acceptance_run_id=args.acceptance_run_id,
                approval_issue=args.approval_issue, security_dir=args.security_dir,
                compose_path=args.compose_path,
                acceptance_run_path=args.acceptance_run_path,
                security_run_path=args.security_run_path, issue_path=args.issue_path,
                comments_path=args.comments_path, narrative_path=args.narrative_path,
                output=args.output)
    except AcceptanceError as exc:
        print(f"Release acceptance rejected: {exc}", file=sys.stderr)
        return 1
    print("Release acceptance evidence produced; owner review and R4 are still required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
