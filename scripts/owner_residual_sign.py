#!/usr/bin/env python3
"""Owner-local residual-risk authorization helper. NEVER run in CI.

INACTIVE by default: nothing in the repository or in any workflow calls it, and
it can produce an authorization only for a policy file the owner supplies.
Run only on the owner's offline signing workstation, with the owner's
disposition-concurrence key (not a lifecycle key, not a reviewer key). It reads
no GitHub credentials, calls no network service and pushes nothing.

    render  show every residual finding in full; writes nothing, needs no key
    sign    render, then require typed confirmation, then sign
    check   verify an existing envelope against the same inputs (read-only)

    python -m scripts.owner_residual_sign render --context security/context.json \
        --evidence-dir security --dispositions review/dispositions.json \
        --proofs-dir review --policy pinned-policy.json --trust trust.json
    python -m scripts.owner_residual_sign sign <same inputs> \
        --key-policy security/disposition-owner-keys.json \
        --private-key owner.pem \
        --expect-document-sha256 sha256:... --expect-policy-sha256 sha256:... \
        --output review/residual-risk-authorization.json
    python -m scripts.owner_residual_sign check <same inputs> \
        --envelope review/residual-risk-authorization.json

The rules are the verifier's own (`validate_document_header`, `validate_records`,
`validate_residual_policy`, `validate_residual_authorization`); this module holds
no second copy. It proves who signed which bytes; it does not judge whether a
reviewer's proof is true. Evidence provenance (`gh attestation verify` of the
context) must be checked on a connected machine before the evidence is moved.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import getpass
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import verify_security_dispositions as v

ENV_TRIPWIRES = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL")
STATIC_REFUSAL = "owner residual signing refused: "


def utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def refuse_in_ci(environ: dict | None = None) -> None:
    env = os.environ if environ is None else environ
    v.require(not any(env.get(name) for name in ENV_TRIPWIRES),
              "refusing to run in a CI environment")


def safe_text(value: object) -> str:
    """Reviewer-authored text is untrusted: no terminal control or escape bytes.

    Newlines are shown as a visible marker so that nothing is hidden or
    truncated, and every other control character is replaced.
    """
    out = []
    for ch in str(value):
        if ch == "\n":
            out.append(" \u21b5 ")
        elif ch == "\t":
            out.append(" ")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append("\ufffd")
    return "".join(out)


class Prepared:
    """Everything `render`, `sign` and `check` agree on, from verifier validators."""

    def __init__(self, args: argparse.Namespace, now: datetime):
        self.now = now.astimezone(timezone.utc).replace(microsecond=0)
        self.context = v.load_json(Path(args.context))
        self.dispositions = v.load_json(Path(args.dispositions))
        self.policy = v.validate_residual_policy(v.load_json(Path(args.policy)))
        self.trust = v.load_json(Path(args.trust))
        _reviewers, self.owner = v.validate_trust(self.trust)
        self.reviewers = _reviewers
        ctx = v.keys(self.context, v.CONTEXT_FIELDS, "signed R4 evidence context")
        v.require(v.is_schema_version(ctx["schema_version"], 1) and
                  ctx["repository"] == v.REPOSITORY and
                  bool(v.SHA.fullmatch(str(ctx["source_sha"]))),
                  "Unsupported evidence context")
        v.integer(ctx["r3_run_id"], "R3 run")
        v.integer(ctx["scan_run_id"], "scan run")
        v.digest(ctx["release_lock_sha256"], "lock digest")
        v.require(type(ctx["images"]) is dict and len(ctx["images"]) > 0,
                  "No authenticated image subjects")
        findings = v.collect_findings(
            ctx, Path(args.evidence_dir),
            unknown_in_scope="UNKNOWN" in self.policy["severities"])
        records = v.validate_document_header(self.dispositions, ctx, self.now)
        self.findings = findings
        self.seen, self.residual, self.needs_owner = v.validate_records(
            records=records, findings=findings, context=ctx,
            proofs_dir=Path(args.proofs_dir), residual_policy=self.policy)
        v.require(len(self.residual) > 0,
                  "No residual risk records: nothing to authorize")
        v.require(len(self.residual) <= self.policy["max_records"],
                  "Too many residual risk records")
        self.doc_hash = v.canonical_digest(self.dispositions)
        self.policy_hash = v.canonical_digest(self.policy)
        self.records = records
        self.proofs_dir = Path(args.proofs_dir)

    def proof_of(self, record: dict) -> dict:
        return v.load_json(self.proofs_dir / record["proof_path"])

    def build_authorization(self, accept_days: int | None,
                            reassess_days: int | None) -> dict:
        """Defaults are the policy maximums; the owner may only shorten them."""
        a_days = self.policy["max_accept_days"] if accept_days is None else accept_days
        r_days = self.policy["max_reassess_days"] if reassess_days is None else reassess_days
        v.require(type(a_days) is int and 1 <= a_days <= self.policy["max_accept_days"],
                  "Acceptance window exceeds policy")
        v.require(type(r_days) is int and 1 <= r_days <= self.policy["max_reassess_days"] and
                  r_days <= a_days, "Reassessment window exceeds policy or acceptance")
        issued = self.now
        doc_expiry = v.timestamp(self.dispositions["expires_at"])
        until = min(issued + timedelta(days=a_days), doc_expiry)
        reassess = min(issued + timedelta(days=r_days), until)
        v.require(issued < reassess, "Disposition review expires too soon to authorize")
        items = []
        for occurrence in sorted(self.residual):
            record, severity = self.residual[occurrence]
            s = record["subject"]
            items.append({
                "component": s["component"], "result_index": s["result_index"],
                "vulnerability_index": s["vulnerability_index"],
                "severity": severity, "finding_sha256": s["finding_sha256"],
                "manifest_digest": s["manifest_digest"],
                "platform_digest": s["platform_digest"],
                "proof_sha256": record["proof_sha256"],
                "accepted_until": utc(until), "reassess_by": utc(reassess)})
        ctx = self.context
        return {
            "schema_version": 1, "repository": v.REPOSITORY,
            "purpose": v.RESIDUAL_AUTH_PURPOSE, "source_sha": ctx["source_sha"],
            "release_lock_sha256": ctx["release_lock_sha256"],
            "r3_run_id": ctx["r3_run_id"], "scan_run_id": ctx["scan_run_id"],
            "disposition_document_sha256": self.doc_hash,
            "policy_sha256": self.policy_hash, "issued_at": utc(issued),
            "findings": items}

    def validate(self, authorization: dict, signature: str) -> datetime:
        return v.validate_residual_authorization(
            authorization, signature, policy=self.policy, trust=self.trust,
            doc=self.dispositions, doc_hash=self.doc_hash, context=self.context,
            residual=self.residual, now=self.now)


def render(prepared: Prepared, authorization: dict) -> str:
    """Every residual finding, in full. Nothing is truncated or summarized away."""
    lines = [
        "RESIDUAL-RISK AUTHORIZATION REVIEW (nothing is signed by this view)",
        "document sha256 : " + prepared.doc_hash,
        "policy sha256   : " + prepared.policy_hash,
        "source sha      : " + prepared.context["source_sha"],
        "R3 run / scan run: %s / %s" % (prepared.context["r3_run_id"],
                                        prepared.context["scan_run_id"]),
        "review reviewed : " + prepared.dispositions["reviewed_at"],
        "review expires  : " + prepared.dispositions["expires_at"],
        "issued at       : " + authorization["issued_at"],
        "authorization sha256: " + v.canonical_digest(authorization),
        "findings authorized : %d (policy maximum %d)" % (
            len(prepared.residual), prepared.policy["max_records"]), ""]
    by_sev: dict[str, int] = {}
    by_family: dict[str, int] = {}
    items = {(i["component"], i["result_index"], i["vulnerability_index"]): i
             for i in authorization["findings"]}
    for n, occurrence in enumerate(sorted(prepared.residual), 1):
        record, severity = prepared.residual[occurrence]
        subject, _expected_sev, fix = (record["subject"],) + prepared.findings[occurrence][1:]
        proof = prepared.proof_of(record)
        item = items[occurrence]
        by_sev[severity] = by_sev.get(severity, 0) + 1
        by_family[subject["package_name"]] = by_family.get(subject["package_name"], 0) + 1
        lines += [
            "--- finding %d of %d ---" % (n, len(prepared.residual)),
            "component        : " + safe_text(subject["component"]),
            "CVE              : " + safe_text(subject["cve_id"]),
            "package          : %s %s" % (safe_text(subject["package_name"]),
                                          safe_text(subject["installed_version"])),
            "target / type    : %s / %s" % (safe_text(subject["target"]),
                                            safe_text(subject["ecosystem"])),
            "severity         : " + severity,
            "scanner status   : %s; fixed version: %s" % (
                safe_text(fix["status"]), safe_text(fix["fixed_version"] or "none")),
            "no-fix basis     : " + safe_text(proof["no_fix_basis"]),
            "finding sha256   : " + subject["finding_sha256"],
            "image manifest   : " + subject["manifest_digest"],
            "platform digest  : " + subject["platform_digest"],
            "reviewer         : " + safe_text(record["reviewer_id"]),
            "advisory         : %s (%s)" % (safe_text(proof["advisory_url"]),
                                            proof["advisory_sha256"]),
            "no-fix evidence  : %s (%s)" % (safe_text(proof["no_fix_evidence_url"]),
                                            proof["no_fix_evidence_sha256"]),
            "exposure analysis: " + safe_text(proof["exposure_analysis"]),
            "remediation plan : " + safe_text(proof["remediation_plan"]),
            "proof sha256     : " + record["proof_sha256"],
            "accepted until   : " + item["accepted_until"],
            "reassess by      : " + item["reassess_by"], ""]
    lines.append("by severity: " + ", ".join(
        "%s=%d" % kv for kv in sorted(by_sev.items())))
    lines.append("by package family: " + ", ".join(
        "%s=%d" % kv for kv in sorted(by_family.items())))
    other = []
    critical = []
    for r in prepared.records:
        if r["status"] == v.RESIDUAL_STATUS:
            continue
        sub = r["subject"]
        other.append(r)
        if prepared.findings[(sub["component"], sub["result_index"],
                              sub["vulnerability_index"])][1] == "CRITICAL":
            critical.append((sub["cve_id"], sub["component"]))
    lines.append("records NOT covered by this authorization: %d" % len(other))
    if critical:
        lines.append("CRITICAL records (never eligible, not covered): " + ", ".join(
            "%s in %s" % (safe_text(c[0]), safe_text(c[1])) for c in critical))
    return "\n".join(lines) + "\n"


def load_private_key(path: Path, passphrase_reader=getpass.getpass) -> Ed25519PrivateKey:
    """Key path only; never printed, copied or written. Encrypted PEM is prompted for."""
    info = path.lstat()
    v.require(stat.S_ISREG(info.st_mode), "private key must be a regular, non-symlink file")
    if os.name == "posix":
        v.require(info.st_mode & 0o077 == 0, "private key file is group- or world-accessible")
    raw = path.read_bytes()
    try:
        try:
            key = serialization.load_pem_private_key(raw, password=None)
        except TypeError:
            key = serialization.load_pem_private_key(
                raw, password=passphrase_reader("Key passphrase: ").encode("utf-8"))
    except (ValueError, TypeError, UnicodeError) as exc:
        raise v.DispositionError("private key could not be read") from exc
    v.require(isinstance(key, Ed25519PrivateKey), "private key is not Ed25519")
    return key


def raw_public(key) -> bytes:
    return key.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                         format=serialization.PublicFormat.Raw)


def require_owner_key(key: Ed25519PrivateKey, prepared: Prepared, key_policy: dict) -> None:
    """The key must be exactly the trusted owner key, and no other role's key."""
    mine = raw_public(key)
    v.require(mine == v.raw_public_key(prepared.owner["public_key_pem"]),
              "private key is not the trusted owner concurrence key")
    for entry in v.validate_key_policy(key_policy).values():
        v.require(entry["raw"] != mine, "owner concurrence key must not be a lifecycle key")
    for info in prepared.reviewers.values():
        v.require(v.raw_public_key(info["public_key_pem"]) != mine,
                  "owner concurrence key must not be a reviewer key")


def atomic_create(path: Path, data: bytes) -> None:
    """Create-only: an existing file is never replaced or modified."""
    v.require(not path.exists() and not path.is_symlink(), "output already exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".residual-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, path)  # fails if the target appeared meanwhile
    except FileExistsError as exc:
        raise v.DispositionError("output already exists") from exc
    finally:
        os.unlink(tmp)


def confirmation_text(prepared: Prepared, authorization: dict) -> str:
    return "%d %s" % (len(prepared.residual),
                      v.canonical_digest(authorization)[len("sha256:"):][:8])


def sign(args: argparse.Namespace, *, now: datetime | None = None,
         reader=input, passphrase_reader=getpass.getpass, out=sys.stdout) -> int:
    refuse_in_ci()
    now = now or datetime.now(timezone.utc)
    prepared = Prepared(args, now)
    v.require(args.expect_document_sha256 == prepared.doc_hash,
              "document hash differs from --expect-document-sha256")
    v.require(args.expect_policy_sha256 == prepared.policy_hash,
              "policy hash differs from --expect-policy-sha256")
    authorization = prepared.build_authorization(args.accept_days, args.reassess_days)
    key = load_private_key(Path(args.private_key), passphrase_reader)
    require_owner_key(key, prepared, v.load_json(Path(args.key_policy)))
    out.write(render(prepared, authorization))
    out.flush()
    expected = confirmation_text(prepared, authorization)
    typed = reader("Type '<finding count> <first 8 hex of authorization sha256>' "
                   "(%s) to sign: " % expected)
    v.require(typed.strip() == expected, "confirmation text did not match")
    digest = v.canonical_digest(authorization)
    signature = base64.b64encode(
        key.sign(v.RESIDUAL_DOMAIN + bytes.fromhex(digest[7:]))).decode("ascii")
    prepared.validate(authorization, signature)  # the verifier's own acceptance test
    envelope = {"schema_version": 1, "authorization": authorization,
                "signature_base64": signature}
    atomic_create(Path(args.output), v.canonical(envelope) + b"\n")
    out.write("wrote %s (authorization %s)\n" % (args.output, digest))
    return 0


def check(args: argparse.Namespace, *, now: datetime | None = None, out=sys.stdout) -> int:
    prepared = Prepared(args, now or datetime.now(timezone.utc))
    authorization, signature = v.split_residual_envelope(
        v.load_json(Path(args.envelope)))
    earliest = prepared.validate(authorization, signature)
    out.write("authorization valid: %d findings, earliest reassess_by %s, "
              "authorization %s\n" % (len(prepared.residual), utc(earliest),
                                      v.canonical_digest(authorization)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("render", "sign", "check"):
        p = sub.add_parser(name)
        for flag in ("context", "evidence-dir", "dispositions", "proofs-dir",
                     "policy", "trust"):
            p.add_argument("--" + flag, required=True)
        if name in ("render", "sign"):
            p.add_argument("--accept-days", type=int,
                           help="Shorten the acceptance window (never lengthen)")
            p.add_argument("--reassess-days", type=int,
                           help="Shorten the reassessment window (never lengthen)")
        if name == "sign":
            p.add_argument("--key-policy", required=True)
            p.add_argument("--private-key", required=True)
            p.add_argument("--expect-document-sha256", required=True)
            p.add_argument("--expect-policy-sha256", required=True)
            p.add_argument("--output", required=True)
        if name == "check":
            p.add_argument("--envelope", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "render":
            refuse_in_ci()
            prepared = Prepared(args, datetime.now(timezone.utc))
            sys.stdout.write(render(prepared, prepared.build_authorization(
                args.accept_days, args.reassess_days)))
            return 0
        if args.command == "sign":
            return sign(args)
        return check(args)
    except (v.DispositionError, OSError, ValueError, TypeError, KeyError,
            json.JSONDecodeError) as exc:
        # Static, bounded message: never echo key or evidence content.
        message = str(exc) if isinstance(exc, v.DispositionError) else type(exc).__name__
        print(STATIC_REFUSAL + message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
