#!/usr/bin/env python3
"""Late source, key-policy and owner-lifecycle revalidation (F-04).

Run as the last step before B, C and R4 attest a result. The initial
verification in each stage authenticated the source commit, the pinned key
policy at that commit and the lifecycle ledger at that time. A long-running
job can reach its attestation boundary after protected main advanced or the
ledger changed. This gate re-reads both and blocks unless every identity the
result was produced with is still current:

1. live protected ``main`` still equals the authenticated source SHA (read
   before and after the ledger read);
2. the key policy that was used is byte-identical to the policy in the
   authenticated source commit object and matches the recorded state;
3. a fresh, complete ledger snapshot passes full historical verification and
   yields exactly the recorded owner lifecycle state, with an unexpired head;
4. every bound result carries the recorded lifecycle digest;
5. optionally (R4, which already holds a read-only variables credential), the
   live delivery variables still equal the delivered copies.

The recorded identity is never replaced: any difference fails and the stage
must be re-run. This narrows but cannot remove the interval between the last
read and the attestation that follows; GitHub offers no atomic snapshot.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timezone
import functools
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from typing import Callable

from scripts import lifecycle_ledger as ledger_reader
from scripts import verify_security_dispositions as v

KEY_POLICY_PATH = "security/disposition-owner-keys.json"
DELIVERY_VARIABLES = {
    "SECURITY_DISPOSITION_TRUST_B64": "trust",
    "SECURITY_DISPOSITION_LIFECYCLE_B64": "lifecycle",
    "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64": "lifecycle_signature",
}
DIGEST_VARIABLE = "SECURITY_DISPOSITION_LIFECYCLE_SHA256"

Api = Callable[..., object]
GitShow = Callable[[str, str], bytes]


class FinalGateError(ValueError):
    """The result can no longer be attested against current state."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise FinalGateError(reason)


def git_show(commit: str, path: str) -> bytes:
    """Read a file from the git object store, never the worktree."""
    # The F-03 protection-check credential is never handed to a child process.
    env = {k: v for k, v in os.environ.items()
           if k != "RELEASE_PROTECTION_CHECK_TOKEN"}
    result = subprocess.run(["git", "show", commit + ":" + path],
                            capture_output=True, check=False, env=env)
    require(result.returncode == 0 and 0 < len(result.stdout) < 1024 * 1024,
            "Pinned key policy unavailable at the authenticated source commit")
    return result.stdout


def live_main_sha(repository: str, api: Api) -> str:
    try:
        ref = api("repos/" + repository + "/git/ref/heads/main")
    except ledger_reader.LedgerError as exc:
        raise FinalGateError("Live protected main is unavailable") from exc
    target = ref.get("object") if type(ref) is dict else None
    require(type(ref) is dict and ref.get("ref") == "refs/heads/main" and
            type(target) is dict and target.get("type") == "commit" and
            type(target.get("sha")) is str and
            v.GIT_OBJECT_SHA.fullmatch(target["sha"]) is not None,
            "Malformed live protected main reference")
    return target["sha"]


def require_main_current(repository: str, source_sha: str, api: Api) -> None:
    require(live_main_sha(repository, api) == source_sha,
            "Protected main advanced after preflight; the authenticated source "
            "is no longer current")


def live_delivery_copies(repository: str, token_api: Api) -> dict[str, bytes]:
    """Current delivery variables, decoded; requires a variables-read token."""
    current: dict[str, bytes] = {}
    for name in (*DELIVERY_VARIABLES, DIGEST_VARIABLE):
        try:
            data = token_api("repos/" + repository + "/actions/variables/" + name)
        except ledger_reader.LedgerError as exc:
            raise FinalGateError("Live delivery variable unavailable: " + name) from exc
        require(type(data) is dict and data.get("name") == name and
                type(data.get("value")) is str and bool(data["value"]),
                "Live delivery variable unavailable: " + name)
        if name == DIGEST_VARIABLE:
            current[name] = data["value"].encode("ascii", "replace")
            continue
        try:
            current[name] = base64.b64decode(data["value"], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise FinalGateError("Malformed live delivery variable: " + name) from exc
    return current


def final_gate(*, repository: str, source_sha: str, workflow_sha: str,
               key_policy_bytes: bytes, lifecycle_bytes: bytes,
               lifecycle_signature: str, trust_bytes: bytes,
               owner_state: dict, bound_results: list[dict],
               api: Api, source_policy: GitShow | None = None,
               delivery_api: Api | None = None,
               now: datetime | None = None) -> dict:
    """Return the unchanged owner state, or raise FinalGateError."""
    require(repository == v.REPOSITORY, "Untrusted repository")
    require(type(source_sha) is str and v.SHA.fullmatch(source_sha) is not None
            and workflow_sha == source_sha,
            "Workflow commit is not the authenticated source commit")
    try:
        initial = dict(owner_state)
        v.require_owner_state_unchanged(initial, initial)
        for result in bound_results:
            require(type(result) is dict and
                    result.get("lifecycle_sha256") == initial["lifecycle_sha256"],
                    "Attested result is bound to a different lifecycle than the "
                    "verified owner state")
        # F04-01: source freshness and policy identity at the final boundary.
        require_main_current(repository, source_sha, api)
        read_policy = source_policy or git_show
        require(read_policy(source_sha, KEY_POLICY_PATH) == key_policy_bytes,
                "Key policy used for verification differs from the "
                "authenticated source policy")
        key_policy = v.loads_json(key_policy_bytes)
        require(v.canonical_digest(key_policy) == initial["key_policy_sha256"],
                "Stale owner key policy: recorded state was issued under a "
                "different policy")
        lifecycle = v.loads_json(lifecycle_bytes)
        trust = v.loads_json(trust_bytes)
        if delivery_api is not None:
            live = live_delivery_copies(repository, delivery_api)
            require(live["SECURITY_DISPOSITION_TRUST_B64"] == trust_bytes and
                    live["SECURITY_DISPOSITION_LIFECYCLE_B64"] == lifecycle_bytes and
                    live["SECURITY_DISPOSITION_LIFECYCLE_SIG_B64"].decode(
                        "ascii", "replace").strip() == lifecycle_signature.strip() and
                    live[DIGEST_VARIABLE] == ("sha256:" + hashlib.sha256(
                        lifecycle_bytes).hexdigest()).encode("ascii"),
                    "Delivery copies changed after verification")
        # F04-02: fresh complete ledger, full history, head freshness and
        # delivery-copy equality, compared with the recorded identity.
        ledger = ledger_reader.fetch_ledger(repository, api=api)
        fresh = v.verify_owner_state(
            lifecycle=lifecycle, lifecycle_signature=lifecycle_signature,
            trust=trust, key_policy=key_policy, ledger=ledger,
            now=now or datetime.now(timezone.utc))
        v.require_owner_state_unchanged(initial, fresh)
        require_main_current(repository, source_sha, api)
    except (v.DispositionError, ledger_reader.LedgerError) as exc:
        raise FinalGateError(str(exc)) from exc
    except UnicodeError as exc:
        raise FinalGateError("Malformed delivered owner lifecycle input") from exc
    return fresh


def read_file(path: Path) -> bytes:
    require(path.is_file() and not path.is_symlink(),
            "Missing or unsafe final-gate input: " + path.name)
    return path.read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--source-sha", required=True)
    for name in ("key-policy", "lifecycle", "lifecycle-signature", "trust",
                 "owner-state"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--bound-result", type=Path, action="append", default=[],
                        help="Result about to be attested; its lifecycle_sha256 "
                             "must equal the recorded owner state")
    parser.add_argument("--live-delivery-copies", action="store_true",
                        help="Also compare live delivery variables using "
                             "STATE_READ_TOKEN (R4 only)")
    args = parser.parse_args()
    try:
        delivery_api = None
        if args.live_delivery_copies:
            token = os.environ.get("STATE_READ_TOKEN", "")
            require(bool(token), "Missing protected read-only delivery-state credential")
            delivery_api = functools.partial(ledger_reader.github_api, token=token)
        bound = [v.loads_json(read_file(path)) for path in args.bound_result]
        state = final_gate(
            repository=args.repository, source_sha=args.source_sha,
            workflow_sha=os.environ.get("GITHUB_SHA", ""),
            key_policy_bytes=read_file(args.key_policy),
            lifecycle_bytes=read_file(args.lifecycle),
            lifecycle_signature=read_file(args.lifecycle_signature).decode("ascii"),
            trust_bytes=read_file(args.trust),
            owner_state=v.loads_json(read_file(args.owner_state)),
            bound_results=bound, api=ledger_reader.github_api,
            delivery_api=delivery_api)
    except (FinalGateError, v.DispositionError, OSError, UnicodeError) as exc:
        print("final lifecycle gate BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    print("final lifecycle gate passed: source " + args.source_sha +
          ", lifecycle sequence " + str(state["lifecycle_sequence"]) + " " +
          state["lifecycle_sha256"] + ", head expires " + state["expires_at"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
