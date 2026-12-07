#!/usr/bin/env python3
"""Read the append-only owner lifecycle tag ledger; never write it.

The ledger is the independent continuity anchor for owner lifecycle v2.
Each issued lifecycle is recorded by the owner signing process as an
annotated tag ``refs/tags/lifecycle/v2/<9-digit sequence>`` whose message is
the canonical lifecycle and its detached owner signature. A tag ruleset that
restricts creation to the owner and forbids update/deletion is a required
owner configuration (see docs/security/owner-lifecycle-v2.md); this module
cannot verify it.

This module only collects a complete snapshot over GitHub's REST API using
the job's read-only token. All cryptographic, continuity and freshness checks
are done by ``scripts.verify_security_dispositions.verify_owner_state``.
Any API error, malformed record or incomplete listing fails closed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Callable
import urllib.error
import urllib.request

REPOSITORY = "ItsFoxxin/Fox_Den_Media"
REF_PREFIX = "refs/tags/lifecycle/v2/"
REF = re.compile(r"refs/tags/lifecycle/v2/([0-9]{9})\Z")
OBJECT_SHA = re.compile(r"[0-9a-f]{40}\Z")
MAX_ENTRIES = 400
MAINTENANCE_THRESHOLD = 200


class LedgerError(ValueError):
    """The lifecycle ledger is unavailable, incomplete or malformed."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise LedgerError(reason)


Api = Callable[..., object]


def github_api(path: str, *, missing_ok: bool = False,
               token: str | None = None) -> object:
    token = token or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Missing GitHub API token for lifecycle ledger")
    request = urllib.request.Request(
        "https://api.github.com/" + path.lstrip("/"),
        headers={"Accept": "application/vnd.github+json",
                 "Authorization": "Bearer " + str(token),
                 "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            return json.load(response)
    except urllib.error.HTTPError as err:
        if missing_ok and err.code == 404:
            return None
        raise LedgerError("Lifecycle ledger unavailable (HTTP " +
                          str(err.code) + ")") from err
    except (TimeoutError, urllib.error.URLError, ValueError) as err:
        raise LedgerError("Lifecycle ledger unavailable") from err


def fetch_ledger(repository: str, api: Api = github_api) -> dict:
    """Complete ledger snapshot or LedgerError; never a partial result."""
    require(repository == REPOSITORY, "Untrusted lifecycle ledger repository")
    base = "repos/" + repository + "/git/"
    refs = api(base + "matching-refs/tags/lifecycle/v2/")
    require(type(refs) is list, "Malformed lifecycle ledger listing")
    require(0 < len(refs) <= MAX_ENTRIES,
            "Lifecycle ledger is empty or oversized")
    by_sequence: dict[int, dict] = {}
    for item in refs:
        require(type(item) is dict and type(item.get("ref")) is str and
                type(item.get("object")) is dict,
                "Malformed lifecycle ledger reference")
        match = REF.fullmatch(item["ref"])
        require(match is not None,
                "Unexpected reference in lifecycle ledger namespace")
        sequence = int(match.group(1))
        require(sequence > 0 and sequence not in by_sequence,
                "Duplicate or invalid lifecycle ledger sequence")
        by_sequence[sequence] = item
    entries = []
    for sequence in sorted(by_sequence):
        item = by_sequence[sequence]
        target = item["object"]
        target_type = target.get("type")
        sha = target.get("sha")
        require(type(sha) is str and OBJECT_SHA.fullmatch(sha) is not None,
                "Malformed lifecycle ledger object")
        message = tag_target_type = tag_target_sha = None
        if target_type == "tag":
            tag = api(base + "tags/" + sha)
            require(type(tag) is dict and tag.get("sha") == sha and
                    tag.get("tag") == item["ref"][len("refs/tags/"):] and
                    type(tag.get("message")) is str and
                    type(tag.get("object")) is dict,
                    "Lifecycle ledger tag object does not match its reference")
            message = tag["message"]
            # Nested target metadata is passed through unmodified; the
            # verifier enforces the commit-target contract.
            tag_target_type = tag["object"].get("type")
            tag_target_sha = tag["object"].get("sha")
        entries.append({"ref": item["ref"], "tag_object_sha": sha,
                        "target_type": target_type,
                        "tag_target_type": tag_target_type,
                        "tag_target_sha": tag_target_sha, "message": message})
    # Completeness: the listing must be contiguous (checked by the verifier)
    # and the next sequence must be provably absent right now.
    last = max(by_sequence)
    successor = api(base + "ref/tags/lifecycle/v2/" + format(last + 1, "09d"),
                    missing_ok=True)
    require(successor is None,
            "Lifecycle ledger listing is incomplete; a newer record exists")
    return {"schema_version": 1, "repository": repository,
            "ref_prefix": REF_PREFIX, "next_sequence_absent": True,
            "entries": entries}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    fetch = sub.add_parser("fetch")
    fetch.add_argument("--repository", required=True)
    fetch.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.unlink(missing_ok=True)
    try:
        snapshot = fetch_ledger(args.repository)
    except LedgerError as exc:
        print("lifecycle ledger BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, sort_keys=True,
                                      separators=(",", ":")) + "\n",
                           encoding="utf-8")
    count = len(snapshot["entries"])
    print("lifecycle ledger snapshot: " + str(count) + " records")
    if count >= MAINTENANCE_THRESHOLD:
        print("::warning::Lifecycle ledger has " + str(count) + " records; "
              "maintenance threshold " + str(MAINTENANCE_THRESHOLD) + " reached "
              "(hard limit " + str(MAX_ENTRIES) + "). Escalate to the owner for "
              "a reviewed ledger scaling plan.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
