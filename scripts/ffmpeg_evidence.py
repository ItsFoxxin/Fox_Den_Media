#!/usr/bin/env python3
"""Record the FFmpeg packages of each first-party image digest (Issue #171).

Reads only the Trivy SPDX SBOMs that stage A already produced for the immutable
images, and fails closed when Music or Media is not the librist-free +fdm1
rebuild (Issue #150). This is a package inventory, not a vulnerability
disposition or release approval.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from scripts.ghcr_digest_security import (
    FIRST_PARTY, EvidenceError, check_spdx, ensure, image_digest, sha256, strict_load,
)

REBUILT = ("music", "media")
RECORDED = ("ffmpeg", "libavformat61", "libavcodec61")
EXCLUDED = ("librist", "libmbed", "libcjson")
SUFFIX = "+fdm1"
SOURCE_PREFIX = "built package from: ffmpeg "


def inventory(name: str, sbom: dict) -> dict:
    check_spdx(sbom)
    installed, sources, excluded = {}, set(), set()
    for package in sbom["packages"]:
        ensure(type(package) is dict and type(package.get("name")) is str,
               f"Malformed SBOM package: {name}")
        pkg, version = package["name"], package.get("versionInfo")
        info = package.get("sourceInfo")
        from_ffmpeg = type(info) is str and info.startswith(SOURCE_PREFIX)
        if pkg.startswith(EXCLUDED):
            excluded.add(pkg)
        if pkg not in RECORDED and not from_ffmpeg:
            continue
        ensure(type(version) is str and bool(version), f"Missing package version: {name} {pkg}")
        if from_ffmpeg:
            sources.add(info[len(SOURCE_PREFIX):])
        if pkg in RECORDED:
            ensure(from_ffmpeg, f"Missing FFmpeg source version: {name} {pkg}")
            ensure(installed.setdefault(pkg, version) == version,
                   f"Conflicting installed versions: {name} {pkg}")
    if name in REBUILT:
        ensure(set(installed) == set(RECORDED), f"Missing FFmpeg package: {name}")
        ensure(len(sources) == 1 and all(v.endswith(SUFFIX) for v in sources) and
               all(v.endswith(SUFFIX) for v in installed.values()),
               f"FFmpeg is not one consistent {SUFFIX} rebuild: {name}")
        ensure(not excluded, f"Excluded package installed: {name} {sorted(excluded)}")
    return {
        "ffmpeg_source_versions": sorted(sources),
        "packages": {pkg: installed.get(pkg) for pkg in RECORDED},
        "fdm1_suffix": bool(sources) and all(v.endswith(SUFFIX) for v in sources),
        "excluded_packages_installed": sorted(excluded),
    }


def build(plan: dict, reports: Path, source: str) -> dict:
    ensure(set(FIRST_PARTY) <= set(plan), "Missing first-party images")
    images = {}
    for name in FIRST_PARTY:
        item = plan[name]
        ensure(item.get("source_sha") == source and
               item.get("digest") == image_digest(item.get("ref")),
               f"Untrusted scan plan: {name}")
        path = reports / f"{name}.sbom.spdx.json"
        sbom = strict_load(path)  # rejects a missing or unsafe file first
        images[name] = {
            "ref": item["ref"], "manifest_digest": item["digest"],
            "platform_digest": item["platform_digest"], "sbom_sha256": sha256(path),
            **inventory(name, sbom),
        }
    return {"schema_version": 1, "source_sha": source, "images": images}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        record = build(strict_load(args.plan), args.reports, args.source_sha)
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SystemExit(f"FFmpeg evidence failed: {exc}") from exc


if __name__ == "__main__":
    main()
